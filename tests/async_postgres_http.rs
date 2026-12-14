#![cfg(feature = "postgres")]

mod support;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Path;
use axum::http::StatusCode;
use axum::routing::post;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_postgres::NoTls;

use rust_agent::attributes::Policy;
use rust_agent::postgres::TracedClient;
use rust_agent::scope;
use rust_agent::span::{Kind, Recorder};

/// Minimal real PostgreSQL v3 wire-protocol server over TCP for `tokio-postgres`.
/// Supports StartupMessage, SSLRequest refusal, Simple Query (`Q`), Extended Query (`P`/`B`/`D`/`E`/`S`),
/// and simulates an SQLSTATE `42P01` error when the query references `missing_table`.
async fn spawn_pg_v3_server() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                // 1. Read StartupMessage (or SSLRequest followed by StartupMessage)
                loop {
                    let mut hdr = [0u8; 8];
                    if sock.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                    let code = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                    if code == 80877103 {
                        // SSLRequest -> decline SSL with 'N'
                        let _ = sock.write_all(b"N").await;
                        continue;
                    }
                    let rem = len.saturating_sub(8);
                    let mut rest = vec![0u8; rem];
                    if rem > 0 && sock.read_exact(&mut rest).await.is_err() {
                        return;
                    }
                    break;
                }

                // AuthenticationOk ('R', len=8, 0) + ReadyForQuery ('Z', len=5, 'I')
                let mut greeting = vec![];
                greeting.extend_from_slice(&pg_frame(b'R', &0u32.to_be_bytes()));
                greeting.extend_from_slice(&pg_frame(b'Z', b"I"));
                if sock.write_all(&greeting).await.is_err() {
                    return;
                }

                let mut prepared: HashMap<String, String> = HashMap::new();
                let mut portals: HashMap<String, String> = HashMap::new();

                loop {
                    let mut tag = [0u8; 1];
                    if sock.read_exact(&mut tag).await.is_err() {
                        break;
                    }
                    let mut len_b = [0u8; 4];
                    if sock.read_exact(&mut len_b).await.is_err() {
                        break;
                    }
                    let mlen = u32::from_be_bytes(len_b) as usize;
                    let mut body = vec![0u8; mlen.saturating_sub(4)];
                    if !body.is_empty() && sock.read_exact(&mut body).await.is_err() {
                        break;
                    }

                    match tag[0] {
                        b'X' => break,
                        b'Q' => {
                            let sql = cstr(&body).0;
                            let resp = query_response(sql, true);
                            if sock.write_all(&resp).await.is_err() {
                                break;
                            }
                        }
                        b'P' => {
                            let (stmt, rest) = cstr(&body);
                            let (sql, _) = cstr(rest);
                            prepared.insert(stmt.to_owned(), sql.to_owned());
                            let _ = sock.write_all(&pg_frame(b'1', &[])).await;
                        }
                        b'B' => {
                            let (portal, rest) = cstr(&body);
                            let (stmt, _) = cstr(rest);
                            if let Some(sql) = prepared.get(stmt).cloned() {
                                portals.insert(portal.to_owned(), sql);
                            }
                            let _ = sock.write_all(&pg_frame(b'2', &[])).await;
                        }
                        b'D' => {
                            // Describe: ParameterDescription ('t', 0 params) + RowDescription ('T', 1 text col "val")
                            let kind = body.first().copied().unwrap_or(b'S');
                            let name = cstr(body.get(1..).unwrap_or(&[])).0;
                            let sql = if kind == b'S' {
                                prepared.get(name).map(String::as_str).unwrap_or("")
                            } else {
                                portals.get(name).map(String::as_str).unwrap_or("")
                            };
                            let mut out = vec![];
                            if kind == b'S' {
                                let param_cnt: u16 = if sql.contains("$1") { 1 } else { 0 };
                                let mut pdesc = param_cnt.to_be_bytes().to_vec();
                                if param_cnt == 1 {
                                    // OID 25 = TEXT
                                    pdesc.extend_from_slice(&25u32.to_be_bytes());
                                }
                                out.extend_from_slice(&pg_frame(b't', &pdesc));
                            }
                            out.extend_from_slice(&row_description_text("val"));
                            let _ = sock.write_all(&out).await;
                        }
                        b'E' => {
                            let (portal, _) = cstr(&body);
                            let sql = portals.get(portal).map(String::as_str).unwrap_or("");
                            tokio::time::sleep(Duration::from_millis(2)).await;
                            let resp = query_response(sql, false);
                            let _ = sock.write_all(&resp).await;
                        }
                        b'S' => {
                            let _ = sock.write_all(&pg_frame(b'Z', b"I")).await;
                        }
                        b'C' => {
                            let _ = sock.write_all(&pg_frame(b'3', &[])).await;
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    (addr, handle)
}

fn pg_frame(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(tag);
    out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn cstr(buf: &[u8]) -> (&str, &[u8]) {
    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let s = std::str::from_utf8(&buf[..nul]).unwrap_or("");
    let rest = if nul < buf.len() { &buf[nul + 1..] } else { &[] };
    (s, rest)
}

fn row_description_text(col: &str) -> Vec<u8> {
    let mut body = vec![];
    body.extend_from_slice(&1u16.to_be_bytes()); // 1 column
    body.extend_from_slice(col.as_bytes());
    body.push(0);
    body.extend_from_slice(&0u32.to_be_bytes()); // table oid
    body.extend_from_slice(&0u16.to_be_bytes()); // attr num
    body.extend_from_slice(&25u32.to_be_bytes()); // type oid: TEXT
    body.extend_from_slice(&(-1i16).to_be_bytes()); // type size
    body.extend_from_slice(&(-1i32).to_be_bytes()); // type mod
    body.extend_from_slice(&0u16.to_be_bytes()); // format: text
    pg_frame(b'T', &body)
}

fn data_row_text(val: &str) -> Vec<u8> {
    let mut body = vec![];
    body.extend_from_slice(&1u16.to_be_bytes()); // 1 column
    body.extend_from_slice(&(val.len() as i32).to_be_bytes());
    body.extend_from_slice(val.as_bytes());
    pg_frame(b'D', &body)
}

fn query_response(sql: &str, include_ready: bool) -> Vec<u8> {
    let mut out = vec![];
    if sql.contains("missing_table") {
        let err = b"SERROR\0VERROR\0C42P01\0Mrelation \"missing_table\" does not exist\0\0";
        out.extend_from_slice(&pg_frame(b'E', err));
    } else {
        if include_ready {
            out.extend_from_slice(&row_description_text("val"));
        }
        let val = if sql.contains("inventory") { "stock=42" } else { "order=ok" };
        out.extend_from_slice(&data_row_text(val));
        out.extend_from_slice(&pg_frame(b'C', b"SELECT 1\0"));
    }
    if include_ready {
        out.extend_from_slice(&pg_frame(b'Z', b"I"));
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incoming_http_parallel_postgres_and_downstream_http_correlate_100_percent() {
    // 1. Start mock PostgreSQL v3 TCP server
    let (pg_addr, pg_handle) = spawn_pg_v3_server().await;

    // 2. Start downstream Service B (receives enriched data from Service A)
    let rec_b = Recorder::new("service-b");
    let app_b = Router::new().route(
        "/downstream/enrich",
        post(|body: String| async move { (StatusCode::CREATED, format!("enriched:{body}")) }),
    );
    let (addr_b, handle_b) = support::server::serve(support::server::observe(
        app_b,
        rec_b.clone(),
        Policy::default(),
    ))
    .await;

    // 3. Connect real tokio-postgres client to our PG v3 server & wrap in TracedClient
    let rec_a = Recorder::hybrid("service-a");
    let conn_str = format!("host={} port={} user=postgres dbname=shop", pg_addr.ip(), pg_addr.port());
    let (raw_pg, pg_conn) = tokio_postgres::connect(&conn_str, NoTls).await.unwrap();
    let pg_driver = tokio::spawn(async move {
        let _ = pg_conn.await;
    });
    let pg = Arc::new(
        TracedClient::new(raw_pg, rec_a.clone())
            .with_database("shop")
            .with_server(pg_addr.ip().to_string(), pg_addr.port()),
    );
    let http_cli = support::client::ObservedClient::new(rec_a.clone(), Policy::default()).unwrap();

    // 4. Start Service A: handles POST /orders/{id}, runs 2 parallel PG queries (join! + scope::spawn),
    //    then sends enriched payload to Service B.
    let pg_for_app = pg.clone();
    let cli_for_app = http_cli.clone();
    let app_a = Router::new().route(
        "/orders/{id}",
        post(move |Path(id): Path<String>| {
            let pg = pg_for_app.clone();
            let cli = cli_for_app.clone();
            async move {
                // Parallel DB query 1 (direct in join!) and DB query 2 (in a spawned Tokio task via scope::spawn!)
                let pg2 = pg.clone();
                let q1_fut = async {
                    let row = pg
                        .query_one("SELECT val FROM orders WHERE id = $1", &[&id])
                        .await
                        .unwrap();
                    row.get::<_, String>(0)
                };
                let q2_task = scope::spawn(async move {
                    let row = pg2
                        .query_one(
                            "SELECT val FROM inventory WHERE sku = 'SECRET-SKU' -- internal",
                            &[],
                        )
                        .await
                        .unwrap();
                    row.get::<_, String>(0)
                });
                let (order_val, inv_res) = tokio::join!(q1_fut, q2_task);
                let inv_val = inv_res.unwrap();

                // Outgoing HTTP POST to Service B with combined data
                let req = cli
                    .client()
                    .post(format!("http://{addr_b}/downstream/enrich"))
                    .body(format!("{id}:{order_val}:{inv_val}"))
                    .build()
                    .unwrap();
                let resp = cli.execute(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::CREATED);
                let body = resp.text().await.unwrap();
                (StatusCode::OK, body)
            }
        }),
    );
    let (addr_a, handle_a) = support::server::serve(support::server::observe(
        app_a,
        rec_a.clone(),
        Policy::default(),
    ))
    .await;

    // 5. Fire 8 concurrent overlapping requests to Service A!
    let caller = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut futs = Vec::new();
    for i in 0..8usize {
        let c = caller.clone();
        futs.push(tokio::spawn(async move {
            let resp = c
                .post(format!("http://{addr_a}/orders/ord-{i}"))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let txt = resp.text().await.unwrap();
            assert_eq!(txt, format!("enriched:ord-{i}:order=ok:stock=42"));
        }));
    }
    for f in futs {
        f.await.unwrap();
    }

    // Also test a PostgreSQL error inside a scoped task
    let err = pg
        .query_one("SELECT val FROM missing_table", &[])
        .await
        .unwrap_err();
    assert_eq!(err.code().map(|c| c.code()), Some("42P01"));

    handle_a.abort();
    handle_b.abort();
    pg_driver.abort();
    pg_handle.abort();

    // 6. Verify 100% accurate trace trees across all 8 concurrent requests!
    let spans_a = rec_a.records();
    let spans_b = rec_b.records();

    let server_spans_a: Vec<_> = spans_a.iter().filter(|s| s.kind == Kind::Server).collect();
    assert_eq!(server_spans_a.len(), 8);
    assert_eq!(spans_b.len(), 8);

    for srv in &server_spans_a {
        // Every incoming SERVER span in Service A must have:
        // - 2 child PostgreSQL CLIENT spans (orders + inventory)
        // - 1 child HTTP CLIENT span to Service B
        // - 1 grandchild SERVER span in Service B whose parent is Service A's HTTP CLIENT span!
        let children: Vec<_> = spans_a
            .iter()
            .filter(|s| s.parent_span_id.as_deref() == Some(&srv.span_id))
            .collect();
        assert_eq!(
            children.len(),
            3,
            "expected 2 DB + 1 HTTP child for server span {}",
            srv.span_id
        );
        for ch in &children {
            assert_eq!(ch.trace_id, srv.trace_id);
            assert_eq!(ch.kind, Kind::Client);
        }

        let db_children: Vec<_> = children
            .iter()
            .filter(|c| c.attributes.get("db.system").and_then(|v| v.as_str()) == Some("postgresql"))
            .collect();
        assert_eq!(db_children.len(), 2);
        assert!(db_children.iter().any(|c| c.name == "SELECT orders"));
        assert!(db_children.iter().any(|c| c.name == "SELECT inventory"));
        for db in &db_children {
            assert_eq!(db.status, "UNSET");
            assert_eq!(db.attributes["db.namespace"], "shop");
            assert!(!serde_json::to_string(db).unwrap().contains("SECRET-SKU"));
        }

        let http_child = children
            .iter()
            .find(|c| {
                c.attributes
                    .get("url.full")
                    .and_then(|v| v.as_str())
                    .is_some_and(|u| u.ends_with("/downstream/enrich"))
            })
            .expect("outgoing HTTP client child span");
        let downstream = spans_b
            .iter()
            .find(|b| b.parent_span_id.as_deref() == Some(&http_child.span_id))
            .expect("Service B SERVER span linked to Service A HTTP CLIENT");
        assert_eq!(downstream.trace_id, srv.trace_id);
        assert_eq!(downstream.name, "POST /downstream/enrich");
        assert_eq!(downstream.attributes["http.response.status_code"], 201);
    }

    // Verify the error PostgreSQL span
    let err_span = spans_a
        .iter()
        .find(|s| s.name == "SELECT missing_table")
        .expect("error PG span");
    assert_eq!(err_span.status, "ERROR");
    assert_eq!(err_span.attributes["db.response.status_code"], "42P01");
    assert_eq!(err_span.attributes["error.type"], "42P01");
}
