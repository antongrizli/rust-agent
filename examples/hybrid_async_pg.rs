//! Hybrid LD_PRELOAD + async Tokio + PostgreSQL (`tokio-postgres`) + downstream HTTP demo.
//! Run under `rust-agent-run --service orders-api --exporter jsonl --spans-out /tmp/spans.jsonl -- ./hybrid_async_pg`
//! to verify end-to-end span export through `libtls_preload.so` -> `LiveDecoder` -> `BatchProcessor`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{ConnectInfo, MatchedPath, OriginalUri, Path, Request};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::post;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio_postgres::NoTls;

use rust_agent::attributes::{self, Policy};
use rust_agent::context;
use rust_agent::postgres::TracedClient;
use rust_agent::scope;
use rust_agent::span::{Attributes, Kind, Outcome, Recorder};

fn pg_frame(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(tag);
    out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn cstr(buf: &[u8]) -> (&str, &[u8]) {
    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    (
        std::str::from_utf8(&buf[..nul]).unwrap_or(""),
        if nul < buf.len() { &buf[nul + 1..] } else { &[] },
    )
}

fn row_desc(col: &str) -> Vec<u8> {
    let mut b = vec![];
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(col.as_bytes());
    b.push(0);
    b.extend_from_slice(&0u32.to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    b.extend_from_slice(&25u32.to_be_bytes());
    b.extend_from_slice(&(-1i16).to_be_bytes());
    b.extend_from_slice(&(-1i32).to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    pg_frame(b'T', &b)
}

fn data_row(val: &str) -> Vec<u8> {
    let mut b = vec![];
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&(val.len() as i32).to_be_bytes());
    b.extend_from_slice(val.as_bytes());
    pg_frame(b'D', &b)
}

async fn spawn_pg_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                loop {
                    let mut hdr = [0u8; 8];
                    if sock.read_exact(&mut hdr).await.is_err() { return; }
                    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                    let code = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                    if code == 80877103 { let _ = sock.write_all(b"N").await; continue; }
                    let mut rest = vec![0u8; len.saturating_sub(8)];
                    if !rest.is_empty() && sock.read_exact(&mut rest).await.is_err() { return; }
                    break;
                }
                let mut g = pg_frame(b'R', &0u32.to_be_bytes());
                g.extend_from_slice(&pg_frame(b'Z', b"I"));
                if sock.write_all(&g).await.is_err() { return; }

                let (mut prep, mut port) = (HashMap::<String, String>::new(), HashMap::<String, String>::new());
                loop {
                    let (mut tag, mut lb) = ([0u8; 1], [0u8; 4]);
                    if sock.read_exact(&mut tag).await.is_err() || sock.read_exact(&mut lb).await.is_err() { break; }
                    let mut body = vec![0u8; (u32::from_be_bytes(lb) as usize).saturating_sub(4)];
                    if !body.is_empty() && sock.read_exact(&mut body).await.is_err() { break; }
                    match tag[0] {
                        b'X' => break,
                        b'P' => {
                            let (s, r) = cstr(&body);
                            let (q, _) = cstr(r);
                            prep.insert(s.into(), q.into());
                            let _ = sock.write_all(&pg_frame(b'1', &[])).await;
                        }
                        b'B' => {
                            let (p, r) = cstr(&body);
                            let (s, _) = cstr(r);
                            if let Some(q) = prep.get(s).cloned() { port.insert(p.into(), q); }
                            let _ = sock.write_all(&pg_frame(b'2', &[])).await;
                        }
                        b'D' => {
                            let kind = body.first().copied().unwrap_or(b'S');
                            let name = cstr(body.get(1..).unwrap_or(&[])).0;
                            let sql = if kind == b'S' { prep.get(name) } else { port.get(name) }.map(String::as_str).unwrap_or("");
                            let mut out = vec![];
                            if kind == b'S' {
                                let n: u16 = if sql.contains("$1") { 1 } else { 0 };
                                let mut pd = n.to_be_bytes().to_vec();
                                if n == 1 { pd.extend_from_slice(&25u32.to_be_bytes()); }
                                out.extend_from_slice(&pg_frame(b't', &pd));
                            }
                            out.extend_from_slice(&row_desc("val"));
                            let _ = sock.write_all(&out).await;
                        }
                        b'E' => {
                            let (p, _) = cstr(&body);
                            let sql = port.get(p).map(String::as_str).unwrap_or("");
                            tokio::time::sleep(Duration::from_millis(2)).await;
                            let mut out = data_row(if sql.contains("inventory") { "stock=99" } else { "order=ok" });
                            out.extend_from_slice(&pg_frame(b'C', b"SELECT 1\0"));
                            let _ = sock.write_all(&out).await;
                        }
                        b'S' => { let _ = sock.write_all(&pg_frame(b'Z', b"I")).await; }
                        b'C' => { let _ = sock.write_all(&pg_frame(b'3', &[])).await; }
                        _ => {}
                    }
                }
            });
        }
    });
    addr
}

fn observe(router: Router, recorder: Recorder) -> Router {
    let policy = Policy::default();
    router.layer(middleware::from_fn(move |req: Request, next: Next| {
        let recorder = recorder.clone();
        let policy = policy.clone();
        async move {
            let remote = context::extract(req.headers());
            let mut span = recorder.start(Kind::Server, remote.as_ref());
            let uri = req.extensions().get::<OriginalUri>().map(|u| &u.0).unwrap_or_else(|| req.uri());
            let route = req.extensions().get::<MatchedPath>().map(MatchedPath::as_str);
            let (name, mut attrs) = attributes::server(req.method(), uri, route, req.version(), req.headers(), &policy);
            if let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
                attributes::add_peer(&mut attrs, *peer);
            }
            span.set_request(name, attrs);
            let ctx = span.context().clone();
            let resp: Response = scope::within(ctx, next.run(req)).await;
            let rattrs = attributes::response(Some(resp.version()), resp.headers(), &policy);
            span.finish(Outcome::Response(resp.status().as_u16()), rattrs);
            resp
        }
    }))
}

async fn serve(router: Router) -> SocketAddr {
    let sock = TcpSocket::new_v4().unwrap();
    sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = sock.listen(128).unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    addr
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let preload_active = rust_agent::bridge::is_preload_active();
    eprintln!("hybrid_async_pg: preload_bridge_active={preload_active}");

    let pg_addr = spawn_pg_server().await;
    let rec_b = Recorder::hybrid("downstream-api");
    let addr_b = serve(observe(
        Router::new().route("/notify", post(|body: String| async move { (StatusCode::CREATED, format!("ok:{body}")) })),
        rec_b,
    ))
    .await;

    let rec_a = Recorder::hybrid("orders-api");
    let (raw_pg, pg_conn) = tokio_postgres::connect(
        &format!("host={} port={} user=postgres dbname=shop", pg_addr.ip(), pg_addr.port()),
        NoTls,
    )
    .await
    .unwrap();
    tokio::spawn(async move { let _ = pg_conn.await; });
    let pg = Arc::new(
        TracedClient::new(raw_pg, rec_a.clone())
            .with_database("shop")
            .with_server(pg_addr.ip().to_string(), pg_addr.port()),
    );
    let http_client = reqwest::Client::builder().no_proxy().build().unwrap();
    let policy = Policy::default();

    let rec_for_app = rec_a.clone();
    let addr_a = serve(observe(
        Router::new().route(
            "/orders/{id}",
            post(move |Path(id): Path<String>| {
                let pg = pg.clone();
                let cli = http_client.clone();
                let rec = rec_for_app.clone();
                let policy = policy.clone();
                async move {
                    let pg2 = pg.clone();
                    let q1 = async { pg.query_one("SELECT val FROM orders WHERE id = $1", &[&id]).await.unwrap().get::<_, String>(0) };
                    let q2 = scope::spawn(async move {
                        pg2.query_one("SELECT val FROM inventory WHERE sku = 'SECRET'", &[]).await.unwrap().get::<_, String>(0)
                    });
                    let (v1, v2) = tokio::join!(q1, q2);
                    let v2 = v2.unwrap();

                    let parent = scope::current();
                    let mut cspan = rec.start(Kind::Client, parent.as_ref());
                    let mut req = cli.post(format!("http://{addr_b}/notify")).body(format!("{id}:{v1}:{v2}")).build().unwrap();
                    let (cname, cattrs) = attributes::client(req.method(), req.url(), req.headers(), &policy);
                    cspan.set_request(cname, cattrs);
                    context::inject(cspan.context(), req.headers_mut());
                    let resp = cli.execute(req).await.unwrap();
                    let code = resp.status().as_u16();
                    cspan.finish(Outcome::Response(code), Attributes::new());
                    (StatusCode::OK, resp.text().await.unwrap())
                }
            }),
        ),
        rec_a,
    ))
    .await;

    let caller = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut handles = vec![];
    for i in 0..4usize {
        let c = caller.clone();
        handles.push(tokio::spawn(async move {
            let r = c.post(format!("http://{addr_a}/orders/ord-{i}")).send().await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.text().await.unwrap(), format!("ok:ord-{i}:order=ok:stock=99"));
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
}
