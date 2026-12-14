//! Hybrid LD_PRELOAD + async Tokio + real PostgreSQL (`tokio-postgres`) + downstream HTTP demo.
//!
//! Run with `--features full`:
//!   DATABASE_URL="host=rust-agent-postgres port=5432 user=postgres password=postgres dbname=shop" \
//!   rust-agent-run --config hybrid-jaeger.json -- ./hybrid_async_pg

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Path;
use axum::http::StatusCode;
use axum::routing::post;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio_postgres::NoTls;
use tracing::Instrument;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use rust_agent::attributes::Policy;
use rust_agent::axum as agent_axum;
use rust_agent::postgres::TracedClient as PgClient;
use rust_agent::reqwest::TracedClient as HttpClient;
use rust_agent::span::Recorder;
use rust_agent::tracing_bridge::AgentContextLayer;

async fn serve(router: Router) -> SocketAddr {
    let sock = TcpSocket::new_v4().unwrap();
    sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = sock.listen(128).unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    addr
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let preload_active = rust_agent::bridge::is_preload_active();
    let db_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "host=127.0.0.1 port=5432 user=postgres password=postgres dbname=shop".into()
    });
    let redis_addr: Option<Arc<str>> = std::env::var("REDIS_ADDR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(Arc::from);
    eprintln!("hybrid_async_pg: preload_bridge_active={preload_active} db={db_url} redis={redis_addr:?}");

    // 1. Downstream Service B (receives enriched order+inventory payload)
    let rec_b = Recorder::hybrid("downstream-api");
    let addr_b = serve(agent_axum::observe(
        Router::new().route(
            "/notify",
            post(|body: String| async move { (StatusCode::CREATED, format!("accepted:{body}")) }),
        ),
        rec_b,
        Policy::default(),
    ))
    .await;

    // 2. Connect to real PostgreSQL 16 via tokio-postgres & wrap in TracedClient
    let rec_a = Recorder::hybrid("orders-api");
    let _ = tracing_subscriber::registry()
        .with(AgentContextLayer::with_recorder(rec_a.clone()))
        .try_init();
    let (raw_pg, pg_conn) = tokio_postgres::connect(&db_url, NoTls)
        .await
        .expect("connect to PostgreSQL");
    tokio::spawn(async move {
        if let Err(e) = pg_conn.await {
            eprintln!("postgres connection error: {e}");
        }
    });
    let pg = Arc::new(
        PgClient::new(raw_pg, rec_a.clone())
            .with_database("shop")
            .with_server("rust-agent-postgres", 5432),
    );
    let http = HttpClient::new(
        reqwest::Client::builder().no_proxy().build().unwrap(),
        rec_a.clone(),
    );

    // 3. Service A: incoming HTTP -> 2 parallel PostgreSQL queries (join! + scope::spawn) -> outgoing HTTP to Service B
    let addr_a = serve(agent_axum::observe(
        Router::new().route(
            "/orders/{id}",
            post(move |Path(id): Path<String>| {
                let pg = pg.clone();
                let http = http.clone();
                async move {
                    let span = tracing::info_span!("process_order");
                    async move {
                        let pg2 = pg.clone();
                        let redis_addr = redis_addr.clone();
                        let id_for_redis = id.clone();
                        let order_fut = async {
                            let row = pg
                                .query_one("SELECT sku, amount FROM orders WHERE id = $1", &[&id])
                                .await
                                .unwrap();
                            (row.get::<_, String>(0), row.get::<_, i32>(1))
                        };
                        let inv_task = tokio::spawn(
                            async move {
                                let row = pg2
                                    .query_one(
                                        "SELECT stock FROM inventory WHERE sku = 'WIDGET-1' -- internal",
                                        &[],
                                    )
                                    .await
                                    .unwrap();
                                row.get::<_, i32>(0)
                            }
                            .in_current_span(),
                        );
                        // Parallel zero-wrapper Redis 7 call propagated via tracing::Instrument -> AgentContextLayer -> tls_ctx!
                        let redis_task = tokio::spawn(
                            async move {
                                let Some(addr) = redis_addr else { return String::from("none"); };
                                let mut s = TcpStream::connect(addr.as_ref()).await.unwrap();
                                let key = format!("cache:{id_for_redis}");
                                let val = "TOP_SECRET_CACHE_VAL";
                                let set_cmd = format!(
                                    "*3\r\n$3\r\nSET\r\n${}\r\n{key}\r\n${}\r\n{val}\r\n",
                                    key.len(),
                                    val.len()
                                );
                                s.write_all(set_cmd.as_bytes()).await.unwrap();
                                let mut buf = [0u8; 64];
                                let _ = s.read(&mut buf).await.unwrap();
                                let get_cmd = format!("*2\r\n$3\r\nGET\r\n${}\r\n{key}\r\n", key.len());
                                s.write_all(get_cmd.as_bytes()).await.unwrap();
                                let n = s.read(&mut buf).await.unwrap();
                                if n > 0 { "hit".into() } else { "miss".into() }
                            }
                            .in_current_span(),
                        );
                        let ((sku, amount), stock_res, cache_res) =
                            tokio::join!(order_fut, inv_task, redis_task);
                        let stock = stock_res.unwrap();
                        let cache = cache_res.unwrap();

                        let req = http
                            .inner()
                            .post(format!("http://{addr_b}/notify"))
                            .body(format!("id={id}&sku={sku}&amount={amount}&stock={stock}&cache={cache}"))
                            .build()
                            .unwrap();
                        let resp = http.execute(req).await.unwrap();
                        assert_eq!(resp.status(), StatusCode::CREATED);
                        (StatusCode::OK, resp.text().await.unwrap())
                    }
                    .instrument(span)
                    .await
                }
            }),
        ),
        rec_a,
        Policy::default(),
    ))
    .await;

    // 4. Fire 4 concurrent overlapping requests
    let caller = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut handles = vec![];
    for i in 0..4usize {
        let c = caller.clone();
        handles.push(tokio::spawn(async move {
            let r = c
                .post(format!("http://{addr_a}/orders/ord-{i}"))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let txt = r.text().await.unwrap();
            assert!(txt.starts_with(&format!("accepted:id=ord-{i}&")), "unexpected body: {txt}");
            eprintln!("hybrid_async_pg: ord-{i} -> {txt}");
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
}
