//! Real-world zero-SDK Axum + tokio-postgres + Redis microservice.
//! Connects to real Postgres 16 and real Redis 7 containers without any tracing SDK.
use axum::{
    Router,
    extract::{Path, State},
    routing::get,
};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_postgres::NoTls;

struct AppState {
    pg: tokio_postgres::Client,
    redis_addr: String,
}

async fn redis_cmd(addr: &str, args: &[&str]) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("*{}\r\n", args.len());
    for a in args {
        req.push_str(&format!("${}\r\n{}\r\n", a.len(), a));
    }
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 512];
    let n = s.read(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

async fn get_order(State(st): State<Arc<AppState>>, Path(id): Path<i32>) -> String {
    // 1. Real Redis SET + GET inside the Axum handler
    let key = format!("order:{id}");
    let _ = redis_cmd(&st.redis_addr, &["SET", &key, "SECRET_REDIS_TOKEN"]).await;
    let cached = redis_cmd(&st.redis_addr, &["GET", &key]).await;

    // 2. Real PostgreSQL parameterized INSERT + SELECT via tokio-postgres
    st.pg
        .execute(
            "INSERT INTO orders (id, customer_secret) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING",
            &[&id, &"SECRET_PG_CUSTOMER"],
        )
        .await
        .unwrap();
    let row = st
        .pg
        .query_one("SELECT id, customer_secret FROM orders WHERE id = $1", &[&id])
        .await
        .unwrap();
    let found_id: i32 = row.get(0);

    format!("order={found_id} redis_len={}", cached.len())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let pg_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "host=127.0.0.1 user=postgres password=postgres dbname=postgres".into());
    let redis_addr = std::env::var("REDIS_ADDR").unwrap_or_else(|_| "127.0.0.1:6379".into());

    let (pg, conn) = tokio_postgres::connect(&pg_url, NoTls).await.unwrap();
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            eprintln!("postgres connection error: {e}");
        }
    });
    pg.batch_execute(
        "CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, customer_secret TEXT NOT NULL)",
    )
    .await
    .unwrap();

    let shutdown = Arc::new(tokio::sync::Notify::new());
    let sd_route = shutdown.clone();
    let state = Arc::new(AppState { pg, redis_addr });
    let app = Router::new()
        .route("/orders/{id}", get(get_order))
        .route(
            "/shutdown",
            get(move || {
                let sd = sd_route.clone();
                async move {
                    sd.notify_one();
                    "bye"
                }
            }),
        )
        .with_state(state);

    let port = std::env::var("PORT").unwrap_or_else(|_| "18080".into());
    let listener = TcpListener::bind(format!("127.0.0.1:{port}")).await.unwrap();
    println!("ready");
    let _ = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown.notified().await;
        })
        .await;
}
