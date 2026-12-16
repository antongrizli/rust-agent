use diesel::{
    PgConnection, RunQueryDsl,
    connection::SimpleConnection,
    r2d2::{ConnectionManager, Pool},
    sql_types::Text,
};
use sea_orm::{ConnectionTrait, DbBackend, Statement, TransactionTrait};
use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::Arc,
    thread,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::Barrier,
};

const URL: &str = "postgres://postgres:SECRET_password@127.0.0.1/postgres?sslmode=disable";
const VALUE: &str = "SECRET_bind";
const BAD: &str = "SELECT CAST(concat('SECRET_invalid', random()) AS integer)";

enum Driver {
    Sqlx(sqlx::PgPool),
    Sea(sea_orm::DatabaseConnection),
    Diesel(Pool<ConnectionManager<PgConnection>>),
}

impl Driver {
    async fn run(&self, lane: &str, barrier: &Barrier) {
        let query = format!("SELECT $1::text AS {lane}");
        match self {
            Self::Sqlx(pool) => {
                let mut tx = pool.begin().await.unwrap();
                barrier.wait().await;
                let value: String = sqlx::query_scalar(&query)
                    .bind(VALUE)
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap();
                assert_eq!(value, VALUE);
                let err = sqlx::query(BAD).execute(&mut *tx).await.unwrap_err();
                assert_eq!(
                    err.as_database_error().unwrap().code().as_deref(),
                    Some("22P02")
                );
                tx.rollback().await.unwrap();
            }
            Self::Sea(pool) => {
                let tx = pool.begin().await.unwrap();
                barrier.wait().await;
                let row = tx
                    .query_one(Statement::from_sql_and_values(
                        DbBackend::Postgres,
                        query,
                        [VALUE.into()],
                    ))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(row.try_get::<String>("", lane).unwrap(), VALUE);
                let err = tx
                    .execute(Statement::from_string(DbBackend::Postgres, BAD))
                    .await
                    .unwrap_err();
                assert!(err.to_string().contains("SECRET_invalid"));
                tx.rollback().await.unwrap();
            }
            Self::Diesel(pool) => {
                #[derive(diesel::QueryableByName)]
                struct Row {
                    #[diesel(sql_type=Text)]
                    value: String,
                }
                let mut conn = pool.get().unwrap();
                conn.batch_execute("BEGIN").unwrap();
                barrier.wait().await;
                let sql = format!("SELECT $1::text AS value FROM (VALUES (1)) AS {lane}(id)");
                let row = diesel::sql_query(sql)
                    .bind::<Text, _>(VALUE)
                    .get_result::<Row>(&mut conn)
                    .unwrap();
                assert_eq!(row.value, VALUE);
                let err = conn.batch_execute(BAD).unwrap_err();
                assert!(err.to_string().contains("SECRET_invalid"));
                conn.batch_execute("ROLLBACK").unwrap();
            }
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let driver = match std::env::args().nth(1).unwrap().as_str() {
        "diesel" => Driver::Diesel(warm_diesel().await),
        "diesel-eager" => Driver::Diesel(new_pool()),
        name => {
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(2)
                .test_before_acquire(false)
                .connect_lazy(URL)
                .unwrap();
            match name {
                "sqlx" => Driver::Sqlx(pool),
                "sea-orm" => Driver::Sea(sea_orm::SqlxPostgresConnector::from_sqlx_postgres_pool(
                    pool,
                )),
                _ => panic!("unknown driver"),
            }
        }
    };
    let driver = Arc::new(driver);
    let count = if std::env::var("PG_SINGLE").as_deref() == Ok("1") {
        1
    } else {
        2
    };
    let barrier = Arc::new(Barrier::new(count));
    let mut tasks = Vec::new();
    for (id, lane) in [(1, "alpha"), (2, "beta")].into_iter().take(count) {
        let (listener, client) = start_request(id, lane).await;
        let (driver, barrier) = (driver.clone(), barrier.clone());
        let server = tokio::spawn(async move {
            let mut socket = accept_request(listener).await;
            driver.run(lane, &barrier).await;
            respond(&mut socket).await;
        });
        tasks.push((server, client));
    }
    for (server, client) in tasks {
        server.await.unwrap();
        client.join().unwrap();
    }
}

async fn start_request(id: u8, lane: &'static str) -> (TcpListener, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = thread::spawn(move || {
        let mut socket = TcpStream::connect(addr).unwrap();
        let request = format!(
            "GET /pg/{lane} HTTP/1.1\r\nHost: localhost\r\ntraceparent: 00-{id:032x}-{id:016x}-01\r\nConnection: close\r\n\r\n"
        );
        socket.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
    });
    (listener, client)
}

async fn accept_request(listener: TcpListener) -> tokio::net::TcpStream {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut buf = [0; 512];
        let n = socket.read(&mut buf).await.unwrap();
        assert!(n > 0);
        request.extend_from_slice(&buf[..n]);
    }
    socket
}

async fn respond(socket: &mut tokio::net::TcpStream) {
    socket
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
}

fn new_pool() -> Pool<ConnectionManager<PgConnection>> {
    Pool::builder()
        .max_size(2)
        .test_on_check_out(false)
        .build(ConnectionManager::new(URL))
        .unwrap()
}

// Diesel configures each session with two SETs. Exercise pool creation
// under an explicit warm-up request so those queries have a real parent.
async fn warm_diesel() -> Pool<ConnectionManager<PgConnection>> {
    let (listener, client) = start_request(3, "warmup").await;
    let pool = tokio::spawn(async move {
        let mut socket = accept_request(listener).await;
        let pool = new_pool();
        respond(&mut socket).await;
        pool
    })
    .await
    .unwrap();
    client.join().unwrap();
    pool
}
