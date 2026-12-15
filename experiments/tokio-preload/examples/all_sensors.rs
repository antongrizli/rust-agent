//! One local checkout. The driver supplies deterministic protocol exchanges.
//! No telemetry SDK, agent API or remote credentials.
use axum::{Router, routing::get};
use std::{
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    time::Duration,
};

#[cfg(target_os = "linux")]
fn sqlite() {
    use std::ffi::{c_char, c_void};
    #[link(name = "sqlite3")]
    unsafe extern "C" {
        fn sqlite3_open(name: *const c_char, db: *mut *mut c_void) -> i32;
        fn sqlite3_prepare_v2(
            db: *mut c_void,
            sql: *const c_char,
            n: i32,
            stmt: *mut *mut c_void,
            tail: *mut *const c_char,
        ) -> i32;
        fn sqlite3_step(stmt: *mut c_void) -> i32;
        fn sqlite3_finalize(stmt: *mut c_void) -> i32;
        fn sqlite3_close(db: *mut c_void) -> i32;
    }
    // SAFETY: static NUL-terminated inputs, one local database handle, no callbacks.
    unsafe {
        let mut db = std::ptr::null_mut();
        assert_eq!(sqlite3_open(c":memory:".as_ptr(), &mut db), 0);
        let mut stmt = std::ptr::null_mut();
        assert_eq!(
            sqlite3_prepare_v2(
                db,
                c"SELECT 42 AS total".as_ptr(),
                -1,
                &mut stmt,
                std::ptr::null_mut()
            ),
            0
        );
        assert_eq!(sqlite3_step(stmt), 100); // SQLITE_ROW
        assert_eq!(sqlite3_step(stmt), 101); // SQLITE_DONE
        assert_eq!(sqlite3_finalize(stmt), 0);
        assert_eq!(sqlite3_close(db), 0);
    }
}

type Delivery = (std::sync::Arc<TcpStream>, Vec<u8>);
async fn checkout(
    axum::extract::State(delivery): axum::extract::State<std::sync::mpsc::Sender<Delivery>>,
) -> &'static str {
    assert!(
        ("localhost", 80)
            .to_socket_addrs()
            .unwrap()
            .next()
            .is_some()
    );
    #[cfg(target_os = "linux")]
    sqlite();
    let mut connections = std::collections::BTreeMap::new();
    let mut script = std::io::Cursor::new(std::fs::read("/tmp/exchanges").unwrap());
    while script.position() < script.get_ref().len() as u64 {
        let mut header = [0; 4];
        script.read_exact(&mut header).unwrap();
        let [id, dir, hi, lo] = header;
        let mut bytes = vec![0; u16::from_be_bytes([hi, lo]) as usize];
        script.read_exact(&mut bytes).unwrap();
        let stream = connections.entry(id).or_insert_with(|| {
            let s = TcpStream::connect(("127.0.0.1", 20000 + u16::from(id))).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            std::sync::Arc::new(s)
        });
        if dir == b'W' {
            stream.as_ref().write_all(&bytes).unwrap();
        } else {
            // Exercise both inline delivery and an independent consumer thread.
            if matches!(id, 42 | 52 | 54) && std::env::var("CHECKOUT_INLINE").as_deref() == Ok("0")
            {
                delivery.send((stream.clone(), bytes)).unwrap();
                continue;
            }
            let mut reply = vec![0; bytes.len()];
            stream.as_ref().read_exact(&mut reply).unwrap();
            assert_eq!(reply, bytes);
        }
    }
    // Intentionally large allocation for the runtime sensors.
    std::hint::black_box(vec![1u8; 2 * 1024 * 1024]);

    "ok"
}

#[tokio::main(worker_threads = 2)]
async fn main() {
    let (tx, rx) = std::sync::mpsc::channel::<Delivery>();
    let consumer = std::thread::spawn(move || {
        for (stream, bytes) in rx {
            let mut reply = vec![0; bytes.len()];
            stream.as_ref().read_exact(&mut reply).unwrap();
            assert_eq!(reply, bytes);
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:19081")
        .await
        .unwrap();
    println!("ready");
    axum::serve(
        listener,
        Router::new()
            .route("/checkout", get(checkout))
            .with_state(tx),
    )
    .with_graceful_shutdown(async {
        while !std::path::Path::new("/tmp/stop").exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    consumer.join().unwrap();
}
