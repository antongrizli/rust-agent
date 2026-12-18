//! One HTTP request and one independently observable operation per invocation.
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

fn listen() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

fn get(addr: SocketAddr) {
    let mut socket = TcpStream::connect(addr).unwrap();
    socket
        .write_all(b"*2\r\n$3\r\nGET\r\n$5\r\nprobe\r\n")
        .unwrap();
    let mut result = [0; 5];
    socket.read_exact(&mut result).unwrap();
    assert_eq!(&result, b"$-1\r\n");
}

fn main() {
    let case = std::env::args().nth(1).unwrap();
    let server = listen();
    let addr = server.local_addr().unwrap();
    let cache = listen();
    let cache_addr = cache.local_addr().unwrap();
    let peer = matches!(case.as_str(), "inline" | "rayon" | "crossbeam-channel").then(|| {
        thread::spawn(move || {
            let (mut socket, _) = cache.accept().unwrap();
            let request = b"*2\r\n$3\r\nGET\r\n$5\r\nprobe\r\n";
            let mut data = vec![0; request.len()];
            socket.read_exact(&mut data[..request.len()]).unwrap();
            assert_eq!(&data[..request.len()], request);
            socket.write_all(b"$-1\r\n").unwrap();
        })
    });

    // Start workers before the request so thread creation cannot convey its parent.
    let pool = (case == "rayon").then(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap()
    });
    let (tx, rx) = crossbeam_channel::bounded(1);
    let worker =
        (case == "crossbeam-channel").then(|| thread::spawn(move || get(rx.recv().unwrap())));
    let client = thread::spawn(move || {
        let mut socket = TcpStream::connect(addr).unwrap();
        socket
            .write_all(b"GET /work HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut answer = String::new();
        socket.read_to_string(&mut answer).unwrap();
        assert!(answer.ends_with("\r\n\r\nOK"));
    });
    let (mut http, _) = server.accept().unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut buf = [0; 1024];
        let n = http.read(&mut buf).unwrap();
        assert!(n > 0 && request.len() < 4096);
        request.extend_from_slice(&buf[..n]);
    }
    match case.as_str() {
        "inline" => get(cache_addr),
        "rayon" => pool.unwrap().install(|| {
            assert!(rayon::current_thread_index().is_some());
            get(cache_addr);
        }),
        "crossbeam-channel" => {
            tx.send(cache_addr).unwrap();
            worker.unwrap().join().unwrap();
        }
        "parking_lot" => {
            let mutex = Arc::new(parking_lot::Mutex::new(()));
            let holder = mutex.clone();
            let (ready, wait) = std::sync::mpsc::sync_channel(0);
            let thread = thread::spawn(move || {
                let _guard = holder.lock();
                ready.send(()).unwrap();
                thread::sleep(Duration::from_millis(100));
            });
            wait.recv().unwrap();
            let start = Instant::now();
            drop(mutex.lock());
            assert!(start.elapsed() >= Duration::from_millis(50));
            thread.join().unwrap();
        }
        "heed" => {
            use heed::{types::Str, Database, EnvOpenOptions};
            let path = std::env::temp_dir().join(format!("storage-{}", std::process::id()));
            std::fs::create_dir(&path).unwrap();
            // The mapping is private to this process and closed before removal.
            let env = unsafe { EnvOpenOptions::new().open(&path).unwrap() };
            let mut txn = env.write_txn().unwrap();
            let db: Database<Str, Str> = env.create_database(&mut txn, None).unwrap();
            db.put(&mut txn, "key", "SECRET_VALUE").unwrap();
            txn.commit().unwrap();
            let read = env.read_txn().unwrap();
            assert_eq!(db.get(&read, "key").unwrap(), Some("SECRET_VALUE"));
            drop(read);
            drop(env);
            std::fs::remove_dir_all(path).unwrap();
        }
        _ => panic!("unknown case"),
    }
    if let Some(peer) = peer {
        peer.join().unwrap();
    }
    http.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
        .unwrap();
    drop(http);
    client.join().unwrap();
}
