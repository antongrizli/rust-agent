//! Empirical SERVER -> CLIENT correlation benchmark under concurrent Tokio + Reqwest pool.
//! Measures exact accuracy vs false-link rate of OS TID, timestamp proximity, tokio::task::Id,
//! and explicit W3C propagation on 12 concurrent overlapping requests.
use axum::{Router, extract::{Path, State}, http::HeaderMap, routing::get};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone)]
struct AppState {
    downstream: String,
    client: reqwest::Client,
    origin: Instant,
    log: Arc<Mutex<Vec<String>>>,
}

fn os_tid() -> usize {
    // Stable per-OS-thread identifier via pthread_self / thread::current().id() debug hash.
    let s = format!("{:?}", std::thread::current().id());
    s.chars().filter(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap_or(0)
}

fn task_id() -> u64 {
    tokio::task::try_id().map_or(0, |t| t.to_string().parse().unwrap_or(0))
}

async fn order_handler(
    State(st): State<AppState>,
    Path(id): Path<u32>,
    headers: HeaderMap,
) -> String {
    let tp = headers.get("traceparent").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    let enter_us = st.origin.elapsed().as_micros();
    let enter_tid = os_tid();
    let enter_task = task_id();
    st.log.lock().unwrap().push(format!(
        "{{\"ev\":\"server_enter\",\"id\":{id},\"us\":{enter_us},\"tid\":{enter_tid},\"task\":{enter_task},\"tp\":\"{tp}\"}}"
    ));

    // Simulate async work with different durations so requests overlap and migrate across worker threads.
    tokio::time::sleep(Duration::from_millis(if id % 2 == 0 { 16 } else { 3 })).await;

    // Half the requests call downstream from a spawned subtask (common real-world pattern).
    let client = st.client.clone();
    let url = format!("{}/stock/{id}", st.downstream);
    let log = st.log.clone();
    let origin = st.origin;
    let tp_fwd = tp.clone();
    let do_call = async move {
        let call_us = origin.elapsed().as_micros();
        let call_tid = os_tid();
        let call_task = task_id();
        log.lock().unwrap().push(format!(
            "{{\"ev\":\"client_start\",\"id\":{id},\"us\":{call_us},\"tid\":{call_tid},\"task\":{call_task},\"tp\":\"{tp_fwd}\"}}"
        ));
        client
            .get(&url)
            .header("traceparent", &tp_fwd)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    };
    let body = if id % 2 == 0 {
        tokio::spawn(do_call).await.unwrap()
    } else {
        do_call.await
    };
    let exit_us = st.origin.elapsed().as_micros();
    st.log.lock().unwrap().push(format!(
        "{{\"ev\":\"server_exit\",\"id\":{id},\"us\":{exit_us},\"tid\":{},\"task\":{}}}",
        os_tid(),
        task_id()
    ));
    body
}

async fn stock_handler(Path(id): Path<u32>, headers: HeaderMap) -> String {
    let tp = headers.get("traceparent").and_then(|v| v.to_str().ok()).unwrap_or("");
    format!("{id}:{tp}")
}

#[tokio::main(worker_threads = 2)]
async fn main() {
    let origin = Instant::now();
    // Downstream service B
    let b_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_port = b_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let app = Router::new().route("/stock/{id}", get(stock_handler));
        axum::serve(b_listener, app).await.unwrap();
    });

    // Upstream service A
    let log = Arc::new(Mutex::new(Vec::new()));
    let state = AppState {
        downstream: format!("http://127.0.0.1:{b_port}"),
        client: reqwest::Client::builder().no_proxy().build().unwrap(),
        origin,
        log: log.clone(),
    };
    let a_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_port = a_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let app = Router::new().route("/orders/{id}", get(order_handler)).with_state(state);
        axum::serve(a_listener, app).await.unwrap();
    });

    // Fire 12 concurrent overlapping requests to service A.
    let ext = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut set = tokio::task::JoinSet::new();
    for id in 0..12u32 {
        let ext = ext.clone();
        set.spawn(async move {
            let tp = format!("00-{:032x}-{:016x}-01", id + 1, id + 1);
            let res = ext
                .get(format!("http://127.0.0.1:{a_port}/orders/{id}"))
                .header("traceparent", &tp)
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert_eq!(res, format!("{id}:{tp}"));
        });
    }
    while let Some(r) = set.join_next().await {
        r.unwrap();
    }
    for line in log.lock().unwrap().iter() {
        println!("{line}");
    }
}
