// Fixed-rate load for the steady fixture. Each worker keeps only one
// reporting interval of latencies and its own sequence of request IDs.
use std::time::{Duration, Instant};

#[tokio::main(worker_threads = 4)]
async fn main() {
    let args: Vec<_> = std::env::args().collect();
    let seconds: u64 = args[1].parse().unwrap();
    let workers: u64 = args[2].parse().unwrap();
    let rate: u64 = args[3].parse().unwrap();
    assert!(seconds > 0 && (1..=512).contains(&workers) && rate > 0);
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let start = Instant::now();
    let mut jobs = tokio::task::JoinSet::new();
    for index in 0..workers {
        let client = client.clone();
        jobs.spawn(async move {
            let mut id = index;
            let mut times = Vec::new();
            let mut errors = 0u64;
            let mut window = 0;
            while start.elapsed().as_secs() < seconds {
                let at = start + Duration::from_secs_f64(id as f64 / rate as f64);
                if at >= start + Duration::from_secs(seconds) {
                    break;
                }
                if at > Instant::now() {
                    tokio::time::sleep_until(at.into()).await;
                }
                let before = Instant::now();
                let result = async {
                    client
                        .get(format!("http://127.0.0.1:19081/a/{id}"))
                        .send()
                        .await?
                        .error_for_status()?
                        .text()
                        .await
                }
                .await;
                if !matches!(result, Ok(ref body) if *body == id.to_string()) {
                    errors += 1;
                }
                times.push(before.elapsed().as_micros() as u64);
                id += workers;
                if start.elapsed().as_secs() >= window + 10 || id >= seconds * rate {
                    report(index, window, &mut times, errors);
                    errors = 0;
                    window += 10;
                }
            }
            if !times.is_empty() {
                report(index, window, &mut times, errors);
            }
        });
    }
    while let Some(result) = jobs.join_next().await {
        result.unwrap();
    }
}

fn report(index: u64, window: u64, times: &mut Vec<u64>, errors: u64) {
    times.sort_unstable();
    let n = times.len();
    println!(
        "{index},{window},{n},{errors},{},{}",
        times[n / 2],
        times[n * 99 / 100]
    );
    times.clear();
}
