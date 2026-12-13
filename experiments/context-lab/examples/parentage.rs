//! Positive control: explicit scope at the handler and before client dispatch.
//! No application changes are made to the independent release artifacts.
use agent_trace_context::{Context, traceparent::Parent};
use axum::{Router, extract::State, http::HeaderMap, routing::get};
use reqwest::Client;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpListener, sync::Barrier, task::JoinSet};

const COUNT: usize = 100;
tokio::task_local! { static ACTIVE: Context; }

#[derive(Clone, Default)]
struct Records(Arc<Mutex<Vec<Context>>>);

impl Records {
    fn record(&self, context: Context) {
        self.0.lock().unwrap().push(context);
    }

    fn by_id(&self) -> HashMap<u64, Context> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|c| (c.current.span, *c))
            .collect()
    }
}

fn accept(headers: &HeaderMap) -> Context {
    let mut values = headers.get_all("traceparent").iter();
    let remote = Parent::parse_v00(values.next().unwrap().as_bytes()).unwrap();
    assert!(values.next().is_none());
    Context::start(Some(remote)).unwrap()
}

async fn dependency(State(records): State<Records>, headers: HeaderMap) -> String {
    let server = accept(&headers);
    records.record(server);
    // Each response carries a receipt generated independently on B.
    server.current.span.to_string()
}

#[derive(Clone)]
struct Service {
    servers: Records,
    clients: Records,
    client: Client,
    destination: String,
    ready: Arc<Barrier>,
}

async fn call(service: &Service) -> String {
    tokio::task::yield_now().await;
    let client = ACTIVE.with(Context::child).unwrap();
    service.clients.record(client);
    service
        .client
        .get(&service.destination)
        .header("traceparent", client.traceparent())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap()
}

async fn handler(State(service): State<Service>, headers: HeaderMap) -> String {
    let server = accept(&headers);
    service.servers.record(server);
    ACTIVE
        .scope(server, async {
            service.ready.wait().await;
            // One inline future, one task with explicit context transfer.
            let snapshot = ACTIVE.with(|c| *c);
            let other = service.clone();
            let task = tokio::spawn(ACTIVE.scope(snapshot, async move { call(&other).await }));
            let (first, second) = tokio::join!(call(&service), task);
            format!("{first},{}", second.unwrap())
        })
        .await
}

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

async fn experiment() {
    let b = Records::default();
    let destination = serve(
        Router::new()
            .route("/", get(dependency))
            .with_state(b.clone()),
    )
    .await;
    let client = Client::builder().no_proxy().build().unwrap();
    let service = Service {
        servers: Records::default(),
        clients: Records::default(),
        ready: Arc::new(Barrier::new(COUNT)),
        destination,
        client: client.clone(),
    };
    let url = serve(
        Router::new()
            .route("/", get(handler))
            .with_state(service.clone()),
    )
    .await;
    let mut calls = JoinSet::new();
    for i in 1..=COUNT {
        let client = client.clone();
        let url = url.clone();
        calls.spawn(async move {
            let trace = if i <= COUNT / 2 { 1 } else { i };
            let flags = i % 2;
            let header = format!("00-{trace:032x}-{i:016x}-{flags:02x}");
            let receipts = client
                .get(url)
                .header("traceparent", header)
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .text()
                .await
                .unwrap();
            (i as u64, trace as u128, flags as u8, receipts)
        });
    }
    let mut results = Vec::new();
    while let Some(result) = calls.join_next().await {
        results.push(result.unwrap());
    }
    let servers = service.servers.by_id();
    let clients = service.clients.by_id();
    let dependencies = b.by_id();
    assert_eq!(
        (servers.len(), clients.len(), dependencies.len()),
        (COUNT, COUNT * 2, COUNT * 2)
    );
    let mut visited = HashSet::new();
    for (remote, trace, flags, receipts) in results {
        let mut handler_ids = HashSet::new();
        for receipt in receipts.split(',') {
            let downstream = dependencies[&receipt.parse::<u64>().unwrap()];
            let outgoing = clients[&downstream.parent_span_id.unwrap()];
            let inbound = servers[&outgoing.parent_span_id.unwrap()];
            assert_eq!(inbound.parent_span_id, Some(remote));
            for span in [downstream, outgoing, inbound] {
                assert_eq!((span.current.trace, span.current.flags), (trace, flags));
            }
            assert!(visited.insert(downstream.current.span));
            assert!(visited.insert(outgoing.current.span));
            handler_ids.insert(inbound.current.span);
        }
        assert_eq!(handler_ids.len(), 1);
        assert!(visited.insert(*handler_ids.iter().next().unwrap()));
    }
    assert_eq!(visited.len(), COUNT * 5);
    println!(
        "explicit control: {COUNT} overlapping requests, {} validated spans, {} linked branches",
        visited.len(),
        COUNT * 2
    );
}

#[tokio::main(worker_threads = 4)]
async fn main() {
    tokio::time::timeout(Duration::from_secs(30), experiment())
        .await
        .expect("experiment timed out");
}
