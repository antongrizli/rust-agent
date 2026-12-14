//! Test application, no agent dependency. Both roles use direct TLS.
use axum::{
    Router,
    extract::Path,
    http::{Request, Response, StatusCode},
    routing::get,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
    service::TowerToHyperService,
};
use std::{env, fs, time::Duration};
use tower::{Layer, ServiceExt};
use tower_http::trace::TraceLayer;

async fn handler(Path(id): Path<u32>) -> StatusCode {
    // Correlation control: which Tokio task serves which request.
    if std::env::var_os("TASK_IDS").is_some() {
        eprintln!("TASKID server {} {id}", tokio::task::try_id().map_or(0, |t| t.to_string().parse().unwrap_or(0)));
    }
    tokio::time::sleep(Duration::from_millis(if id % 2 == 0 { 14 } else { 2 })).await;
    if id % 3 == 0 {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    }
}

// Positive control: an application that already publishes explicit W3C IDs.
fn parent<B>(request: &Request<B>) -> &str {
    request
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}
fn inbound(r: &Request<axum::body::Body>) -> tracing::Span {
    tracing::debug_span!("request", method=%r.method(), uri=%r.uri(), version=?r.version(), traceparent=parent(r))
}
fn outbound(r: &Request<reqwest::Body>) -> tracing::Span {
    tracing::debug_span!("request", method=%r.method(), uri=%r.uri(), version=?r.version(), client_traceparent=parent(r))
}

async fn server(layer: bool, w3c: bool) {
    #[allow(deprecated)]
    let mut tls = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![fs::read("cert.der").unwrap().into()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(fs::read("key.der").unwrap()).into(),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let accept = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(tls));
    let app = Router::new().route("/orders/{id}", get(handler));
    let app = if w3c {
        app.layer(TraceLayer::new_for_http().make_span_with(inbound))
    } else if layer {
        app.layer(TraceLayer::new_for_http())
    } else {
        app
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    println!("{}", listener.local_addr().unwrap().port());
    loop {
        let (tcp, _) = listener.accept().await.unwrap();
        let accept = accept.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let stream = accept.accept(tcp).await.unwrap();
            let _ = auto::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), TowerToHyperService::new(app))
                .await;
        });
    }
}

async fn client(port: u16, layer: bool, w3c: bool, h2: bool) {
    let cert = reqwest::Certificate::from_der(&fs::read("cert.der").unwrap()).unwrap();
    let builder = reqwest::Client::builder()
        .no_proxy()
        .tls_certs_only([cert])
        .resolve("localhost", ([127, 0, 0, 1], port).into());
    let client = if h2 {
        builder.http2_prior_knowledge()
    } else {
        builder.http1_only()
    }
    .build()
    .unwrap();
    let service = tower::service_fn(move |request: Request<reqwest::Body>| {
        let client = client.clone();
        async move {
            client
                .execute(request.try_into()?)
                .await
                .map(Response::<reqwest::Body>::from)
        }
    });
    let version = if h2 {
        hyper::Version::HTTP_2
    } else {
        hyper::Version::HTTP_11
    };
    // Warm up the pool, then send concurrent requests over the same h2 connection.
    for batch in [0..1, 1..13] {
        let mut tasks = tokio::task::JoinSet::new();
        for id in batch {
            let inner = service.clone();
            tasks.spawn(async move {
                let request =
                    Request::get(format!("https://localhost:{port}/orders/{id}?token=SECRET"))
                        .version(version)
                        .header(
                            "traceparent",
                            format!("00-{:032x}-{:016x}-01", id + 1, id + 1),
                        )
                        .body(reqwest::Body::from(""))
                        .unwrap();
                if std::env::var_os("TASK_IDS").is_some() {
                    eprintln!("TASKID client {} {id}", tokio::task::try_id().map_or(0, |t| t.to_string().parse().unwrap_or(0)));
                }
                let response = if w3c {
                    TraceLayer::new_for_http()
                        .make_span_with(outbound)
                        .layer(inner)
                        .oneshot(request)
                        .await
                        .map(|response| response.into_parts().0)
                } else if layer {
                    TraceLayer::new_for_http()
                        .layer(inner)
                        .oneshot(request)
                        .await
                        .map(|response| response.into_parts().0)
                } else {
                    inner
                        .oneshot(request)
                        .await
                        .map(|response| response.into_parts().0)
                }
                .unwrap();
                assert_eq!(response.version, version);
                assert_eq!(
                    response.status.as_u16(),
                    if id % 3 == 0 { 503 } else { 200 }
                );
                println!("{id}");
            });
        }
        while let Some(task) = tasks.join_next().await {
            task.unwrap();
        }
    }
}

#[tokio::main(worker_threads = 2)]
async fn main() {
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
        .install_default()
        .unwrap();
    let args: Vec<_> = env::args().collect();
    if args[1] != "silent" {
        tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing_subscriber::filter::LevelFilter::TRACE)
            .with_writer(std::io::stderr)
            .init();
    }
    let layer = args[1] == "tower";
    if args[2] == "server" {
        server(layer, args[1] == "w3c").await;
    } else {
        client(
            args[2].parse().unwrap(),
            layer,
            args[1] == "w3c",
            args[3] == "h2",
        )
        .await;
    }
}
