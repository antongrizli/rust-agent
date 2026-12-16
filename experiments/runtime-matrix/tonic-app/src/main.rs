use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Endpoint, Server};
use tonic_health::pb::{
    HealthCheckRequest, health_check_response::ServingStatus, health_client::HealthClient,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

async fn serve(listener: TcpListener, done: impl std::future::Future<Output = ()>) -> Result<()> {
    let (_reporter, health) = tonic_health::server::health_reporter();
    Server::builder()
        .add_service(health)
        .serve_with_incoming_shutdown(TcpListenerStream::new(listener), done)
        .await?;
    Ok(())
}

async fn check(addr: &str) -> Result<()> {
    let endpoint = Endpoint::from_shared(format!("http://{addr}"))?;
    let mut client = HealthClient::new(endpoint.connect().await?);
    let mut request = tonic::Request::new(HealthCheckRequest::default());
    if std::env::var("TONIC_AUTO_CONTEXT").as_deref() == Ok("0") {
        request.metadata_mut().insert(
            "traceparent",
            "00-0123456789abcdef0123456789abcdef-1234567890abcdef-01".parse()?,
        );
    }
    request
        .metadata_mut()
        .insert("authorization", "Bearer SECRET_TONIC".parse()?);
    let response = client.check(request).await?;
    assert_eq!(response.into_inner().status(), ServingStatus::Serving);
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mode = std::env::args().nth(1);
    if mode.as_deref() == Some("client") {
        check(&std::fs::read_to_string("/tmp/tonic.addr")?).await?;
        std::fs::write("/tmp/tonic.done", "ok")?;
        return Ok(());
    }
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    if mode.as_deref() == Some("server") {
        std::fs::write("/tmp/tonic.addr", addr)?;
        return serve(listener, async {
            while !std::path::Path::new("/tmp/tonic.done").exists() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await;
    }
    let (stop, done) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(listener, async {
        let _ = done.await;
    }));
    check(&addr).await?;
    stop.send(()).unwrap();
    server.await??;
    Ok(())
}
