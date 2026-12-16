//! Optional transport. The secure fixture waits until all four requests arrive.
use super::ProbeRequest;
use quinn::{
    Endpoint,
    crypto::rustls::{HandshakeData, QuicClientConfig},
    rustls,
};
use span_export::SpanRecord;
use std::{
    collections::HashSet,
    error::Error,
    fs::File,
    io::Read,
    path::Path,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::task::JoinSet;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

fn read_file(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err("oversized probe input".into());
    }
    Ok(bytes)
}

fn client(cert: Vec<u8>) -> Result<Endpoint> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.into())?;
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256];
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut endpoint = Endpoint::client(([127, 0, 0, 1], 0).into())?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls)?,
    )));
    Ok(endpoint)
}

async fn exchange(
    connecting: quinn::Connecting,
    request: ProbeRequest,
    service: String,
) -> Result<SpanRecord> {
    let connection = connecting.await?;
    {
        let handshake = connection.handshake_data().ok_or("missing TLS handshake")?;
        if handshake
            .downcast_ref::<HandshakeData>()
            .and_then(|h| h.protocol.as_deref())
            != Some(b"h3")
        {
            return Err("expected HTTP/3 ALPN".into());
        }
    }
    let mut control = connection.open_uni().await?;
    control.write_all(&[0, 4, 0]).await?; // Control stream and empty SETTINGS
    let (mut tx, mut rx) = connection.open_bi().await?;
    if tx.id() != rx.id() || u64::from(tx.id()) != 0 {
        return Err("expected the first bidirectional stream".into());
    }
    let wall_ns = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let start = Instant::now();
    tx.write_all(&request.wire).await?;
    tx.finish()?;
    // Quinn handles Pending and offsets, including fragmented and reordered reads.
    let reply = rx.read_to_end(5).await?;
    let elapsed = start.elapsed().as_nanos() as u64;
    connection.close(0u32.into(), b"done");
    let mut span = request.complete(&service, wall_ns, elapsed, reply)?;
    span.attributes
        .insert("tls.cipher".into(), "TLS_AES_128_GCM_SHA256".into());
    Ok(span)
}

async fn check(
    cert: Vec<u8>,
    requests: Vec<ProbeRequest>,
    service: &str,
) -> Result<Vec<SpanRecord>> {
    let endpoint = client(cert)?;
    let mut tasks = JoinSet::new();
    for request in requests {
        let connection = endpoint.connect(([127, 0, 0, 1], 21443).into(), "localhost")?;
        tasks.spawn(exchange(connection, request, service.to_owned()));
    }
    let mut results = Vec::new();
    while let Some(task) = tasks.join_next().await {
        results.push(task??);
    }
    endpoint.wait_idle().await;
    Ok(results)
}

/// The probe has no server credentials or response oracle. Validate the entire
/// batch before starting any request so invalid input cannot strand the barrier.
pub fn run(dir: &Path, service: &str) -> Result<Vec<SpanRecord>> {
    let cert = read_file(&dir.join("cert.der"), 65536)?;
    let mut seen = HashSet::new();
    let mut requests = Vec::new();
    for i in 0..4 {
        let path = dir.join(format!("request-{i}.h3"));
        let request = ProbeRequest::parse(read_file(&path, 4096)?)?;
        if !seen.insert((request.trace.clone(), request.span.clone())) {
            return Err("duplicate probe traceparent".into());
        }
        requests.push(request);
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), check(cert, requests, service)).await?
    })
}
