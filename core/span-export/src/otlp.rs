//! OpenTelemetry OTLP/HTTP JSON exporter (/v1/traces) with retry/backoff and zero HTTP crate bloat.
use crate::{exporter::SpanExporter, model::SpanRecord};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::thread;
use std::time::Duration;

mod traces;

/// Encodes a batch of SpanRecords into a standard OTLP/HTTP JSON ExportTraceServiceRequest.
pub fn encode_otlp_json(batch: &[SpanRecord]) -> Value {
    encode_otlp_json_with_resource(batch, &BTreeMap::new())
}

/// Encodes a batch of SpanRecords into OTLP/HTTP JSON, merging extra OTel resource attributes.
pub fn encode_otlp_json_with_resource(
    batch: &[SpanRecord],
    extra_resource_attrs: &BTreeMap<String, String>,
) -> Value {
    serde_json::to_value(traces::request(batch, extra_resource_attrs))
        .expect("OTLP request contains only JSON-compatible fields")
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(v) = u8::from_str_radix(hex, 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses standard OTel `k1=v1,k2=v2` headers (with percent-decoding per OTel spec).
pub fn parse_otel_headers(raw: &str) -> Vec<(String, String)> {
    raw.split(',')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            let k = k.trim();
            let v = percent_decode(v.trim());
            (!k.is_empty()).then(|| (k.to_owned(), v))
        })
        .collect()
}

/// Parses standard `OTEL_RESOURCE_ATTRIBUTES` (`k1=v1,k2=v2`).
pub fn parse_otel_resource_attributes(raw: &str) -> BTreeMap<String, String> {
    parse_otel_headers(raw).into_iter().collect()
}

#[cfg(feature = "tls")]
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

#[cfg(feature = "tls")]
pub(crate) fn parse_pem_certs(pem: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let text = std::str::from_utf8(pem).map_err(|_| "CA certificate is not valid UTF-8 PEM".to_owned())?;
    let mut certs = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[start + "-----BEGIN CERTIFICATE-----".len()..];
        let end = after.find("-----END CERTIFICATE-----").ok_or("unterminated PEM certificate")?;
        let der = decode_base64(&after[..end]).ok_or("invalid base64 in PEM certificate")?;
        certs.push(der);
        rest = &after[end + "-----END CERTIFICATE-----".len()..];
    }
    if certs.is_empty() {
        return Err("no PEM CERTIFICATE blocks found".to_owned());
    }
    Ok(certs)
}

pub(crate) struct HttpTransport {
    addr: String,
    host: String,
    hostname: String,
    path: String,
    use_tls: bool,
    timeout: Duration,
    #[cfg(feature = "tls")]
    tls_cfg: Option<std::sync::Arc<rustls::ClientConfig>>,
}

impl HttpTransport {
    pub(crate) fn parse(endpoint: &str, default_path: &str, timeout: Duration) -> Result<Self, String> {
        let (use_tls, rest) = if let Some(r) = endpoint.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = endpoint.strip_prefix("http://") {
            (false, r)
        } else {
            return Err("endpoint requires an http:// or https:// scheme".to_owned());
        };
        let (host_port, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].to_owned()),
            None => (rest, default_path.to_owned()),
        };
        let default_port = if use_tls { 443 } else { 80 };
        let (hostname, addr) = match host_port.rsplit_once(':') {
            Some((h, _)) => (h.to_owned(), host_port.to_owned()),
            None => (host_port.to_owned(), format!("{host_port}:{default_port}")),
        };
        #[cfg(not(feature = "tls"))]
        if use_tls {
            return Err("https:// endpoint requires the `tls` feature".to_owned());
        }
        #[cfg(feature = "tls")]
        let tls_cfg = if use_tls { Some(Self::build_tls_config(&[])?) } else { None };
        Ok(Self {
            addr,
            host: host_port.to_owned(),
            hostname,
            path,
            use_tls,
            timeout,
            #[cfg(feature = "tls")]
            tls_cfg,
        })
    }

    #[cfg(feature = "tls")]
    fn build_tls_config(extra_ders: &[Vec<u8>]) -> Result<std::sync::Arc<rustls::ClientConfig>, String> {
        let mut roots = rustls::RootCertStore::empty();
        // Always load OS / container trust store automatically (respects SSL_CERT_FILE / SSL_CERT_DIR).
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        for der in extra_ders {
            roots
                .add(rustls_pki_types::CertificateDer::from(der.clone()))
                .map_err(|e| format!("invalid CA cert: {e}"))?;
        }
        #[allow(deprecated)]
        let cfg = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(std::sync::Arc::new(cfg))
    }

    #[cfg(feature = "tls")]
    pub(crate) fn set_ca_der(&mut self, ca_der: &[u8]) -> Result<(), String> {
        if self.use_tls {
            self.tls_cfg = Some(Self::build_tls_config(&[ca_der.to_vec()])?);
        }
        Ok(())
    }

    #[cfg(feature = "tls")]
    pub(crate) fn set_ca_pem(&mut self, pem: &[u8]) -> Result<(), String> {
        if self.use_tls {
            let ders = parse_pem_certs(pem)?;
            self.tls_cfg = Some(Self::build_tls_config(&ders)?);
        }
        Ok(())
    }

    #[cfg(feature = "tls")]
    pub(crate) fn set_ca_file(&mut self, path: &std::path::Path) -> Result<(), String> {
        if !self.use_tls {
            return Ok(());
        }
        let bytes = std::fs::read(path).map_err(|e| format!("read CA {}: {e}", path.display()))?;
        if bytes.windows(11).any(|w| w == b"-----BEGIN ") {
            self.set_ca_pem(&bytes)
        } else {
            self.set_ca_der(&bytes)
        }
    }

    pub(crate) fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    pub(crate) fn build_post(&self, body: &[u8], headers: &[(String, String)]) -> Vec<u8> {
        let mut wire = Vec::new();
        self.build_post_into(body, headers, &mut wire);
        wire
    }

    fn build_post_into(&self, body: &[u8], headers: &[(String, String)], wire: &mut Vec<u8>) {
        wire.clear();
        wire.reserve(body.len() + 256);
        write!(
            wire,
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.path, self.host, body.len()
        ).expect("writing to a Vec cannot fail");
        for (k, v) in headers {
            write!(wire, "{k}: {v}\r\n").expect("writing to a Vec cannot fail");
        }
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(body);
    }

    fn exchange<S: Read + Write>(&self, stream: &mut S, wire: &[u8]) -> Result<u16, String> {
        stream.write_all(wire).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;
        let mut resp = [0u8; 256];
        // A signal can interrupt a socket with SO_RCVTIMEO after the collector
        // accepted the POST. Resume this response before considering a retry.
        // Consume through the delimiter after "HTTP/1.x NNN", even on short reads.
        let mut n = 0;
        while n < 13 {
            match stream.read(&mut resp[n..]) {
                Ok(0) => return Err("truncated HTTP status".into()),
                Ok(size) => n += size,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.to_string()),
            }
        }
        if !matches!(&resp[..9], b"HTTP/1.1 " | b"HTTP/1.0 ")
            || !resp[9..12].iter().all(u8::is_ascii_digit)
            || !matches!(resp[12], b' ' | b'\r' | b'\n')
        {
            return Err("invalid HTTP status".into());
        }
        let code = u16::from(resp[9] - b'0') * 100
            + u16::from(resp[10] - b'0') * 10
            + u16::from(resp[11] - b'0');
        if (200..300).contains(&code) {
            Ok(code)
        } else {
            let line = resp[..n].split(|&b| b == b'\n').next().unwrap_or_default();
            Err(format!("status {code} ({})", String::from_utf8_lossy(line).trim_end()))
        }
    }

    pub(crate) fn send_once(&self, wire: &[u8]) -> Result<u16, String> {
        let mut stream = TcpStream::connect(&self.addr).map_err(|e| e.to_string())?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        if self.use_tls {
            #[cfg(feature = "tls")]
            {
                let cfg = self.tls_cfg.as_ref().ok_or("missing TLS config")?.clone();
                let name = rustls_pki_types::ServerName::try_from(self.hostname.clone())
                    .map_err(|e| e.to_string())?;
                let conn = rustls::ClientConnection::new(cfg, name).map_err(|e| e.to_string())?;
                let mut tls = rustls::StreamOwned::new(conn, stream);
                return self.exchange(&mut tls, wire);
            }
            #[cfg(not(feature = "tls"))]
            {
                let _ = &self.hostname;
                return Err("TLS not enabled".into());
            }
        }
        self.exchange(&mut stream, wire)
    }
}

pub struct OtlpHttpExporter {
    body: Vec<u8>,
    wire: Vec<u8>,
    transport: HttpTransport,
    headers: Vec<(String, String)>,
    resource_attrs: BTreeMap<String, String>,
    max_retries: usize,
    base_backoff: Duration,
}

impl OtlpHttpExporter {
    /// Parses `http://host:port/v1/traces` or `https://host:port/v1/traces`.
    pub fn from_endpoint(endpoint: &str, headers: Vec<(String, String)>) -> Result<Self, String> {
        let transport = HttpTransport::parse(endpoint, "/v1/traces", Duration::from_secs(3))?;
        Ok(Self {
            body: Vec::new(),
            wire: Vec::new(),
            transport,
            headers,
            resource_attrs: BTreeMap::new(),
            max_retries: 2,
            base_backoff: Duration::from_millis(50),
        })
    }

    #[cfg(feature = "tls")]
    pub fn with_ca_der(mut self, ca_der: &[u8]) -> Result<Self, String> {
        self.transport.set_ca_der(ca_der)?;
        Ok(self)
    }

    #[cfg(feature = "tls")]
    pub fn with_ca_pem(mut self, ca_pem: &[u8]) -> Result<Self, String> {
        self.transport.set_ca_pem(ca_pem)?;
        Ok(self)
    }

    #[cfg(feature = "tls")]
    pub fn with_ca_file(mut self, path: &std::path::Path) -> Result<Self, String> {
        self.transport.set_ca_file(path)?;
        Ok(self)
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.transport.set_timeout(timeout);
        self
    }

    pub fn with_resource_attributes(mut self, attrs: BTreeMap<String, String>) -> Self {
        self.resource_attrs = attrs;
        self
    }

    pub fn with_retries(mut self, max_retries: usize, base_backoff: Duration) -> Self {
        self.max_retries = max_retries;
        self.base_backoff = base_backoff;
        self
    }
}

impl OtlpHttpExporter {
    pub(crate) fn take_resource_attrs(&mut self) -> BTreeMap<String, String> {
        std::mem::take(&mut self.resource_attrs)
    }

    pub(crate) fn encode_batch(
        body: &mut Vec<u8>,
        batch: &[SpanRecord],
        attrs: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        body.clear();
        serde_json::to_writer(body, &traces::request(batch, attrs)).map_err(|e| e.to_string())
    }

    pub(crate) fn send_encoded(&mut self, body: &[u8]) -> Result<(), String> {
        self.transport.build_post_into(body, &self.headers, &mut self.wire);
        let result = self.send_with_retries();
        self.wire.clear();
        if self.wire.capacity() > 1024 * 1024 {
            self.wire = Vec::new();
        }
        result
    }
}

impl SpanExporter for OtlpHttpExporter {
    fn name(&self) -> &'static str {
        "otlp_http_json"
    }

    fn export_batch(&mut self, batch: &[SpanRecord]) -> Result<(), String> {
        Self::encode_batch(&mut self.body, batch, &self.resource_attrs)?;
        let body = std::mem::take(&mut self.body);
        let result = self.send_encoded(&body);
        if body.capacity() <= 1024 * 1024 {
            self.body = body;
            self.body.clear();
        }
        result
    }
}

impl OtlpHttpExporter {
    fn send_with_retries(&self) -> Result<(), String> {
        let mut last_err = String::new();
        for attempt in 0..=self.max_retries {
            match self.transport.send_once(&self.wire) {
                Ok(_) => return Ok(()),
                Err(e) => {
                    last_err = e;
                    if attempt < self.max_retries {
                        let delay = self.base_backoff.saturating_mul(1u32 << attempt.min(5));
                        thread::sleep(delay);
                    }
                }
            }
        }
        Err(format!("OTLP export failed after {} attempts: {last_err}", self.max_retries + 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_and_split_status_does_not_resend_the_batch() {
        struct SplitResponse {
            reads: usize,
            written: Vec<u8>,
            status: &'static [u8],
        }

        impl Write for SplitResponse {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.written.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl Read for SplitResponse {
            fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                if self.reads == 2 {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                self.status.read(&mut dst[..1])
            }
        }

        let transport = HttpTransport::parse("http://localhost:4318", "/v1/traces", Duration::from_secs(1)).unwrap();
        for (status, expected) in [
            ("HTTP/1.1 200 OK\r\n", Some(200)),
            ("HTTP/1.0 204\r\n", Some(204)),
            ("HTTP/1.1 503 Busy\r\n", None),
            ("HTTP/1.1 20", None),
            ("HTTP/1.1 2000 Bad\r\n", None),
        ] {
            let mut stream = SplitResponse { reads: 0, written: vec![], status: status.as_bytes() };
            assert_eq!(transport.exchange(&mut stream, b"post").ok(), expected);
            assert_eq!(stream.written, b"post");
        }
    }

    #[test]
    fn reusing_http_buffer_replaces_body_and_length() {
        let transport = HttpTransport::parse("http://localhost:4318", "/v1/traces", Duration::from_secs(1)).unwrap();
        let mut wire = Vec::new();
        transport.build_post_into(b"longer previous batch", &[], &mut wire);
        transport.build_post_into(b"{}", &[], &mut wire);
        let text = std::str::from_utf8(&wire).unwrap();
        assert_eq!(text.matches("Content-Length:").count(), 1);
        assert!(text.contains("Content-Length: 2\r\n"));
        assert!(text.ends_with("\r\n\r\n{}"));
        assert!(!text.contains("previous"));
    }

    #[test]
    fn sanitizes_zero_duration_to_at_least_one_ns_for_jaeger_v2() {
        let rec = SpanRecord {
            service_name: "svc".into(),
            trace_id: "1".repeat(32),
            span_id: "2".repeat(16),
            parent_span_id: None,
            trace_flags: 1,
            kind: "PRODUCER".into(),
            name: "events publish".into(),
            start_unix_ns: 1_700_000_000_000_000_000,
            duration_ns: 0,
            status: "UNSET".into(),
            outcome: None,
            attributes: BTreeMap::new(),
        };
        let encoded = encode_otlp_json_with_resource(&[rec], &BTreeMap::new());
        let sp = &encoded["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        let start: u64 = sp["startTimeUnixNano"].as_str().unwrap().parse().unwrap();
        let end: u64 = sp["endTimeUnixNano"].as_str().unwrap().parse().unwrap();
        assert_eq!(end, start + 1, "0ns spans must be clamped to >=1ns for Jaeger v2");
    }
}
