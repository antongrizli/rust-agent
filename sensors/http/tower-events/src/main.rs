//! Offline or streaming adapter for an existing, single-role HTTPS Tower JSON feed.
use http::{HeaderMap, Method, Uri, Version};
use rust_agent::{
    attributes::{self, Policy},
    context,
    span::{Kind, Outcome, Record, Recorder},
};
use serde_json::Value;
use std::{
    io::{self, BufRead, Read, Write},
    time::{Duration, Instant, UNIX_EPOCH},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use url::Url;

const LIMIT: usize = 64 * 1024;
const TARGET: &str = "tower_http::trace::on_response";

fn latency(value: &str) -> Option<Duration> {
    let (n, unit) = value.split_once(' ')?;
    let duration = match unit {
        "s" => Duration::try_from_secs_f64(n.parse().ok()?).ok()?,
        "ms" => Duration::from_millis(n.parse().ok()?),
        "μs" | "µs" | "us" => Duration::from_micros(n.parse().ok()?),
        "ns" => Duration::from_nanos(n.parse().ok()?),
        _ => return None,
    };
    Some(duration)
}

fn convert(v: &Value, kind: Kind, recorder: &Recorder) -> Option<Record> {
    let fields = v.get("fields")?;
    let span = v.get("span")?;
    if v.get("target")? != TARGET
        || fields.get("message")? != "finished processing request"
        || span.get("name")? != "request"
    {
        return None;
    }
    let status = u16::try_from(fields.get("status")?.as_u64()?).ok()?;
    if !(100..600).contains(&status) {
        return None;
    }
    let elapsed = latency(fields.get("latency")?.as_str()?)?;
    let end = OffsetDateTime::parse(v.get("timestamp")?.as_str()?, &Rfc3339).ok()?;
    let nanos = u64::try_from(end.unix_timestamp_nanos()).ok()?;
    let wall = UNIX_EPOCH
        .checked_add(Duration::from_nanos(nanos))?
        .checked_sub(elapsed)?;
    wall.duration_since(UNIX_EPOCH).ok()?;
    let method = span.get("method")?.as_str()?.parse::<Method>().ok()?;
    let raw = span.get("uri")?.as_str()?;
    let uri = raw.parse::<Uri>().ok()?;
    if uri.scheme_str().is_some_and(|s| s != "https")
        || uri.authority().is_some_and(|a| a.as_str().contains('@'))
        || !uri.path().starts_with('/')
        || raw.contains('#')
    {
        return None;
    }
    let version = match span.get("version")?.as_str()? {
        "HTTP/1.1" => Version::HTTP_11,
        "HTTP/2.0" | "HTTP/2" => Version::HTTP_2,
        _ => return None,
    };
    let mut headers = HeaderMap::new();
    let field = if kind == Kind::Server {
        "traceparent"
    } else {
        "client_traceparent"
    };
    if let Some(parent) = span.get(field).and_then(Value::as_str)
        && let Ok(value) = parent.parse()
    {
        headers.insert("traceparent", value);
    }
    let observed = context::extract(&headers);
    let parent = observed.as_ref().filter(|_| kind == Kind::Server);
    let policy = Policy {
        request_headers: Vec::new(),
        response_headers: Vec::new(),
    };
    let (name, mut attrs) = match kind {
        Kind::Server => {
            attributes::server_with_scheme(&method, &uri, None, version, &headers, &policy, "https")
        }
        Kind::Client => {
            if uri.scheme_str() != Some("https") || uri.authority().is_none() {
                return None;
            }
            let url = Url::parse(raw).ok()?;
            let (name, mut attrs) = attributes::client(&method, &url, &headers, &policy);
            attrs.insert("url.scheme".into(), "https".into());
            // The request version can differ from the negotiated wire version.
            attrs.insert("agent.http.request_version".into(), span["version"].clone());
            (name, attrs)
        }
        _ => return None,
    };
    attrs.insert("agent.https.source".into(), "tower_http.on_response".into());
    attrs.insert(
        "agent.http.duration_boundary".into(),
        "response_headers".into(),
    );
    let mut active = recorder.start_at(kind, parent, Instant::now(), wall);
    active.set_request(name, attrs);
    let mut record = active.into_record(Outcome::Response(status), Default::default(), elapsed)?;
    // Only the explicit client field asserts ownership of the outbound span ID.
    if kind == Kind::Client
        && let Some(ctx) = observed
    {
        record.trace_id = ctx.trace_id_hex();
        record.span_id = ctx.span_id_hex();
        record.trace_flags = ctx.flags & 1;
    }
    Some(record)
}

fn process(
    mut input: impl BufRead,
    mut out: impl Write,
    kind: Kind,
    service: &str,
) -> io::Result<()> {
    let recorder = Recorder::new(service);
    let mut line = Vec::new();
    loop {
        line.clear();
        let size = input
            .by_ref()
            .take((LIMIT + 1) as u64)
            .read_until(b'\n', &mut line)?;
        if size == 0 {
            return Ok(());
        }
        if size > LIMIT {
            if !line.ends_with(b"\n") {
                input.skip_until(b'\n')?;
            }
            continue;
        }
        let Ok(value) = serde_json::from_slice::<Value>(&line) else {
            continue;
        };
        if let Some(record) = convert(&value, kind, &recorder) {
            serde_json::to_writer(&mut out, &record)?;
            out.write_all(b"\n")?;
        }
    }
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (kind, service) = match args.as_slice() {
        [role, service] if role == "https-server" => (Kind::Server, service),
        [role, service] if role == "https-client" => (Kind::Client, service),
        _ => {
            return Err(io::Error::other(
                "usage: tower-events https-server|https-client SERVICE",
            ));
        }
    };
    process(io::stdin().lock(), io::stdout().lock(), kind, service)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event() -> Value {
        json!({"timestamp":"2026-01-01T00:00:00.010Z", "target":TARGET,
               "fields":{"message":"finished processing request","latency":"2 ms","status":404},
               "span":{"name":"request","uri":"https://example.test/items?token=SECRET",
                       "method":"GET","version":"HTTP/2.0","headers":"SECRET",
                       "traceparent":"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}})
    }
    #[test]
    fn context_only_from_explicit_server_field() {
        let rec = Recorder::new("test");
        let v = event();
        let server = convert(&v, Kind::Server, &rec).unwrap();
        assert_eq!(server.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(server.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(server.duration_ns, 2_000_000);
        assert_eq!(server.start_unix_ns, 1_767_225_600_008_000_000);
        assert_eq!(server.status, "UNSET");
        let client = convert(&v, Kind::Client, &rec).unwrap();
        assert!(client.parent_span_id.is_none());
        assert_eq!(client.status, "ERROR");
        for row in [client, server] {
            assert!(!serde_json::to_string(&row).unwrap().contains("SECRET"));
        }
    }

    #[test]
    fn malformed_and_oversized_lines_do_not_desynchronize_stream() {
        let mut bytes = vec![b'x'; LIMIT + 30];
        bytes.extend_from_slice(b"\ninvalid\n");
        let mut fail = event();
        fail["target"] = json!("tower_http::trace::on_failure");
        writeln!(bytes, "{fail}").unwrap();
        writeln!(bytes, "{}", event()).unwrap();
        let mut output = Vec::new();
        process(bytes.as_slice(), &mut output, Kind::Server, "test").unwrap();
        assert_eq!(output.iter().filter(|b| **b == b'\n').count(), 1);
    }

    #[test]
    fn boundaries_and_units() {
        assert_eq!(latency("2 μs"), Some(Duration::from_nanos(2000)));
        assert_eq!(latency("0.025 s"), Some(Duration::from_millis(25)));
        assert!(latency("NaN s").is_none());
        let mut v = event();
        let rec = Recorder::new("test");
        for uri in ["http://example.test/", "https://user:SECRET@example.test/"] {
            v["span"]["uri"] = json!(uri);
            assert!(convert(&v, Kind::Server, &rec).is_none());
        }
        v["span"]["uri"] = json!("/a");
        assert!(convert(&v, Kind::Client, &rec).is_none());
        v["fields"]["status"] = json!(0);
        assert!(convert(&v, Kind::Server, &rec).is_none());
    }
}
