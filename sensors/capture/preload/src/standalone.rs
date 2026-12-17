//! File-free mode for the glibc HTTP hooks.
use span_export::{OtlpHttpExporter, parse_otel_headers, parse_otel_resource_attributes};
use std::time::Duration;

pub fn directions(list: &str) -> Option<(bool, bool)> {
    let (mut server, mut client) = (true, true);
    let mut seen = false;
    for clause in list.split(';').filter(|s| !s.trim().is_empty()) {
        let (action, names) = clause.split_once(':')?;
        let on = match action.trim().to_ascii_lowercase().as_str() {
            "enable" => true,
            "disable" => false,
            _ => return None,
        };
        for name in names.split(',') {
            seen = true;
            match name.trim().to_ascii_lowercase().as_str() {
                "http" => (server, client) = (on, on),
                "http_server" => server = on,
                "http_client" => client = on,
                _ => return None,
            }
        }
    }
    seen.then_some((server, client))
}

pub fn exporter(get: impl Fn(&str) -> Option<String>) -> Result<Option<OtlpHttpExporter>, ()> {
    let read = |key: &str| get(key).filter(|v| !v.trim().is_empty());
    let setting = |suffix: &str| {
        read(&format!("OTEL_EXPORTER_OTLP_TRACES_{suffix}"))
            .or_else(|| read(&format!("OTEL_EXPORTER_OTLP_{suffix}")))
    };
    let Some(endpoint) = read("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT").or_else(|| {
        read("OTEL_EXPORTER_OTLP_ENDPOINT")
            .map(|base| format!("{}/v1/traces", base.trim_end_matches('/')))
    }) else {
        return Ok(None);
    };
    let url = url::Url::parse(&endpoint).map_err(|_| ())?;
    if !url.username().is_empty()
        || url.password().is_some()
        || endpoint.contains(char::is_whitespace)
        || endpoint.contains(char::is_control)
    {
        return Err(());
    }
    let headers = parse_otel_headers(&setting("HEADERS").unwrap_or_default());
    for (name, value) in &headers {
        http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| ())?;
        http::HeaderValue::from_str(value).map_err(|_| ())?;
    }
    let timeout = setting("TIMEOUT")
        .map(|s| s.parse::<u64>())
        .transpose()
        .map_err(|_| ())?
        .unwrap_or(3000);
    if timeout == 0 {
        return Err(());
    }
    let mut exporter = OtlpHttpExporter::from_endpoint(&endpoint, headers)
        .map_err(|_| ())?
        .with_resource_attributes(parse_otel_resource_attributes(
            &read("OTEL_RESOURCE_ATTRIBUTES").unwrap_or_default(),
        ))
        .with_timeout(Duration::from_millis(timeout));
    if let Some(path) = setting("CERTIFICATE") {
        exporter = exporter.with_ca_file(path.as_ref()).map_err(|_| ())?;
    }
    Ok(Some(exporter))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordered_http_roles() {
        assert_eq!(
            directions(" enable:HTTP ; disable:http_client"),
            Some((true, false))
        );
        assert_eq!(
            directions("disable:http;enable:http_client"),
            Some((false, true))
        );
        assert_eq!(directions("disable:http"), Some((false, false)));
        for bad in ["", "enable:http,dns", "enable:http,", "http", "foo:http"] {
            assert_eq!(directions(bad), None);
        }
    }
    #[test]
    fn endpoint_and_headers() {
        assert!(exporter(|_| None).unwrap().is_none());
        let build = |header: &str| {
            exporter(|key| match key {
                "OTEL_EXPORTER_OTLP_ENDPOINT" => Some("invalid".into()),
                "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT" => Some("http://localhost:4318/custom".into()),
                "OTEL_EXPORTER_OTLP_HEADERS" => Some(header.into()),
                _ => None,
            })
        };
        assert!(build("authorization=Bearer%20test").unwrap().is_some());
        assert!(build("authorization=test%0D%0AX:injected").is_err());
    }
}
