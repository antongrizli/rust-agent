use std::borrow::Cow;
use std::net::SocketAddr;
use std::str::FromStr;

use http::uri::Authority;
use http::{HeaderMap, Method, Uri, Version};
use url::Url;

use crate::span::Attributes;

const MAX_HEADER_NAMES: usize = 16;
const MAX_HEADER_VALUES: usize = 4;
const MAX_HEADER_VALUE_BYTES: usize = 256;

const FORBIDDEN_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "baggage",
    "traceparent",
    "tracestate",
];

const KNOWN_METHODS: &[&str] = &[
    "CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE",
];

#[derive(Clone, Debug)]
pub struct Policy {
    pub request_headers: Vec<String>,
    pub response_headers: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        let default_list = vec!["content-type".to_owned(), "content-length".to_owned()];
        Self {
            request_headers: default_list.clone(),
            response_headers: default_list,
        }
    }
}

pub fn server(
    method: &Method,
    uri: &Uri,
    route: Option<&str>,
    version: Version,
    headers: &HeaderMap,
    policy: &Policy,
) -> (String, Attributes) {
    server_with_scheme(method, uri, route, version, headers, policy, "http")
}

pub fn server_with_scheme(
    method: &Method,
    uri: &Uri,
    route: Option<&str>,
    version: Version,
    headers: &HeaderMap,
    policy: &Policy,
    scheme: &str,
) -> (String, Attributes) {
    let mut attrs = Attributes::new();
    let name_method = add_method(&mut attrs, method);

    attrs.insert("url.scheme".to_owned(), serde_json::json!(scheme));
    attrs.insert("url.path".to_owned(), serde_json::json!(uri.path()));

    if let Some(r) = route {
        attrs.insert("http.route".to_owned(), serde_json::json!(r));
    }
    if let Some(v) = format_version(version) {
        attrs.insert("network.protocol.version".to_owned(), serde_json::json!(v));
    }

    let authority = uri.authority().cloned().or_else(|| {
        headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| Authority::from_str(s.trim()).ok())
    });
    if let Some(auth) = authority {
        let host = strip_ipv6_brackets(auth.host());
        if !host.is_empty() {
            attrs.insert("server.address".to_owned(), serde_json::json!(host));
        }
        if let Some(port) = auth.port_u16()
            && !is_default_port(scheme, port)
        {
            attrs.insert("server.port".to_owned(), serde_json::json!(port));
        }
    }

    collect_headers(
        &mut attrs,
        "http.request.header.",
        headers,
        &policy.request_headers,
    );

    let name = match route {
        Some(r) => format!("{name_method} {r}"),
        None => name_method.to_owned(),
    };
    (name, attrs)
}

pub fn client(
    method: &Method,
    url: &Url,
    headers: &HeaderMap,
    policy: &Policy,
) -> (String, Attributes) {
    let mut attrs = Attributes::new();
    let name_method = add_method(&mut attrs, method);

    let mut clean = Cow::Borrowed(url);
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        let sanitized = clean.to_mut();
        let _ = sanitized.set_username("");
        let _ = sanitized.set_password(None);
        sanitized.set_query(None);
        sanitized.set_fragment(None);
    }
    attrs.insert("url.full".to_owned(), serde_json::json!(clean.as_str()));

    if let Some(host) = clean.host_str() {
        let host = strip_ipv6_brackets(host);
        if !host.is_empty() {
            attrs.insert("server.address".to_owned(), serde_json::json!(host));
        }
    }
    if let Some(port) = clean.port()
        && !is_default_port(clean.scheme(), port)
    {
        attrs.insert("server.port".to_owned(), serde_json::json!(port));
    }

    collect_headers(
        &mut attrs,
        "http.request.header.",
        headers,
        &policy.request_headers,
    );

    (name_method.to_owned(), attrs)
}

pub fn response(version: Option<Version>, headers: &HeaderMap, policy: &Policy) -> Attributes {
    let mut attrs = Attributes::new();
    extend_response(&mut attrs, version, headers, policy);
    attrs
}

/// Append response fields directly when the request map is already available.
pub fn extend_response(
    attrs: &mut Attributes,
    version: Option<Version>,
    headers: &HeaderMap,
    policy: &Policy,
) {
    if let Some(v) = version.and_then(format_version) {
        attrs.insert("network.protocol.version".to_owned(), serde_json::json!(v));
    }
    collect_headers(
        attrs,
        "http.response.header.",
        headers,
        &policy.response_headers,
    );
}

pub fn add_peer(attrs: &mut Attributes, peer: SocketAddr) {
    attrs.insert(
        "network.peer.address".to_owned(),
        serde_json::json!(peer.ip().to_string()),
    );
    attrs.insert(
        "network.peer.port".to_owned(),
        serde_json::json!(peer.port()),
    );
}

fn add_method<'a>(attrs: &mut Attributes, method: &'a Method) -> &'a str {
    let raw = method.as_str();
    if KNOWN_METHODS.contains(&raw) {
        attrs.insert("http.request.method".to_owned(), serde_json::json!(raw));
        raw
    } else {
        attrs.insert(
            "http.request.method".to_owned(),
            serde_json::json!("_OTHER"),
        );
        attrs.insert(
            "http.request.method_original".to_owned(),
            serde_json::json!(raw),
        );
        "HTTP"
    }
}

fn format_version(version: Version) -> Option<&'static str> {
    match version {
        Version::HTTP_09 => Some("0.9"),
        Version::HTTP_10 => Some("1.0"),
        Version::HTTP_11 => Some("1.1"),
        Version::HTTP_2 => Some("2"),
        Version::HTTP_3 => Some("3"),
        _ => None,
    }
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn is_default_port(scheme: &str, port: u16) -> bool {
    matches!((scheme, port), ("http", 80) | ("https", 443))
}

pub fn is_forbidden(name_lower: &str) -> bool {
    FORBIDDEN_HEADERS.contains(&name_lower)
}

fn collect_headers(attrs: &mut Attributes, prefix: &str, headers: &HeaderMap, allowed: &[String]) {
    let mut seen: [Option<Cow<str>>; MAX_HEADER_NAMES] = std::array::from_fn(|_| None);
    let mut recorded_names = 0usize;

    for raw_name in allowed {
        if recorded_names >= MAX_HEADER_NAMES {
            break;
        }
        let lower = if raw_name.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(raw_name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(raw_name.as_str())
        };
        if is_forbidden(&lower)
            || seen[..recorded_names]
                .iter()
                .any(|s| s.as_ref() == Some(&lower))
        {
            continue;
        }

        let mut values = Vec::new();
        for hv in headers.get_all(lower.as_ref()) {
            if values.len() >= MAX_HEADER_VALUES {
                break;
            }
            if hv.as_bytes().len() > MAX_HEADER_VALUE_BYTES {
                continue;
            }
            if let Ok(text) = hv.to_str() {
                if values.is_empty() {
                    values.reserve_exact(1);
                }
                values.push(serde_json::Value::String(text.to_owned()));
            }
        }

        if !values.is_empty() {
            let mut key = String::with_capacity(prefix.len() + lower.len());
            key.push_str(prefix);
            key.push_str(&lower);
            attrs.insert(key, serde_json::Value::Array(values));
            seen[recorded_names] = Some(lower);
            recorded_names += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use http::header::{HeaderName, HeaderValue};

    use super::*;

    #[test]
    fn safe_url() {
        let url =
            Url::parse("http://user:SECRET@example.test:80/items/42?token=SECRET#SECRET").unwrap();
        let headers = HeaderMap::new();
        let (name, attrs) = client(&Method::GET, &url, &headers, &Policy::default());
        assert_eq!(name, "GET");
        assert_eq!(attrs["url.full"], "http://example.test/items/42");
        assert_eq!(attrs["server.address"], "example.test");
        assert!(!attrs.contains_key("server.port"));
        assert!(!serde_json::to_string(&attrs).unwrap().contains("SECRET"));
    }

    #[test]
    fn header_limits() {
        let mut policy = Policy {
            request_headers: vec![
                "authorization".to_owned(),
                "cookie".to_owned(),
                "x-api-key".to_owned(),
                "traceparent".to_owned(),
                "tracestate".to_owned(),
                "X-Test".to_owned(),
                "x-bin".to_owned(),
                "x-long".to_owned(),
            ],
            response_headers: vec!["set-cookie".to_owned(), "content-type".to_owned()],
        };
        for i in 0..20 {
            policy.request_headers.push(format!("x-cap-{i}"));
        }

        let mut req_headers = HeaderMap::new();
        req_headers.insert("authorization", HeaderValue::from_static("Bearer SECRET"));
        req_headers.insert("cookie", HeaderValue::from_static("sid=SECRET"));
        req_headers.insert("x-api-key", HeaderValue::from_static("SECRET"));
        req_headers.insert("traceparent", HeaderValue::from_static("00-11-22-01"));
        req_headers.insert("tracestate", HeaderValue::from_static("k=SECRET"));
        for v in ["a", "b"] {
            req_headers.append("x-test", HeaderValue::from_static(v));
        }
        req_headers.insert("x-bin", HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap());
        req_headers.insert(
            "x-long",
            HeaderValue::from_str(&"x".repeat(MAX_HEADER_VALUE_BYTES + 1)).unwrap(),
        );
        for i in 0..20 {
            let name = HeaderName::from_bytes(format!("x-cap-{i}").as_bytes()).unwrap();
            for j in 0..6 {
                req_headers.append(
                    name.clone(),
                    HeaderValue::from_str(&format!("v{j}")).unwrap(),
                );
            }
        }

        let url = Url::parse("http://example.test/items/42").unwrap();
        let (_, attrs) = client(&Method::GET, &url, &req_headers, &policy);
        assert_eq!(
            attrs["http.request.header.x-test"],
            serde_json::json!(["a", "b"])
        );
        assert!(!attrs.contains_key("http.request.header.x-bin"));
        assert!(!attrs.contains_key("http.request.header.x-long"));
        assert!(!serde_json::to_string(&attrs).unwrap().contains("SECRET"));

        // Max 4 values per header.
        assert_eq!(
            attrs["http.request.header.x-cap-0"],
            serde_json::json!(["v0", "v1", "v2", "v3"])
        );
        // Max 16 header names total (x-test + 15 of x-cap-*).
        let header_count = attrs
            .keys()
            .filter(|k| k.starts_with("http.request.header."))
            .count();
        assert_eq!(header_count, MAX_HEADER_NAMES);

        let mut resp_headers = HeaderMap::new();
        resp_headers.insert("set-cookie", HeaderValue::from_static("a=SECRET"));
        resp_headers.insert("content-type", HeaderValue::from_static("text/plain"));
        let resp_attrs = response(Some(Version::HTTP_11), &resp_headers, &policy);
        assert_eq!(resp_attrs["network.protocol.version"], "1.1");
        assert_eq!(
            resp_attrs["http.response.header.content-type"],
            serde_json::json!(["text/plain"])
        );
        assert!(
            !serde_json::to_string(&resp_attrs)
                .unwrap()
                .contains("SECRET")
        );
    }

    #[test]
    fn route_and_authority() {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("[::1]:8080"));
        let uri: Uri = "/orders/42?token=SECRET".parse().unwrap();
        let custom = Method::from_bytes(b"PURGE").unwrap();
        let (name, mut attrs) = server(
            &custom,
            &uri,
            Some("/orders/{id}"),
            Version::HTTP_2,
            &headers,
            &Policy::default(),
        );
        add_peer(&mut attrs, "127.0.0.1:54321".parse().unwrap());

        assert_eq!(name, "HTTP /orders/{id}");
        assert_eq!(attrs["http.request.method"], "_OTHER");
        assert_eq!(attrs["http.request.method_original"], "PURGE");
        assert_eq!(attrs["http.route"], "/orders/{id}");
        assert_eq!(attrs["url.path"], "/orders/42");
        assert_eq!(attrs["network.protocol.version"], "2");
        assert_eq!(attrs["server.address"], "::1");
        assert_eq!(attrs["server.port"], 8080);
        assert_eq!(attrs["network.peer.address"], "127.0.0.1");
        assert_eq!(attrs["network.peer.port"], 54321);
        assert!(!serde_json::to_string(&attrs).unwrap().contains("SECRET"));

        let (unmatched_name, unmatched) = server(
            &Method::GET,
            &"/missing".parse().unwrap(),
            None,
            Version::HTTP_11,
            &HeaderMap::new(),
            &Policy::default(),
        );
        assert_eq!(unmatched_name, "GET");
        assert!(!unmatched.contains_key("http.route"));
    }
}
