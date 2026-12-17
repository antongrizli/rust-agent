use regex::{Regex, RegexBuilder};
use rust_agent::{
    attributes::{Policy, is_forbidden},
    span::Kind,
};
use serde::Deserialize;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sensors {
    pub tls: bool,
    http_client: SensorsEntry,
    http_server: SensorsEntry,
}
impl Sensors {
    pub fn http(server: bool, client: bool) -> Self {
        let mut sensors = Self::default();
        sensors.http_server.0.enabled = server;
        sensors.http_client.0.enabled = client;
        sensors
    }

    pub fn get(&self, kind: Kind) -> &Sensor {
        match kind {
            Kind::Client | Kind::Internal | Kind::Producer | Kind::Consumer => &self.http_client.0,
            Kind::Server => &self.http_server.0,
        }
    }
    pub fn prepare(&mut self) -> Option<()> {
        for s in [&mut self.http_client.0, &mut self.http_server.0] {
            if s.https_proxy_endpoints.len() > 32
                || s.https_proxy_endpoints
                    .iter()
                    .any(|a| !a.ip().is_loopback() || a.port() == 0)
                || s.query_keys.len() > 16
                || s.query_keys.iter().any(|k| {
                    k.is_empty()
                        || k.len() > 64
                        || !k
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                })
                || s.max_values > 4
                || s.max_value_bytes > 256
                || s.normalization.rules.len() > 32
                || s.exclude_paths.len() > 128
                || s.normalization.max_routes > 4096
            {
                return None;
            }
            for names in [
                &mut s.request_headers,
                &mut s.response_headers,
                &mut s.mask_headers,
            ] {
                if names.len() > 16 {
                    return None;
                }
                for h in names.iter_mut() {
                    h.make_ascii_lowercase();
                    http::HeaderName::from_bytes(h.as_bytes()).ok()?;
                }
                names.retain(|n| !is_forbidden(n) && n != "host");
                names.sort();
                names.dedup();
            }
            for r in &mut s.normalization.rules {
                if !r.replacement.starts_with('/')
                    || r.replacement.contains(['?', '#'])
                    || r.replacement.len() > 256
                {
                    return None;
                }
                r.compiled = Some(
                    RegexBuilder::new(&r.pattern)
                        .size_limit(256 * 1024)
                        .dfa_size_limit(256 * 1024)
                        .build()
                        .ok()?,
                );
            }
        }
        (self.tls || self.http_client.0.enabled || self.http_server.0.enabled).then_some(())
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Switch {
    Flag(bool),
    Full(Sensor),
}
impl<'de> Deserialize<'de> for SensorsEntry {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self(match Switch::deserialize(d)? {
            Switch::Flag(enabled) => Sensor {
                enabled,
                ..Default::default()
            },
            Switch::Full(s) => s,
        }))
    }
}
#[derive(Default)]
struct SensorsEntry(Sensor);
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sensor {
    pub enabled: bool,
    pub https_proxy_endpoints: Vec<std::net::SocketAddr>,
    pub request_headers: Vec<String>,
    pub response_headers: Vec<String>,
    pub mask_headers: Vec<String>,
    pub max_values: usize,
    pub max_value_bytes: usize,
    pub query_keys: Vec<String>,
    pub exclude_paths: Vec<String>,
    #[serde(rename = "url_normalization")]
    pub normalization: Normalization,
}
impl Default for Sensor {
    fn default() -> Self {
        let p = Policy::default();
        Self {
            enabled: false,
            https_proxy_endpoints: vec![],
            request_headers: p.request_headers,
            response_headers: p.response_headers,
            mask_headers: vec![],
            max_values: 4,
            max_value_bytes: 256,
            query_keys: vec![],
            exclude_paths: vec![],
            normalization: Normalization::default(),
        }
    }
}
impl Sensor {
    pub fn policy(&self) -> Policy {
        Policy {
            request_headers: self.request_headers.clone(),
            response_headers: self.response_headers.clone(),
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    pattern: String,
    replacement: String,
    #[serde(skip)]
    compiled: Option<Regex>,
}
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Normalization {
    pub enabled: bool,
    normalize_numeric_ids: bool,
    normalize_uuid: bool,
    normalize_hash: bool,
    normalize_timestamp: bool,
    pub max_routes: usize,
    rules: Vec<Rule>,
}
impl Default for Normalization {
    fn default() -> Self {
        Self {
            enabled: false,
            normalize_numeric_ids: true,
            normalize_uuid: true,
            normalize_hash: true,
            normalize_timestamp: true,
            max_routes: 256,
            rules: vec![],
        }
    }
}
impl Normalization {
    // A configured route and an inferred name may have the same spelling.
    pub fn path<'a>(&'a self, path: &'a str) -> (std::borrow::Cow<'a, str>, bool) {
        if !self.enabled {
            return (path.into(), false);
        }
        for r in &self.rules {
            if r.compiled.as_ref().is_some_and(|re| re.is_match(path)) {
                return (r.replacement.as_str().into(), true);
            }
        }
        let mut out = String::with_capacity(path.len());
        for segment in path.split('/').skip(1) {
            out.push('/');
            let digits = !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit());
            let uuid = segment.len() == 36
                && segment.bytes().enumerate().all(|(i, b)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        b == b'-'
                    } else {
                        b.is_ascii_hexdigit()
                    }
                });
            out.push_str(if self.normalize_uuid && uuid {
                "{uuid}"
            } else if self.normalize_timestamp && digits && matches!(segment.len(), 10 | 13) {
                "{timestamp}"
            } else if self.normalize_numeric_ids && digits {
                "{id}"
            } else if self.normalize_hash
                && segment.len() >= 32
                && segment.bytes().all(|b| b.is_ascii_hexdigit())
            {
                "{hash}"
            } else {
                segment
            });
        }
        (out.into(), false)
    }
}
