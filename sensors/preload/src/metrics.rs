//! Process-wide cumulative counters. No unbounded labels or per-path state.
use rust_agent::span::{Kind, Outcome};
use serde_json::{Value, json};
use std::{
    sync::atomic::{AtomicU64 as Counter, Ordering::Relaxed},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const NS: [u64; 9] = [
    100_000,
    500_000,
    1_000_000,
    2_000_000,
    5_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
];
const BYTES: [u64; 9] = [0, 128, 512, 1024, 4096, 16384, 65536, 1048576, 16777216];

#[derive(Default)]
struct Histogram {
    buckets: [Counter; 10],
    sum: Counter,
}
impl Histogram {
    fn add(&self, n: u64, bounds: &[u64; 9]) {
        self.buckets[bounds.partition_point(|upper| *upper < n)].fetch_add(1, Relaxed);
        self.sum.fetch_add(n, Relaxed);
    }
    fn value(&self) -> Value {
        let buckets = self.buckets.each_ref().map(|n| n.load(Relaxed));
        json!({"count":buckets.iter().sum::<u64>(),"sum":self.sum.load(Relaxed),"counts":buckets})
    }
}

#[derive(Default)]
pub struct Role {
    pub tls: Tls,
    active: Counter,
    connections: Counter,
    errors: Counter,
    dropped: Counter,
    duration: Histogram,
    first_byte: Histogram,
    request: Histogram,
    response: Histogram,
    lifetime: Histogram,
    connect: Histogram,
    connect_errors: Counter,
    observed: Histogram,
}
impl Role {
    pub fn connected(&self, time: Duration) {
        self.connect.add(time.as_nanos() as u64, &NS)
    }
    pub fn observed(&self, time: Duration) {
        self.observed.add(time.as_nanos() as u64, &NS)
    }
    pub fn connect_failed(&self) {
        self.connect_errors.fetch_add(1, Relaxed);
    }
    fn value(&self) -> Value {
        json!({
         "active_requests":self.active.load(Relaxed),"open_connections":self.connections.load(Relaxed),
         "errors":self.errors.load(Relaxed),"dropped":self.dropped.load(Relaxed),
         "request.duration_ns":self.duration.value(),"response.first_byte_ns":self.first_byte.value(),
         "request.body.size":self.request.value(),"response.body.size":self.response.value(),
         "connection.duration_ns":self.lifetime.value(),"connect.duration_ns":self.connect.value(),
         "connect.errors":self.connect_errors.load(Relaxed),"connect.observed_ns":self.observed.value()
        })
    }
}

#[derive(Default)]
pub struct Stats {
    server: Role,
    client: Role,
    field_limit: u64,
    fields: Counter,
    field_peak: Counter,
    field_refused: Counter,
    pub sockets: Counter,
    pub refused: Counter,
    pub invalid: Counter,
    pub created: Counter,
    pub dropped: Counter,
    pub queued: Counter,
    pub exported: Counter,
    pub build_cpu: Counter,
    pub json_cpu: Counter,
    pub drop_cpu: Counter,
    pub write_cpu: Counter,
    pub writes: Counter,
    pub write_wall: Counter,
    pub write_errors: Counter,
    pub failed: Counter,
    pub sampled_out: Counter,
}
impl Stats {
    pub fn with_limit(field_limit: u64) -> Self {
        Self {
            field_limit,
            ..Default::default()
        }
    }

    pub fn role(&self, kind: Kind) -> &Role {
        match kind {
            Kind::Client | Kind::Internal | Kind::Producer | Kind::Consumer => &self.client,
            Kind::Server => &self.server,
        }
    }
    pub fn snapshot(&self, service: &str, capacity: usize, final_report: bool) -> Value {
        #[cfg(feature = "alloc-profile")]
        let alloc = crate::alloc_profile::snapshot();
        let snapshot = json!({"type":"metrics","final":final_report,"service.name":service,
        "unix_ms":SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
        "bounds_ns":NS,"bounds_bytes":BYTES,
        "tls.client":self.client.tls.value(),"tls.server":self.server.tls.value(),
        "http.server":self.server.value(),"http.client":self.client.value(),
        "agent":{
        "export_cpu_ns":export_cpu(),
        "export_profile":{
          "build_cpu_ns":self.build_cpu.load(Relaxed),
          "json_cpu_ns":self.json_cpu.load(Relaxed),
          "drop_cpu_ns":self.drop_cpu.load(Relaxed),
          "write_cpu_ns":self.write_cpu.load(Relaxed),
          "writes":self.writes.load(Relaxed),
          "write_wall_ns":self.write_wall.load(Relaxed)
        },
        "field_bytes":self.fields.load(Relaxed),"peak_field_bytes":self.field_peak.load(Relaxed),
        "field_limit_hits":self.field_refused.load(Relaxed),
        "tracked":self.sockets.load(Relaxed),"socket_limit_hits":self.refused.load(Relaxed),
        "parse_stops":self.invalid.load(Relaxed),"created":self.created.load(Relaxed),
        "queue_size":self.queued.load(Relaxed),"queue_capacity":capacity,
        "exported":self.exported.load(Relaxed),"queue_lost":self.dropped.load(Relaxed),
        "export_failed":self.failed.load(Relaxed),"write_errors":self.write_errors.load(Relaxed),
        "sampled_out":self.sampled_out.load(Relaxed)
        }});
        #[cfg(feature = "io-profile")]
        let snapshot = {
            let mut value = snapshot;
            value["agent"]["io_profile"] = crate::hooks_profile::snapshot();
            value
        };
        #[cfg(feature = "alloc-profile")]
        let snapshot = {
            let mut value = snapshot;
            value["agent"]["alloc_profile"] = alloc;
            value
        };
        snapshot
    }
}

// Called only by the exporter. This deliberately excludes CPU spent in application threads.
pub fn export_cpu() -> Option<u64> {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) } != 0 {
        return None;
    }
    Some(t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64)
}

// Charge retained Vec capacity, including records waiting for a response or export.
// The lease follows the event through all queue and error paths.
pub struct Fields {
    stats: std::sync::Arc<Stats>,
    charged: u64,
}
impl Fields {
    pub fn new(c: &Connection) -> Self {
        Self {
            stats: c.stats.clone(),
            charged: 0,
        }
    }
    pub fn retain(&mut self, capacity: usize) -> bool {
        let extra = (capacity as u64).saturating_sub(self.charged);
        if extra == 0 {
            return true;
        }
        match self.stats.fields.try_update(Relaxed, Relaxed, |n| {
            n.checked_add(extra)
                .filter(|v| *v <= self.stats.field_limit)
        }) {
            Ok(before) => {
                self.charged += extra;
                self.stats.field_peak.fetch_max(before + extra, Relaxed);
                true
            }
            Err(_) => {
                self.stats.field_refused.fetch_add(1, Relaxed);
                false
            }
        }
    }
}
impl Drop for Fields {
    fn drop(&mut self) {
        self.stats.fields.fetch_sub(self.charged, Relaxed);
    }
}

pub struct Connection {
    stats: std::sync::Arc<Stats>,
    kind: Kind,
    start: Instant,
}
impl Connection {
    pub fn new(stats: &std::sync::Arc<Stats>, kind: Kind, limit: u64) -> Option<Self> {
        if stats
            .sockets
            .try_update(Relaxed, Relaxed, |n| (n < limit).then_some(n + 1))
            .is_err()
        {
            stats.refused.fetch_add(1, Relaxed);
            return None;
        }
        stats.role(kind).connections.fetch_add(1, Relaxed);
        Some(Self {
            stats: stats.clone(),
            kind,
            start: Instant::now(),
        })
    }
    pub fn stats(&self) -> &Stats {
        &self.stats
    }
    pub fn role(&self) -> &Role {
        self.stats.role(self.kind)
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        self.stats.sockets.fetch_sub(1, Relaxed);
        self.role().connections.fetch_sub(1, Relaxed);
        self.role()
            .lifetime
            .add(self.start.elapsed().as_nanos() as u64, &NS);
    }
}

pub struct Measurement {
    stats: std::sync::Arc<Stats>,
    kind: Kind,
    start: Instant,
    pub request: u64,
    pub response: u64,
    pub first: Option<Duration>,
    outcome: Outcome,
}
impl Measurement {
    pub fn new(c: &Connection, start: Instant) -> Self {
        c.role().active.fetch_add(1, Relaxed);
        Self {
            stats: c.stats.clone(),
            kind: c.kind,
            start,
            request: 0,
            response: 0,
            first: None,
            outcome: Outcome::Dropped,
        }
    }
    pub fn finish(mut self, outcome: Outcome) {
        self.outcome = outcome
    }
}
impl Drop for Measurement {
    fn drop(&mut self) {
        let r = self.stats.role(self.kind);
        r.active.fetch_sub(1, Relaxed);
        r.duration.add(self.start.elapsed().as_nanos() as u64, &NS);
        r.request.add(self.request, &BYTES);
        r.response.add(self.response, &BYTES);
        if let Some(first) = self.first {
            r.first_byte.add(first.as_nanos() as u64, &NS)
        }
        match self.outcome {
            Outcome::Dropped => {
                r.dropped.fetch_add(1, Relaxed);
            }
            Outcome::Response(code) if code < 400 || (self.kind == Kind::Server && code < 500) => {}
            _ => {
                r.errors.fetch_add(1, Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inclusive_buckets_and_overflow() {
        let h = Histogram::default();
        for n in [0, 1, 128, 129, 20_000_000] {
            h.add(n, &BYTES)
        }
        assert_eq!(h.value()["counts"], json!([1, 2, 1, 0, 0, 0, 0, 0, 0, 1]));
    }
    #[test]
    fn closing_releases_gauges() {
        let stats = std::sync::Arc::new(Stats::default());
        {
            let c = Connection::new(&stats, Kind::Server, 1).unwrap();
            let _m = Measurement::new(&c, Instant::now());
            assert_eq!(c.role().active.load(Relaxed), 1);
            assert!(Connection::new(&stats, Kind::Client, 1).is_none());
        }
        assert_eq!(stats.server.active.load(Relaxed), 0);
        assert_eq!(stats.server.dropped.load(Relaxed), 1);
        assert!(Connection::new(&stats, Kind::Client, 1).is_some());
    }
}

#[derive(Default)]
pub struct Tls {
    clients: Counter,
    v12: Counter,
    v13: Counter,
    alerts: Counter,
    hello: Histogram,
    calls: Histogram,
    success: Counter,
    incomplete: Counter,
    hello_alpn: Alpn,
    #[cfg(feature = "openssl-metrics")]
    pub openssl_alpn: Alpn,
}
#[derive(Default)]
pub struct Alpn {
    h1: Counter,
    h2: Counter,
    other: Counter,
}
impl Alpn {
    pub fn record(&self, protocol: &[u8]) {
        let counter = match protocol {
            b"http/1.1" => &self.h1,
            b"h2" => &self.h2,
            _ => &self.other,
        };
        counter.fetch_add(1, Relaxed);
    }
    fn value(&self) -> Value {
        json!({"http1_1":self.h1.load(Relaxed),"h2":self.h2.load(Relaxed),"other":self.other.load(Relaxed)})
    }
}
impl Tls {
    pub fn client_hello(&self) {
        self.clients.fetch_add(1, Relaxed);
    }
    pub fn server_hello(&self, version: u16, alpn: Option<&[u8]>, time: Duration) {
        if version == 13 { &self.v13 } else { &self.v12 }.fetch_add(1, Relaxed);
        if version == 12
            && let Some(protocol) = alpn
        {
            self.hello_alpn.record(protocol);
        }
        self.hello.add(time.as_nanos() as u64, &NS)
    }
    pub fn alert(&self) {
        self.alerts.fetch_add(1, Relaxed);
    }
    #[cfg(feature = "openssl-metrics")]
    pub fn call(&self, ok: bool, time: Duration) {
        self.calls.add(time.as_nanos() as u64, &NS);
        if ok { &self.success } else { &self.incomplete }.fetch_add(1, Relaxed);
    }
    pub fn value(&self) -> Value {
        #[cfg(feature = "openssl-metrics")]
        let selected = self.openssl_alpn.value();
        #[cfg(not(feature = "openssl-metrics"))]
        let selected = Value::Null;
        json!({"server_hello_alpn":self.hello_alpn.value(),"openssl_alpn":selected,"client_hello":self.clients.load(Relaxed),"tls12":self.v12.load(Relaxed),
               "tls13":self.v13.load(Relaxed),"early_alerts":self.alerts.load(Relaxed),
               "server_hello_ns":self.hello.value(),"openssl_call_ns":self.calls.value(),
               "openssl_success":self.success.load(Relaxed),"openssl_non_success":self.incomplete.load(Relaxed)})
    }
}
