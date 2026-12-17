use crate::logging::{Logger, Logging};
use crate::{
    exchange::{Event, export},
    metrics::Stats,
};
use rust_agent::span::Kind;
use serde::Deserialize;
use std::{
    env,
    fs::OpenOptions,
    io::Read,
    os::unix::fs::OpenOptionsExt,
    sync::{atomic::Ordering, mpsc},
};
use std::{
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use crate::settings::Sensors;
use std::sync::Arc;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    enabled: bool,
    #[serde(default)]
    service_name: Option<String>,
    sensors: Sensors,
    #[serde(default = "full")]
    sample_rate: f64,
    #[serde(default)]
    logging: Logging,
    #[serde(default)]
    runtime: Runtime,
}
#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Runtime {
    pub metrics_interval_ms: u64,
    pub profile_export: bool,
    pub max_connections: u64,
    pub max_field_bytes: u64,
    pub queue_capacity: usize,
    pub shutdown_ms: u64,
}
impl Default for Runtime {
    fn default() -> Self {
        Self {
            metrics_interval_ms: 0,
            profile_export: false,
            max_connections: 4096,
            max_field_bytes: 16 * 1024 * 1024,
            queue_capacity: 2048,
            shutdown_ms: 100,
        }
    }
}
fn full() -> f64 {
    1.0
}

pub struct Config {
    pub sensors: Arc<Sensors>,
    pub rate: f64,
    tx: mpsc::SyncSender<Option<Event>>,
    pub runtime: Runtime,
    pub stats: Arc<Stats>,
    pub stopping: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
    pid: u32,
    pub log: Logger,
}

impl Config {
    fn from_file() -> Option<Settings> {
        let path =
            env::var_os("RUST_AGENT_CONFIG").unwrap_or_else(|| "/etc/rust-agent.json".into());
        let mut bytes = Vec::new();
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .ok()?;
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        file.take(65537).read_to_end(&mut bytes).ok()?;
        if bytes.len() > 65536 {
            return None;
        }
        serde_json::from_slice(&bytes).ok()
    }

    pub fn load() -> Option<Self> {
        // The launcher supplies its own file and consumes stderr itself.
        let standalone = env::var_os("RUST_AGENT_CONFIG").is_none()
            && env::var_os("RUST_AGENT_SENSORS").is_some();
        let mut settings = if standalone {
            let Some((server, client)) =
                crate::standalone::directions(&env::var("RUST_AGENT_SENSORS").ok()?)
            else {
                let _ = std::io::Write::write_all(&mut std::io::stderr(), b"rust-agent: expected http, http_server or http_client in RUST_AGENT_SENSORS\n");
                return None;
            };
            Settings {
                enabled: true,
                service_name: env::var("OTEL_SERVICE_NAME").ok().filter(|v| !v.is_empty()),
                sensors: Sensors::http(server, client),
                sample_rate: 1.0,
                logging: Logging::default(),
                runtime: Runtime {
                    shutdown_ms: 1000,
                    ..Runtime::default()
                },
            }
        } else {
            Self::from_file()?
        };
        if !settings.enabled
            || !(0.0..=1.0).contains(&settings.sample_rate)
            || (settings.sample_rate == 0.0 && settings.runtime.metrics_interval_ms == 0)
            || !(1..=65536).contains(&settings.runtime.queue_capacity)
            || !(1..=1000000).contains(&settings.runtime.max_connections)
            || settings.runtime.shutdown_ms > 5000
            || !matches!(settings.runtime.metrics_interval_ms, 0 | 100..=86400000)
        {
            return None;
        }
        settings.sensors.prepare()?;
        let sensors = Arc::new(settings.sensors);
        let worker = sensors.clone();
        let service = env::var("RUST_AGENT_SERVICE_NAME")
            .ok()
            .or(settings.service_name)
            .unwrap_or_else(|| "unknown_service".into());
        let runtime = settings.runtime;
        let (tx, rx) = mpsc::sync_channel(runtime.queue_capacity);
        let stats = Arc::new(Stats::with_limit(runtime.max_field_bytes));
        let stopping = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let (counters, stop, finished, params) = (
            stats.clone(),
            stopping.clone(),
            done.clone(),
            runtime.clone(),
        );
        let log = Logger::start(settings.logging);
        std::thread::Builder::new()
            .name("agent-export".into())
            .spawn(move || {
                // Never register exporter sockets, including DNS and TLS traffic.
                crate::OBSERVING.with(|active| active.set(true));
                let exporter = if standalone {
                    crate::standalone::exporter(|key| env::var(key).ok())
                } else {
                    Ok(None)
                };
                match exporter {
                    Ok(otlp) => export(rx, &service, worker, &counters, &params, &stop, otlp),
                    Err(()) => {
                        let _ = std::io::Write::write_all(
                            &mut std::io::stderr(),
                            b"rust-agent: invalid OTLP configuration, export disabled\n",
                        );
                    }
                }
                finished.store(true, Ordering::Release)
            })
            .ok()?;
        unsafe {
            libc::atexit(crate::hooks::shutdown);
        }
        Some(Self {
            sensors,
            rate: settings.sample_rate,
            tx,
            stats,
            stopping,
            done,
            runtime,
            pid: std::process::id(),
            log,
        })
    }
    pub fn enabled(&self, k: Kind) -> bool {
        self.sensors.get(k).enabled || self.tls_enabled()
    }
    pub fn tls_enabled(&self) -> bool {
        self.sensors.tls && self.runtime.metrics_interval_ms > 0
    }
    pub fn shutdown(&self) {
        if self.pid != std::process::id() || self.stopping.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.tx.try_send(None);
        let start = Instant::now();
        while !self.done.load(Ordering::Acquire)
            && start.elapsed() < Duration::from_millis(self.runtime.shutdown_ms)
        {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    pub fn submit(&self, event: Event) {
        if self.stopping.load(Ordering::Relaxed) {
            return;
        }
        self.stats.created.fetch_add(1, Ordering::Relaxed);
        let component = event.kind.into();
        let (label, code) = event.diagnostic();
        let us = event.elapsed.as_micros() as u64;
        self.stats.queued.fetch_add(1, Ordering::Relaxed);
        if self.tx.try_send(Some(event)).is_err() {
            self.stats.queued.fetch_sub(1, Ordering::Relaxed);
            let total = self.stats.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if total.is_power_of_two() {
                self.log
                    .send(crate::logging::Component::Exporter, "queue_lost", total, 0)
            }
        } else {
            self.log.send(component, label, code, us);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn config() {
        let s: Settings = serde_json::from_str(include_str!("../agent.json")).unwrap();
        assert!(
            s.enabled && s.sensors.get(Kind::Client).enabled && s.sensors.get(Kind::Server).enabled
        );
        assert!(
            serde_json::from_str::<Settings>(r#"{"enabled":true,"sensors":{"http_clinet":true}}"#)
                .is_err()
        );
    }
}
