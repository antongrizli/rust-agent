use crate::exchange::{Event, export};
use crate::logging::{Logger, Logging};
use rust_agent::span::Kind;
use serde::Deserialize;
use std::{
    env,
    fs::OpenOptions,
    io::Read,
    os::unix::fs::OpenOptionsExt,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
};

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Sensors {
    http_client: bool,
    http_server: bool,
}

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
}
fn full() -> f64 {
    1.0
}

pub struct Config {
    sensors: Sensors,
    pub rate: f64,
    tx: mpsc::SyncSender<Event>,
    lost: AtomicU64,
    pub log: Logger,
}

impl Config {
    pub fn load() -> Option<Self> {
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
        let settings: Settings = serde_json::from_slice(&bytes).ok()?;
        if !settings.enabled
            || !(settings.sensors.http_client || settings.sensors.http_server)
            || !(0.0..=1.0).contains(&settings.sample_rate)
            || settings.sample_rate == 0.0
        {
            return None;
        }
        let service = env::var("RUST_AGENT_SERVICE_NAME")
            .ok()
            .or(settings.service_name)
            .unwrap_or_else(|| "unknown_service".into());
        let (tx, rx) = mpsc::sync_channel(2048);
        let log = Logger::start(settings.logging);
        std::thread::Builder::new()
            .name("agent-export".into())
            .spawn(move || export(rx, &service))
            .ok()?;
        Some(Self {
            sensors: settings.sensors,
            rate: settings.sample_rate,
            tx,
            lost: AtomicU64::new(0),
            log,
        })
    }
    pub fn enabled(&self, k: Kind) -> bool {
        match k {
            Kind::Server => self.sensors.http_server,
            Kind::Client => self.sensors.http_client,
        }
    }
    pub fn submit(&self, event: Event) {
        let component = event.kind.into();
        let (label, code) = event.diagnostic();
        let us = event.elapsed.as_micros() as u64;
        if self.tx.try_send(event).is_err() {
            let total = self.lost.fetch_add(1, Ordering::Relaxed) + 1;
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
        assert!(s.enabled && s.sensors.http_client && s.sensors.http_server);
        assert!(
            serde_json::from_str::<Settings>(r#"{"enabled":true,"sensors":{"http_clinet":true}}"#)
                .is_err()
        );
    }
}
