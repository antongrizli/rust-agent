use rust_agent::span::Kind;
use serde::Deserialize;
use std::{
    env,
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    sync::mpsc,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Logging {
    components: Vec<String>,
    output: String,
    path: String,
    max_files: usize,
    max_bytes: u64,
}
impl Default for Logging {
    fn default() -> Self {
        Self {
            components: vec![],
            output: "file".into(),
            path: "rust-agent.log".into(),
            max_files: 4,
            max_bytes: 10 * 1024 * 1024,
        }
    }
}
#[derive(Clone, Copy)]
pub enum Component {
    Server = 1,
    Client = 2,
    Exporter = 4,
}
impl Component {
    fn name(self) -> &'static str {
        match self {
            Self::Server => "http_server",
            Self::Client => "http_client",
            Self::Exporter => "exporter",
        }
    }
}
impl From<Kind> for Component {
    fn from(k: Kind) -> Self {
        match k {
            Kind::Server => Self::Server,
            Kind::Client | Kind::Internal | Kind::Producer | Kind::Consumer => Self::Client,
        }
    }
}

struct Line {
    component: Component,
    event: &'static str,
    value: u64,
    us: u64,
    at: SystemTime,
}
#[derive(Default)]
pub struct Logger {
    mask: u8,
    tx: Option<mpsc::SyncSender<Line>>,
}
impl Logger {
    pub fn start(mut cfg: Logging) -> Self {
        if let Ok(v) = env::var("RUST_AGENT_LOGGING") {
            cfg.components = v.split(',').map(|s| s.trim().to_owned()).collect()
        }
        if let Ok(v) = env::var("RUST_AGENT_LOG_OUTPUT") {
            cfg.output = v
        }
        let mut mask = 0;
        for c in [Component::Server, Component::Client, Component::Exporter] {
            if cfg.components.iter().any(|s| s == c.name()) {
                mask |= c as u8
            }
        }
        if mask == 0 {
            return Self::default();
        }
        let (tx, rx) = mpsc::sync_channel::<Line>(1024);
        let worker = std::thread::Builder::new()
            .name("agent-log".into())
            .spawn(move || {
                let mut files = Files::default();
                for l in rx {
                    let ts =
                        l.at.duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_micros();
                    let text = format!(
                        "ts_us={ts} component={} event={} value={} duration_us={}\n",
                        l.component.name(),
                        l.event,
                        l.value,
                        l.us
                    );
                    let bytes = text.as_bytes();
                    let result = match cfg.output.as_str() {
                        "stdout" => io::stdout().write_all(bytes),
                        "stderr" => io::stderr().write_all(bytes),
                        "file" => files.write(&cfg, bytes),
                        _ => break,
                    };
                    if result.is_err() {
                        break;
                    }
                }
            });
        if worker.is_err() {
            return Self::default();
        }
        Self { mask, tx: Some(tx) }
    }
    pub fn send(&self, c: Component, event: &'static str, value: u64, us: u64) {
        if self.mask & (c as u8) != 0
            && let Some(tx) = &self.tx
        {
            let _ = tx.try_send(Line {
                component: c,
                event,
                value,
                us,
                at: SystemTime::now(),
            });
        }
    }
}

// Keep the first file open and locked for the lifetime of this writer.
#[derive(Default)]
struct Files {
    first: Option<File>,
    ring: Option<File>,
    index: usize,
    len: u64,
}
fn open(path: &str) -> io::Result<File> {
    let f = OpenOptions::new()
        .create(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .mode(0o600)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != unsafe { libc::geteuid() } {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    f.try_lock().map_err(io::Error::other)?;
    Ok(f)
}
impl Files {
    fn write(&mut self, cfg: &Logging, bytes: &[u8]) -> io::Result<()> {
        let size = bytes.len() as u64;
        if size > cfg.max_bytes || cfg.max_files == 0 {
            return Ok(());
        }
        if self.first.is_none() {
            let f = open(&cfg.path)?;
            self.len = f.metadata()?.len();
            self.first = Some(f);
        }
        if self.len > cfg.max_bytes - size {
            if cfg.max_files == 1 {
                return Ok(());
            }
            self.ring = None;
            self.index = self.index % (cfg.max_files - 1) + 1;
            let file = open(&format!("{}.{}", cfg.path, self.index))?;
            file.set_len(0)?;
            self.ring = Some(file);
            self.len = 0;
        }
        if let Some(f) = self.ring.as_mut().or(self.first.as_mut()) {
            f.write_all(bytes)?;
        }
        self.len += size;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rotation() {
        let dir = env::temp_dir().join(format!("ra-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let cfg = Logging {
            path: dir.join("log").to_str().unwrap().into(),
            max_bytes: 2,
            ..Logging::default()
        };
        let mut w = Files::default();
        for b in 0..10 {
            w.write(&cfg, &[b, b]).unwrap()
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 4);
        assert_eq!(std::fs::read(&cfg.path).unwrap(), [0, 0]);
        assert_eq!(std::fs::read(dir.join("log.3")).unwrap(), [9, 9]);
        drop(w);
        Files::default().write(&cfg, &[55]).unwrap();
        assert_eq!(std::fs::read(&cfg.path).unwrap(), [0, 0]);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
