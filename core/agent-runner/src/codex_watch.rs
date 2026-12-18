use super::*;
use agent_runner::codex::Rollout;
use std::{collections::HashMap, fs::File, io::Read};

pub fn is_codex(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some("codex" | "codex-native")
    )
}

// The npm shim keeps running while the native CLI owns the rollout file.
fn rollout_pid(pid: u32) -> u32 {
    let exe = fs::read_link(format!("/proc/{pid}/exe")).ok();
    if !exe
        .as_deref()
        .is_some_and(|p| p.ends_with("node") || p.ends_with("nodejs"))
    {
        return pid;
    }
    fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|s| s.parse::<u32>().ok())
        .find(|child| fs::read_link(format!("/proc/{child}/exe")).is_ok_and(|p| is_codex(&p)))
        .unwrap_or(pid)
}

// Only follow rollouts held by the target. Other terminals can share CODEX_HOME.
fn discover(
    pid: u32,
    sessions: &Path,
    capture_messages: bool,
    capture_tools: bool,
    files: &mut HashMap<PathBuf, (File, Rollout)>,
) -> std::io::Result<()> {
    for fd in fs::read_dir(format!("/proc/{pid}/fd"))?.flatten() {
        let Ok(path) = fs::read_link(fd.path()) else {
            continue;
        };
        if path.starts_with(sessions)
            && path.extension().is_some_and(|ext| ext == "jsonl")
            && path
                .file_name()
                .is_some_and(|n| n.as_encoded_bytes().starts_with(b"rollout-"))
            && !files.contains_key(&path)
        {
            let file = File::open(&path)?;
            files.insert(
                path,
                (
                    file,
                    Rollout::new(capture_messages).with_tools(capture_tools),
                ),
            );
        }
    }
    Ok(())
}

pub fn run(o: &Opts) -> Result<ExitCode, String> {
    let mut command = Command::new(&o.cmd[0]);
    if let Some(argv) = &o.original_argv {
        command.arg0(&argv[0]).args(&argv[1..]);
    } else {
        command.args(&o.cmd[1..]);
    }
    if let Ok(old) = env::var("LD_PRELOAD") {
        let inherited = preload_start::inherited(&old);
        if inherited.is_empty() {
            command.env_remove("LD_PRELOAD");
        } else {
            command.env("LD_PRELOAD", inherited.join(":"));
        }
    }
    let sensors = &o.cfg.sensors;
    if !sensors.codex {
        return Err(command.exec().to_string());
    }
    let service = o.cfg.resolved_service_name();
    let sessions = env::var_os("CODEX_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".codex")))
        .ok_or("missing CODEX_HOME or HOME")?
        .join("sessions");
    let log_json = o.original_argv.is_some()
        && o.cfg.exporter == ExporterKind::Jsonl
        && o.cfg.jsonl_path == AgentConfig::default().jsonl_path;
    let batch = build_batcher(&o.cfg, log_json)?;
    let emit = |spans: Vec<SpanRecord>| {
        if o.cfg.sampler.should_sample(&spans[0]) {
            for span in spans {
                batch.enqueue_normalized(span)
            }
        }
    };
    preload_start::install();
    let since = now_ns() as u64;
    let mut child = command.spawn().map_err(|e| e.to_string())?;
    preload_start::child(child.id());
    let mut files = HashMap::new();
    let mut buf = [0; 65536];
    let status = loop {
        let status = child.try_wait().map_err(|e| e.to_string())?;
        if status.is_none()
            && let Err(e) = discover(
                rollout_pid(child.id()),
                &sessions,
                sensors.codex_capture_messages,
                sensors.codex_capture_tools,
                &mut files,
            )
            && e.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("Codex rollout discovery: {e}")
        }
        for (file, decoder) in files.values_mut() {
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => decoder.push(&buf[..n], &service, since, emit),
                    Err(e) => {
                        eprintln!("Codex rollout read: {e}");
                        break;
                    }
                }
            }
            if status.is_some()
                && let Some(spans) = decoder.finish(now_ns() as u64, "interrupted")
            {
                emit(spans)
            }
        }
        if let Some(status) = status {
            break status;
        }
        thread::sleep(Duration::from_millis(100));
    };
    let stats = batch
        .processor
        .shutdown_with_timeout(Duration::from_millis(o.cfg.shutdown_ms));
    if stats.errors + stats.dropped > 0 {
        eprintln!(
            "Codex export errors={} dropped={}",
            stats.errors, stats.dropped
        )
    }
    Ok(ExitCode::from(
        status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)) as u8,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn codex_targets_and_sensor_precedence() {
        for target in ["codex", "/opt/bin/codex-native", "/vendor/bin/codex"] {
            assert!(is_codex(Path::new(target)));
        }
        assert!(!is_codex(Path::new("/opt/codex/bin/other")));
        let mut cfg = AgentConfig::default();
        assert!(cfg.sensors.codex);
        assert!(!cfg.sensors.codex_capture_messages && !cfg.sensors.codex_capture_tools);
        cfg.apply_env(|key| {
            Some(
                match key {
                    "RUST_AGENT_SENSORS" => "disable:codex;enable:codex_capture_tools",
                    "RUST_AGENT_CODEX_CAPTURE_MESSAGES" => "ON",
                    "RUST_AGENT_CODEX_CAPTURE_TOOLS" => "0",
                    _ => return None,
                }
                .into(),
            )
        })
        .unwrap();
        assert!(!cfg.sensors.codex);
        assert!(cfg.sensors.codex_capture_messages && !cfg.sensors.codex_capture_tools);
    }
}
