use super::*;
use agent_runner::codex::Rollout;
use std::{collections::HashMap, fs::File, io::Read};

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
    let capture_messages = env::var("RUST_AGENT_CODEX_CAPTURE_MESSAGES").as_deref() == Ok("true");
    let capture_tools = env::var("RUST_AGENT_CODEX_CAPTURE_TOOLS").as_deref() == Ok("true");
    let service = o.cfg.resolved_service_name();
    let sessions = env::var_os("CODEX_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".codex")))
        .ok_or("missing CODEX_HOME or HOME")?
        .join("sessions");
    let batch = build_batcher(&o.cfg, false)?;
    let emit = |spans: Vec<SpanRecord>| {
        if o.cfg.sampler.should_sample(&spans[0]) {
            for span in spans {
                batch.enqueue_normalized(span)
            }
        }
    };
    preload_start::install();
    let since = now_ns() as u64;
    let mut child = Command::new(&o.cmd[0])
        .args(&o.cmd[1..])
        .spawn()
        .map_err(|e| e.to_string())?;
    preload_start::child(child.id());
    let mut files = HashMap::new();
    let mut buf = [0; 65536];
    let status = loop {
        let status = child.try_wait().map_err(|e| e.to_string())?;
        if status.is_none()
            && let Err(e) = discover(
                child.id(),
                &sessions,
                capture_messages,
                capture_tools,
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
