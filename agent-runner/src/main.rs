mod http1;
mod http2;
mod strategy;
mod stream;

use serde_json::{Value, json};
use span_export::{
    BatchConfig, BatchProcessor, JsonOneAgentSink, JsonlExporter, MetricSnapshot, OneAgentExporter,
    OtlpHttpExporter, OtlpMetricsExporter, SpanExporter, SpanRecord,
};
use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, Stdio},
    sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use strategy::{Facts, Mode, Strategy, select};
use stream::LiveDecoder;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExporterKind {
    Jsonl,
    Otlp,
    OneAgent,
}

struct Opts {
    server: bool,
    service: String,
    spans_out: String,
    meta_out: Option<String>,
    mode: Mode,
    exporter: ExporterKind,
    otlp_endpoint: String,
    otlp_metrics_endpoint: Option<String>,
    batch_size: usize,
    flush_ms: u64,
    shutdown_ms: u64,
    inject_w3c: bool,
    cmd: Vec<String>,
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: rust-agent-run [--role server|client] [--service NAME] [--spans-out FILE] [--meta-out FILE]\n\
         \x20      [--mode auto|preload|tower|ebpf] [--exporter jsonl|otlp|oneagent] [--otlp-endpoint URL]\n\
         \x20      [--batch-size N] [--flush-ms MS] [--shutdown-ms MS] [--inject-w3c] -- <binary> [args...]"
    );
    ExitCode::from(2)
}

fn parse() -> Option<Opts> {
    let mut o = Opts {
        server: true,
        service: "unknown_service".into(),
        spans_out: "rust-agent-spans.jsonl".into(),
        meta_out: None,
        mode: Mode::Auto,
        exporter: ExporterKind::Jsonl,
        otlp_endpoint: "http://127.0.0.1:4318/v1/traces".into(),
        otlp_metrics_endpoint: None,
        batch_size: 32,
        flush_ms: 200,
        shutdown_ms: 2000,
        inject_w3c: false,
        cmd: vec![],
    };
    let mut a = env::args().skip(1);
    while let Some(x) = a.next() {
        match x.as_str() {
            "--role" => o.server = match a.next()?.as_str() { "server" => true, "client" => false, _ => return None },
            "--service" => o.service = a.next()?,
            "--spans-out" => o.spans_out = a.next()?,
            "--meta-out" => o.meta_out = Some(a.next()?),
            "--mode" => o.mode = match a.next()?.as_str() {
                "auto" => Mode::Auto, "preload" => Mode::Preload, "tower" => Mode::Tower, "ebpf" => Mode::Ebpf, _ => return None
            },
            "--exporter" => o.exporter = match a.next()?.as_str() {
                "jsonl" => ExporterKind::Jsonl, "otlp" => ExporterKind::Otlp, "oneagent" => ExporterKind::OneAgent, _ => return None
            },
            "--otlp-endpoint" => o.otlp_endpoint = a.next()?,
            "--otlp-metrics-endpoint" => o.otlp_metrics_endpoint = Some(a.next()?),
            "--batch-size" => o.batch_size = a.next()?.parse().ok()?,
            "--flush-ms" => o.flush_ms = a.next()?.parse().ok()?,
            "--shutdown-ms" => o.shutdown_ms = a.next()?.parse().ok()?,
            "--inject-w3c" => o.inject_w3c = true,
            "--" => { o.cmd = a.collect(); break; }
            _ => return None,
        }
    }
    (!o.cmd.is_empty()).then_some(o)
}

fn sig_name(sig: i32) -> &'static str {
    match sig {
        4 => "SIGILL",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        11 => "SIGSEGV",
        15 => "SIGTERM",
        _ => "SIGNAL",
    }
}

fn now_ns() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos())
}

fn find_lib(name: &str) -> Option<PathBuf> {
    for d in ["/usr/lib/aarch64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "/lib/aarch64-linux-gnu",
        "/lib/x86_64-linux-gnu", "/usr/lib64", "/usr/lib", "/lib"] {
        let p = Path::new(d).join(name);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn in_path(tool: &str) -> bool {
    env::var_os("PATH").is_some_and(|p| env::split_paths(&p).any(|d| d.join(tool).is_file()))
}

fn signal(sig: &str, pid: u32) {
    let _ = Command::new("kill").arg(format!("-{sig}")).arg(pid.to_string()).status();
}

fn wait_stopped(pid: u32) -> bool {
    for _ in 0..200 {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        if stat.rsplit_once(") ").is_some_and(|(_, s)| s.starts_with('T')) {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    false
}

fn build_exporter(o: &Opts) -> Result<Box<dyn SpanExporter>, String> {
    match o.exporter {
        ExporterKind::Jsonl => JsonlExporter::open(&o.spans_out)
            .map(|e| Box::new(e) as Box<dyn SpanExporter>)
            .map_err(|e| format!("{}: {e}", o.spans_out)),
        ExporterKind::Otlp => OtlpHttpExporter::from_endpoint(&o.otlp_endpoint, vec![])
            .map(|e| Box::new(e) as Box<dyn SpanExporter>),
        ExporterKind::OneAgent => JsonOneAgentSink::open(&o.spans_out)
            .map(|s| Box::new(OneAgentExporter::new(s)) as Box<dyn SpanExporter>)
            .map_err(|e| format!("{}: {e}", o.spans_out)),
    }
}

struct LiveProbe {
    child: Child,
    reader: thread::JoinHandle<(usize, Vec<String>)>,
    native: bool,
}

fn spawn_live_probe(
    mut child: Child,
    ready_prefix: &'static str,
    attach_delay_ms: u64,
    native: bool,
    decoder: Option<LiveDecoder>,
    batcher: Arc<BatchProcessor>,
) -> Option<LiveProbe> {
    let out = child.stdout.take()?;
    let ready = Arc::new(AtomicBool::new(false));
    let r2 = ready.clone();
    let reader = thread::spawn(move || {
        let mut dec = decoder;
        let mut raw_events = 0usize;
        let mut tcp_lines = vec![];
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if line.starts_with(ready_prefix) {
                r2.store(true, Ordering::SeqCst);
            } else if !line.is_empty() {
                raw_events += 1;
                if let Some(d) = dec.as_mut() {
                    for span in d.push_line(now_ns(), &line) {
                        batcher.enqueue(span);
                    }
                } else {
                    tcp_lines.push(line);
                }
            }
        }
        if let Some(mut d) = dec {
            for span in d.finish() {
                batcher.enqueue(span);
            }
        }
        (raw_events, tcp_lines)
    });
    for _ in 0..600 {
        if ready.load(Ordering::SeqCst) {
            if attach_delay_ms > 0 {
                thread::sleep(Duration::from_millis(attach_delay_ms));
            }
            return Some(LiveProbe { child, reader, native });
        }
        if child.try_wait().ok().flatten().is_some() {
            return None;
        }
        thread::sleep(Duration::from_millis(15));
    }
    let _ = child.kill();
    None
}

fn stop_live_probe(mut p: LiveProbe) -> (usize, Vec<String>) {
    if p.native {
        thread::sleep(Duration::from_millis(150));
        signal("TERM", p.child.id());
        let _ = p.child.wait();
    } else {
        thread::sleep(Duration::from_millis(400));
        for sig in ["INT", "INT", "INT", "KILL"] {
            signal(sig, p.child.id());
            for _ in 0..120 {
                if p.child.try_wait().ok().flatten().is_some() { break; }
                thread::sleep(Duration::from_millis(25));
            }
            if p.child.try_wait().ok().flatten().is_some() { break; }
        }
        let _ = p.child.wait();
    }
    p.reader.join().unwrap_or((0, vec![]))
}

fn main() -> ExitCode {
    let Some(o) = parse() else { return usage() };
    let bin_dir = env::var_os("RUST_AGENT_BIN_DIR").map(PathBuf::from)
        .or_else(|| env::current_exe().ok()?.parent().map(Path::to_path_buf)).unwrap_or_default();
    let tool = |n: &str| bin_dir.join(n);
    let preload_lib = env::var_os("RUST_AGENT_PRELOAD_LIB").map(PathBuf::from).unwrap_or_else(|| tool("librust_agent_preload.so"));
    let openssl_lib = env::var_os("RUST_AGENT_OPENSSL_LIB").map(PathBuf::from).unwrap_or_else(|| tool("libagent_openssl.so"));
    let tls_preload_lib = env::var_os("RUST_AGENT_TLS_PRELOAD_LIB").map(PathBuf::from).unwrap_or_else(|| tool("libtls_preload.so"));

    let target = o.cmd[0].clone();

    let report = Command::new(tool("sensor-probe")).arg(&target).args(["--format", "json"]).output();
    let Some(report) = report.ok().filter(|r| r.status.success()).and_then(|r| serde_json::from_slice::<Value>(&r.stdout).ok()) else {
        eprintln!("rust-agent-run: sensor-probe failed on {target}");
        return ExitCode::from(1);
    };
    let (elf, host) = (&report["elf"], &report["host"]);
    let needed = elf["dt_needed"].as_array().cloned().unwrap_or_default();
    let libssl_name = needed.iter().filter_map(Value::as_str).find(|n| n.starts_with("libssl")).map(str::to_owned);
    let marker = |m: &str| elf["markers"][m].as_bool().unwrap_or(false);
    let ring_offs = &elf["rustls_ring_offsets"];
    let enc_off = ring_offs["aes_gcm_enc_kernel"].as_u64();
    let dec_off = ring_offs["aes_gcm_dec_kernel"].as_u64();
    let gmult_off = ring_offs["gcm_gmult_clmul"].as_u64();
    let has_any_ring_sig = (enc_off.is_some() && dec_off.is_some())
        || (ring_offs["chacha20_poly1305_seal"].as_u64().is_some()
            && ring_offs["chacha20_poly1305_open"].as_u64().is_some())
        || (ring_offs["aesni_gcm_encrypt"].as_u64().is_some()
            && ring_offs["aesni_gcm_decrypt"].as_u64().is_some())
        || (ring_offs["chacha20_poly1305_seal_sse41"].as_u64().is_some()
            && ring_offs["chacha20_poly1305_open_sse41"].as_u64().is_some());
    let ring_bin = tool("ring-uprobe");
    let ring_obj = tool("ring_uprobe.bpf.o");
    let facts = Facts {
        pt_interp: elf["has_pt_interp"].as_bool().unwrap_or(false),
        libc_io: elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        libssl: libssl_name.is_some(),
        rustls_ring: has_any_ring_sig,
        tower_markers: marker("tower_http::trace::on_response"),
        bpf_ok: host["bpf_fs_accessible"].as_bool().unwrap_or(false) && host["tracefs_accessible"].as_bool().unwrap_or(false),
        preload_lib: preload_lib.exists(),
        tls_preload_lib: tls_preload_lib.exists(),
        tower_bin: tool("tower-events").exists(),
        bpftrace: in_path("bpftrace"),
        ring_uprobe: ring_bin.exists() && ring_obj.exists(),
    };
    let strategies = select(&facts, o.mode);
    let exporter = match build_exporter(&o) {
        Ok(e) => e,
        Err(e) => { eprintln!("rust-agent-run: exporter: {e}"); return ExitCode::from(1); }
    };
    let batcher = Arc::new(BatchProcessor::start(
        exporter,
        BatchConfig {
            max_batch_size: o.batch_size,
            flush_interval: Duration::from_millis(o.flush_ms),
            max_queue_size: 2048,
        },
    ));

    let tmp = env::temp_dir().join(format!("rust-agent-run-{}", std::process::id()));
    let _ = fs::create_dir_all(&tmp);
    let has = |s: Strategy| strategies.contains(&s);
    let ebpf = has(Strategy::EbpfOpenssl) || has(Strategy::EbpfRustls) || has(Strategy::EbpfTcp);
    let mut notes: Vec<String> = vec![];

    let mut tls_fifo: Option<(fs::File, thread::JoinHandle<(usize, LiveDecoder)>)> = None;

    let mut cmd = if ebpf {
        let mut c = Command::new("sh");
        c.args(["-c", "kill -STOP $$; exec \"$@\"", "sh"]).args(&o.cmd);
        c
    } else {
        let mut c = Command::new(&target);
        c.args(&o.cmd[1..]);
        c
    };
    let mut preload_libs: Vec<String> = vec![];
    if has(Strategy::PreloadTls) {
        let fifo_path = tmp.join("tls.fifo");
        let _ = fs::remove_file(&fifo_path);
        let mk_ok = Command::new("mkfifo").arg(&fifo_path).status().is_ok_and(|s| s.success());
        if mk_ok
            && let Ok(rw_read) = fs::OpenOptions::new().read(true).write(true).open(&fifo_path)
            && let Ok(rw_wake) = rw_read.try_clone()
        {
            preload_libs.push(tls_preload_lib.display().to_string());
            cmd.env("RUST_AGENT_TLS_EVENTS", &fifo_path);
            if o.inject_w3c {
                cmd.env("RUST_AGENT_INJECT_W3C", "1");
            }
            let b_tls = batcher.clone();
            let (srv_role, svc, is_rustls) = (o.server, o.service.clone(), !facts.libssl);
            let handle = thread::spawn(move || {
                let mut dec = LiveDecoder::new(
                    srv_role,
                    svc,
                    if is_rustls { "preload_rustls_trampoline" } else { "preload_ssl_interpose" }.into(),
                    is_rustls,
                );
                let mut count = 0usize;
                let mut r = BufReader::new(rw_read);
                let mut line = String::new();
                loop {
                    line.clear();
                    match r.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let trimmed = line.trim_end_matches(['\r', '\n']);
                            if trimmed == "__RUST_AGENT_EOF__" {
                                break;
                            }
                            if !trimmed.is_empty() {
                                count += 1;
                                for span in dec.push_line(now_ns(), trimmed) {
                                    b_tls.enqueue(span);
                                }
                            }
                        }
                    }
                }
                (count, dec)
            });
            tls_fifo = Some((rw_wake, handle));
        } else {
            notes.push("tls_fifo_setup_failed".into());
        }
    }
        if has(Strategy::Preload) {
            let cfg = tmp.join("agent.json");
            let interval = if o.otlp_metrics_endpoint.is_some() { 1000 } else { 10000 };
            let conf = json!({"enabled": true, "service_name": o.service,
                "sensors": {"http_server": o.server, "http_client": !o.server, "tls": true},
                "runtime": {"metrics_interval_ms": interval, "shutdown_ms": 500}});
            let _ = fs::write(&cfg, conf.to_string());
            let lib = if facts.libssl && openssl_lib.exists() { &openssl_lib } else { &preload_lib };
            preload_libs.push(lib.display().to_string());
            cmd.env("RUST_AGENT_CONFIG", &cfg);
        }
        if !preload_libs.is_empty() {
            if let Some(old) = env::var_os("LD_PRELOAD").filter(|s| !s.is_empty()) {
                preload_libs.push(old.to_string_lossy().into_owned());
            }
            cmd.env("LD_PRELOAD", preload_libs.join(":"));
        }
        cmd.stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => { eprintln!("rust-agent-run: {target}: {e}"); return ExitCode::from(127); }
        };
        let pid = child.id();

        let mut tower = None;
        if has(Strategy::Tower) {
            let role = if o.server { "https-server" } else { "https-client" };
            tower = Command::new(tool("tower-events")).args([role, &o.service])
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok();
        }
        let mut tower_in = tower.as_mut().and_then(|t| t.stdin.take());
        let tower_out = tower.as_mut().and_then(|t| t.stdout.take());
        let b_tower = batcher.clone();
        let tower_reader = tower_out.map(|out| thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if let Some(rec) = SpanRecord::from_json_line(&line) {
                    b_tower.enqueue(rec);
                }
            }
        }));
        let b_tee = batcher.clone();
        let metrics_exp = o
            .otlp_metrics_endpoint
            .as_deref()
            .and_then(|u| OtlpMetricsExporter::from_endpoint(u).ok());
        let tee_svc = o.service.clone();
        let tee_start = now_ns() as u64;
        let err = child.stderr.take().unwrap();
        let tee = thread::spawn(move || {
            let mut r = BufReader::new(err);
            let mut buf = vec![];
            let mut stderr = std::io::stderr();
            loop {
                buf.clear();
                if !matches!(r.read_until(b'\n', &mut buf), Ok(n) if n > 0) { break; }
                let _ = stderr.write_all(&buf);
                if buf.starts_with(b"{")
                    && let Ok(s) = std::str::from_utf8(&buf)
                {
                    if buf.windows(9).any(|w| w == b"\"span_id\"") {
                        if let Some(rec) = SpanRecord::from_json_line(s) {
                            b_tee.enqueue(rec);
                        }
                    } else if let Some(ref mexp) = metrics_exp
                        && let Some(snap) = MetricSnapshot::from_preload_json(s, &tee_svc, tee_start)
                    {
                        let _ = mexp.export_snapshot(&snap);
                    }
                }
                if let Some(t) = tower_in.as_mut() {
                    if t.write_all(&buf).is_err() { tower_in = None; }
                }
            }
        });

    // Attach eBPF probe (fallback for static-crt binaries without PT_INTERP).
    let mut probe = None;
    if ebpf {
        if !wait_stopped(pid) {
            notes.push("child_not_stopped_before_attach".into());
        } else if has(Strategy::EbpfOpenssl) {
            let lib = libssl_name.as_deref().and_then(find_lib);
            let dec = LiveDecoder::new(o.server, o.service.clone(), "ebpf_ssl_uprobe".into(), false);
            match lib {
                Some(l) if facts.ring_uprobe => {
                    if let Ok(c) = Command::new(&ring_bin)
                        .args(["--openssl"])
                        .arg(&ring_obj)
                        .arg(pid.to_string())
                        .arg(l.display().to_string())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::inherit())
                        .spawn()
                    {
                        probe = spawn_live_probe(c, "READY", 0, true, Some(dec), batcher.clone());
                    }
                }
                Some(l) => {
                    let text = include_str!("../bpf/ssl_http.bt")
                        .replace("__PID__", &pid.to_string())
                        .replace("__LIB__", &l.display().to_string());
                    let path = tmp.join("probe.bt");
                    let _ = fs::write(&path, text);
                    if let Ok(c) = Command::new("bpftrace").args(["-B", "line"]).arg(&path)
                        .env("BPFTRACE_STRLEN", "200").stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn()
                    {
                        probe = spawn_live_probe(c, "Attaching", 1000, false, Some(dec), batcher.clone());
                    }
                }
                None => notes.push("libssl_not_found".into()),
            }
        } else if has(Strategy::EbpfRustls) {
            if let (Some(e), Some(d), Some(g)) = (enc_off, dec_off, gmult_off) {
                let dec = LiveDecoder::new(o.server, o.service.clone(), "ebpf_rustls_ring_uprobe".into(), true);
                if let Ok(c) = Command::new(&ring_bin)
                    .arg(&ring_obj)
                    .arg(pid.to_string())
                    .arg(&target)
                    .arg(format!("{e:x}"))
                    .arg(format!("{d:x}"))
                    .arg(format!("{g:x}"))
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit())
                    .spawn()
                {
                    probe = spawn_live_probe(c, "READY", 0, true, Some(dec), batcher.clone());
                }
            }
        } else {
            let text = include_str!("../bpf/tcp_kprobe.bt").replace("__PID__", &pid.to_string());
            let path = tmp.join("probe.bt");
            let _ = fs::write(&path, text);
            if let Ok(c) = Command::new("bpftrace").args(["-B", "line"]).arg(&path)
                .stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn()
            {
                probe = spawn_live_probe(c, "Attaching", 1000, false, None, batcher.clone());
            }
        }
        if probe.is_none() { notes.push("ebpf_attach_failed".into()); }
        signal("CONT", pid);
    }

    let status = child.wait().ok();
    let exit_sig = status.and_then(|s| s.signal());
    let code = match (status.and_then(|s| s.code()), exit_sig) {
        (Some(c), _) => c,
        (None, Some(sig)) => 128 + sig,
        _ => 1,
    };
    let _ = tee.join();
    let mut crash_spans = 0usize;
    if let Some((mut wake, h)) = tls_fifo {
        let _ = writeln!(wake, "__RUST_AGENT_EOF__");
        let _ = wake.flush();
        if let Ok((n, mut dec)) = h.join() {
            let fatal_sig = exit_sig.or_else(|| dec.crash_signal()).filter(|s| *s != 15 && *s != 2);
            let tail_spans = if let Some(sig) = fatal_sig {
                let s = dec.drain_in_flight_on_crash(sig_name(sig));
                crash_spans = s.iter().filter(|x| x.outcome.as_deref() == Some("crash")).count();
                notes.push(format!("crash_signal={}", sig_name(sig)));
                s
            } else {
                dec.finish()
            };
            for span in tail_spans {
                batcher.enqueue(span);
            }
            notes.push(format!("preload_tls_events={n}"));
        }
    }
    let mut tcp = Value::Null;
    if let Some(p) = probe {
        let (raw_events, tcp_lines) = stop_live_probe(p);
        if has(Strategy::EbpfOpenssl) || has(Strategy::EbpfRustls) {
            let tag = if has(Strategy::EbpfRustls) { "rustls" } else { "ssl" };
            notes.push(format!("{tag}_events={raw_events}"));
        } else {
            let n = |c: char| tcp_lines.iter().filter(|l| l.starts_with(c)).count();
            tcp = json!({"connect": n('C'), "accept": n('A'), "close": n('X')});
        }
    }
    if let Some(mut t) = tower { let _ = t.wait(); }
    if let Some(r) = tower_reader { let _ = r.join(); }

    let stats = match Arc::try_unwrap(batcher) {
        Ok(b) => b.shutdown_with_timeout(Duration::from_millis(o.shutdown_ms)),
        Err(arc) => arc.stats(),
    };
    let total = if o.exporter == ExporterKind::Jsonl || o.exporter == ExporterKind::OneAgent {
        fs::read_to_string(&o.spans_out).map_or(0, |s| s.lines().count())
    } else {
        stats.exported as usize
    };
    let mut limitations = vec!["in_process_server_to_client_async_correlation"];
    if strategies.is_empty() { limitations.push("no_sensor_available"); }
    let meta = json!({
        "agent_runner": true, "binary": target, "role": if o.server {"server"} else {"client"},
        "strategies": strategies.iter().map(|s| s.name()).collect::<Vec<_>>(),
        "facts": {"pt_interp": facts.pt_interp, "libc_io": facts.libc_io, "libssl": facts.libssl,
            "rustls_ring": facts.rustls_ring, "tower_markers": facts.tower_markers,
            "bpf_ok": facts.bpf_ok, "bpftrace": facts.bpftrace, "ring_uprobe": facts.ring_uprobe},
        "ebpf_spans": stats.exported, "spans_file_lines": total, "crash_spans": crash_spans,
        "export_stats": {"enqueued": stats.enqueued, "exported": stats.exported,
            "dropped": stats.dropped, "batches": stats.batches, "errors": stats.errors},
        "ebpf_tcp": tcp, "notes": notes, "limitations": limitations, "exit_code": code
    });
    match &o.meta_out {
        Some(p) => { let _ = fs::write(p, format!("{meta}\n")); }
        None => eprintln!("{meta}"),
    }
    let _ = fs::remove_dir_all(&tmp);
    let _ = Mutex::new(());
    ExitCode::from(code.clamp(0, 255) as u8)
}
