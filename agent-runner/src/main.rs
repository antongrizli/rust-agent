mod http1;
mod http2;
mod strategy;

use serde_json::{Value, json};
use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, Stdio},
    sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use strategy::{Facts, Mode, Strategy, select};

struct Opts {
    server: bool,
    service: String,
    spans_out: String,
    meta_out: Option<String>,
    mode: Mode,
    cmd: Vec<String>,
}

fn usage() -> ExitCode {
    eprintln!("usage: rust-agent-run [--role server|client] [--service NAME] [--spans-out FILE] [--meta-out FILE] [--mode auto|preload|tower|ebpf] -- <binary> [args...]");
    ExitCode::from(2)
}

fn parse() -> Option<Opts> {
    let mut o = Opts { server: true, service: "unknown_service".into(), spans_out: "rust-agent-spans.jsonl".into(),
        meta_out: None, mode: Mode::Auto, cmd: vec![] };
    let mut a = env::args().skip(1);
    while let Some(x) = a.next() {
        match x.as_str() {
            "--role" => o.server = match a.next()?.as_str() { "server" => true, "client" => false, _ => return None },
            "--service" => o.service = a.next()?,
            "--spans-out" => o.spans_out = a.next()?,
            "--meta-out" => o.meta_out = Some(a.next()?),
            "--mode" => o.mode = match a.next()?.as_str() {
                "auto" => Mode::Auto, "preload" => Mode::Preload, "tower" => Mode::Tower, "ebpf" => Mode::Ebpf, _ => return None },
            "--" => { o.cmd = a.collect(); break; }
            _ => return None,
        }
    }
    (!o.cmd.is_empty()).then_some(o)
}

fn now_ns() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos())
}

fn rand_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    loop {
        if fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).is_err() {
            b.iter_mut().enumerate().for_each(|(i, x)| *x = (now_ns() >> (i % 8)) as u8 | 1);
        }
        if b.iter().any(|x| *x != 0) {
            return b.iter().map(|x| format!("{x:02x}")).collect();
        }
    }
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

type Captured = Arc<Mutex<Vec<(u128, String)>>>;

struct Bpf {
    child: Child,
    lines: Captured,
    reader: thread::JoinHandle<()>,
}

fn start_bpf(script: &str, pid: u32, lib: &str, dir: &Path) -> Option<Bpf> {
    let text = script.replace("__PID__", &pid.to_string()).replace("__LIB__", lib);
    let path = dir.join("probe.bt");
    fs::write(&path, text).ok()?;
    let mut child = Command::new("bpftrace").args(["-B", "line"]).arg(&path)
        .env("BPFTRACE_STRLEN", "200").stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().ok()?;
    let out = child.stdout.take()?;
    let lines: Captured = Arc::default();
    let ready = Arc::new(AtomicBool::new(false));
    let (l2, r2) = (lines.clone(), ready.clone());
    let reader = thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if line.starts_with("Attaching") {
                r2.store(true, Ordering::SeqCst);
            } else if !line.is_empty() {
                l2.lock().unwrap().push((now_ns(), line));
            }
        }
    });
    for _ in 0..600 {
        if ready.load(Ordering::SeqCst) {
            // "Attaching" is printed before the probes are live.
            thread::sleep(Duration::from_millis(1000));
            return Some(Bpf { child, lines, reader });
        }
        if child.try_wait().ok().flatten().is_some() {
            return None;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    None
}

fn start_openssl_uprobe(bin: &Path, bpf_obj: &Path, pid: u32, lib: &str) -> Option<Bpf> {
    let mut child = Command::new(bin)
        .arg("--openssl")
        .arg(bpf_obj)
        .arg(pid.to_string())
        .arg(lib)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .ok()?;
    let out = child.stdout.take()?;
    let lines: Captured = Arc::default();
    let ready = Arc::new(AtomicBool::new(false));
    let (l2, r2) = (lines.clone(), ready.clone());
    let reader = thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if line == "READY" {
                r2.store(true, Ordering::SeqCst);
            } else if !line.is_empty() {
                l2.lock().unwrap().push((now_ns(), line));
            }
        }
    });
    for _ in 0..400 {
        if ready.load(Ordering::SeqCst) {
            return Some(Bpf { child, lines, reader });
        }
        if child.try_wait().ok().flatten().is_some() {
            return None;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    None
}

fn start_ring_uprobe(bin: &Path, bpf_obj: &Path, pid: u32, target: &str, enc: u64, dec: u64, gmult: u64) -> Option<Bpf> {
    let mut child = Command::new(bin)
        .arg(bpf_obj)
        .arg(pid.to_string())
        .arg(target)
        .arg(format!("{enc:x}"))
        .arg(format!("{dec:x}"))
        .arg(format!("{gmult:x}"))
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .ok()?;
    let out = child.stdout.take()?;
    let lines: Captured = Arc::default();
    let ready = Arc::new(AtomicBool::new(false));
    let (l2, r2) = (lines.clone(), ready.clone());
    let reader = thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if line == "READY" {
                r2.store(true, Ordering::SeqCst);
            } else if !line.is_empty() {
                l2.lock().unwrap().push((now_ns(), line));
            }
        }
    });
    for _ in 0..400 {
        if ready.load(Ordering::SeqCst) {
            return Some(Bpf { child, lines, reader });
        }
        if child.try_wait().ok().flatten().is_some() {
            return None;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    None
}

fn stop_ring_uprobe(mut b: Bpf) -> Vec<(u128, String)> {
    thread::sleep(Duration::from_millis(150));
    signal("TERM", b.child.id());
    let _ = b.child.wait();
    let _ = b.reader.join();
    std::mem::take(&mut *b.lines.lock().unwrap())
}

fn stop_bpf(mut b: Bpf) -> Vec<(u128, String)> {
    thread::sleep(Duration::from_millis(400));
    for sig in ["INT", "INT", "INT", "KILL"] {
        signal(sig, b.child.id());
        for _ in 0..120 {
            if b.child.try_wait().ok().flatten().is_some() { break; }
            thread::sleep(Duration::from_millis(25));
        }
        if b.child.try_wait().ok().flatten().is_some() { break; }
    }
    let _ = b.child.wait();
    let _ = b.reader.join();
    std::mem::take(&mut *b.lines.lock().unwrap())
}

fn main() -> ExitCode {
    let Some(o) = parse() else { return usage() };
    let bin_dir = env::var_os("RUST_AGENT_BIN_DIR").map(PathBuf::from)
        .or_else(|| env::current_exe().ok()?.parent().map(Path::to_path_buf)).unwrap_or_default();
    let tool = |n: &str| bin_dir.join(n);
    let preload_lib = env::var_os("RUST_AGENT_PRELOAD_LIB").map(PathBuf::from).unwrap_or_else(|| tool("librust_agent_preload.so"));
    let openssl_lib = env::var_os("RUST_AGENT_OPENSSL_LIB").map(PathBuf::from).unwrap_or_else(|| tool("libagent_openssl.so"));
    let target = &o.cmd[0];
    let report = Command::new(tool("sensor-probe")).arg(target).args(["--format", "json"]).output();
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
    let ring_bin = tool("ring-uprobe");
    let ring_obj = tool("ring_uprobe.bpf.o");
    let facts = Facts {
        pt_interp: elf["has_pt_interp"].as_bool().unwrap_or(false),
        libc_io: elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        libssl: libssl_name.is_some(),
        rustls_ring: enc_off.is_some() && dec_off.is_some() && gmult_off.is_some(),
        tower_markers: marker("tower_http::trace::on_response"),
        bpf_ok: host["bpf_fs_accessible"].as_bool().unwrap_or(false) && host["tracefs_accessible"].as_bool().unwrap_or(false),
        preload_lib: preload_lib.exists(),
        tower_bin: tool("tower-events").exists(),
        bpftrace: in_path("bpftrace"),
        ring_uprobe: ring_bin.exists() && ring_obj.exists(),
    };
    let strategies = select(&facts, o.mode);
    let tmp = env::temp_dir().join(format!("rust-agent-run-{}", std::process::id()));
    let _ = fs::create_dir_all(&tmp);
    let spans_file = match fs::OpenOptions::new().create(true).append(true).open(&o.spans_out) {
        Ok(f) => Arc::new(Mutex::new(f)),
        Err(e) => { eprintln!("rust-agent-run: {}: {e}", o.spans_out); return ExitCode::from(1); }
    };
    let has = |s: Strategy| strategies.contains(&s);
    let ebpf = has(Strategy::EbpfOpenssl) || has(Strategy::EbpfRustls) || has(Strategy::EbpfTcp);

    let mut cmd = if ebpf {
        let mut c = Command::new("sh");
        c.args(["-c", "kill -STOP $$; exec \"$@\"", "sh"]).args(&o.cmd);
        c
    } else {
        let mut c = Command::new(target);
        c.args(&o.cmd[1..]);
        c
    };
    if has(Strategy::Preload) {
        let cfg = tmp.join("agent.json");
        let conf = json!({"enabled": true, "service_name": o.service,
            "sensors": {"http_server": o.server, "http_client": !o.server, "tls": true},
            "runtime": {"metrics_interval_ms": 10000, "shutdown_ms": 500}});
        let _ = fs::write(&cfg, conf.to_string());
        let lib = if facts.libssl && openssl_lib.exists() { &openssl_lib } else { &preload_lib };
        let mut v = lib.display().to_string();
        if let Some(old) = env::var_os("LD_PRELOAD").filter(|s| !s.is_empty()) {
            v = format!("{v}:{}", old.to_string_lossy());
        }
        cmd.env("LD_PRELOAD", v).env("RUST_AGENT_CONFIG", &cfg);
    }
    cmd.stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => { eprintln!("rust-agent-run: {target}: {e}"); return ExitCode::from(127); }
    };
    let pid = child.id();
    let mut notes: Vec<String> = vec![];

    // Tower adapter and stderr tee.
    let mut tower = None;
    if has(Strategy::Tower) {
        let role = if o.server { "https-server" } else { "https-client" };
        tower = Command::new(tool("tower-events")).args([role, &o.service])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok();
    }
    let mut tower_in = tower.as_mut().and_then(|t| t.stdin.take());
    let tower_out = tower.as_mut().and_then(|t| t.stdout.take());
    let sf = spans_file.clone();
    let tower_reader = tower_out.map(|out| thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            let mut f = sf.lock().unwrap();
            let _ = writeln!(f, "{line}");
        }
    }));
    let sf = spans_file.clone();
    let err = child.stderr.take().unwrap();
    let tee = thread::spawn(move || {
        let mut r = BufReader::new(err);
        let mut buf = vec![];
        let mut stderr = std::io::stderr();
        loop {
            buf.clear();
            if !matches!(r.read_until(b'\n', &mut buf), Ok(n) if n > 0) { break; }
            let _ = stderr.write_all(&buf);
            if buf.starts_with(b"{") && buf.windows(9).any(|w| w == b"\"span_id\"") && buf.windows(14).any(|w| w == b"\"service.name\"") {
                let _ = sf.lock().unwrap().write_all(&buf);
            }
            if let Some(t) = tower_in.as_mut() {
                if t.write_all(&buf).is_err() { tower_in = None; }
            }
        }
    });

    // eBPF helpers attach while the child is still stopped.
    let mut bpf = None;
    let mut native_bpf = false;
    if ebpf {
        if !wait_stopped(pid) {
            notes.push("child_not_stopped_before_attach".into());
        } else if has(Strategy::EbpfOpenssl) {
            let lib = libssl_name.as_deref().and_then(find_lib);
            match lib {
                Some(l) if facts.ring_uprobe => {
                    bpf = start_openssl_uprobe(&ring_bin, &ring_obj, pid, &l.display().to_string());
                    native_bpf = true;
                }
                Some(l) => bpf = start_bpf(include_str!("../bpf/ssl_http.bt"), pid, &l.display().to_string(), &tmp),
                None => notes.push("libssl_not_found".into()),
            }
        } else if has(Strategy::EbpfRustls) {
            if let (Some(e), Some(d), Some(g)) = (enc_off, dec_off, gmult_off) {
                bpf = start_ring_uprobe(&ring_bin, &ring_obj, pid, target, e, d, g);
                native_bpf = true;
            }
        } else {
            bpf = start_bpf(include_str!("../bpf/tcp_kprobe.bt"), pid, "", &tmp);
        }
        if bpf.is_none() { notes.push("ebpf_attach_failed".into()); }
        signal("CONT", pid);
    }

    let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(1);
    let _ = tee.join();
    let mut tcp = Value::Null;
    let mut written = 0;
    if let Some(b) = bpf {
        let lines = if native_bpf { stop_ring_uprobe(b) } else { stop_bpf(b) };
        if has(Strategy::EbpfOpenssl) || has(Strategy::EbpfRustls) {
            let parsed: Vec<_> = lines.iter().filter_map(|(w, l)| http1::parse_line(l, *w)).collect();
            let deduped: Vec<_> = http2::dedup_ring_reads(&parsed)
                .into_iter()
                .map(|l| http1::Line {
                    dir: l.dir, ts: l.ts, conn: l.conn.clone(),
                    payload: l.payload.clone(), wall_ns: l.wall_ns,
                })
                .collect();
            let mut rnd = |n: usize| rand_hex(n);
            let (source, fifo) = if has(Strategy::EbpfRustls) {
                ("ebpf_rustls_ring_uprobe", true)
            } else {
                ("ebpf_ssl_uprobe", false)
            };
            let mut spans = http1::spans_with_source(&deduped, o.server, &o.service, source, fifo, &mut rnd);
            spans.extend(http2::spans(&deduped, o.server, &o.service, source, &mut rnd));
            let mut f = spans_file.lock().unwrap();
            for s in &spans { let _ = writeln!(f, "{s}"); }
            written += spans.len();
            notes.push(format!("{}_events={}", if fifo { "rustls" } else { "ssl" }, deduped.len()));
        } else {
            let n = |c: char| lines.iter().filter(|(_, l)| l.starts_with(c)).count();
            tcp = json!({"connect": n('C'), "accept": n('A'), "close": n('X')});
        }
    }
    if let Some(mut t) = tower {
        let _ = t.wait();
    }
    if let Some(r) = tower_reader { let _ = r.join(); }
    let total = fs::read_to_string(&o.spans_out).map_or(0, |s| s.lines().count());
    let mut limitations = vec!["in_process_server_to_client_async_correlation"];
    if strategies.is_empty() { limitations.push("no_sensor_available"); }
    let meta = json!({"agent_runner": true, "binary": target, "role": if o.server {"server"} else {"client"},
        "strategies": strategies.iter().map(|s| s.name()).collect::<Vec<_>>(),
        "facts": {"pt_interp": facts.pt_interp, "libc_io": facts.libc_io, "libssl": facts.libssl,
            "rustls_ring": facts.rustls_ring, "tower_markers": facts.tower_markers,
            "bpf_ok": facts.bpf_ok, "bpftrace": facts.bpftrace, "ring_uprobe": facts.ring_uprobe},
        "ebpf_spans": written, "spans_file_lines": total, "ebpf_tcp": tcp, "notes": notes,
        "limitations": limitations, "exit_code": code});
    match &o.meta_out {
        Some(p) => { let _ = fs::write(p, format!("{meta}\n")); }
        None => eprintln!("{meta}"),
    }
    let _ = fs::remove_dir_all(&tmp);
    ExitCode::from(code.clamp(0, 255) as u8)
}
