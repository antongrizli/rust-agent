mod config;
mod decoders;
#[allow(dead_code)]
mod memfd_inject;
mod sampler;
mod strategy;
mod stream;

pub(crate) use decoders::{amqp, cql, dns, http1, http2, http3, kafka, memcached, mongodb, mysql, nats, postgres, redis, runtime, semantic, sqlite, websocket};

use config::{AgentConfig, ExporterKind};
use serde_json::{Value, json};
use span_export::{
    BatchConfig, BatchProcessor, JsonOneAgentSink, JsonlExporter, MetricSnapshot, OneAgentExporter,
    OtlpHttpExporter, OtlpMetricsExporter, SpanExporter, SpanRecord,
};
use std::{
    env, fs,
    ffi::CString,
    io::{BufRead, BufReader, Write},
    os::unix::process::{CommandExt, ExitStatusExt},
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, Stdio},
    sync::{Arc, Mutex, atomic::{AtomicBool, AtomicU64, Ordering}},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use sampler::SamplerKind;
use strategy::{Facts, Mode, Strategy, select};
use stream::LiveDecoder;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Auto,
    Server,
    Client,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Role::Auto => "auto",
            Role::Server => "server",
            Role::Client => "client",
        }
    }
}

struct Opts {
    role: Role,
    config_path: Option<PathBuf>,
    meta_out: Option<String>,
    cfg: AgentConfig,
    cmd: Vec<String>,
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: rust-agent-run [--config FILE] [--role auto|server|client] [--service NAME] [--spans-out FILE] [--meta-out FILE]\n\
         \x20      [--mode auto|preload|tower|ebpf] [--exporter jsonl|otlp|oneagent] [--otlp-endpoint URL]\n\
         \x20      [--otlp-metrics-endpoint URL] [--batch-size N] [--flush-ms MS] [--shutdown-ms MS]\n\
         \x20      [--sampler KIND] [--sampler-arg RATIO] [--inject-w3c] [--tokio-corr auto|on|off] -- <binary> [args...]"
    );
    ExitCode::from(2)
}

fn parse() -> Result<Opts, String> {
    let mut role = Role::Auto;
    let mut config_path: Option<PathBuf> = None;
    let mut meta_out: Option<String> = None;
    let mut cli_service: Option<String> = None;
    let mut cli_spans_out: Option<String> = None;
    let mut cli_mode: Option<Mode> = None;
    let mut cli_exporter: Option<ExporterKind> = None;
    let mut cli_otlp_ep: Option<String> = None;
    let mut cli_otlp_metrics_ep: Option<String> = None;
    let mut cli_batch_size: Option<usize> = None;
    let mut cli_flush_ms: Option<u64> = None;
    let mut cli_shutdown_ms: Option<u64> = None;
    let mut cli_sampler: Option<SamplerKind> = None;
    let mut cli_sampler_arg: Option<f64> = None;
    let mut cli_inject_w3c = false;
    let mut cli_tokio_corr: Option<String> = None;
    let mut cmd = vec![];

    let mut a = env::args().skip(1);
    while let Some(x) = a.next() {
        match x.as_str() {
            "--config" => config_path = Some(PathBuf::from(a.next().ok_or("missing --config value")?)),
            "--role" => role = match a.next().ok_or("missing --role value")?.as_str() {
                "auto" => Role::Auto, "server" => Role::Server, "client" => Role::Client,
                v => return Err(format!("invalid --role: {v}")),
            },
            "--service" => cli_service = Some(a.next().ok_or("missing --service value")?),
            "--spans-out" => cli_spans_out = Some(a.next().ok_or("missing --spans-out value")?),
            "--meta-out" => meta_out = Some(a.next().ok_or("missing --meta-out value")?),
            "--mode" => cli_mode = Some(match a.next().ok_or("missing --mode value")?.as_str() {
                "auto" => Mode::Auto, "preload" => Mode::Preload, "tower" => Mode::Tower, "ebpf" => Mode::Ebpf,
                v => return Err(format!("invalid --mode: {v}")),
            }),
            "--exporter" => cli_exporter = Some(match a.next().ok_or("missing --exporter value")?.as_str() {
                "jsonl" => ExporterKind::Jsonl, "otlp" => ExporterKind::Otlp, "oneagent" => ExporterKind::OneAgent,
                v => return Err(format!("invalid --exporter: {v}")),
            }),
            "--otlp-endpoint" => cli_otlp_ep = Some(a.next().ok_or("missing --otlp-endpoint value")?),
            "--otlp-metrics-endpoint" => cli_otlp_metrics_ep = Some(a.next().ok_or("missing --otlp-metrics-endpoint value")?),
            "--batch-size" => cli_batch_size = Some(a.next().ok_or("missing --batch-size")?.parse().map_err(|_| "invalid --batch-size")?),
            "--flush-ms" => cli_flush_ms = Some(a.next().ok_or("missing --flush-ms")?.parse().map_err(|_| "invalid --flush-ms")?),
            "--shutdown-ms" => cli_shutdown_ms = Some(a.next().ok_or("missing --shutdown-ms")?.parse().map_err(|_| "invalid --shutdown-ms")?),
            "--sampler" => {
                let v = a.next().ok_or("missing --sampler value")?;
                cli_sampler = Some(SamplerKind::parse(&v).ok_or_else(|| format!("invalid --sampler: {v}"))?);
            }
            "--sampler-arg" => cli_sampler_arg = Some(a.next().ok_or("missing --sampler-arg")?.parse().map_err(|_| "invalid --sampler-arg")?),
            "--inject-w3c" => cli_inject_w3c = true,
            "--tokio-corr" => {
                let v = a.next().ok_or("missing --tokio-corr value")?;
                if !matches!(v.as_str(), "auto" | "on" | "off") {
                    return Err(format!("invalid --tokio-corr: {v}"));
                }
                cli_tokio_corr = Some(v);
            }
            "--" => { cmd = a.collect(); break; }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    if cmd.is_empty() {
        return Err(String::new());
    }

    // Precedence: defaults < config file < standard OTEL_* env vars < explicit CLI flags < auto-detect fallback.
    let mut cfg = AgentConfig::default();
    if let Some(p) = AgentConfig::discover_config_path(config_path.as_deref()) {
        cfg.apply_file(&p)?;
    }
    cfg.apply_env(|k| env::var(k).ok());
    if let Some(v) = cli_service { cfg.service_name = Some(v); }
    if let Some(v) = cli_spans_out { cfg.jsonl_path = v; }
    if let Some(v) = cli_mode { cfg.sensors.mode = v; }
    if let Some(v) = cli_exporter { cfg.exporter = v; }
    if let Some(v) = cli_otlp_ep { cfg.otlp.traces_endpoint = v; }
    if let Some(v) = cli_otlp_metrics_ep { cfg.otlp.metrics_endpoint = Some(v); }
    if let Some(v) = cli_batch_size { cfg.batch_size = v; }
    if let Some(v) = cli_flush_ms { cfg.flush_ms = v; }
    if let Some(v) = cli_shutdown_ms { cfg.shutdown_ms = v; }
    if let Some(v) = cli_sampler { cfg.sampler.kind = v; }
    if let Some(v) = cli_sampler_arg { cfg.sampler.ratio = v.clamp(0.0, 1.0); }
    if cli_inject_w3c { cfg.sensors.traceparent_inject = true; }
    if let Some(v) = cli_tokio_corr { cfg.sensors.tokio_corr = v; }
    match role {
        Role::Server => cfg.sensors.http_client = false,
        Role::Client => cfg.sensors.http_server = false,
        Role::Auto => {}
    }
    cfg.apply_app_autodetect(&cmd[0]);

    Ok(Opts { role, config_path, meta_out, cfg, cmd })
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

fn build_exporter(cfg: &AgentConfig) -> Result<Box<dyn SpanExporter>, String> {
    match cfg.exporter {
        ExporterKind::Jsonl => JsonlExporter::open(&cfg.jsonl_path)
            .map(|e| Box::new(e) as Box<dyn SpanExporter>)
            .map_err(|e| format!("{}: {e}", cfg.jsonl_path)),
        ExporterKind::Otlp => {
            let mut exp = OtlpHttpExporter::from_endpoint(&cfg.otlp.traces_endpoint, cfg.otlp.traces_headers.clone())?
                .with_timeout(Duration::from_millis(cfg.otlp.timeout_ms))
                .with_resource_attributes(cfg.resource_attributes.clone());
            if let Some(ca) = &cfg.otlp.traces_certificate {
                exp = exp.with_ca_file(ca)?;
            }
            Ok(Box::new(exp) as Box<dyn SpanExporter>)
        }
        ExporterKind::OneAgent => JsonOneAgentSink::open(&cfg.jsonl_path)
            .map(|s| Box::new(OneAgentExporter::new(s)) as Box<dyn SpanExporter>)
            .map_err(|e| format!("{}: {e}", cfg.jsonl_path)),
    }
}

fn build_metrics_exporter(cfg: &AgentConfig) -> Option<OtlpMetricsExporter> {
    if !cfg.sensors.metrics {
        return None;
    }
    let ep = cfg.otlp.metrics_endpoint.as_deref()?;
    let mut exp = OtlpMetricsExporter::from_endpoint(ep)
        .ok()?
        .with_headers(cfg.otlp.metrics_headers.clone())
        .with_timeout(Duration::from_millis(cfg.otlp.timeout_ms))
        .with_resource_attributes(cfg.resource_attributes.clone());
    if let Some(ca) = &cfg.otlp.metrics_certificate {
        exp = exp.with_ca_file(ca).ok()?;
    }
    Some(exp)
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

fn is_musl_interp(interp: Option<&str>) -> bool {
    interp.is_some_and(|s| s.contains("ld-musl"))
}

fn resolve_sensor_lib(bin_dir: &Path, env_var: &str, name: &str, is_musl: bool) -> PathBuf {
    if let Some(p) = env::var_os(env_var).filter(|v| !v.is_empty()) {
        return PathBuf::from(p);
    }
    if is_musl {
        let musl_dir = bin_dir.join("musl");
        if musl_dir.is_dir() {
            return musl_dir.join(name);
        }
    }
    bin_dir.join(name)
}

fn main() -> ExitCode {
    let o = match parse() {
        Ok(o) => o,
        Err(msg) => {
            if !msg.is_empty() {
                eprintln!("rust-agent-run: {msg}");
            }
            return usage();
        }
    };
    let _ = &o.config_path;
    let svc_name = o.cfg.resolved_service_name();
    let sensors = &o.cfg.sensors;
    let bin_dir = env::var_os("RUST_AGENT_BIN_DIR").map(PathBuf::from)
        .or_else(|| env::current_exe().ok()?.parent().map(Path::to_path_buf)).unwrap_or_default();
    let tool = |n: &str| bin_dir.join(n);

    let target = o.cmd[0].clone();

    let mut probe_cmd = Command::new(tool("sensor-probe"));
    probe_cmd.arg(&target).args(["--format", "json"]);
    if let Some(sp) = &sensors.signatures_file {
        probe_cmd.arg("--signatures").arg(sp);
    }
    let report = probe_cmd.output();
    let Some(report) = report.ok().filter(|r| r.status.success()).and_then(|r| serde_json::from_slice::<Value>(&r.stdout).ok()) else {
        eprintln!("rust-agent-run: sensor-probe failed on {target}");
        return ExitCode::from(1);
    };
    let (elf, host) = (&report["elf"], &report["host"]);
    let is_musl = is_musl_interp(elf["interp"].as_str());
    let preload_lib = resolve_sensor_lib(&bin_dir, "RUST_AGENT_PRELOAD_LIB", "librust_agent_preload.so", is_musl);
    let openssl_lib = resolve_sensor_lib(&bin_dir, "RUST_AGENT_OPENSSL_LIB", "libagent_openssl.so", is_musl);
    let tls_preload_lib = resolve_sensor_lib(&bin_dir, "RUST_AGENT_TLS_PRELOAD_LIB", "libtls_preload.so", is_musl);
    let tokio_corr_lib = resolve_sensor_lib(&bin_dir, "RUST_AGENT_TOKIO_CORR_LIB", "libtokio_corr.so", is_musl);
    let static_sensor_bin = env::var_os("RUST_AGENT_STATIC_SENSOR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| tool("static-sensor.bin"));
    let allow_static_memfd = env::var("RUST_AGENT_NO_STATIC_MEMFD").ok().as_deref() != Some("1");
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
        libc_io: (sensors.http_plain || sensors.metrics)
            && elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        libssl: sensors.tls_openssl && libssl_name.is_some(),
        boringssl: sensors.tls_openssl && (marker("BoringSSL") || marker("pingora::") || marker("rama::")),
        rustls_ring: sensors.tls_rustls && has_any_ring_sig,
        postgres: sensors.postgres && elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        redis: sensors.redis && elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        mysql: sensors.mysql && elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        nats: sensors.nats && elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        kafka: sensors.kafka && elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        rabbitmq: sensors.rabbitmq && elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        mongodb: sensors.mongodb && elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        cql: sensors.cql && elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        websocket: sensors.websocket && elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        grpc: sensors.grpc && elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        tower_markers: sensors.tower_events && marker("tower_http::trace::on_response"),
        bpf_ok: host["bpf_fs_accessible"].as_bool().unwrap_or(false) && host["tracefs_accessible"].as_bool().unwrap_or(false),
        preload_lib: preload_lib.exists(),
        tls_preload_lib: tls_preload_lib.exists(),
        static_sensor_blob: allow_static_memfd && static_sensor_bin.exists(),
        tower_bin: tool("tower-events").exists(),
        bpftrace: in_path("bpftrace"),
        ring_uprobe: ring_bin.exists() && ring_obj.exists(),
    };
    let strategies = select(&facts, sensors.mode);
    let exporter = match build_exporter(&o.cfg) {
        Ok(e) => e,
        Err(e) => { eprintln!("rust-agent-run: exporter: {e}"); return ExitCode::from(1); }
    };
    let batcher = Arc::new(BatchProcessor::start(
        exporter,
        BatchConfig {
            max_batch_size: o.cfg.batch_size,
            flush_interval: Duration::from_millis(o.cfg.flush_ms),
            max_queue_size: o.cfg.max_queue_size,
        },
    ));

    let sampler = o.cfg.sampler;
    let sampled_out = Arc::new(AtomicU64::new(0));
    let tmp = env::temp_dir().join(format!("rust-agent-run-{}", std::process::id()));
    let _ = fs::create_dir_all(&tmp);
    let has = |s: Strategy| strategies.contains(&s);
    let ebpf = has(Strategy::EbpfOpenssl) || has(Strategy::EbpfRustls) || has(Strategy::EbpfTcp);
    let mut notes: Vec<String> = vec![];

    let mut tls_fifo: Option<(Option<fs::File>, thread::JoinHandle<(usize, LiveDecoder)>)> = None;
    let mut memfd_parent_fds: Vec<i32> = vec![];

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
            cmd.env("RUST_AGENT_BINARY_EVENTS", "1");
            if let Some(vaddrs) = elf["hook_vaddrs"].as_object()
                && !vaddrs.is_empty()
            {
                let encoded: Vec<String> = vaddrs
                    .iter()
                    .filter_map(|(k, v)| v.as_u64().map(|va| format!("{k}={va:x}")))
                    .collect();
                if !encoded.is_empty() {
                    cmd.env("RUST_AGENT_HOOK_OFFSETS", encoded.join(","));
                }
            }
            if sensors.traceparent_inject {
                cmd.env("RUST_AGENT_INJECT_W3C", "1");
            }
            if !sensors.tls_rustls {
                cmd.env("RUST_AGENT_DISABLE_RUSTLS", "1");
            }
            if !sensors.tls_openssl {
                cmd.env("RUST_AGENT_DISABLE_OPENSSL", "1");
            }
            if !sensors.http_plain && !sensors.postgres && !sensors.redis && !sensors.mysql && !sensors.nats && !sensors.kafka && !sensors.rabbitmq && !sensors.mongodb && !sensors.cql && !sensors.websocket && !sensors.grpc {
                cmd.env("RUST_AGENT_DISABLE_PLAIN", "1");
            }
            if !sensors.postgres {
                cmd.env("RUST_AGENT_DISABLE_POSTGRES", "1");
            }
            if !sensors.redis {
                cmd.env("RUST_AGENT_DISABLE_REDIS", "1");
            }
            if !sensors.mysql {
                cmd.env("RUST_AGENT_DISABLE_MYSQL", "1");
            }
            if !sensors.nats {
                cmd.env("RUST_AGENT_DISABLE_NATS", "1");
            }
            if !sensors.kafka {
                cmd.env("RUST_AGENT_DISABLE_KAFKA", "1");
            }
            if !sensors.rabbitmq {
                cmd.env("RUST_AGENT_DISABLE_RABBITMQ", "1");
            }
            if !sensors.mongodb {
                cmd.env("RUST_AGENT_DISABLE_MONGODB", "1");
            }
            if !sensors.cql {
                cmd.env("RUST_AGENT_DISABLE_CQL", "1");
            }
            if !sensors.websocket {
                cmd.env("RUST_AGENT_DISABLE_WEBSOCKET", "1");
            }
            if !sensors.sqlite {
                cmd.env("RUST_AGENT_DISABLE_SQLITE", "1");
            }
            if !sensors.quic {
                cmd.env("RUST_AGENT_DISABLE_QUIC", "1");
            }
            if !sensors.grpc {
                cmd.env("RUST_AGENT_DISABLE_GRPC", "1");
            }
            if !sensors.crash_flush {
                cmd.env("RUST_AGENT_DISABLE_CRASH_HANDLER", "1");
            }
            let b_tls = batcher.clone();
            let so_tls = sampled_out.clone();
            let (svc, is_rustls) = (svc_name.clone(), !facts.libssl && facts.rustls_ring);
            let (s_srv, s_cli, s_tp, s_pg, s_rd, s_my, s_na, s_kf, s_rmq, s_mongo, s_cql, s_ws, s_sq, s_q) = (
                sensors.http_server,
                sensors.http_client,
                sensors.traceparent_extract,
                sensors.postgres,
                sensors.redis,
                sensors.mysql,
                sensors.nats,
                sensors.kafka,
                sensors.rabbitmq,
                sensors.mongodb,
                sensors.cql,
                sensors.websocket,
                sensors.sqlite,
                sensors.quic,
            );
            let handle = thread::spawn(move || {
                let mut dec = LiveDecoder::new_auto(
                    svc,
                    if is_rustls { "preload_rustls_trampoline" } else { "preload_ssl_interpose" }.into(),
                    is_rustls,
                )
                .with_sensors(s_srv, s_cli, s_tp)
                .with_postgres(s_pg)
                .with_redis(s_rd)
                .with_mysql(s_my)
                .with_nats(s_na)
                .with_kafka(s_kf)
                .with_rabbitmq(s_rmq)
                .with_mongodb(s_mongo)
                .with_cql(s_cql)
                .with_websocket(s_ws)
                .with_sqlite(s_sq)
                .with_http3(s_q);
                let mut count = 0usize;
                let mut r = BufReader::with_capacity(65536, rw_read);
                let mut line = String::new();
                let mut clock_anchor: Option<(u64, u128)> = None;
                let mut map_wall_ns = |mono_ts: u64| -> u128 {
                    let (m0, w0) = *clock_anchor.get_or_insert_with(|| (mono_ts, now_ns()));
                    if mono_ts >= m0 {
                        w0.saturating_add((mono_ts - m0) as u128)
                    } else {
                        w0.saturating_sub((m0 - mono_ts) as u128)
                    }
                };
                loop {
                    let first = match r.fill_buf() {
                        Ok([]) | Err(_) => break,
                        Ok(buf) => buf[0],
                    };
                    let spans = if first == 0x1e {
                        match stream::read_tls1_frame(&mut r, 0) {
                            Ok(Some(mut parsed)) => {
                                parsed.wall_ns = map_wall_ns(parsed.ts);
                                count += 1;
                                dec.push_parsed_line(parsed)
                            }
                            _ => break,
                        }
                    } else {
                        line.clear();
                        match r.read_line(&mut line) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                let trimmed = line.trim_end_matches(['\r', '\n']);
                                if trimmed == "__RUST_AGENT_EOF__" {
                                    break;
                                }
                                if trimmed.is_empty() {
                                    continue;
                                }
                                count += 1;
                                dec.push_line(now_ns(), trimmed)
                            }
                        }
                    };
                    for span in spans {
                        if sampler.should_sample(&span) {
                            b_tls.enqueue(span);
                        } else {
                            so_tls.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                (count, dec)
            });
            tls_fifo = Some((Some(rw_wake), handle));
        } else {
            notes.push("tls_fifo_setup_failed".into());
        }
    }
    if has(Strategy::StaticMemfd) {
        let hv = &elf["hook_vaddrs"];
        let vaddr = |k: &str| hv[k].as_u64().unwrap_or(0);
        let enc_v = vaddr("aes_gcm_enc_kernel").max(vaddr("aesni_gcm_encrypt"));
        let dec_v = vaddr("aes_gcm_dec_kernel").max(vaddr("aesni_gcm_decrypt"));
        let gmult_v = vaddr("gcm_gmult_clmul");
        let cc_seal_v = vaddr("chacha20_poly1305_seal").max(vaddr("chacha20_poly1305_seal_sse41"));
        let cc_open_v = vaddr("chacha20_poly1305_open").max(vaddr("chacha20_poly1305_open_sse41"));
        let mut sflags = memfd_inject::FLAG_SECCOMP_TRAP;
        if sensors.tls_rustls && ((enc_v != 0 && dec_v != 0) || (cc_seal_v != 0 && cc_open_v != 0)) {
            sflags |= memfd_inject::FLAG_RUSTLS;
        }
        if sensors.traceparent_inject {
            sflags |= memfd_inject::FLAG_INJECT_W3C;
        }
        if sensors.http_plain || sensors.postgres || sensors.redis || sensors.mysql || sensors.nats
            || sensors.kafka || sensors.rabbitmq || sensors.mongodb || sensors.cql || sensors.websocket || sensors.grpc
        {
            sflags |= memfd_inject::FLAG_PLAIN_HTTP;
        }
        if sensors.tokio_corr == "on" || (sensors.tokio_corr == "auto" && marker("/src/runtime/task/harness.rs")) {
            sflags |= memfd_inject::FLAG_TOKIO_CORR;
        }
        match (fs::read(&target), fs::read(&static_sensor_bin), memfd_inject::create_pipe()) {
            (Ok(elf_bytes), Ok(payload), Ok((pipe_read, pipe_write))) => {
                let scfg = memfd_inject::StaticSensorConfig {
                    out_fd: pipe_write as u64,
                    flags: sflags,
                    enc_vaddr: enc_v,
                    dec_vaddr: dec_v,
                    gmult_vaddr: gmult_v,
                    cc_seal_vaddr: cc_seal_v,
                    cc_open_vaddr: cc_open_v,
                    cc_seal_avx2: vaddr("chacha20_poly1305_seal_avx2"),
                    cc_open_avx2: vaddr("chacha20_poly1305_open_avx2"),
                    ..Default::default()
                };
                match memfd_inject::inject_static_elf(&elf_bytes, &payload, scfg)
                    .and_then(|patched| memfd_inject::write_memfd(&patched))
                {
                    Ok(memfd) => {
                        memfd_parent_fds.push(pipe_write);
                        memfd_parent_fds.push(memfd);
                        let argv: Vec<CString> = o.cmd.iter()
                            .map(|s| CString::new(s.as_bytes()).unwrap_or_else(|_| CString::new("").unwrap()))
                            .collect();
                        let envp: Vec<CString> = env::vars()
                            .map(|(k, v)| CString::new(format!("{k}={v}")).unwrap_or_else(|_| CString::new("").unwrap()))
                            .collect();
                        unsafe {
                            cmd.pre_exec(move || {
                                memfd_inject::exec_memfd(memfd, &argv, &envp)
                                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
                            });
                        }
                        let b_tls = batcher.clone();
                        let so_tls = sampled_out.clone();
                        let (svc, is_rustls) = (svc_name.clone(), facts.rustls_ring);
                        let (s_srv, s_cli, s_tp, s_pg, s_rd, s_my, s_na, s_kf, s_rmq, s_mongo, s_cql, s_ws, s_sq, s_q) = (
                            sensors.http_server, sensors.http_client, sensors.traceparent_extract,
                            sensors.postgres, sensors.redis, sensors.mysql, sensors.nats,
                            sensors.kafka, sensors.rabbitmq, sensors.mongodb, sensors.cql,
                            sensors.websocket, sensors.sqlite, sensors.quic,
                        );
                        let handle = thread::spawn(move || {
                            let mut dec = LiveDecoder::new_auto(
                                svc,
                                if is_rustls { "static_memfd_rustls" } else { "static_memfd_seccomp" }.into(),
                                is_rustls,
                            )
                            .with_sensors(s_srv, s_cli, s_tp)
                            .with_postgres(s_pg).with_redis(s_rd).with_mysql(s_my)
                            .with_nats(s_na).with_kafka(s_kf).with_rabbitmq(s_rmq)
                            .with_mongodb(s_mongo).with_cql(s_cql).with_websocket(s_ws)
                            .with_sqlite(s_sq).with_http3(s_q);
                            let mut count = 0usize;
                            let mut r = BufReader::with_capacity(65536, pipe_read);
                            let mut line = String::new();
                            loop {
                                line.clear();
                                match r.read_line(&mut line) {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => {}
                                }
                                let trimmed = line.trim_end_matches(['\r', '\n']);
                                if trimmed.is_empty() { continue; }
                                count += 1;
                                for span in dec.push_line(now_ns(), trimmed) {
                                    if sampler.should_sample(&span) { b_tls.enqueue(span); }
                                    else { so_tls.fetch_add(1, Ordering::Relaxed); }
                                }
                            }
                            (count, dec)
                        });
                        tls_fifo = Some((None, handle));
                        notes.push("static_memfd=active".into());
                    }
                    Err(e) => {
                        memfd_inject::close_fd(pipe_write);
                        notes.push(format!("static_memfd_failed={e}"));
                    }
                }
            }
            _ => notes.push("static_memfd_setup_failed".into()),
        }
    }
    let has_tokio = marker("/src/runtime/task/harness.rs");
    let use_tokio_corr = has(Strategy::PreloadTls)
        && tokio_corr_lib.exists()
        && (sensors.tokio_corr == "on" || (sensors.tokio_corr == "auto" && has_tokio));
    let tls_owns_plain_http = has(Strategy::PreloadTls)
        && (use_tokio_corr
            || (!has(Strategy::Preload) && sensors.http_plain)
            || env::var("RUST_AGENT_CAPTURE_PLAIN_HTTP").ok().as_deref() == Some("1"));
    if tls_owns_plain_http {
        cmd.env("RUST_AGENT_CAPTURE_PLAIN_HTTP", "1");
    }
    if use_tokio_corr {
        preload_libs.push(tokio_corr_lib.display().to_string());
        if sensors.metrics && o.cfg.otlp.metrics_endpoint.is_some() {
            cmd.env("RUST_AGENT_RUNTIME_METRICS_MS", "5000");
        }
    }
        if has(Strategy::Preload) {
            let cfg_file = tmp.join("agent.json");
            let interval = if sensors.metrics && o.cfg.otlp.metrics_endpoint.is_some() { 1000 } else { 10000 };
            let conf = json!({"enabled": true, "service_name": svc_name,
                "sensors": {
                    "http_server": sensors.http_server && !tls_owns_plain_http,
                    "http_client": sensors.http_client && !tls_owns_plain_http,
                    "tls": sensors.tls_openssl || sensors.tls_rustls
                },
                "runtime": {"metrics_interval_ms": interval, "shutdown_ms": 500}});
            let _ = fs::write(&cfg_file, conf.to_string());
            let lib = if facts.libssl && openssl_lib.exists() { &openssl_lib } else { &preload_lib };
            preload_libs.push(lib.display().to_string());
            cmd.env("RUST_AGENT_CONFIG", &cfg_file);
        }
        if !preload_libs.is_empty() {
            if let Some(old) = env::var_os("LD_PRELOAD").filter(|s| !s.is_empty()) {
                preload_libs.push(old.to_string_lossy().into_owned());
            }
            cmd.env("LD_PRELOAD", preload_libs.join(":"));
        }
        cmd.stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(c) => {
                for fd in memfd_parent_fds.drain(..) {
                    memfd_inject::close_fd(fd);
                }
                c
            }
            Err(e) => {
                for fd in memfd_parent_fds.drain(..) {
                    memfd_inject::close_fd(fd);
                }
                eprintln!("rust-agent-run: {target}: {e}");
                return ExitCode::from(127);
            }
        };
        let pid = child.id();

        let mut tower = None;
        if has(Strategy::Tower) {
            let role = if o.role == Role::Client { "https-client" } else { "https-server" };
            tower = Command::new(tool("tower-events")).args([role, &svc_name])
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
        let metrics_exp = build_metrics_exporter(&o.cfg);
        let tee_svc = svc_name.clone();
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
            let dec = LiveDecoder::new_auto(svc_name.clone(), "ebpf_ssl_uprobe".into(), false)
                .with_sensors(sensors.http_server, sensors.http_client, sensors.traceparent_extract);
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
                let dec = LiveDecoder::new_auto(svc_name.clone(), "ebpf_rustls_ring_uprobe".into(), true)
                    .with_sensors(sensors.http_server, sensors.http_client, sensors.traceparent_extract);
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
    if let Some((wake_opt, h)) = tls_fifo {
        if let Some(mut wake) = wake_opt {
            let _ = writeln!(wake, "__RUST_AGENT_EOF__");
            let _ = wake.flush();
        }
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
                if sampler.should_sample(&span) {
                    batcher.enqueue(span);
                } else {
                    sampled_out.fetch_add(1, Ordering::Relaxed);
                }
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
        Ok(b) => b.shutdown_with_timeout(Duration::from_millis(o.cfg.shutdown_ms)),
        Err(arc) => arc.stats(),
    };
    let total = if o.cfg.exporter == ExporterKind::Jsonl || o.cfg.exporter == ExporterKind::OneAgent {
        fs::read_to_string(&o.cfg.jsonl_path).map_or(0, |s| s.lines().count())
    } else {
        stats.exported as usize
    };
    let mut limitations = vec!["in_process_server_to_client_async_correlation"];
    if strategies.is_empty() { limitations.push("no_sensor_available"); }
    let meta = json!({
        "agent_runner": true, "binary": target, "service": svc_name,
        "config_source": o.cfg.config_source,
        "role": o.role.as_str(),
        "sensors": {
            "http_server": sensors.http_server, "http_client": sensors.http_client,
            "traceparent_extract": sensors.traceparent_extract, "traceparent_inject": sensors.traceparent_inject,
            "tls_rustls": sensors.tls_rustls, "tls_openssl": sensors.tls_openssl,
            "http_plain": sensors.http_plain, "postgres": sensors.postgres,
            "redis": sensors.redis, "mysql": sensors.mysql, "nats": sensors.nats, "kafka": sensors.kafka, "rabbitmq": sensors.rabbitmq, "mongodb": sensors.mongodb, "cql": sensors.cql, "websocket": sensors.websocket, "sqlite": sensors.sqlite, "quic": sensors.quic, "grpc": sensors.grpc,
            "tokio_corr": if use_tokio_corr { "enabled" } else if sensors.tokio_corr == "off" { "disabled" } else { "skipped" },
            "tower_events": sensors.tower_events,
            "metrics": sensors.metrics, "crash_flush": sensors.crash_flush
        },
        "sampler": {
            "kind": sampler.kind.as_str(),
            "ratio": sampler.ratio,
            "always_sample_errors": sampler.always_sample_errors,
            "sampled_out": sampled_out.load(Ordering::Relaxed)
        },
        "strategies": strategies.iter().map(|s| s.name()).collect::<Vec<_>>(),
        "hook_sources": elf["hook_sources"],
        "facts": {"pt_interp": facts.pt_interp,
            "libc": if !facts.pt_interp { "static" } else if is_musl { "musl" } else { "glibc" },
            "libc_io": facts.libc_io, "libssl": facts.libssl,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_musl_interpreter() {
        assert!(is_musl_interp(Some("/lib/ld-musl-aarch64.so.1")));
        assert!(is_musl_interp(Some("/lib/ld-musl-x86_64.so.1")));
        assert!(!is_musl_interp(Some("/lib/ld-linux-aarch64.so.1")));
        assert!(!is_musl_interp(Some("/lib64/ld-linux-x86-64.so.2")));
        assert!(!is_musl_interp(None));
    }

    #[test]
    fn resolves_musl_subdir_for_dual_abi_bundle() {
        let base = env::temp_dir().join(format!("rust-agent-musl-test-{}", std::process::id()));
        let musl = base.join("musl");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&musl).unwrap();
        let env_key = "RUST_AGENT_TEST_NONEXISTENT_LIB_OVERRIDE";

        assert_eq!(
            resolve_sensor_lib(&base, env_key, "libtls_preload.so", false),
            base.join("libtls_preload.so")
        );
        assert_eq!(
            resolve_sensor_lib(&base, env_key, "libtls_preload.so", true),
            musl.join("libtls_preload.so")
        );
        // Without musl/ directory (flat musl-only install), falls back to bin_dir.
        fs::remove_dir_all(&musl).unwrap();
        assert_eq!(
            resolve_sensor_lib(&base, env_key, "libtls_preload.so", true),
            base.join("libtls_preload.so")
        );
        let _ = fs::remove_dir_all(&base);
    }
}
