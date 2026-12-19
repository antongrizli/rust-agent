mod preload_start;
mod command_watch;
mod codex_watch;
use agent_runner::{config, memfd_inject, sampler, strategy, stream};

use config::{AgentConfig, ExporterKind};
use serde_json::{Value, json};
use span_export::{
    BatchConfig, BatchProcessor, JsonOneAgentSink, JsonlExporter, MetricSnapshot, OneAgentExporter,
    OtlpHttpExporter, OtlpMetricsExporter, SpanRecord,
};
use std::{
    env, fs,
    ffi::CString,
    io::{BufRead, BufReader, Write},
    os::unix::process::{CommandExt, ExitStatusExt},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    sync::{Arc, Mutex, atomic::{AtomicU64, Ordering}},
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
    #[cfg(feature = "quinn-probe")]
    probe_dir: Option<PathBuf>,
    config_path: Option<PathBuf>,
    meta_out: Option<String>,
    cfg: AgentConfig,
    cmd: Vec<String>,
    original_argv: Option<Vec<std::ffi::OsString>>,
}

fn usage() -> ExitCode {
    eprintln!("rust-agent-run --genai-from-traces FILE|-");
    #[cfg(feature = "quinn-probe")]
    eprintln!("active test: rust-agent-run --probe-secure-h3 DIR [--service NAME] [export options]");
    eprintln!(
        "usage: rust-agent-run [--config FILE] [--role auto|server|client] [--service NAME] [--spans-out FILE] [--meta-out FILE]\n\
         \x20      [--mode auto|preload|tower] [--exporter jsonl|otlp|oneagent] [--otlp-endpoint URL]\n\
         \x20      [--otlp-metrics-endpoint URL] [--batch-size N] [--flush-ms MS] [--shutdown-ms MS]\n\
         \x20      [--sampler KIND] [--sampler-arg RATIO] [--inject-w3c] [--tokio-corr auto|on|off] -- <binary> [args...]"
    );
    ExitCode::from(2)
}

fn parse() -> Result<Opts, String> {
    let mut role = Role::Auto;
    let mut probe_dir: Option<PathBuf> = None;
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
    let mut original_argv = None;

    let mut a = env::args().skip(1);
    while let Some(x) = a.next() {
        match x.as_str() {
            "--probe-secure-h3" => {
                if !cfg!(feature = "quinn-probe") {
                    return Err("this build lacks the quinn-probe feature".into());
                }
                probe_dir = Some(PathBuf::from(a.next().ok_or("missing probe directory")?));
            }
            "--config" => config_path = Some(PathBuf::from(a.next().ok_or("missing --config value")?)),
            "--role" => role = match a.next().ok_or("missing --role value")?.as_str() {
                "auto" => Role::Auto, "server" => Role::Server, "client" => Role::Client,
                v => return Err(format!("invalid --role: {v}")),
            },
            "--service" => cli_service = Some(a.next().ok_or("missing --service value")?),
            "--spans-out" => cli_spans_out = Some(a.next().ok_or("missing --spans-out value")?),
            "--meta-out" => meta_out = Some(a.next().ok_or("missing --meta-out value")?),
            "--mode" => cli_mode = Some(match a.next().ok_or("missing --mode value")?.as_str() {
                "auto" => Mode::Auto, "preload" => Mode::Preload, "tower" => Mode::Tower,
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
            "--preload-app" if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--preload-app")) => {
                // argv[0] may be a symlink, an alias, or a busybox applet name.
                // Keep all user arguments opaque, including non-UTF8 bytes.
                cmd.push(a.next().ok_or("missing executable")?);
                let argv: Vec<_> = env::args_os().skip(3).collect();
                if argv.is_empty() { return Err("missing application argv".into()); }
                original_argv = Some(argv);
                break;
            }
            "--" => { cmd = a.collect(); break; }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    if probe_dir.is_some() {
        if !cmd.is_empty() || role == Role::Server || cli_mode.is_some() {
            return Err("active probe cannot launch or instrument an application".into());
        }
        role = Role::Client;
    } else if cmd.is_empty() {
        return Err(String::new());
    }

    // Precedence: defaults < config file < standard OTEL_* env vars < explicit CLI flags < auto-detect fallback.
    let mut cfg = AgentConfig::default();
    if let Some(p) = AgentConfig::discover_config_path(config_path.as_deref()) {
        cfg.apply_file(&p)?;
    }
    cfg.apply_env(|k| env::var(k).ok())?;
    if let Some(v) = cli_service { cfg.service_name = Some(v); }
    if let Some(v) = cli_spans_out { cfg.jsonl_path = v; }
    if let Some(v) = cli_mode { cfg.sensors.mode = v; }
    if let Some(v) = cli_exporter { cfg.exporter = v; }
    if let Some(v) = cli_otlp_ep { cfg.otlp.traces_endpoint = v; }
    if let Some(v) = cli_otlp_metrics_ep { cfg.otlp.metrics_endpoint = Some(v); }
    if let Some(v) = cli_batch_size { cfg.batch_size = Some(v); }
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
    if let Some(binary) = cmd.first() {
        cfg.apply_app_autodetect(binary);
    } else if cfg.service_name.is_none() {
        cfg.service_name = Some("secure-h3-probe".into());
    }

    Ok(Opts {
        role, config_path, meta_out, cfg, cmd, original_argv,
        #[cfg(feature = "quinn-probe")]
        probe_dir,
    })
}

// Recognize a single client invocation by its runtime and command shape.
// The executable may be renamed or reached through a wrapper/symlink.
fn single_command(role: Role, subcommand: Option<&str>, tokio: bool, reqwest: bool, prompt: bool) -> bool {
    role != Role::Server && tokio && reqwest && (matches!(subcommand, Some("exec" | "e")) || (subcommand == Some("run") && prompt))
}

// A positional prompt may follow client options. Do not classify a daemon
// or a management subcommand as a one-shot invocation.
fn prompt_cli<'a>(args: impl Iterator<Item = &'a str>) -> bool {
    let mut positional = false;
    let mut options = true;
    let mut skip_value = false;
    for arg in args {
        if skip_value {
            skip_value = false;
            continue;
        }
        if options {
            match arg.split('=').next().unwrap_or("") {
                "--" => {
                    options = false;
                    continue;
                }
                "--serve" | "--server" | "--listen" | "--bind" | "--port" | "--daemon"
                | "--help" | "--version" => return false,
                "-m" | "--model" | "-r" | "--role" | "--prompt" | "--config" => {
                    skip_value = !arg.contains('=');
                    continue;
                }
                _ if arg.starts_with('-') => continue,
                _ => {}
            }
        }
        if !positional
            && options
            && matches!(
                arg,
                "serve" | "server" | "daemon" | "listen" | "start" | "app-server" | "run"
            )
        {
            return false;
        }
        positional |= !arg.is_empty();
    }
    positional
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
        31 => "SIGSYS",
        _ => "SIGNAL",
    }
}

fn now_ns() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos())
}

struct SensorBatcher {
    processor: BatchProcessor,
    sensors: config::SensorsConfig,
    cli_child_kept: std::sync::atomic::AtomicBool,
}

impl SensorBatcher {
    fn enqueue_decoded(&self, span: SpanRecord, root: Option<&SpanRecord>) {
        // Error overrides may retain a child of a head-sampled-out command.
        if root.is_some_and(|r| r.trace_id == span.trace_id) {
            self.cli_child_kept.store(true, Ordering::Relaxed);
        }
        self.enqueue(span);
    }

    fn enqueue(&self, mut span: SpanRecord) {
        agent_runner::genai::normalize(&mut span.attributes);
        self.enqueue_normalized(span);
    }

    fn enqueue_normalized(&self, span: SpanRecord) {
        if self.sensors.allows_span(&span) {
            self.processor.enqueue(span);
        }
    }
}

fn build_batcher(cfg: &AgentConfig, log_json: bool) -> Result<SensorBatcher, String> {
    let batch = BatchConfig {
        max_batch_size: cfg.resolved_batch_size(),
        flush_interval: Duration::from_millis(cfg.flush_ms),
        max_queue_size: cfg.max_queue_size,
    };
    let processor = match cfg.exporter {
        ExporterKind::Jsonl if log_json => Ok(BatchProcessor::start(Box::new(JsonlExporter::new(std::io::stderr())), batch)),
        ExporterKind::Jsonl => JsonlExporter::open(&cfg.jsonl_path)
            .map(|e| BatchProcessor::start(Box::new(e), batch))
            .map_err(|e| format!("{}: {e}", cfg.jsonl_path)),
        ExporterKind::Otlp => {
            let mut exp = OtlpHttpExporter::from_endpoint(&cfg.otlp.traces_endpoint, cfg.otlp.traces_headers.clone())?
                .with_timeout(Duration::from_millis(cfg.otlp.timeout_ms))
                .with_resource_attributes(cfg.resource_attributes.clone());
            if let Some(ca) = &cfg.otlp.traces_certificate {
                exp = exp.with_ca_file(ca)?;
            }
            Ok(BatchProcessor::start_otlp(exp, batch, cfg.otlp_buffer_bytes))
        }
        ExporterKind::OneAgent => JsonOneAgentSink::open(&cfg.jsonl_path)
            .map(|s| BatchProcessor::start(Box::new(OneAgentExporter::new(s)), batch))
            .map_err(|e| format!("{}: {e}", cfg.jsonl_path)),
    }?;
    Ok(SensorBatcher { processor, sensors: cfg.sensors.clone(), cli_child_kept: false.into() })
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

// Distroless images do not ship the mkfifo command.
#[cfg(target_os = "linux")]
fn create_fifo(path: &Path) -> bool {
    unsafe extern "C" {
        fn mkfifo(path: *const std::ffi::c_char, mode: u32) -> i32;
    }
    CString::new(path.as_os_str().as_encoded_bytes())
        .is_ok_and(|name| unsafe { mkfifo(name.as_ptr(), 0o600) == 0 })
}

#[cfg(not(target_os = "linux"))]
fn create_fifo(path: &Path) -> bool {
    Command::new("mkfifo").arg(path).status().is_ok_and(|s| s.success())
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

#[derive(Default)]
struct CaptureStats {
    events: usize,
    decoded: usize,
    ring_dropped: u64,
}

impl CaptureStats {
    fn read_counter(&mut self, line: &str) -> bool {
        let Some(value) = line.strip_prefix("RING_DROPPED ") else { return false };
        if let Ok(n) = value.parse::<u64>() {
            self.ring_dropped = self.ring_dropped.max(n);
        }
        true
    }
}

#[cfg(feature = "quinn-probe")]
fn probe_secure(o: &Opts, dir: &Path) -> Result<(), String> {
    let service = o.cfg.resolved_service_name();
    let spans = agent_runner::quinn_probe::run(dir, &service).map_err(|e| e.to_string())?;
    let batch = build_batcher(&o.cfg, false)?;
    let count = spans.len() as u64;
    for span in spans {
        batch.enqueue(span);
    }
    let stats = batch.processor.shutdown_with_timeout(Duration::from_millis(o.cfg.shutdown_ms));
    let meta = json!({
        "startup": if o.original_argv.is_some() { "ld_preload" } else { "launcher" },
        "agent_runner": true, "service": service, "role": "client",
        "strategies": ["quinn_active_probe"], "spans_exported": stats.exported,
        "export_stats": {"enqueued": stats.enqueued, "exported": stats.exported,
            "dropped": stats.dropped, "errors": stats.errors},
    });
    match &o.meta_out {
        Some(path) => fs::write(path, format!("{meta}\n")).map_err(|e| e.to_string())?,
        None => eprintln!("{meta}"),
    }
    if stats.exported != count || stats.errors != 0 || stats.dropped != 0 {
        return Err("incomplete active probe export".into());
    }
    Ok(())
}

fn main() -> ExitCode {
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--genai-from-traces")) {
        if env::args_os().len() != 3 { return usage() }
        let path = env::args_os().nth(2).unwrap();
        let result = if path == "-" {
            agent_runner::genai::collect(std::io::stdin().lock(), std::io::stdout().lock())
        } else {
            fs::File::open(path).and_then(|f| agent_runner::genai::collect(f, std::io::stdout().lock()))
        };
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => { eprintln!("Cannot read GenAI traces: {e}"); ExitCode::FAILURE }
        };
    }
    let o = match parse() {
        Ok(o) => o,
        Err(msg) => {
            if !msg.is_empty() {
                eprintln!("rust-agent-run: {msg}");
            }
            return usage();
        }
    };
    #[cfg(feature = "quinn-probe")]
    if let Some(dir) = &o.probe_dir {
        return match probe_secure(&o, dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("rust-agent-run: secure probe: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let _ = &o.config_path;
    if o.original_argv.is_some() { preload_start::install(); }
    let svc_name = o.cfg.resolved_service_name();
    let sensors = &o.cfg.sensors;
    let grpc_server = sensors.grpc && sensors.roles.enabled("grpc_server") && !matches!(o.role, Role::Client);
    let grpc_client = sensors.grpc && sensors.roles.enabled("grpc_client") && !matches!(o.role, Role::Server);
    let h3_wait = sensors.http3_fallback_wait_ms;
    let (dns, memcached, panic_sensor) = (sensors.dns, sensors.memcached, sensors.rust_panic);
    let bin_dir = env::var_os("RUST_AGENT_BIN_DIR").map(PathBuf::from)
        .or_else(|| env::current_exe().ok()?.parent().map(Path::to_path_buf)).unwrap_or_default();
    let tool = |n: &str| bin_dir.join(n);

    let target = o.cmd[0].clone();

    // A standalone Codex installation can ship only the runner. With the full
    // bundle, disabling Codex leaves the other sensors available as usual.
    if codex_watch::is_codex(Path::new(&target))
        && (sensors.codex || !tool("sensor-probe").exists())
    {
        return codex_watch::run(&o).unwrap_or_else(|e| {
            eprintln!("rust-agent-run: {e}");
            ExitCode::FAILURE
        });
    }

    let mut probe_cmd = Command::new(tool("sensor-probe"));
    probe_cmd.env("RUST_AGENT_NATIVE_OTEL", if sensors.native_otel { "1" } else { "0" });
    probe_cmd.arg(&target).args(["--format", "json"]);
    if let Some(sp) = &sensors.signatures_file {
        probe_cmd.arg("--signatures").arg(sp);
    }
    let report = probe_cmd.output();
    let Some(report) = report.ok().filter(|r| r.status.success()).and_then(|r| serde_json::from_slice::<Value>(&r.stdout).ok()) else {
        eprintln!("rust-agent-run: sensor-probe failed on {target}");
        return ExitCode::from(1);
    };
    let elf = &report["elf"];
    let is_musl = is_musl_interp(elf["interp"].as_str());
    let preload_lib = resolve_sensor_lib(&bin_dir, "RUST_AGENT_PRELOAD_LIB", "librust_agent_preload.so", is_musl);
    let openssl_lib = resolve_sensor_lib(&bin_dir, "RUST_AGENT_OPENSSL_LIB", "libagent_openssl.so", is_musl);
    let tls_preload_lib = resolve_sensor_lib(&bin_dir, "RUST_AGENT_TLS_PRELOAD_LIB", "libtls_preload.so", is_musl);
    let tokio_corr_lib = resolve_sensor_lib(&bin_dir, "RUST_AGENT_TOKIO_CORR_LIB", "libtokio_corr.so", is_musl);
    let static_sensor_bin = env::var_os("RUST_AGENT_STATIC_SENSOR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| tool("static-sensor.bin"));
    let needed = elf["dt_needed"].as_array().cloned().unwrap_or_default();
    let libssl_name = needed.iter().filter_map(Value::as_str).find(|n| n.starts_with("libssl")).map(str::to_owned);
    let marker = |m: &str| elf["markers"][m].as_bool().unwrap_or(false);
    let ring_offs = &elf["rustls_ring_offsets"];
    let has_any_ring_sig = (ring_offs["aes_gcm_enc_kernel"].as_u64().is_some()
            && ring_offs["aes_gcm_dec_kernel"].as_u64().is_some())
        || (ring_offs["chacha20_poly1305_seal"].as_u64().is_some()
            && ring_offs["chacha20_poly1305_open"].as_u64().is_some())
        || (ring_offs["aes_gcm_enc_update_vaes_avx2"].as_u64().is_some()
            && ring_offs["aes_gcm_dec_update_vaes_avx2"].as_u64().is_some())
        || (ring_offs["aesni_gcm_encrypt"].as_u64().is_some()
            && ring_offs["aesni_gcm_decrypt"].as_u64().is_some())
        || (ring_offs["chacha20_poly1305_seal_sse41"].as_u64().is_some()
            && ring_offs["chacha20_poly1305_open_sse41"].as_u64().is_some());
    let pt_interp = elf["has_pt_interp"].as_bool().unwrap_or(false);
    let translated_static = cfg!(all(target_os = "linux", target_arch = "x86_64"))
        && !pt_interp && sensors.static_memfd && static_sensor_bin.exists()
        && matches!(sensors.mode, Mode::Auto | Mode::Preload)
        && fs::read_to_string("/proc/self/maps").is_ok_and(|maps| strategy::rosetta_mapping(&maps));
    if translated_static {
        eprintln!("rust-agent-run: static_memfd unavailable under Rosetta. Running without static capture. Use an x86-64 Linux kernel for static tracing.");
    }
    let facts = Facts {
        pt_interp,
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
        mqtt: sensors.mqtt && elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        tds: sensors.tds && elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        websocket: sensors.websocket && elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        grpc: sensors.grpc && elf["libc_io_imports"].as_array().is_some_and(|a| !a.is_empty()),
        tower_markers: sensors.tower_events && marker("tower_http::trace::on_response"),
        preload_lib: preload_lib.exists(),
        tls_preload_lib: tls_preload_lib.exists(),
        static_sensor_blob: sensors.static_memfd && static_sensor_bin.exists() && !translated_static,
        tower_bin: tool("tower-events").exists(),
    };
    let strategies = select(&facts, sensors.mode);
    let log_json = o.original_argv.is_some() && o.cfg.exporter == ExporterKind::Jsonl
        && o.cfg.jsonl_path == AgentConfig::default().jsonl_path;
    let batcher = match build_batcher(&o.cfg, log_json) {
        Ok(e) => e,
        Err(e) => { eprintln!("rust-agent-run: exporter: {e}"); return ExitCode::from(1); }
    };
    let batcher = Arc::new(batcher);

    let sampler = o.cfg.sampler;
    let sampled_out = Arc::new(AtomicU64::new(0));
    let tmp = env::temp_dir().join(format!("rust-agent-run-{}-{}", std::process::id(), now_ns()));
    use std::os::unix::fs::DirBuilderExt;
    if let Err(error) = fs::DirBuilder::new().mode(0o700).create(&tmp) {
        eprintln!("rust-agent-run: cannot create private runtime directory {}: {error}", tmp.display());
        return ExitCode::FAILURE;
    }
    let has = |s: Strategy| strategies.contains(&s);
    let has_tokio = marker("/src/runtime/task/harness.rs");
    let use_tokio_corr = has(Strategy::PreloadTls)
        && tokio_corr_lib.exists()
        && (sensors.tokio_corr == "on" || (sensors.tokio_corr == "auto" && has_tokio));
    // The same library provides OS waits and worker dispatch without Tokio hooks.
    let use_workers = has(Strategy::PreloadTls) && tokio_corr_lib.is_file()
        && sensors.http_server && sensors.http_plain && sensors.tokio_corr != "off";
    let use_runtime = use_tokio_corr || use_workers
        || (has(Strategy::PreloadTls) && tokio_corr_lib.is_file() && sensors.lock_contention);
    let static_native = has(Strategy::StaticMemfd) && sensors.native_otel
        && (sensors.tokio_corr == "on" || (sensors.tokio_corr == "auto" && has_tokio))
        && ["otel_tp", "otel_alloc_shim", "otel_alloc", "otel_dealloc"].iter()
            .all(|k| elf["hook_vaddrs"][*k].as_u64().is_some_and(|v| v != 0));
    let native_otel = static_native || use_tokio_corr
        && sensors.native_otel
        && elf["hook_vaddrs"]["otel_tls"].as_u64().is_some_and(|offset| offset > 0 && offset % 8 == 0);
    let mut notes: Vec<String> = vec![];

    let (command_tx, command_rx) = std::sync::mpsc::sync_channel(256);
    let mut tls_fifo: Option<(Option<fs::File>, thread::JoinHandle<(CaptureStats, LiveDecoder)>)> = None;
    let mut memfd_parent_fds: Vec<i32> = vec![];

    let subcommand = match &o.original_argv {
        Some(args) => args.get(1).and_then(|a| a.to_str()),
        None => o.cmd.get(1).map(String::as_str),
    };
    let prompt_option = |arg: &str| matches!(arg.split('=').next(), Some("--text" | "--instructions" | "--recipe" | "--with-builtin" | "--no-session"));
    let run_prompt = subcommand == Some("run") && match &o.original_argv {
        Some(args) => args.iter().skip(2).take_while(|a| *a != "--").any(|a| a.to_str().is_some_and(prompt_option)),
        None => o.cmd.iter().skip(2).take_while(|a| a.as_str() != "--").any(|a| prompt_option(a)),
    };
    let positional = marker("/chat/completions")
        && marker("tool_calls")
        && marker("no-stream")
        && match &o.original_argv {
            Some(args) => prompt_cli(args.iter().skip(1).filter_map(|s| s.to_str())),
            None => prompt_cli(o.cmd.iter().skip(1).map(String::as_str)),
        };
    let cli = env::var("RUST_AGENT_CLI_ROOT").map_or_else(
        |_| {
            single_command(
                o.role,
                subcommand,
                has_tokio,
                marker("reqwest::"),
                run_prompt,
            ) || (positional && o.role != Role::Server && has_tokio && marker("reqwest::"))
        },
        |v| v == "1",
    );
    let mut cli_root = cli.then(|| {
        let mut root = stream::cli_root(&svc_name, now_ns() as u64);
        root.trace_flags = u8::from(sampler.should_sample(&root));
        root
    });
    let mut cmd = Command::new(&target);
    cmd.env_remove("RUST_AGENT_CAPTURE_CHAT");
    if sensors.http_client && sensors.roles.enabled("openai") {
        cmd.env("RUST_AGENT_CAPTURE_CHAT", "1");
    }
    cmd.env_remove("RUST_AGENT_CLI_TRACE_ID");
    if let Some(root) = &cli_root {
        cmd.env("RUST_AGENT_CLI_TRACE_ID", format!("{}-{:02x}", root.trace_id, root.trace_flags));
    }
    if let Some(argv) = &o.original_argv {
        cmd.arg0(&argv[0]).args(&argv[1..]);
    } else {
        cmd.args(&o.cmd[1..]);
    }
    for (enabled, threshold) in [
        (sensors.lock_contention, "RUST_AGENT_LOCK_WAIT_MS"),
        (sensors.long_poll, "RUST_AGENT_LONG_POLL_MS"),
        (sensors.blocking_fsync, "RUST_AGENT_FSYNC_MS"),
        (sensors.large_alloc, "RUST_AGENT_LARGE_ALLOC_MB"),
    ] {
        if !enabled { cmd.env(threshold, "0"); }
    }
    let mut preload_libs: Vec<String> = vec![];
    if has(Strategy::PreloadTls) {
        let fifo_path = tmp.join("tls.fifo");
        let _ = fs::remove_file(&fifo_path);
        let mk_ok = create_fifo(&fifo_path);
        if mk_ok
            && let Ok(rw_read) = fs::OpenOptions::new().read(true).write(true).open(&fifo_path)
            && let Ok(rw_wake) = rw_read.try_clone()
        {
            preload_libs.push(tls_preload_lib.display().to_string());
            cmd.env("RUST_AGENT_TLS_EVENTS", &fifo_path);
            cmd.env("RUST_AGENT_BINARY_EVENTS", "1");
            cmd.env("RUST_AGENT_RING_STATS", "1");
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
            // The SDK owns propagation. Never overwrite its client span ID.
            if native_otel {
                cmd.env_remove("RUST_AGENT_INJECT_W3C");
            } else if sensors.traceparent_inject {
                cmd.env("RUST_AGENT_INJECT_W3C", "1");
            }
            if !sensors.tls_rustls {
                cmd.env("RUST_AGENT_DISABLE_RUSTLS", "1");
            }
            if !sensors.tls_openssl {
                cmd.env("RUST_AGENT_DISABLE_OPENSSL", "1");
            }
            if !sensors.http_plain && !sensors.postgres && !sensors.redis && !sensors.mysql && !sensors.nats && !sensors.kafka && !sensors.rabbitmq && !sensors.mongodb && !sensors.mqtt && !sensors.tds && !sensors.cql && !sensors.websocket && !sensors.grpc {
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
            if !sensors.mqtt { cmd.env("RUST_AGENT_DISABLE_MQTT", "1"); }
            if !sensors.tds { cmd.env("RUST_AGENT_DISABLE_TDS", "1"); }
            if !sensors.cql {
                cmd.env("RUST_AGENT_DISABLE_CQL", "1");
            }
            if !sensors.websocket {
                cmd.env("RUST_AGENT_DISABLE_WEBSOCKET", "1");
            }
            if !sensors.lmdb {
                cmd.env("RUST_AGENT_DISABLE_LMDB", "1");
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
            let (s_srv, s_cli, s_tp, s_pg, s_rd, s_my, s_na, s_kf, s_rmq, s_mongo, s_mqtt, s_tds, s_cql, s_ws, s_sq, s_q) = (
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
                sensors.mqtt, sensors.tds, sensors.cql,
                sensors.websocket,
                sensors.sqlite,
                sensors.quic,
            );
            let command_tx = command_tx.clone();
            let startup = (!cli && s_srv && env::var("RUST_AGENT_HTTP_STARTUP").as_deref() == Ok("1"))
                .then(|| now_ns() as u64);
            let root = cli_root.clone();
            let handle = thread::spawn(move || {
                let mut dec = LiveDecoder::new_auto(
                    svc,
                    if is_rustls { "preload_rustls_trampoline" } else { "preload_ssl_interpose" }.into(),
                    is_rustls,
                )
                .with_native_otel(native_otel)
                .with_cli_root(root.as_ref())
                .with_auxiliary(dns, memcached, panic_sensor).with_sensors(s_srv, s_cli, s_tp).with_grpc(grpc_server, grpc_client)
                .with_postgres(s_pg)
                .with_redis(s_rd)
                .with_mysql(s_my)
                .with_nats(s_na)
                .with_kafka(s_kf)
                .with_rabbitmq(s_rmq)
                .with_mongodb(s_mongo)
                .with_mqtt(s_mqtt).with_tds(s_tds).with_cql(s_cql)
                .with_websocket(s_ws)
                .with_sqlite(s_sq)
                .with_http3(s_q)
                .with_http3_fallback_wait_ms(h3_wait);
                if let Some(start) = startup {
                    dec = dec.with_http_startup(start);
                }
                let mut capture = CaptureStats::default();
                let mut r = BufReader::with_capacity(65536, rw_read);
                let mut line = String::new();
                let mut spans = Vec::new();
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
                    if first == 0x1e {
                        match stream::read_tls1_frame(&mut r, 0) {
                            Ok(Some(mut parsed)) => {
                                parsed.wall_ns = map_wall_ns(parsed.ts);
                                capture.events += 1;
                                dec.push_parsed_into(parsed, &mut spans);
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
                                if trimmed.is_empty() || capture.read_counter(trimmed) {
                                    continue;
                                }
                                capture.events += 1;
                                spans.extend(dec.push_line(now_ns(), trimmed));
                            }
                        }
                    }
                    capture.decoded += spans.len();
                    for span in spans.drain(..) {
                        command_watch::notify(&command_tx, &span);
                        if sampler.should_sample(&span) {
                            b_tls.enqueue_decoded(span, root.as_ref());
                        } else {
                            so_tls.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                (capture, dec)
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
        // posix_spawn blocks SIGSYS during fd setup. Filters survive exec
        // while handlers do not, so even a network-only TRAP is unsafe here.
        let mut sflags = if cli {
            notes.push("cli: seccomp disabled for subprocess safety, socket capture requires supported musl wrapper".into());
            memfd_inject::FLAG_CLI_IO
        } else {
            memfd_inject::FLAG_SECCOMP_TRAP
        };
        if cli && sensors.http_client && sensors.roles.enabled("openai") {
            sflags |= memfd_inject::FLAG_RESPONSES;
        }
        if sensors.tls_rustls && ((enc_v != 0 && dec_v != 0) || (cc_seal_v != 0 && cc_open_v != 0)) {
            sflags |= memfd_inject::FLAG_RUSTLS;
        }
        if sensors.traceparent_inject && !static_native {
            sflags |= memfd_inject::FLAG_INJECT_W3C;
        }
        if sensors.http_plain || sensors.postgres || sensors.redis || sensors.mysql || sensors.nats
            || sensors.kafka || sensors.rabbitmq || sensors.mongodb || sensors.mqtt || sensors.tds || sensors.cql || sensors.websocket || sensors.grpc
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
                    cli_flags: cli_root.as_ref().map_or(0, |r| r.trace_flags),
                    cli_trace: cli_root.as_ref().map_or([0; 32], |r| r.trace_id.as_bytes().try_into().unwrap()),
                    enc_vaddr: enc_v,
                    dec_vaddr: dec_v,
                    gmult_vaddr: gmult_v,
                    cc_seal_vaddr: cc_seal_v,
                    cc_open_vaddr: cc_open_v,
                    cc_seal_avx2: vaddr("chacha20_poly1305_seal_avx2"),
                    cc_open_avx2: vaddr("chacha20_poly1305_open_avx2"),
                    otel_tp: if static_native { vaddr("otel_tp") } else { 0 },
                    otel_alloc_shim: vaddr("otel_alloc_shim"),
                    otel_alloc: vaddr("otel_alloc"),
                    otel_dealloc: vaddr("otel_dealloc"),
                    ctr32_vaddr: vaddr("aes_hw_ctr32_encrypt_blocks"),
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
                            });
                        }
                        let b_tls = batcher.clone();
                        let so_tls = sampled_out.clone();
                        let (svc, is_rustls) = (svc_name.clone(), facts.rustls_ring);
                        let (s_srv, s_cli, s_tp, s_pg, s_rd, s_my, s_na, s_kf, s_rmq, s_mongo, s_mqtt, s_tds, s_cql, s_ws, s_sq, s_q) = (
                            sensors.http_server, sensors.http_client, sensors.traceparent_extract,
                            sensors.postgres, sensors.redis, sensors.mysql, sensors.nats,
                            sensors.kafka, sensors.rabbitmq, sensors.mongodb, sensors.mqtt, sensors.tds, sensors.cql,
                            sensors.websocket, sensors.sqlite, sensors.quic,
                        );
                        let command_tx = command_tx.clone();
                        let root = cli_root.clone();
                        let handle = thread::spawn(move || {
                            let mut dec = LiveDecoder::new_auto(
                                svc,
                                if cli { "static_memfd_cli" } else if is_rustls { "static_memfd_rustls" } else { "static_memfd_seccomp" }.into(),
                                is_rustls && !cli,
                            )
                            .with_native_otel(static_native)
                            .with_cli_root(root.as_ref())
                            .with_auxiliary(dns, memcached, panic_sensor).with_sensors(s_srv, s_cli, s_tp).with_grpc(grpc_server, grpc_client)
                            .with_postgres(s_pg).with_redis(s_rd).with_mysql(s_my)
                            .with_nats(s_na).with_kafka(s_kf).with_rabbitmq(s_rmq)
                            .with_mongodb(s_mongo).with_mqtt(s_mqtt).with_tds(s_tds).with_cql(s_cql).with_websocket(s_ws)
                            .with_sqlite(s_sq).with_http3(s_q);
                            let mut capture = CaptureStats::default();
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
                                capture.events += 1;
                                for span in dec.push_line(now_ns(), trimmed) {
                                    command_watch::notify(&command_tx, &span);
                                    capture.decoded += 1;
                                    if sampler.should_sample(&span) { b_tls.enqueue_decoded(span, root.as_ref()); }
                                    else { so_tls.fetch_add(1, Ordering::Relaxed); }
                                }
                            }
                            (capture, dec)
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
    // Route the entrypoint and nested protocol events through one decoder.
    // The independent HTTP adapter cannot parent database or broker spans.
    let tls_owns_plain_http = tls_fifo.is_some() && has(Strategy::PreloadTls)
        && sensors.http_plain && (use_tokio_corr || !has(Strategy::Preload)
            || env::var("RUST_AGENT_CAPTURE_PLAIN_HTTP").as_deref() != Ok("0"));
    if tls_owns_plain_http {
        cmd.env("RUST_AGENT_CAPTURE_PLAIN_HTTP", "1");
    } else {
        cmd.env_remove("RUST_AGENT_CAPTURE_PLAIN_HTTP");
    }
    if use_runtime {
        preload_libs.push(tokio_corr_lib.display().to_string());
        cmd.env("RUST_AGENT_WORKER_DISPATCH", if use_workers { "1" } else { "0" });
        if !use_tokio_corr {
            cmd.env("RUST_AGENT_DISABLE_TOKIO_CORR", "1");
            cmd.env("RUST_AGENT_LARGE_ALLOC_MB", "0");
        }
    }
    if use_tokio_corr {
        let broker_copy = sensors.traceparent_inject && env::var("RUST_AGENT_BROKER_W3C").as_deref() == Ok("1");
        if !is_musl && (broker_copy || (sensors.cql && env::var("RUST_AGENT_CQL_COPY").as_deref() == Ok("1"))) {
            let copy = bin_dir.join("libcql_copy.so");
            if copy.is_file() {
                preload_libs.push(copy.display().to_string());
            } else {
                eprintln!("Copy correlation requested but {} is missing", copy.display());
            }
        }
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
        if let Ok(old) = env::var("LD_PRELOAD") {
            preload_libs.extend(preload_start::inherited(&old));
        }
        if preload_libs.is_empty() {
            cmd.env_remove("LD_PRELOAD");
        } else {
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

        if o.original_argv.is_some() { preload_start::child(child.id()); }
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
                let mut sensor_record = false;
                if buf.starts_with(b"{")
                    && let Ok(s) = std::str::from_utf8(&buf)
                {
                    if buf.windows(9).any(|w| w == b"\"span_id\"") {
                        if let Some(rec) = SpanRecord::from_json_line(s) {
                            sensor_record = true;
                            b_tee.enqueue(rec);
                        }
                    } else if let Some(ref mexp) = metrics_exp
                        && let Some(snap) = MetricSnapshot::from_preload_json(s, &tee_svc, tee_start)
                    {
                        let _ = mexp.export_snapshot(&snap);
                    }
                }
                if !log_json || !sensor_record {
                    let _ = stderr.write_all(&buf);
                }
                if let Some(t) = tower_in.as_mut() {
                    if t.write_all(&buf).is_err() { tower_in = None; }
                }
            }
        });

    let watcher = if cli && tls_fifo.is_some() && sensors.http_client && sensors.roles.enabled("openai") {
        command_watch::start(child.id(), command_rx)
    } else { None };
    let status = child.wait().ok();
    if o.original_argv.is_some() { preload_start::child(0); }
    let exit_sig = status.and_then(|s| s.signal());
    let code = match (status.and_then(|s| s.code()), exit_sig) {
        (Some(c), _) => c,
        (None, Some(sig)) => 128 + sig,
        _ => 1,
    };
    let command_end = now_ns() as u64;
    drop(command_tx);
    let _ = tee.join();
    let mut crash_spans = 0usize;
    let mut capture_stats = Value::Null;
    if let Some((wake_opt, h)) = tls_fifo {
        let uses_fifo = wake_opt.is_some();
        if let Some(mut wake) = wake_opt {
            let _ = writeln!(wake, "__RUST_AGENT_EOF__");
            let _ = wake.flush();
        }
        if let Ok((capture, mut dec)) = h.join() {
            let commands = watcher.and_then(|h| h.join().ok());
            if let Some(root) = &mut cli_root {
                if dec.command_host_missing() {
                    root.attributes.insert("agent.command.host_missing".into(), json!(true));
                }
                if let Some(events) = commands {
                    events.annotate(root);
                    dec.set_commands(events, root, command_end);
                }
            }
            let fatal_sig = exit_sig.or_else(|| dec.crash_signal()).filter(|s| *s != 15 && *s != 2);
            let tail_spans = if let Some(sig) = fatal_sig {
                let s = dec.drain_in_flight_on_crash(sig_name(sig));
                crash_spans = s.iter().filter(|x| x.outcome.as_deref() == Some("crash")).count();
                notes.push(format!("crash_signal={}", sig_name(sig)));
                s
            } else {
                dec.finish()
            };
            capture_stats = json!({
                "events_read": capture.events,
                "http3": dec.http3_stats(),
                "spans_decoded": capture.decoded + tail_spans.len(),
                "ring_dropped": uses_fifo.then_some(capture.ring_dropped),
            });
            for span in tail_spans {
                if sampler.should_sample(&span) {
                    batcher.enqueue_decoded(span, cli_root.as_ref());
                } else {
                    sampled_out.fetch_add(1, Ordering::Relaxed);
                }
            }
            notes.push(format!("preload_tls_events={}", capture.events));
        }
    }
    if let Some(mut t) = tower { let _ = t.wait(); }
    if let Some(r) = tower_reader { let _ = r.join(); }

    if let Some(mut root) = cli_root {
        root.duration_ns = command_end.saturating_sub(root.start_unix_ns);
        root.attributes.insert("process.exit.code".into(), json!(code));
        if code != 0 { root.status = "ERROR".into(); }
        if sampler.should_sample(&root) || batcher.cli_child_kept.load(Ordering::Relaxed) {
            batcher.enqueue(root);
        } else {
            sampled_out.fetch_add(1, Ordering::Relaxed);
        }
    }
    let stats = match Arc::try_unwrap(batcher) {
        Ok(b) => b.processor.shutdown_with_timeout(Duration::from_millis(o.cfg.shutdown_ms)),
        Err(arc) => arc.processor.stats(),
    };
    let total = if (!log_json && o.cfg.exporter == ExporterKind::Jsonl) || o.cfg.exporter == ExporterKind::OneAgent {
        fs::read_to_string(&o.cfg.jsonl_path).map_or(0, |s| s.lines().count())
    } else {
        stats.exported as usize
    };
    let mut limitations = vec!["in_process_server_to_client_async_correlation"];
    if translated_static { limitations.push("static_memfd_unsupported_rosetta"); }
    if strategies.is_empty() { limitations.push("no_sensor_available"); }
    let mut meta = json!({
        "startup": if o.original_argv.is_some() { "ld_preload" } else { "launcher" },
        "agent_runner": true, "binary": target, "service": svc_name,
        "config_source": o.cfg.config_source,
        "role": o.role.as_str(),
        "sensors": {
            "http_server": sensors.http_server, "http_client": sensors.http_client,
            "traceparent_extract": sensors.traceparent_extract, "traceparent_inject": sensors.traceparent_inject && !native_otel, "native_otel": native_otel,
            "tls_rustls": sensors.tls_rustls, "tls_openssl": sensors.tls_openssl,
            "http_plain": sensors.http_plain, "postgres": sensors.postgres,
            "redis": sensors.redis, "mysql": sensors.mysql, "nats": sensors.nats, "kafka": sensors.kafka, "rabbitmq": sensors.rabbitmq, "mongodb": sensors.mongodb, "mqtt": sensors.mqtt, "tds": sensors.tds, "cql": sensors.cql, "websocket": sensors.websocket, "sqlite": sensors.sqlite, "quic": sensors.quic, "grpc": sensors.grpc,
            "tokio_corr": if use_tokio_corr || has(Strategy::StaticMemfd) && sensors.tokio_corr != "off" { "enabled" } else if sensors.tokio_corr == "off" { "disabled" } else { "skipped" },
            "dns": dns, "memcached": memcached, "rust_panic": panic_sensor,
            "lock_contention": sensors.lock_contention, "long_poll": sensors.long_poll,
            "blocking_fsync": sensors.blocking_fsync, "large_alloc": sensors.large_alloc,
            "static_memfd": sensors.static_memfd,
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
            "rustls_ring": facts.rustls_ring, "tower_markers": facts.tower_markers},
        "spans_exported": stats.exported, "spans_file_lines": total, "crash_spans": crash_spans,
        "capture_stats": capture_stats,
        "export_stats": {"enqueued": stats.enqueued, "exported": stats.exported,
            "dropped": stats.dropped, "batches": stats.batches, "errors": stats.errors},
        "notes": notes, "limitations": limitations, "exit_code": code
    });
    for (name, enabled) in sensors.roles.settings() {
        meta["sensors"][name] = json!(enabled);
    }
    meta["sensors"]["lmdb"] = json!(sensors.lmdb);
    meta["sensors"]["runtime_preload"] = json!(use_runtime);
    meta["sensors"]["worker_dispatch"] = json!(use_workers);
    meta["sensors"]["grpc_server"] = json!(grpc_server);
    meta["sensors"]["grpc_client"] = json!(grpc_client);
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
    fn positional_prompts_exclude_server_and_option_values() {
        assert!(prompt_cli(["-S", "execute tool"].into_iter()));
        assert!(prompt_cli(["--model=lab", "hello"].into_iter()));
        assert!(prompt_cli(["--", "--serve"].into_iter()));
        assert!(!prompt_cli(["--model", "lab"].into_iter()));
        assert!(!prompt_cli(["--serve", "localhost"].into_iter()));
        assert!(!prompt_cli(["hello", "--serve=localhost"].into_iter()));
        assert!(!prompt_cli(["server", "start"].into_iter()));
    }


    #[test]
    fn single_command_detection_uses_runtime_and_invocation() {
        assert!(single_command(Role::Auto, Some("run"), true, true, true));
        assert!(!single_command(Role::Auto, Some("run"), true, true, false));
        assert!(!single_command(Role::Server, Some("run"), true, true, true));
        assert!(single_command(Role::Auto, Some("exec"), true, true, false));
        assert!(single_command(Role::Auto, Some("e"), true, true, false));
        assert!(!single_command(Role::Auto, Some("exec"), false, true, false));
        assert!(!single_command(Role::Auto, Some("exec"), true, false, false));
        assert!(!single_command(Role::Server, Some("exec"), true, true, false));
        assert!(!single_command(Role::Auto, Some("app-server"), true, true, false));
        assert_eq!(sig_name(31), "SIGSYS");
    }

    #[test]
    fn ring_drop_snapshots_are_cumulative_and_never_counted_as_spans() {
        let mut stats = CaptureStats::default();
        for line in ["RING_DROPPED 12", "RING_DROPPED 12", "RING_DROPPED ", "RING_DROPPED 41"] {
            assert!(stats.read_counter(line));
        }
        assert!(!stats.read_counter("CRASH 11"));
        assert_eq!((stats.ring_dropped, stats.events, stats.decoded), (41, 0, 0));
    }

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
