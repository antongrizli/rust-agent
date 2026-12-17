mod elf;
mod env_probe;
mod matrix;

use serde_json::json;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!(
        "usage: sensor-probe <binary> [--pid N] [--log-sample FILE] [--signatures FILE] [--learn] [--emit-companion DEBUG_ROOT] [--http-proxy] [--format json|text]"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (mut path, mut pid, mut log, mut sigs_path, mut learn, mut proxy, mut text) =
        (None, None, None, None, false, false, false);
    let mut emit = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--pid" => match args.next().and_then(|v| v.parse::<u32>().ok()) {
                Some(v) => pid = Some(v),
                None => return usage(),
            },
            "--log-sample" => match args.next() {
                Some(v) => log = Some(v),
                None => return usage(),
            },
            "--signatures" => match args.next() {
                Some(v) => sigs_path = Some(v),
                None => return usage(),
            },
            "--emit-companion" => match args.next() {
                Some(root) => emit = Some(root),
                None => return usage(),
            },
            "--learn" => learn = true,
            "--http-proxy" => proxy = true,
            "--format" => match args.next().as_deref() {
                Some("json") => text = false,
                Some("text") => text = true,
                _ => return usage(),
            },
            _ if path.is_none() && !a.starts_with("--") => path = Some(a),
            _ => return usage(),
        }
    }
    let Some(path) = path else { return usage() };
    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{path}: {e}");
            return ExitCode::from(1);
        }
    };
    if let Some(root) = emit {
        return match elf::brokers::generate(&data, std::path::Path::new(&root)) {
            Ok(file) => { println!("{}", file.display()); ExitCode::SUCCESS }
            Err(e) => { eprintln!("{path}: {e}"); ExitCode::FAILURE }
        };
    }
    if learn {
        match elf::learn_signatures(&data) {
            Ok(sigs) => {
                println!("{}", serde_json::to_string_pretty(&elf::signatures_to_json(&sigs)).unwrap());
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("learn {path}: {e}");
                return ExitCode::from(1);
            }
        }
    }
    let brokers = std::env::var("RUST_AGENT_BROKER_W3C").as_deref() == Ok("1");
    let symbols_only = brokers && std::env::var("RUST_AGENT_BROKER_SYMBOLS_ONLY").as_deref() == Ok("1");
    let portable = brokers && std::env::var("RUST_AGENT_BROKER_PORTABLE").as_deref() == Ok("1");
    let ext_sigs = if symbols_only || portable {
        vec![]
    } else if let Some(sp) = sigs_path
        .or_else(|| std::env::var("RUST_AGENT_SIGNATURES").ok().filter(|s| !s.is_empty()))
        .or_else(|| std::path::Path::new("/etc/rust-agent/signatures.json").is_file().then(|| "/etc/rust-agent/signatures.json".into()))
    {
        match std::fs::read_to_string(&sp).and_then(|raw| {
            elf::parse_signatures_json(&raw).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        }) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("signatures {sp}: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        vec![]
    };
    let mut elf = match elf::parse_with_signatures(&data, &ext_sigs, !symbols_only && !portable) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{path}: {e}");
            return ExitCode::from(1);
        }
    };
    let native = matches!(std::env::var("RUST_AGENT_NATIVE_OTEL").as_deref(), Ok("1" | "true"));
    let discovery = if (brokers || native) && !portable {
        elf::brokers::discover(&mut elf, &data, false)
    } else if elf.markers.get("/src/runtime/task/harness.rs") == Some(&true) {
        elf::brokers::discover(&mut elf, &data, true)
    } else {
        Ok(())
    };
    if let Err(e) = discovery {
        eprintln!("{path}: {e}");
        return ExitCode::FAILURE;
    }
    let host = env_probe::host();
    let proc = pid.map(env_probe::process);
    let sample = match log.as_deref().map(env_probe::sniff_file) {
        Some(Ok(s)) => Some(s),
        Some(Err(e)) => {
            eprintln!("log sample: {e}");
            return ExitCode::from(1);
        }
        None => None,
    };
    let plan = matrix::plan(&matrix::Inputs { elf: &elf, proc: proc.as_ref(), host: &host, log: sample.as_ref(), proxy });
    if text {
        println!("recommended: {}", plan.recommended_sensors.join(", "));
        for s in &plan.sensors {
            println!("{:30} {:?}  {}", s.name, s.status, s.note);
        }
        for l in &plan.limitations {
            println!("limitation: {l}");
        }
    } else {
        let v = json!({"binary": path, "elf": elf, "process": proc, "host": host, "log_sample": sample, "plan": plan});
        println!("{v}");
    }
    ExitCode::SUCCESS
}
