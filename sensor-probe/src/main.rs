mod elf;
mod env_probe;
mod matrix;

use serde_json::json;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!("usage: sensor-probe <binary> [--pid N] [--log-sample FILE] [--http-proxy] [--format json|text]");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (mut path, mut pid, mut log, mut proxy, mut text) = (None, None, None, false, false);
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
    let elf = match elf::parse(&data) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{path}: {e}");
            return ExitCode::from(1);
        }
    };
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
