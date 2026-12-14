//! Read-only runtime and host inspection. Never prints environment values.
use serde::Serialize;
use std::{fs, io::{BufRead, BufReader}, path::Path};

#[derive(Debug, Default, Serialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub maps_libs: Vec<String>,
    pub has_libssl: bool,
    pub has_preload_agent: bool,
    pub env_flags: Vec<String>,
    pub tokio_workers: usize,
}

#[derive(Debug, Default, Serialize)]
pub struct HostInfo {
    pub perf_event_paranoid: Option<i32>,
    pub bpf_fs_accessible: bool,
    pub tracefs_accessible: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct LogSample {
    pub lines: usize,
    pub tower_on_response: usize,
    pub complete_http_events: usize,
    pub w3c_fields: usize,
}

pub fn host() -> HostInfo {
    let readable = |p: &str| fs::read_dir(p).is_ok();
    // An unmounted tracefs is an empty directory, so require the control file.
    let tracefs = |p: &str| Path::new(p).join("uprobe_events").exists();
    HostInfo {
        perf_event_paranoid: fs::read_to_string("/proc/sys/kernel/perf_event_paranoid")
            .ok()
            .and_then(|s| s.trim().parse().ok()),
        bpf_fs_accessible: readable("/sys/fs/bpf"),
        tracefs_accessible: tracefs("/sys/kernel/debug/tracing") || tracefs("/sys/kernel/tracing"),
    }
}

pub fn process(pid: u32) -> ProcInfo {
    let mut p = ProcInfo { pid, ..Default::default() };
    if let Ok(maps) = fs::read_to_string(format!("/proc/{pid}/maps")) {
        for line in maps.lines() {
            if let Some(path) = line.split_whitespace().nth(5) {
                let name = Path::new(path).file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name.contains(".so") && !p.maps_libs.iter().any(|l| l == name) {
                    p.maps_libs.push(name.to_owned());
                }
            }
        }
    }
    p.has_libssl = p.maps_libs.iter().any(|l| l.starts_with("libssl"));
    p.has_preload_agent = p.maps_libs.iter().any(|l| l.contains("rust_agent_preload"));
    if let Ok(env) = fs::read(format!("/proc/{pid}/environ")) {
        for item in env.split(|b| *b == 0) {
            let key = item.split(|b| *b == b'=').next().unwrap_or(&[]);
            for flag in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "RUST_LOG", "LD_PRELOAD"] {
                if key == flag.as_bytes() && !p.env_flags.iter().any(|f| f == flag) {
                    p.env_flags.push(flag.to_owned());
                }
            }
        }
    }
    if let Ok(dir) = fs::read_dir(format!("/proc/{pid}/task")) {
        p.tokio_workers = dir
            .flatten()
            .filter_map(|t| fs::read_to_string(t.path().join("comm")).ok())
            .filter(|c| c.starts_with("tokio-runtime-w") || c.starts_with("tokio-rt-worker"))
            .count();
    }
    p
}

pub fn sniff<R: BufRead>(mut r: R) -> LogSample {
    use std::io::Read;
    let mut s = LogSample::default();
    let mut buf = Vec::new();
    while s.lines < 1000 {
        buf.clear();
        match (&mut r).take(65537).read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        s.lines += 1;
        if buf.len() > 65536 {
            // Drop the rest of an oversized line.
            let mut junk = Vec::new();
            let mut done = buf.ends_with(b"\n");
            while !done {
                junk.clear();
                match (&mut r).take(65536).read_until(b'\n', &mut junk) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => done = junk.ends_with(b"\n"),
                }
            }
            continue;
        }
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&buf) else { continue };
        if v["target"] != "tower_http::trace::on_response" {
            continue;
        }
        s.tower_on_response += 1;
        let (f, sp) = (&v["fields"], &v["span"]);
        if sp["method"].is_string() && sp["uri"].is_string() && sp["version"].is_string()
            && f["status"].is_number() && f["latency"].is_string()
        {
            s.complete_http_events += 1;
        }
        if sp["traceparent"].is_string() || sp["client_traceparent"].is_string() {
            s.w3c_fields += 1;
        }
    }
    s
}

pub fn sniff_file(path: &str) -> std::io::Result<LogSample> {
    Ok(sniff(BufReader::new(fs::File::open(path)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_tower_events() {
        let good = r#"{"target":"tower_http::trace::on_response","fields":{"status":200,"latency":"1 ms"},"span":{"method":"GET","uri":"/a","version":"HTTP/2.0","traceparent":"00-x"}}"#;
        let bare = r#"{"target":"tower_http::trace::on_response","fields":{"status":200},"span":{"method":"GET"}}"#;
        let input = format!("{good}\nnot json\n{bare}\n{{\"target\":\"h2::codec\"}}\n");
        let s = sniff(input.as_bytes());
        assert_eq!((s.lines, s.tower_on_response, s.complete_http_events, s.w3c_fields), (4, 2, 1, 1));
    }

    #[test]
    fn skips_oversized_lines() {
        let mut input = vec![b'x'; 200_000];
        input.push(b'\n');
        input.extend_from_slice(b"{\"target\":\"tower_http::trace::on_response\",\"fields\":{},\"span\":{}}\n");
        let s = sniff(&input[..]);
        assert_eq!((s.lines, s.tower_on_response), (2, 1));
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "requires Linux /proc/<pid>/maps")]
    fn own_process_is_readable() {
        let p = process(std::process::id());
        assert!(!p.maps_libs.is_empty());
    }
}
