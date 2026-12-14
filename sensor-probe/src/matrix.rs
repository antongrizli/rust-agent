//! Deterministic sensor selection from measured properties.
use crate::{elf::ElfInfo, env_probe::{HostInfo, LogSample, ProcInfo}};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ready,
    Candidate,
    Conditional,
    RequiresPrivileges,
    Unavailable,
}

#[derive(Debug, Serialize)]
pub struct Sensor {
    pub name: &'static str,
    pub status: Status,
    pub note: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Plan {
    pub sensors: Vec<Sensor>,
    pub recommended_sensors: Vec<&'static str>,
    pub limitations: Vec<&'static str>,
}

pub struct Inputs<'a> {
    pub elf: &'a ElfInfo,
    pub proc: Option<&'a ProcInfo>,
    pub host: &'a HostInfo,
    pub log: Option<&'a LogSample>,
    pub proxy: bool,
}

pub fn plan(i: &Inputs) -> Plan {
    use Status::*;
    let e = i.elf;
    let dynamic = e.has_pt_interp && !e.libc_io_imports.is_empty();
    let proxy = i.proxy
        || i.proc.is_some_and(|p| p.env_flags.iter().any(|f| f.to_ascii_lowercase().ends_with("_proxy")));
    let marker = |m: &str| e.markers.get(m).copied().unwrap_or(false);
    let tower_log = i.log.is_some_and(|l| l.complete_http_events > 0);
    let tower_static = marker("tower_http::trace::on_response");
    let rust_syms: usize = e.rust_symbols.values().sum();
    let tracing_ok = i.host.tracefs_accessible || i.host.perf_event_paranoid.is_some_and(|p| p <= 1);
    let privileged = i.host.perf_event_paranoid.is_some_and(|p| p <= 1);
    let openssl = e.dt_needed.iter().any(|n| n.starts_with("libssl")) || i.proc.is_some_and(|p| p.has_libssl);
    let mut s = vec![];
    let mut add = |name, status, note| s.push(Sensor { name, status, note });
    add("tower_events",
        if tower_log { Ready } else if tower_static { Candidate } else { Unavailable },
        "NDJSON on_response events from the application's own TraceLayer and subscriber");
    add("tower_events_w3c",
        if i.log.is_some_and(|l| l.w3c_fields > 0) { Ready } else { Unavailable },
        "needs application-published traceparent fields");
    add("ld_preload_tcp_tls_meta", if dynamic { Ready } else { Unavailable },
        "libc socket calls; needs PT_INTERP, absent on static-pie");
    add("ld_preload_http1_plaintext", if dynamic { Ready } else { Unavailable },
        "plaintext HTTP/1.1 only, e.g. behind a TLS terminator");
    add("ld_preload_https_proxy_leg",
        if !dynamic { Unavailable } else if proxy { Ready } else { Conditional },
        "client leg through a configured HTTP proxy");
    add("ld_preload_openssl", if dynamic && openssl { Ready } else { Unavailable },
        "dynamic libssl only; rustls ciphertext is not readable");
    add("uprobes_rust_symbols",
        if rust_syms == 0 { Unavailable } else if tracing_ok { Conditional } else { RequiresPrivileges },
        "depends on .symtab, degraded by inlining and LTO");
    let bpf_ok = i.host.bpf_fs_accessible && i.host.tracefs_accessible;
    let ring_sig = (e.rustls_ring_offsets.contains_key("aes_gcm_enc_kernel")
        && e.rustls_ring_offsets.contains_key("aes_gcm_dec_kernel"))
        || (e.rustls_ring_offsets.contains_key("chacha20_poly1305_seal")
            && e.rustls_ring_offsets.contains_key("chacha20_poly1305_open"))
        || (e.rustls_ring_offsets.contains_key("aesni_gcm_encrypt")
            && e.rustls_ring_offsets.contains_key("aesni_gcm_decrypt"))
        || (e.rustls_ring_offsets.contains_key("chacha20_poly1305_seal_sse41")
            && e.rustls_ring_offsets.contains_key("chacha20_poly1305_open_sse41"));
    add("ebpf_rustls_ring_sig",
        if !ring_sig { Unavailable } else if bpf_ok { Ready } else { RequiresPrivileges },
        "AArch64 ring AES-GCM code-signature uprobe; works without symbols");
    add("ebpf_kernel_tcp", if bpf_ok { Ready } else { RequiresPrivileges },
        "kernel level, independent of binary build");
    add("perf_eh_frame_unwind",
        if !e.has_eh_frame { Unavailable } else if privileged { Ready } else { RequiresPrivileges },
        "sampling only, no request identity");
    let order = ["tower_events_w3c", "tower_events", "ebpf_rustls_ring_sig",
        "ld_preload_https_proxy_leg", "ld_preload_http1_plaintext", "ld_preload_tcp_tls_meta",
        "ebpf_kernel_tcp"];
    let recommended = order
        .iter()
        .copied()
        .filter(|n| s.iter().any(|x| x.name == *n && x.status == Ready))
        .collect();
    let mut limitations = vec![];
    if !tower_log && !(ring_sig && bpf_ok) {
        limitations.push("direct_https_request_boundaries_unavailable_without_tower_events");
    }
    limitations.push("in_process_server_to_client_async_correlation");
    if !e.has_pt_interp {
        limitations.push("ld_preload_not_loaded_on_static_binary");
    }
    Plan { sensors: s, recommended_sensors: recommended, limitations }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::{parse, tests::image};

    fn status(p: &Plan, n: &str) -> Status {
        p.sensors.iter().find(|s| s.name == n).unwrap().status
    }

    #[test]
    fn static_binary_loses_preload() {
        let e = parse(&image(false, &[])).unwrap();
        let p = plan(&Inputs { elf: &e, proc: None, host: &HostInfo::default(), log: None, proxy: true });
        assert_eq!(status(&p, "ld_preload_tcp_tls_meta"), Status::Unavailable);
        assert_eq!(status(&p, "tower_events"), Status::Candidate);
        assert_eq!(status(&p, "ebpf_kernel_tcp"), Status::RequiresPrivileges);
        assert!(p.limitations.contains(&"ld_preload_not_loaded_on_static_binary"));
    }

    #[test]
    fn log_sample_makes_tower_ready_first() {
        let e = parse(&image(true, &["libc.so.6"])).unwrap();
        let log = LogSample { lines: 3, tower_on_response: 3, complete_http_events: 3, w3c_fields: 3 };
        let host = HostInfo { bpf_fs_accessible: true, tracefs_accessible: true, ..Default::default() };
        let p = plan(&Inputs { elf: &e, proc: None, host: &host, log: Some(&log), proxy: false });
        assert_eq!(p.recommended_sensors[..2], ["tower_events_w3c", "tower_events"]);
        assert_eq!(status(&p, "ld_preload_https_proxy_leg"), Status::Unavailable); // no libc io imports in synthetic ELF
    }
}
