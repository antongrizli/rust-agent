//! Pure strategy selection from measured facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    Preload,
    PreloadTls,
    StaticMemfd,
    Tower,
    EbpfOpenssl,
    EbpfRustls,
    EbpfTcp,
}

impl Strategy {
    pub fn name(self) -> &'static str {
        match self {
            Strategy::Preload => "ld_preload",
            Strategy::PreloadTls => "ld_preload_tls",
            Strategy::StaticMemfd => "static_memfd",
            Strategy::Tower => "tower_events",
            Strategy::EbpfOpenssl => "ebpf_openssl",
            Strategy::EbpfRustls => "ebpf_rustls_ring",
            Strategy::EbpfTcp => "ebpf_tcp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Auto,
    Preload,
    Tower,
    Ebpf,
}

#[derive(Debug, Default, Clone)]
pub struct Facts {
    pub pt_interp: bool,
    pub libc_io: bool,
    pub libssl: bool,
    pub boringssl: bool,
    pub rustls_ring: bool,
    pub postgres: bool,
    pub redis: bool,
    pub mysql: bool,
    pub nats: bool,
    pub kafka: bool,
    pub rabbitmq: bool,
    pub mongodb: bool,
    pub cql: bool,
    pub websocket: bool,
    pub grpc: bool,
    pub tower_markers: bool,
    pub bpf_ok: bool,
    pub preload_lib: bool,
    pub tls_preload_lib: bool,
    pub static_sensor_blob: bool,
    pub tower_bin: bool,
    pub bpftrace: bool,
    pub ring_uprobe: bool,
}

pub fn select(f: &Facts, mode: Mode) -> Vec<Strategy> {
    let preload = f.pt_interp && f.libc_io && f.preload_lib;
    let preload_tls = f.pt_interp
        && f.tls_preload_lib
        && (f.libssl || f.boringssl || f.rustls_ring || f.postgres || f.redis || f.mysql || f.nats || f.kafka || f.rabbitmq || f.mongodb || f.cql || f.websocket || f.grpc);
    let tower = f.tower_markers && f.tower_bin;
    let openssl_ok = f.bpf_ok && f.libssl && (f.ring_uprobe || f.bpftrace);
    let rustls_ok = f.bpf_ok && f.rustls_ring && f.ring_uprobe;
    let bpftrace_ok = f.bpf_ok && f.bpftrace;
    let mut out = vec![];
    if matches!(mode, Mode::Auto | Mode::Preload) && preload {
        out.push(Strategy::Preload);
    }
    // Unprivileged launch-time TLS preload when eBPF is unavailable (or explicit preload mode).
    let tls_capture = preload_tls && (mode == Mode::Preload || (mode == Mode::Auto && !openssl_ok && !rustls_ok));
    if tls_capture {
        out.push(Strategy::PreloadTls);
    }
    let static_memfd = !f.pt_interp
        && f.static_sensor_blob
        && (mode == Mode::Preload || (mode == Mode::Auto && !openssl_ok && !rustls_ok));
    if static_memfd {
        out.push(Strategy::StaticMemfd);
    }
    let ebpf_tls = matches!(mode, Mode::Auto | Mode::Ebpf) && (openssl_ok || rustls_ok);
    // Avoid duplicate spans in Auto mode when TLS plaintext capture is already active.
    if (mode == Mode::Tower || (mode == Mode::Auto && !tls_capture && !static_memfd && !ebpf_tls)) && tower {
        out.push(Strategy::Tower);
    }
    match mode {
        Mode::Ebpf => {
            if openssl_ok {
                out.push(Strategy::EbpfOpenssl);
            } else if rustls_ok {
                out.push(Strategy::EbpfRustls);
            } else if bpftrace_ok {
                out.push(Strategy::EbpfTcp);
            }
        }
        Mode::Auto => {
            // Automatic mode adds eBPF for TLS plaintext, or where preload cannot load.
            if openssl_ok {
                out.push(Strategy::EbpfOpenssl);
            } else if rustls_ok {
                out.push(Strategy::EbpfRustls);
            } else if !f.pt_interp && bpftrace_ok {
                out.push(Strategy::EbpfTcp);
            }
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dynamic() -> Facts {
        Facts { pt_interp: true, libc_io: true, preload_lib: true, tower_bin: true, bpftrace: true, ..Default::default() }
    }

    #[test]
    fn plain_dynamic_uses_preload() {
        assert_eq!(select(&dynamic(), Mode::Auto), [Strategy::Preload]);
    }

    #[test]
    fn openssl_with_bpf_adds_uprobes() {
        let f = Facts { libssl: true, bpf_ok: true, ..dynamic() };
        assert_eq!(select(&f, Mode::Auto), [Strategy::Preload, Strategy::EbpfOpenssl]);
        let f = Facts { bpf_ok: false, ..f };
        assert_eq!(select(&f, Mode::Auto), [Strategy::Preload]);
    }

    #[test]
    fn tower_markers_enable_tower() {
        let f = Facts { tower_markers: true, ..dynamic() };
        assert_eq!(select(&f, Mode::Auto), [Strategy::Preload, Strategy::Tower]);
        assert_eq!(select(&f, Mode::Tower), [Strategy::Tower]);
    }

    #[test]
    fn static_binary_needs_ebpf() {
        let f = Facts { pt_interp: false, bpf_ok: true, bpftrace: true, ..Default::default() };
        assert_eq!(select(&f, Mode::Auto), [Strategy::EbpfTcp]);
        let f = Facts { bpf_ok: false, ..f };
        assert!(select(&f, Mode::Auto).is_empty());
    }

    #[test]
    fn rustls_signatures_enable_ring_uprobe_on_stripped_and_static() {
        let f = Facts { rustls_ring: true, ring_uprobe: true, bpf_ok: true, ..dynamic() };
        assert_eq!(select(&f, Mode::Auto), [Strategy::Preload, Strategy::EbpfRustls]);
        assert_eq!(select(&f, Mode::Ebpf), [Strategy::EbpfRustls]);
        let static_f = Facts { pt_interp: false, libc_io: false, ..f };
        assert_eq!(select(&static_f, Mode::Auto), [Strategy::EbpfRustls]);
    }

    #[test]
    fn unprivileged_auto_selects_preload_tls_for_rustls_and_openssl() {
        let f = Facts { rustls_ring: true, tls_preload_lib: true, bpf_ok: false, ..dynamic() };
        assert_eq!(select(&f, Mode::Auto), [Strategy::Preload, Strategy::PreloadTls]);
        let ssl = Facts { libssl: true, tls_preload_lib: true, bpf_ok: false, ..dynamic() };
        assert_eq!(select(&ssl, Mode::Auto), [Strategy::Preload, Strategy::PreloadTls]);
    }

    #[test]
    fn auto_avoids_duplicate_tower_when_tls_capture_active() {
        let f = Facts { rustls_ring: true, tls_preload_lib: true, tower_markers: true, bpf_ok: false, ..dynamic() };
        assert_eq!(select(&f, Mode::Auto), [Strategy::Preload, Strategy::PreloadTls]);
        assert_eq!(select(&f, Mode::Tower), [Strategy::Tower]);
    }

    #[test]
    fn explicit_modes_restrict() {
        let f = Facts { libssl: true, bpf_ok: true, ..dynamic() };
        assert_eq!(select(&f, Mode::Preload), [Strategy::Preload]);
        assert_eq!(select(&f, Mode::Ebpf), [Strategy::EbpfOpenssl]);
    }

    #[test]
    fn boringssl_auto_selects_preload_tls() {
        let f = Facts { boringssl: true, tls_preload_lib: true, bpf_ok: false, ..dynamic() };
        assert_eq!(select(&f, Mode::Auto), [Strategy::Preload, Strategy::PreloadTls]);
    }

    #[test]
    fn static_binary_uses_static_memfd_without_bpf() {
        let f = Facts { pt_interp: false, rustls_ring: true, static_sensor_blob: true, bpf_ok: false, ..Default::default() };
        assert_eq!(select(&f, Mode::Auto), [Strategy::StaticMemfd]);
        assert_eq!(select(&f, Mode::Preload), [Strategy::StaticMemfd]);
    }
}
