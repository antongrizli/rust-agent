//! Pure strategy selection from measured facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    Preload,
    Tower,
    EbpfOpenssl,
    EbpfTcp,
}

impl Strategy {
    pub fn name(self) -> &'static str {
        match self {
            Strategy::Preload => "ld_preload",
            Strategy::Tower => "tower_events",
            Strategy::EbpfOpenssl => "ebpf_openssl",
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
    pub tower_markers: bool,
    pub bpf_ok: bool,
    pub preload_lib: bool,
    pub tower_bin: bool,
    pub bpftrace: bool,
}

pub fn select(f: &Facts, mode: Mode) -> Vec<Strategy> {
    let preload = f.pt_interp && f.libc_io && f.preload_lib;
    let tower = f.tower_markers && f.tower_bin;
    let ebpf = f.bpf_ok && f.bpftrace;
    let ebpf_kind = if f.libssl { Strategy::EbpfOpenssl } else { Strategy::EbpfTcp };
    let mut out = vec![];
    if matches!(mode, Mode::Auto | Mode::Preload) && preload {
        out.push(Strategy::Preload);
    }
    if matches!(mode, Mode::Auto | Mode::Tower) && tower {
        out.push(Strategy::Tower);
    }
    if ebpf {
        match mode {
            Mode::Ebpf => out.push(ebpf_kind),
            // Automatic mode adds eBPF for TLS plaintext, or where preload cannot load.
            Mode::Auto if f.libssl => out.push(Strategy::EbpfOpenssl),
            Mode::Auto if !f.pt_interp => out.push(Strategy::EbpfTcp),
            _ => {}
        }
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
    fn explicit_modes_restrict() {
        let f = Facts { libssl: true, bpf_ok: true, ..dynamic() };
        assert_eq!(select(&f, Mode::Preload), [Strategy::Preload]);
        assert_eq!(select(&f, Mode::Ebpf), [Strategy::EbpfOpenssl]);
    }
}
