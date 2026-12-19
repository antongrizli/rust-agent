//! Pure unprivileged strategy selection from measured ELF & sensor facts (no eBPF).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    Preload,
    PreloadTls,
    StaticMemfd,
    Tower,
}

impl Strategy {
    pub fn name(self) -> &'static str {
        match self {
            Strategy::Preload => "ld_preload",
            Strategy::PreloadTls => "ld_preload_tls",
            Strategy::StaticMemfd => "static_memfd",
            Strategy::Tower => "tower_events",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Auto,
    Preload,
    Tower,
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
    pub mqtt: bool,
    pub tds: bool,
    pub websocket: bool,
    pub grpc: bool,
    pub tower_markers: bool,
    pub preload_lib: bool,
    pub tls_preload_lib: bool,
    pub static_sensor_blob: bool,
    pub tower_bin: bool,
}

pub fn select(f: &Facts, mode: Mode) -> Vec<Strategy> {
    let preload = f.pt_interp && f.libc_io && f.preload_lib;
    let preload_tls = f.pt_interp
        && f.tls_preload_lib
        && (f.libssl
            || f.boringssl
            || f.rustls_ring
            || f.postgres
            || f.redis
            || f.mysql
            || f.nats
            || f.kafka
            || f.rabbitmq
            || f.mongodb
            || f.cql
            || f.mqtt
            || f.tds
            || f.websocket
            || f.grpc);
    let static_memfd = !f.pt_interp && f.static_sensor_blob;
    let tower = f.tower_markers && f.tower_bin;
    let mut out = vec![];
    if matches!(mode, Mode::Auto | Mode::Preload) && preload {
        out.push(Strategy::Preload);
    }
    let tls_capture = matches!(mode, Mode::Auto | Mode::Preload) && preload_tls;
    if tls_capture {
        out.push(Strategy::PreloadTls);
    }
    let static_capture = matches!(mode, Mode::Auto | Mode::Preload) && static_memfd;
    if static_capture {
        out.push(Strategy::StaticMemfd);
    }
    // Avoid duplicate spans in Auto mode when TLS/static capture is already active.
    if (mode == Mode::Tower || (mode == Mode::Auto && !tls_capture && !static_capture)) && tower {
        out.push(Strategy::Tower);
    }
    out
}

// Rosetta executes translated system calls on the ARM kernel. The x86
// static sensor requires an x86 kernel ABI for its seccomp/SIGSYS path.
pub fn rosetta_mapping(maps: &str) -> bool {
    maps.lines().any(|line| line.split_whitespace().last() == Some("/run/rosetta/rosetta"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_a_rosetta_runtime_mapping_rules_out_static_capture() {
        assert!(super::rosetta_mapping("1000-2000 r-xp 0 00:01 2 /run/rosetta/rosetta\n"));
        assert!(!super::rosetta_mapping("1000-2000 r-xp 0 00:01 2 /app/rosetta\n"));
        assert!(!super::rosetta_mapping(""));
    }

    use super::*;

    fn dynamic() -> Facts {
        Facts { pt_interp: true, libc_io: true, preload_lib: true, tower_bin: true, ..Default::default() }
    }

    #[test]
    fn plain_dynamic_uses_preload() {
        assert_eq!(select(&dynamic(), Mode::Auto), [Strategy::Preload]);
    }

    #[test]
    fn tower_markers_enable_tower() {
        let f = Facts { tower_markers: true, ..dynamic() };
        assert_eq!(select(&f, Mode::Auto), [Strategy::Preload, Strategy::Tower]);
        assert_eq!(select(&f, Mode::Tower), [Strategy::Tower]);
    }

    #[test]
    fn unprivileged_auto_selects_preload_tls_for_rustls_and_openssl() {
        let f = Facts { rustls_ring: true, tls_preload_lib: true, ..dynamic() };
        assert_eq!(select(&f, Mode::Auto), [Strategy::Preload, Strategy::PreloadTls]);
        let ssl = Facts { libssl: true, tls_preload_lib: true, ..dynamic() };
        assert_eq!(select(&ssl, Mode::Auto), [Strategy::Preload, Strategy::PreloadTls]);
    }

    #[test]
    fn auto_avoids_duplicate_tower_when_tls_capture_active() {
        let f = Facts { rustls_ring: true, tls_preload_lib: true, tower_markers: true, ..dynamic() };
        assert_eq!(select(&f, Mode::Auto), [Strategy::Preload, Strategy::PreloadTls]);
        assert_eq!(select(&f, Mode::Tower), [Strategy::Tower]);
    }

    #[test]
    fn boringssl_auto_selects_preload_tls() {
        let f = Facts { boringssl: true, tls_preload_lib: true, ..dynamic() };
        assert_eq!(select(&f, Mode::Auto), [Strategy::Preload, Strategy::PreloadTls]);
    }

    #[test]
    fn static_binary_uses_static_memfd_without_privileges() {
        let f = Facts { pt_interp: false, rustls_ring: true, static_sensor_blob: true, ..Default::default() };
        assert_eq!(select(&f, Mode::Auto), [Strategy::StaticMemfd]);
        assert_eq!(select(&f, Mode::Preload), [Strategy::StaticMemfd]);
        let no_blob = Facts { static_sensor_blob: false, ..f };
        assert!(select(&no_blob, Mode::Auto).is_empty());
    }
}
