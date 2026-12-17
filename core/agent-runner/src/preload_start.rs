//! Process handoff used by libagent_auto.so on dynamic Linux applications.
use std::sync::atomic::{AtomicI32, Ordering};

pub fn inherited(value: &str) -> Vec<String> {
    value
        .split([':', ' ', '\t', '\n'])
        .filter(|s| !s.is_empty() && s.rsplit('/').next() != Some("libagent_auto.so"))
        .map(str::to_owned)
        .collect()
}

// The container runtime signals PID 1. Keep the supervisor alive long enough
// to drain the child's capture channel and flush the exporter after it exits.
static CHILD: AtomicI32 = AtomicI32::new(0);
static PENDING: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward(sig: libc::c_int) {
    PENDING.store(sig, Ordering::SeqCst);
    deliver();
}

fn deliver() {
    let pid = CHILD.load(Ordering::SeqCst);
    if pid > 0 {
        let sig = PENDING.swap(0, Ordering::SeqCst);
        if sig != 0 {
            unsafe {
                libc::kill(pid, sig);
            }
        }
    }
}

pub fn install() {
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT] {
        unsafe {
            libc::signal(sig, forward as *const () as libc::sighandler_t);
        }
    }
}

pub fn child(pid: u32) {
    CHILD.store(pid as i32, Ordering::SeqCst);
    deliver();
}

#[cfg(test)]
mod tests {
    #[test]
    fn strip_bootstrap_and_preserve_preload_order() {
        assert_eq!(
            super::inherited("/a.so:/opt/rust-agent/libagent_auto.so  /b.so:libagent_auto.so"),
            ["/a.so", "/b.so"]
        );
        assert!(super::inherited("/opt/rust-agent/libagent_auto.so").is_empty());
    }
}
