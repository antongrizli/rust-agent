//! Diagnostic build only. Process-wide wall time, including preemption.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

#[derive(Default)]
pub struct Timer {
    calls: AtomicU64,
    ns: AtomicU64,
}
impl Timer {
    pub fn measure<T>(&self, f: impl FnOnce() -> T) -> T {
        let start = Instant::now();
        let result = f();
        let elapsed = start.elapsed().as_nanos() as u64;
        self.calls.fetch_add(1, Relaxed);
        self.ns.fetch_add(elapsed, Relaxed);
        result
    }
    fn value(&self) -> serde_json::Value {
        serde_json::json!({"calls":self.calls.load(Relaxed),"wall_ns":self.ns.load(Relaxed)})
    }
}
use std::sync::LazyLock;
pub static COOKIE: LazyLock<Timer> = LazyLock::new(Timer::default);
pub static LOCK: LazyLock<Timer> = LazyLock::new(Timer::default);
pub static ADDRESS: LazyLock<Timer> = LazyLock::new(Timer::default);
pub static BUSY: AtomicU64 = AtomicU64::new(0);

pub fn snapshot() -> serde_json::Value {
    serde_json::json!({"cookie":COOKIE.value(),"lock":LOCK.value(),
        "address":ADDRESS.value(),"contended":BUSY.load(Relaxed)})
}
