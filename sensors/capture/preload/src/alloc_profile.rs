//! Rust allocations in the diagnostic cdylib only. Never log or allocate in callbacks.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Clone, Copy)]
pub enum Phase {
    Other,
    Hook,
    Build,
    Json,
}
thread_local! {
    static PHASE: Cell<Phase> = const { Cell::new(Phase::Other) };
}

pub struct Scope(Phase);
impl Scope {
    pub fn enter(phase: Phase) -> Self {
        Self(PHASE.with(|p| p.replace(phase)))
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        PHASE.with(|p| p.set(self.0));
    }
}

static CALLS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static BYTES: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static LIVE: AtomicU64 = AtomicU64::new(0);

fn added(size: usize) {
    let i = PHASE.try_with(Cell::get).unwrap_or(Phase::Other) as usize;
    CALLS[i].fetch_add(1, Relaxed);
    BYTES[i].fetch_add(size as u64, Relaxed);
    LIVE.fetch_add(size as u64, Relaxed);
}

struct Profile;
#[global_allocator]
static ALLOCATOR: Profile = Profile;

// SAFETY: all pointers and layouts are forwarded unchanged to System.
unsafe impl GlobalAlloc for Profile {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            added(layout.size());
        }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            added(layout.size());
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        unsafe { System.dealloc(p, layout) };
        LIVE.fetch_sub(layout.size() as u64, Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let new = unsafe { System.realloc(p, layout, size) };
        if !new.is_null() {
            LIVE.fetch_sub(layout.size() as u64, Relaxed);
            added(size);
        }
        new
    }
}

pub fn snapshot() -> serde_json::Value {
    let live = LIVE.load(Relaxed);
    let calls = CALLS.each_ref().map(|n| n.load(Relaxed));
    let bytes = BYTES.each_ref().map(|n| n.load(Relaxed));
    serde_json::json!({"live":live,"calls":calls,"bytes":bytes})
}
