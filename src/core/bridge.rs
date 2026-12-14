//! Dynamic runtime bridge between async Rust tasks (`scope`) and `libtls_preload.so`.
//!
//! When the process is launched under `rust-agent-run` with `libtls_preload.so` in
//! `LD_PRELOAD`, this bridge resolves the C ABI hooks via `dlsym(RTLD_DEFAULT, ...)`
//! once and synchronizes the active W3C `(trace_id, span_id, flags)` into the native
//! thread-local slot on every `Future::poll` boundary.
//!
//! When `libtls_preload.so` is NOT loaded (e.g., standalone unit tests or SDK-only runs),
//! all operations are cheap no-ops.

use std::ffi::{c_char, c_int};
use std::sync::OnceLock;

use crate::context::Context;
use crate::span::Record;

type SetContextFn = unsafe extern "C" fn(*const c_char, *const c_char, u8);
type ClearContextFn = unsafe extern "C" fn();
type GetContextFn = unsafe extern "C" fn(*mut c_char, *mut c_char, *mut u8) -> c_int;
type EmitSpanFn = unsafe extern "C" fn(*const c_char, usize) -> c_int;
type SetSdkModeFn = unsafe extern "C" fn(u32);

pub const SDK_MODE_POSTGRES: u32 = 1;
pub const SDK_MODE_REDIS: u32 = 2;

struct PreloadApi {
    set_context: Option<SetContextFn>,
    clear_context: Option<ClearContextFn>,
    get_context: Option<GetContextFn>,
    emit_span: Option<EmitSpanFn>,
    set_sdk_mode: Option<SetSdkModeFn>,
}

static API: OnceLock<PreloadApi> = OnceLock::new();

#[cfg(unix)]
fn resolve() -> &'static PreloadApi {
    API.get_or_init(|| unsafe {
        let lookup = |sym: &[u8]| -> *mut libc::c_void {
            libc::dlsym(libc::RTLD_DEFAULT, sym.as_ptr().cast())
        };
        let p_set = lookup(b"rust_agent_set_context\0");
        let p_clr = lookup(b"rust_agent_clear_context\0");
        let p_get = lookup(b"rust_agent_get_context\0");
        let p_emit = lookup(b"rust_agent_emit_span\0");
        let p_mode = lookup(b"rust_agent_set_sdk_mode\0");
        PreloadApi {
            set_context: if p_set.is_null() { None } else { Some(std::mem::transmute(p_set)) },
            clear_context: if p_clr.is_null() { None } else { Some(std::mem::transmute(p_clr)) },
            get_context: if p_get.is_null() { None } else { Some(std::mem::transmute(p_get)) },
            emit_span: if p_emit.is_null() { None } else { Some(std::mem::transmute(p_emit)) },
            set_sdk_mode: if p_mode.is_null() { None } else { Some(std::mem::transmute(p_mode)) },
        }
    })
}

#[cfg(not(unix))]
fn resolve() -> &'static PreloadApi {
    API.get_or_init(|| PreloadApi {
        set_context: None,
        clear_context: None,
        get_context: None,
        emit_span: None,
        set_sdk_mode: None,
    })
}

/// Returns `true` when `libtls_preload.so` is loaded and exposes the context bridge.
pub fn is_preload_active() -> bool {
    resolve().set_context.is_some()
}

/// Saved previous thread-local context restored on drop (supports nested `within()` polls).
struct Saved {
    trace_id: [c_char; 33],
    span_id: [c_char; 17],
    flags: u8,
}

/// RAII guard that publishes a `Context` to `libtls_preload.so`'s thread-local slot
/// for the exact duration of a `Future::poll` and restores the previous value on drop.
pub struct PollGuard {
    active: bool,
    prev: Option<Saved>,
}

impl PollGuard {
    #[inline]
    pub fn enter(ctx: &Context) -> Self {
        let api = resolve();
        let Some(set_fn) = api.set_context else {
            return Self { active: false, prev: None };
        };
        let prev = api.get_context.and_then(|get_fn| {
            let mut trace_id = [0 as c_char; 33];
            let mut span_id = [0 as c_char; 17];
            let mut flags = 0u8;
            let had = unsafe { get_fn(trace_id.as_mut_ptr(), span_id.as_mut_ptr(), &mut flags) };
            (had != 0).then_some(Saved { trace_id, span_id, flags })
        });

        let mut tid_buf = [0u8; 33];
        let mut sid_buf = [0u8; 17];
        encode_hex_into(&ctx.trace_id, &mut tid_buf[..32]);
        encode_hex_into(&ctx.span_id, &mut sid_buf[..16]);
        unsafe {
            set_fn(
                tid_buf.as_ptr().cast(),
                sid_buf.as_ptr().cast(),
                ctx.flags & 0x01,
            );
        }
        Self { active: true, prev }
    }
}

impl Drop for PollGuard {
    #[inline]
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let api = resolve();
        if let Some(prev) = &self.prev {
            if let Some(set_fn) = api.set_context {
                unsafe {
                    set_fn(prev.trace_id.as_ptr(), prev.span_id.as_ptr(), prev.flags);
                }
            }
        } else if let Some(clear_fn) = api.clear_context {
            unsafe { clear_fn() };
        }
    }
}

/// Notifies `libtls_preload.so` that the SDK is emitting spans for the given protocol
/// bitmask (`SDK_MODE_POSTGRES`, `SDK_MODE_REDIS`) so duplicate raw wire spans are suppressed.
pub fn notify_sdk_mode(mask: u32) {
    if let Some(f) = resolve().set_sdk_mode {
        unsafe { f(mask) };
    }
}

/// Sends a completed span record directly into `libtls_preload.so`'s event FIFO so
/// `rust-agent-run` batches and exports it alongside wire-captured spans.
/// Returns `true` if delivered to `libtls_preload.so`, `false` if not loaded.
pub fn emit_record(record: &Record) -> bool {
    let Some(emit_fn) = resolve().emit_span else {
        return false;
    };
    let Ok(json) = serde_json::to_string(record) else {
        return false;
    };
    unsafe { emit_fn(json.as_ptr().cast(), json.len()) > 0 }
}

#[inline]
fn encode_hex_into(src: &[u8], dst: &mut [u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in src.iter().enumerate() {
        dst[i * 2] = HEX[(b >> 4) as usize];
        dst[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_without_preload_library() {
        assert!(!is_preload_active());
        let ctx = Context::child(None);
        let _g = PollGuard::enter(&ctx);
    }
}
