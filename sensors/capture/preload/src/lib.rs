//! Linux preload adapter. The core stays portable.
#![cfg(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")))]
#[cfg(feature = "alloc-profile")]
mod alloc_profile;
mod config;
mod exchange;
mod framing;
mod hooks;
#[cfg(feature = "io-profile")]
mod hooks_profile;
mod logging;
mod metrics;
mod settings;
mod standalone;
mod tls;
use libc::{c_int, sockaddr, socklen_t};
use rust_agent::span::Kind;
use std::sync::OnceLock;

type Accept = unsafe extern "C" fn(c_int, *mut sockaddr, *mut socklen_t, c_int) -> c_int;
type Connect = unsafe extern "C" fn(c_int, *const sockaddr, socklen_t) -> c_int;

thread_local! {
    static OBSERVING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn preserve_errno(f: impl FnOnce()) {
    // The caller must still see EINPROGRESS for a nonblocking connection.
    unsafe {
        let errno = libc::__errno_location();
        let saved = *errno;
        // The exporter and runtime can themselves call libc during initialization.
        let _ = OBSERVING.try_with(|active| {
            if !active.replace(true) {
                #[cfg(feature = "alloc-profile")]
                let _scope = alloc_profile::Scope::enter(alloc_profile::Phase::Hook);
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
                active.set(false);
            }
        });
        *errno = saved;
    }
}

/// # Safety
/// Caller must supply the arguments required by glibc accept4.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn accept4(
    fd: c_int,
    address: *mut sockaddr,
    length: *mut socklen_t,
    flags: c_int,
) -> c_int {
    static NEXT: OnceLock<Option<Accept>> = OnceLock::new();
    let accept = NEXT.get_or_init(|| unsafe {
        let ptr = libc::dlsym(libc::RTLD_NEXT, c"accept4".as_ptr());
        (!ptr.is_null()).then(|| std::mem::transmute::<*mut libc::c_void, Accept>(ptr))
    });
    let Some(accept) = accept else {
        unsafe { *libc::__errno_location() = libc::ENOSYS };
        return -1;
    };
    let result = unsafe { accept(fd, address, length, flags) };
    if result >= 0 {
        preserve_errno(|| hooks::register(result, Kind::Server, None, 0));
    }
    result
}

/// # Safety
/// Caller must supply the arguments required by glibc connect.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn connect(fd: c_int, address: *const sockaddr, length: socklen_t) -> c_int {
    static NEXT: OnceLock<Option<Connect>> = OnceLock::new();
    let connect = NEXT.get_or_init(|| unsafe {
        let ptr = libc::dlsym(libc::RTLD_NEXT, c"connect".as_ptr());
        (!ptr.is_null()).then(|| std::mem::transmute::<*mut libc::c_void, Connect>(ptr))
    });
    let Some(connect) = connect else {
        unsafe { *libc::__errno_location() = libc::ENOSYS };
        return -1;
    };
    let started = std::time::Instant::now();
    let result = unsafe { connect(fd, address, length) };
    let errno = if result == 0 {
        0
    } else {
        unsafe { *libc::__errno_location() }
    };
    preserve_errno(|| hooks::register(fd, Kind::Client, Some((started, started.elapsed())), errno));
    result
}
