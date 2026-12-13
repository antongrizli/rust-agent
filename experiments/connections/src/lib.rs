//! Linux/glibc experiment with optional synthetic HTTP status counters.
mod fixture;
mod request;
mod span;
mod status;
use agent_trace_context::traceparent;
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
compile_error!("requires Linux with glibc");

use libc::{c_int, sockaddr, socklen_t};
use std::sync::OnceLock;

type Accept = unsafe extern "C" fn(c_int, *mut sockaddr, *mut socklen_t, c_int) -> c_int;
type Connect = unsafe extern "C" fn(c_int, *const sockaddr, socklen_t) -> c_int;

fn preserve_errno(f: impl FnOnce()) {
    // The caller must still see EINPROGRESS for a nonblocking connection.
    unsafe {
        let errno = libc::__errno_location();
        let saved = *errno;
        f();
        *errno = saved;
    }
}

fn report(label: &[u8]) {
    preserve_errno(|| unsafe {
        libc::write(libc::STDERR_FILENO, label.as_ptr().cast(), label.len());
    });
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
        preserve_errno(|| fixture::register(result, span::Role::Server));
        report(b"rust-agent accept4\n");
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
    let result = unsafe { connect(fd, address, length) };
    if result == 0 || unsafe { *libc::__errno_location() } == libc::EINPROGRESS {
        preserve_errno(|| fixture::register(fd, span::Role::Client));
    }
    report(b"rust-agent connect\n");
    result
}
