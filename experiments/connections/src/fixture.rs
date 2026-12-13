//! Opt-in loopback experiment, limited to sequential request/response exchanges.
use crate::{report, status::Phase};
use libc::{c_int, c_void, iovec};
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Copy)]
pub enum Role {
    Client,
    Server,
}

struct Socket {
    id: u64,
    role: Role,
    phase: Phase,
}

const LIMIT: usize = 1024;
static SOCKETS: [Mutex<Option<Socket>>; LIMIT] = [const { Mutex::new(None) }; LIMIT];

fn cookie(fd: c_int) -> Option<u64> {
    let mut value = 0u64;
    let mut len = size_of::<u64>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_COOKIE,
            (&mut value as *mut u64).cast(),
            &mut len,
        )
    };
    (rc == 0).then_some(value)
}

pub fn register(fd: c_int, role: Role) {
    let Some(slot) = SOCKETS.get(fd as usize) else {
        return;
    };
    let Ok(mut entry) = slot.lock() else { return };
    *entry = None;
    if std::env::var_os("RUST_AGENT_FIXTURE_HTTP").as_deref() != Some(std::ffi::OsStr::new("1")) {
        return;
    }
    let Some(id) = cookie(fd) else { return };
    *entry = Some(Socket {
        role,
        phase: Phase::default(),
        id,
    });
}

fn observe(fd: c_int, received: bool, response: impl FnOnce(&mut Phase) -> Option<u16>) {
    let Some(slot) = SOCKETS.get(fd as usize) else {
        return;
    };
    let Ok(mut entry) = slot.lock() else { return };
    let Some(socket) = entry.as_mut() else { return };
    if cookie(fd) != Some(socket.id) {
        *entry = None;
        return;
    }
    if received != matches!(socket.role, Role::Client) {
        socket.phase.request_io();
        return;
    }
    if !matches!(socket.phase, Phase::Prefix { .. }) {
        return;
    }
    // A nonblocking connect may only have completed since registration.
    let mut peer = unsafe { std::mem::zeroed::<libc::sockaddr_storage>() };
    let mut len = size_of_val(&peer) as libc::socklen_t;
    if unsafe {
        libc::getpeername(
            fd,
            (&mut peer as *mut libc::sockaddr_storage).cast(),
            &mut len,
        )
    } != 0
        || peer.ss_family != libc::AF_INET as u16
    {
        return;
    }
    let addr = unsafe { &*(&peer as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
    if addr.sin_addr.s_addr.to_ne_bytes() != [127, 0, 0, 1] {
        return;
    }
    let label: &[u8] = match (socket.role, response(&mut socket.phase)) {
        (Role::Server, Some(200)) => b"http SERVER 200\n",
        (Role::Client, Some(200)) => b"http CLIENT 200\n",
        (Role::Client, Some(503)) => b"http CLIENT 503\n",
        _ => return,
    };
    drop(entry);
    report(label);
}

type Receive = unsafe extern "C" fn(c_int, *mut c_void, usize, c_int) -> isize;
type SendBytes = unsafe extern "C" fn(c_int, *const c_void, usize, c_int) -> isize;
type WriteVec = unsafe extern "C" fn(c_int, *const iovec, c_int) -> isize;

macro_rules! next {
    ($name:literal, $signature:ty) => {{
        static NEXT: OnceLock<Option<$signature>> = OnceLock::new();
        let Some(function) = NEXT.get_or_init(|| unsafe {
            let ptr = libc::dlsym(libc::RTLD_NEXT, $name.as_ptr());
            (!ptr.is_null()).then(|| std::mem::transmute::<*mut c_void, $signature>(ptr))
        }) else {
            unsafe { *libc::__errno_location() = libc::ENOSYS };
            return -1;
        };
        function
    }};
}

// All three functions forward the original ABI and inspect only the successful
// byte count. The matcher consumes at most the first 13 bytes of a response.
#[unsafe(no_mangle)]
unsafe extern "C" fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize {
    let original = next!(c"recv", Receive);
    let n = unsafe { original(fd, buf, len, flags) };
    if n > 0 && flags & (libc::MSG_PEEK | libc::MSG_TRUNC) == 0 {
        crate::preserve_errno(|| {
            observe(fd, true, |state| {
                state.response_io(unsafe {
                    std::slice::from_raw_parts(buf.cast(), (n as usize).min(13))
                })
            })
        });
    }
    n
}

#[unsafe(no_mangle)]
unsafe extern "C" fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize {
    let original = next!(c"send", SendBytes);
    let n = unsafe { original(fd, buf, len, flags) };
    if n > 0 {
        crate::preserve_errno(|| {
            observe(fd, false, |state| {
                state.response_io(unsafe {
                    std::slice::from_raw_parts(buf.cast(), (n as usize).min(13))
                })
            })
        });
    }
    n
}

#[unsafe(no_mangle)]
unsafe extern "C" fn writev(fd: c_int, vec: *const iovec, count: c_int) -> isize {
    let original = next!(c"writev", WriteVec);
    let n = unsafe { original(fd, vec, count) };
    if n > 0 {
        crate::preserve_errno(|| {
            observe(fd, false, |state| {
                let mut left = (n as usize).min(13);
                for part in unsafe { std::slice::from_raw_parts(vec, count as usize) } {
                    let size = part.iov_len.min(left);
                    if size == 0 {
                        continue;
                    }
                    let bytes = unsafe { std::slice::from_raw_parts(part.iov_base.cast(), size) };
                    if let Some(code) = state.response_io(bytes) {
                        return Some(code);
                    }
                    left -= size;
                    if left == 0 {
                        break;
                    }
                }
                None
            })
        });
    }
    n
}
