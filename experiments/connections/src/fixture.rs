//! Opt-in loopback experiment, limited to sequential request/response exchanges.
use crate::{
    request::{self, Request},
    span::{Completed, Outcome, Role},
    status::Phase,
};
use libc::{c_int, c_void, iovec};
use std::sync::{Mutex, OnceLock};

struct Socket {
    id: u64,
    role: Role,
    phase: Phase,
    request: Request,
    server: Option<std::net::SocketAddrV4>,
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
        request: Request::default(),
        server: None,
        id,
    });
}

fn endpoint(fd: c_int, local: bool) -> Option<std::net::SocketAddrV4> {
    let mut addr = unsafe { std::mem::zeroed::<libc::sockaddr_in>() };
    let mut len = size_of_val(&addr) as libc::socklen_t;
    let lookup = if local {
        libc::getsockname
    } else {
        libc::getpeername
    };
    let result = unsafe { lookup(fd, (&mut addr as *mut libc::sockaddr_in).cast(), &mut len) };
    if result != 0 || len as usize != size_of_val(&addr) || addr.sin_family != libc::AF_INET as u16
    {
        return None;
    }
    let ip = std::net::Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes());
    (ip == std::net::Ipv4Addr::LOCALHOST)
        .then(|| std::net::SocketAddrV4::new(ip, u16::from_be(addr.sin_port)))
}

enum Direction<'a> {
    Incoming(&'a mut Request),
    Request(&'a mut Request),
    Response(&'a mut Phase),
}

impl Direction<'_> {
    fn limit(&self) -> usize {
        match self {
            Self::Incoming(_) => crate::traceparent::BUDGET,
            Self::Request(_) => request::LIMIT,
            Self::Response(_) => 13,
        }
    }

    fn feed(&mut self, data: &[u8]) -> Option<Completed> {
        match self {
            Self::Incoming(request) => {
                request.feed_incoming(data);
                None
            }
            Self::Request(request) => {
                request.feed(data);
                None
            }
            Self::Response(phase) => phase.response_io(data),
        }
    }
}

enum Io {
    Receive,
    Send,
    Eof,
}

fn observe(fd: c_int, event: Io, consume: impl FnOnce(Direction<'_>) -> Option<Completed>) {
    let Some(slot) = SOCKETS.get(fd as usize) else {
        return;
    };
    let Ok(mut entry) = slot.lock() else { return };
    let Some(socket) = entry.as_mut() else { return };
    if cookie(fd) != Some(socket.id) {
        *entry = None;
        return;
    }
    // Only the isolated IPv4 loopback fixture is eligible, in both directions.
    let Some(peer) = endpoint(fd, false) else {
        return;
    };
    let server = match socket.role {
        Role::Client => peer,
        Role::Server => {
            let Some(local) = endpoint(fd, true) else {
                return;
            };
            local
        }
    };
    // A server-side read EOF may be an ordinary half-close after a full request.
    if matches!((&event, socket.role), (Io::Eof, Role::Server)) {
        return;
    }
    if matches!(
        (&event, socket.role),
        (Io::Receive, Role::Server) | (Io::Send, Role::Client)
    ) {
        if matches!(socket.phase, Phase::Waiting) {
            socket.request = Request::default();
        }
        socket.server = Some(server);
        socket.phase.request_io();
        consume(match socket.role {
            Role::Server => Direction::Incoming(&mut socket.request),
            Role::Client => Direction::Request(&mut socket.request),
        });
        if let Role::Server = socket.role
            && let Some(parent) = socket.request.parent()
            && let Phase::Prefix { start, .. } = &mut socket.phase
            && let Some(context) = &mut start.context
        {
            context.inherit(parent);
        }
        return;
    }
    if matches!(socket.phase, Phase::Waiting) {
        return;
    }
    let completed = match event {
        Io::Eof => socket.phase.interrupt(Outcome::UnexpectedEof),
        _ => consume(Direction::Response(&mut socket.phase)),
    };
    let Some(span) = completed else {
        return;
    };
    let role = socket.role;
    let request = std::mem::take(&mut socket.request);
    drop(entry);
    span.emit(role, server, &request);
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
// byte count. The matching limit depends on the direction of the exchange.
#[unsafe(no_mangle)]
unsafe extern "C" fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize {
    let original = next!(c"recv", Receive);
    let n = unsafe { original(fd, buf, len, flags) };
    if n >= 0 && len > 0 && flags & (libc::MSG_PEEK | libc::MSG_TRUNC) == 0 {
        crate::preserve_errno(|| {
            let event = if n == 0 { Io::Eof } else { Io::Receive };
            observe(fd, event, |mut state| {
                state.feed(unsafe {
                    std::slice::from_raw_parts(buf.cast(), (n as usize).min(state.limit()))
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
            observe(fd, Io::Send, |mut state| {
                state.feed(unsafe {
                    std::slice::from_raw_parts(buf.cast(), (n as usize).min(state.limit()))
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
            observe(fd, Io::Send, |mut state| {
                let mut left = (n as usize).min(state.limit());
                for part in unsafe { std::slice::from_raw_parts(vec, count as usize) } {
                    let size = part.iov_len.min(left);
                    if size == 0 {
                        continue;
                    }
                    let bytes = unsafe { std::slice::from_raw_parts(part.iov_base.cast(), size) };
                    if let Some(span) = state.feed(bytes) {
                        return Some(span);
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

// Remove state before Linux can recycle the descriptor. Only the fixture's
// loopback requests have a cached server endpoint. Never wait on a busy slot.
fn detach(fd: c_int) -> Option<Socket> {
    let mut slot = SOCKETS.get(fd as usize)?.try_lock().ok()?;
    let socket = slot.take()?;
    (socket.server.is_some() && cookie(fd) == Some(socket.id)).then_some(socket)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn close(fd: c_int) -> c_int {
    type Close = unsafe extern "C" fn(c_int) -> c_int;
    let original = next!(c"close", Close);
    let mut pending = None;
    crate::preserve_errno(|| pending = detach(fd));
    let result = unsafe { original(fd) };
    if result == 0
        && let Some(mut socket) = pending
        && let Some(server) = socket.server
        && socket.request.path().is_some()
        && let Some(span) = socket.phase.interrupt(Outcome::Dropped)
    {
        crate::preserve_errno(|| span.emit(socket.role, server, &socket.request));
    }
    result
}
