use crate::{config::Config, exchange::Exchange};
use libc::{c_int, c_void, iovec};
use rust_agent::span::Kind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex, OnceLock},
};

struct Socket {
    id: u64,
    exchange: Exchange,
}
// A dedicated lock and slot for common fds. Large descriptors share only
// the lock and use a sparse map, so an arbitrary fd cannot grow a dense vec.
const SHARDS: usize = 256;
#[derive(Default)]
struct Slots {
    direct: Option<Socket>,
    other: HashMap<c_int, Socket>,
}
impl Slots {
    fn insert(&mut self, fd: c_int, s: Socket) {
        if (fd as usize) < SHARDS {
            self.direct = Some(s)
        } else {
            self.other.insert(fd, s);
        }
    }
    fn get_mut(&mut self, fd: &c_int) -> Option<&mut Socket> {
        if (*fd as usize) < SHARDS {
            self.direct.as_mut()
        } else {
            self.other.get_mut(fd)
        }
    }
    fn remove(&mut self, fd: &c_int) -> Option<Socket> {
        if (*fd as usize) < SHARDS {
            self.direct.take()
        } else {
            self.other.remove(fd)
        }
    }
}
type Table = Mutex<Slots>;
static TABLES: LazyLock<[Table; SHARDS]> =
    LazyLock::new(|| std::array::from_fn(|_| Mutex::default()));
static CONFIG: OnceLock<Option<Config>> = OnceLock::new();

fn table(fd: c_int) -> &'static Table {
    &TABLES[fd as usize % TABLES.len()]
}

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

pub fn register(fd: c_int, kind: Kind) {
    let Some(config) = CONFIG.get_or_init(Config::load) else {
        return;
    };
    if !config.enabled(kind) {
        return;
    }
    let mut ty = 0i32;
    let mut len = size_of::<i32>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PROTOCOL,
            (&mut ty as *mut i32).cast(),
            &mut len,
        )
    } != 0
        || ty != libc::IPPROTO_TCP
    {
        return;
    }
    let Some(id) = cookie(fd) else { return };
    config.log.send(kind.into(), "registered", fd as u64, 0);
    if let Ok(mut map) = table(fd).lock() {
        map.insert(
            fd,
            Socket {
                id,
                exchange: Exchange::new(kind),
            },
        );
    }
}
enum Io {
    Receive,
    Send,
    Eof,
}

fn address(fd: c_int, local: bool) -> Option<SocketAddr> {
    let mut storage = unsafe { std::mem::zeroed::<libc::sockaddr_storage>() };
    let mut len = size_of_val(&storage) as libc::socklen_t;
    let get = if local {
        libc::getsockname
    } else {
        libc::getpeername
    };
    if unsafe {
        get(
            fd,
            (&mut storage as *mut libc::sockaddr_storage).cast(),
            &mut len,
        )
    } != 0
    {
        return None;
    }
    // The kernel fills a sockaddr_storage aligned for either address family.
    match storage.ss_family as i32 {
        libc::AF_INET if len as usize == size_of::<libc::sockaddr_in>() => {
            let a = unsafe {
                &*(&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>()
            };
            Some(
                (
                    Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()),
                    u16::from_be(a.sin_port),
                )
                    .into(),
            )
        }
        libc::AF_INET6 if len as usize == size_of::<libc::sockaddr_in6>() => {
            let a = unsafe {
                &*(&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(a.sin6_addr.s6_addr),
                u16::from_be(a.sin6_port),
                0,
                a.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

fn observe(fd: c_int, event: Io, consume: impl FnOnce(&mut dyn FnMut(&[u8]) -> bool) -> bool) {
    let Some(Some(config)) = CONFIG.get() else {
        return;
    };
    let Ok(mut map) = table(fd).lock() else {
        return;
    };
    let Some(socket) = map.get_mut(&fd) else {
        return;
    };
    let x = &mut socket.exchange;
    let kind = x.kind;
    if matches!(event, Io::Eof) && kind == Kind::Server {
        return;
    }
    if cookie(fd) != Some(socket.id) {
        map.remove(&fd);
        return;
    }
    // The usual case is one completion. Allocate overflow only for pipelining.
    let mut first = None;
    let mut more = Vec::new();
    let mut complete = |e| {
        if first.is_none() {
            first = Some(e)
        } else {
            more.push(e)
        }
    };
    let stop = if matches!(event, Io::Eof) {
        x.end(true, &mut complete);
        true
    } else {
        if x.endpoints.peer.is_none() {
            x.endpoints.local = address(fd, true);
            x.endpoints.peer = address(fd, false);
        }
        let request = matches!(event, Io::Receive) == (kind == Kind::Server);
        let failed = consume(&mut |bytes| {
            x.feed(
                request,
                bytes,
                config.sensors.get(kind),
                config.rate,
                &mut complete,
                |label| config.log.send(kind.into(), label, fd as u64, 0),
            )
            .is_err()
        });
        if failed {
            config.log.send(kind.into(), "unsupported", fd as u64, 0);
            x.end(false, &mut complete)
        }
        failed
    };
    if stop {
        map.remove(&fd);
    }
    drop(map);
    for e in first.into_iter().chain(more) {
        config.submit(e)
    }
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
            observe(fd, event, |state| {
                state(unsafe { std::slice::from_raw_parts(buf.cast(), n as usize) })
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
            observe(fd, Io::Send, |state| {
                state(unsafe { std::slice::from_raw_parts(buf.cast(), n as usize) })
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
            observe(fd, Io::Send, |state| {
                let mut left = n as usize;
                for part in unsafe { std::slice::from_raw_parts(vec, count as usize) } {
                    let size = part.iov_len.min(left);
                    if size == 0 {
                        continue;
                    }
                    let bytes = unsafe { std::slice::from_raw_parts(part.iov_base.cast(), size) };
                    if state(bytes) {
                        return true;
                    }
                    left -= size;
                    if left == 0 {
                        break;
                    }
                }
                false
            })
        });
    }
    n
}

#[unsafe(no_mangle)]
unsafe extern "C" fn close(fd: c_int) -> c_int {
    type Close = unsafe extern "C" fn(c_int) -> c_int;
    let original = next!(c"close", Close);
    let mut pending = None;
    if let Some(Some(_)) = CONFIG.get() {
        crate::preserve_errno(|| {
            if let Ok(mut map) = table(fd).lock()
                && let Some(s) = map.remove(&fd)
                && s.exchange.active()
                && cookie(fd) == Some(s.id)
            {
                pending = Some(s);
            }
        });
    }
    let n = unsafe { original(fd) };
    if let Some(mut pending) = pending
        && let Some(Some(config)) = CONFIG.get()
    {
        crate::preserve_errno(|| {
            pending
                .exchange
                .end(pending.exchange.kind == Kind::Server, |e| config.submit(e));
        });
    }
    n
}
