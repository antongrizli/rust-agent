use crate::metrics::Connection;
use crate::tls::{Probe, Protocol};
use crate::{config::Config, exchange::Exchange};
use libc::{c_int, c_void, iovec};
use rust_agent::span::{Kind, Outcome};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex, OnceLock},
};
use std::{
    sync::atomic::Ordering::Relaxed,
    time::{Duration, Instant},
};

struct Socket {
    protocol: Protocol,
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

fn lock_table(fd: c_int) -> std::sync::LockResult<std::sync::MutexGuard<'static, Slots>> {
    let shard = table(fd);
    #[cfg(not(feature = "io-profile"))]
    return shard.lock();
    #[cfg(feature = "io-profile")]
    crate::hooks_profile::LOCK.measure(|| match shard.try_lock() {
        Ok(guard) => Ok(guard),
        Err(std::sync::TryLockError::Poisoned(err)) => Err(err),
        Err(std::sync::TryLockError::WouldBlock) => {
            crate::hooks_profile::BUSY.fetch_add(1, Relaxed);
            shard.lock()
        }
    })
}

fn cookie(fd: c_int) -> Option<u64> {
    #[cfg(feature = "io-profile")]
    return crate::hooks_profile::COOKIE.measure(|| read_cookie(fd));
    #[cfg(not(feature = "io-profile"))]
    read_cookie(fd)
}

fn read_cookie(fd: c_int) -> Option<u64> {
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

pub extern "C" fn shutdown() {
    crate::preserve_errno(|| {
        if let Some(Some(c)) = CONFIG.get() {
            c.shutdown()
        }
    });
}
pub fn register(fd: c_int, kind: Kind, connect: Option<(Instant, Duration)>, errno: c_int) {
    let Some(config) = CONFIG.get_or_init(Config::load) else {
        return;
    };
    if !config.enabled(kind) || config.stopping.load(Relaxed) {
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
    if !matches!(errno, 0 | libc::EINPROGRESS) {
        if let Some(reason) = failure(errno, false) {
            config.stats.role(kind).connect_failed();
            config.log.send(
                kind.into(),
                if errno == libc::ETIMEDOUT {
                    "connect_timeout"
                } else {
                    reason
                },
                fd as u64,
                0,
            );
        }
        return;
    }
    let Some(id) = cookie(fd) else { return };
    let Some(connection) = Connection::new(&config.stats, kind, config.runtime.max_connections)
    else {
        return;
    };
    let mut exchange = Exchange::new(kind);
    exchange.metrics = config.runtime.metrics_interval_ms > 0;
    if let Some((started, elapsed)) = connect {
        if errno == 0 {
            exchange.connected = Some(elapsed);
            connection.role().connected(elapsed)
        } else {
            exchange.connecting = Some(started)
        }
    }
    exchange.connection = Some(connection);
    config.log.send(kind.into(), "registered", fd as u64, 0);
    if let Ok(mut map) = lock_table(fd) {
        map.insert(
            fd,
            Socket {
                id,
                exchange,
                protocol: Protocol::Unknown,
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
    #[cfg(feature = "io-profile")]
    return crate::hooks_profile::ADDRESS.measure(|| read_address(fd, local));
    #[cfg(not(feature = "io-profile"))]
    read_address(fd, local)
}

fn read_address(fd: c_int, local: bool) -> Option<SocketAddr> {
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
    let Ok(mut map) = lock_table(fd) else {
        return;
    };
    let Some(socket) = map.get_mut(&fd) else {
        return;
    };
    if matches!(socket.protocol, Protocol::Ignore) {
        return;
    }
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
    if !matches!(event, Io::Eof)
        && let Some(start) = x.connecting.take()
    {
        x.first_io = Some(start.elapsed());
    }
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
        let request = matches!(event, Io::Receive) == (kind == Kind::Server);
        let mut disabled = false;
        let failed = consume(&mut |bytes| {
            if matches!(socket.protocol, Protocol::Unknown) {
                socket.protocol = if request && bytes.first() == Some(&22) {
                    if config.tls_enabled() {
                        Protocol::Tls(Box::new(Probe::new()))
                    } else {
                        disabled = true;
                        Protocol::Ignore
                    }
                } else if config.sensors.get(kind).enabled {
                    Protocol::Http
                } else {
                    disabled = true;
                    Protocol::Ignore
                };
            }
            match &mut socket.protocol {
                Protocol::Tls(probe) => {
                    if probe.feed(request, bytes, &config.stats.role(kind).tls) {
                        socket.protocol = Protocol::Ignore;
                    }
                    return false;
                }
                Protocol::Http => {}
                Protocol::Ignore => return false,
                Protocol::Unknown => unreachable!(),
            }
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
        if request && x.endpoints.peer.is_none() {
            x.resolve_pending_endpoints(|| crate::exchange::Endpoints {
                local: address(fd, true),
                peer: address(fd, false),
            });
        }
        if failed {
            config.log.send(kind.into(), "unsupported", fd as u64, 0);
            config.stats.invalid.fetch_add(1, Relaxed);
            x.abort(Outcome::Failure("protocol_error"), &mut complete)
        }
        failed || disabled
    };
    if stop {
        map.remove(&fd);
    }
    drop(map);
    for e in first.into_iter().chain(more) {
        config.submit(e)
    }
}

fn failure(errno: c_int, read: bool) -> Option<&'static str> {
    match errno {
        libc::ECONNRESET => Some("connection_reset"),
        libc::ECONNREFUSED => Some("connection_refused"),
        libc::ETIMEDOUT => Some(if read {
            "read_timeout"
        } else {
            "write_timeout"
        }),
        libc::EPIPE => Some("broken_pipe"),
        libc::ENETUNREACH => Some("network_unreachable"),
        libc::EHOSTUNREACH => Some("host_unreachable"),
        libc::ECONNABORTED => Some("connection_aborted"),
        _ => None,
    }
}
fn io_error(fd: c_int, read: bool) {
    let Some(reason) = failure(unsafe { *libc::__errno_location() }, read) else {
        return;
    };
    crate::preserve_errno(|| {
        let Some(Some(c)) = CONFIG.get() else { return };
        let Ok(mut slots) = lock_table(fd) else {
            return;
        };
        let Some(mut socket) = slots.remove(&fd) else {
            return;
        };
        drop(slots);
        if cookie(fd) != Some(socket.id) {
            return;
        }
        let x = &mut socket.exchange;
        if x.connecting.is_some() && x.observed.is_none() {
            c.stats.role(x.kind).connect_failed()
        }
        c.log.send(x.kind.into(), reason, fd as u64, 0);
        x.abort(Outcome::Failure(reason), |e| c.submit(e));
    });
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

// SO_ERROR is read-and-clear. Observe the application's successful read only.
// Never issue a separate SO_ERROR query, including on EINPROGRESS.
#[unsafe(no_mangle)]
unsafe extern "C" fn getsockopt(
    fd: c_int,
    level: c_int,
    opt: c_int,
    val: *mut c_void,
    len: *mut libc::socklen_t,
) -> c_int {
    type Get =
        unsafe extern "C" fn(c_int, c_int, c_int, *mut c_void, *mut libc::socklen_t) -> c_int;
    let original = next!(c"getsockopt", Get);
    let result = unsafe { original(fd, level, opt, val, len) };
    if result == 0
        && level == libc::SOL_SOCKET
        && opt == libc::SO_ERROR
        && !val.is_null()
        && !len.is_null()
        && unsafe { len.read_unaligned() } as usize == size_of::<c_int>()
    {
        let code = unsafe { val.cast::<c_int>().read_unaligned() };
        crate::preserve_errno(|| {
            let Some(Some(config)) = CONFIG.get() else {
                return;
            };
            let Ok(mut slots) = lock_table(fd) else {
                return;
            };
            let Some(socket) = slots.get_mut(&fd) else {
                return;
            };
            let x = &mut socket.exchange;
            let Some(start) = x.connecting else { return };
            if x.observed.is_some() || cookie(fd) != Some(socket.id) {
                return;
            }
            if code == 0 {
                // A zero status alone does not establish a connected peer.
                if let Some(peer) = address(fd, false) {
                    x.endpoints.peer = Some(peer);
                    x.endpoints.local = address(fd, true);
                    let elapsed = start.elapsed();
                    x.observed = Some(elapsed);
                    config.stats.role(x.kind).observed(elapsed);
                }
            } else if !matches!(code, libc::EINPROGRESS | libc::EALREADY | libc::EAGAIN) {
                let reason = match code {
                    libc::ETIMEDOUT => "connect_timeout",
                    _ => failure(code, false).unwrap_or("connect_error"),
                };
                config.stats.role(x.kind).connect_failed();
                config.log.send(x.kind.into(), reason, fd as u64, 0);
                slots.remove(&fd);
            }
        });
    }
    result
}

// All three functions forward the original ABI and inspect only the successful
// byte count. The matching limit depends on the direction of the exchange.
#[unsafe(no_mangle)]
unsafe extern "C" fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize {
    let original = next!(c"recv", Receive);
    let n = unsafe { original(fd, buf, len, flags) };
    if n < 0 {
        io_error(fd, true)
    }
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
    if n < 0 {
        io_error(fd, false)
    }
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
    if n < 0 {
        io_error(fd, false)
    }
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
            if let Ok(mut map) = lock_table(fd)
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retryable_errors_do_not_end_pending_requests() {
        for errno in [libc::EAGAIN, libc::EINTR, libc::EINPROGRESS] {
            assert!(failure(errno, true).is_none())
        }
        assert_eq!(failure(libc::ETIMEDOUT, true), Some("read_timeout"));
        assert_eq!(failure(libc::ETIMEDOUT, false), Some("write_timeout"));
        assert_eq!(failure(libc::ECONNRESET, true), Some("connection_reset"));
        assert_eq!(failure(libc::EPIPE, false), Some("broken_pipe"));
    }
}

// Opt-in ABI for processes linked to a single compatible dynamic libssl.
// The SSL handle remains opaque. No data APIs or OpenSSL error queue reads.
#[cfg(feature = "openssl-metrics")]
mod openssl {
    use super::*;
    type Handshake = unsafe extern "C" fn(*mut c_void) -> c_int;
    // Query only the negotiated protocol after a successful handshake.
    unsafe fn selected_protocol(ssl: *mut c_void, stats: &crate::metrics::Alpn) {
        type Selected = unsafe extern "C" fn(*const c_void, *mut *const u8, *mut libc::c_uint);
        static GET: OnceLock<Option<Selected>> = OnceLock::new();
        let Some(get) = GET.get_or_init(|| unsafe {
            let ptr = libc::dlsym(libc::RTLD_NEXT, c"SSL_get0_alpn_selected".as_ptr());
            (!ptr.is_null()).then(|| std::mem::transmute::<*mut c_void, Selected>(ptr))
        }) else {
            return;
        };
        let mut data = std::ptr::null();
        let mut len = 0;
        unsafe { get(ssl, &mut data, &mut len) };
        if !data.is_null() && (1..=255).contains(&len) {
            // The borrowed value belongs to ssl and is consumed before returning.
            stats.record(unsafe { std::slice::from_raw_parts(data, len as usize) });
        }
    }
    unsafe fn handshake(ssl: *mut c_void, kind: Kind, original: Handshake) -> c_int {
        let Some(config) = CONFIG
            .get()
            .and_then(Option::as_ref)
            .filter(|c| c.tls_enabled())
        else {
            return unsafe { original(ssl) };
        };
        let start = Instant::now();
        let result = unsafe { original(ssl) };
        crate::preserve_errno(|| {
            let tls = &config.stats.role(kind).tls;
            tls.call(result == 1, start.elapsed());
            if result == 1 {
                unsafe { selected_protocol(ssl, &tls.openssl_alpn) };
            }
        });
        result
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn SSL_connect(ssl: *mut c_void) -> c_int {
        let original = next!(c"SSL_connect", Handshake);
        unsafe { handshake(ssl, Kind::Client, *original) }
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn SSL_accept(ssl: *mut c_void) -> c_int {
        let original = next!(c"SSL_accept", Handshake);
        unsafe { handshake(ssl, Kind::Server, *original) }
    }
}
