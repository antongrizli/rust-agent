use crate::{config::Config, exchange::Exchange};
use libc::{c_int, c_void, iovec};
use rust_agent::span::{Kind, Outcome};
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

fn observe(fd: c_int, event: Io, consume: impl FnOnce(&mut Exchange) -> bool) {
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
    let request = matches!(event, Io::Receive) == (x.kind == Kind::Server);
    if matches!(event, Io::Eof) && (x.kind != Kind::Client || !x.active()) {
        return;
    }
    if !matches!(event, Io::Eof) && !x.wants(request) {
        return;
    }
    if cookie(fd) != Some(socket.id) {
        map.remove(&fd);
        return;
    }
    let kind = x.kind;
    let completed = if matches!(event, Io::Eof) {
        x.end(Outcome::Failure("unexpected_eof"))
    } else if consume(x) {
        match x.parse(request, config.rate) {
            Ok(e) => {
                if request {
                    config.log.send(
                        kind.into(),
                        if x.active() { "request" } else { "sampled_out" },
                        fd as u64,
                        0,
                    )
                }
                e
            }
            Err(()) => {
                config.log.send(kind.into(), "unsupported", fd as u64, 0);
                let e = x.end(Outcome::Dropped);
                map.remove(&fd);
                e
            }
        }
    } else {
        return;
    };
    drop(map);
    if let Some(e) = completed {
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
                state.feed(unsafe { std::slice::from_raw_parts(buf.cast(), n as usize) })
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
                state.feed(unsafe { std::slice::from_raw_parts(buf.cast(), n as usize) })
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
                    if state.feed(bytes) {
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
            if let Some(event) = pending.exchange.end(Outcome::Dropped) {
                config.submit(event)
            }
        });
    }
    n
}
