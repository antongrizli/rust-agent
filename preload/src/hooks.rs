use crate::exchange::{Config, Exchange};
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
type Table = Mutex<HashMap<c_int, Socket>>;
static TABLES: LazyLock<[Table; 64]> = LazyLock::new(|| std::array::from_fn(|_| Mutex::default()));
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
    if CONFIG.get_or_init(Config::load).is_none() {
        return;
    }
    let Some(id) = cookie(fd) else { return };
    let mut ty = 0i32;
    let mut len = size_of::<i32>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            (&mut ty as *mut i32).cast(),
            &mut len,
        )
    } != 0
        || !matches!(ty, libc::AF_INET | libc::AF_INET6)
    {
        return;
    }
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut ty as *mut i32).cast(),
            &mut len,
        )
    } != 0
        || ty != libc::SOCK_STREAM
    {
        return;
    }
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
    if cookie(fd) != Some(socket.id) {
        map.remove(&fd);
        return;
    }
    let x = &mut socket.exchange;
    if matches!(event, Io::Eof) {
        if x.kind == Kind::Client {
            x.end(Outcome::Failure("unexpected_eof"));
        }
        return;
    }
    let request = matches!(event, Io::Receive) == (x.kind == Kind::Server);
    if x.wants(request) && consume(x) && !x.parse(request, config) {
        map.remove(&fd);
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
                && cookie(fd) == Some(s.id)
            {
                pending = Some(s);
            }
        });
    }
    let n = unsafe { original(fd) };
    if pending.is_some() {
        crate::preserve_errno(|| drop(pending));
    }
    n
}
