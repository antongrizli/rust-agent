//! Observe only direct shell children of the supervised CLI after an exec
//! request. A pidfd stays bound to its process even when the CLI reaps it.
use agent_runner::decoders::responses::commands::Commands;
use std::sync::mpsc::{Receiver, SyncSender};

pub fn notify(tx: &SyncSender<()>, span: &span_export::SpanRecord) {
    if matches!(
        span.name.as_str(),
        "tool.call exec" | "tool.call exec_command" | "tool.call shell"
    ) {
        let _ = tx.try_send(());
    }
}

pub fn start(pid: u32, rx: Receiver<()>) -> Option<std::thread::JoinHandle<Commands>> {
    #[cfg(target_os = "linux")]
    return std::thread::Builder::new()
        .name("command-watch".into())
        .spawn(move || linux::watch(pid, rx))
        .ok();
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (pid, rx);
        None
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        collections::HashMap,
        fs,
        io::Read,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        sync::mpsc::RecvTimeoutError,
        time::{Duration, Instant},
    };

    fn pidfd(pid: u32) -> Option<OwnedFd> {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
        if fd < 0 {
            return None;
        }
        Some(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }

    // Linux UAPI pidfd.h, version 0 (64 bytes). Only request EXIT and
    // verify the returned mask. No waitpid: the CLI owns its child status.
    fn status(fd: &OwnedFd) -> Option<i32> {
        const EXIT: u64 = 1 << 3;
        #[repr(C)]
        struct Info {
            mask: u64,
            unused: [u32; 13],
            exit_code: i32,
        }
        const _: () = assert!(std::mem::size_of::<Info>() == 64);
        let mut info = Info {
            mask: EXIT,
            unused: [0; 13],
            exit_code: 0,
        };
        let result = unsafe { libc::ioctl(fd.as_raw_fd(), 0xc040ff0bu32 as _, &mut info) };
        (result == 0 && info.mask & EXIT != 0).then_some(info.exit_code)
    }

    fn shell(argv: &[u8]) -> Option<&str> {
        let mut words = argv.strip_suffix(&[0])?.split(|&b| b == 0);
        let shell = words.next()?.rsplit(|&b| b == b'/').next()?;
        if !matches!(shell, b"bash" | b"sh" | b"zsh" | b"dash" | b"ksh" | b"fish")
            || !matches!(words.next()?, b"-c" | b"-lc")
        {
            return None;
        }
        let cmd = std::str::from_utf8(words.next()?).ok()?;
        words.next().is_none().then_some(cmd)
    }

    // A snapshot wrapper replaces itself with the actual shell via exec.
    // Parse only the final literal invocation. Never interpret the prologue.
    fn snapshot_command(script: &str) -> Option<String> {
        if !script.starts_with("__CODEX_SNAPSHOT_") {
            return None;
        }
        let (_, exec) = script.rsplit_once("\nexec ")?;
        let words = shlex::split(exec)?;
        match words.as_slice() {
            [path, flag, cmd]
                if matches!(
                    path.rsplit('/').next()?,
                    "bash" | "sh" | "zsh" | "dash" | "ksh" | "fish"
                ) && matches!(flag.as_str(), "-lc" | "-c") =>
            {
                Some(cmd.to_owned())
            }
            _ => None,
        }
    }

    // A native executable receives argv[0], JSON. A shebang interpreter
    // receives argv[0], script path, JSON. Never evaluate the argument.
    fn tool_command(argv: &[u8]) -> Option<String> {
        let mut words = argv.strip_suffix(&[0])?.rsplit(|b| *b == 0);
        let args = words.next()?;
        let file = words.next()?.rsplit(|b| *b == b'/').next()?;
        let key = match file {
            b"shell" => "command",
            b"exec_command" => "cmd",
            _ => return None,
        };
        let v: serde_json::Value = serde_json::from_slice(args).ok()?;
        Some(v[key].as_str()?.to_owned())
    }

    fn start_ticks(stat: &str, parent: u32) -> Option<u64> {
        let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
        if fields.nth(1)?.parse::<u32>().ok()? != parent {
            return None;
        }
        fields.nth(17)?.parse().ok()
    }

    fn observe(parent: u32, pid: u32, commands: &mut Commands) -> Option<OwnedFd> {
        let fd = pidfd(pid)?;
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let ticks = start_ticks(&stat, parent)?;
        let mut argv = Vec::new();
        fs::File::open(format!("/proc/{pid}/cmdline"))
            .ok()?
            .take(131073)
            .read_to_end(&mut argv)
            .ok()?;
        if argv.len() > 131072 {
            return None;
        }
        let external;
        let cmd = if let Some(cmd) = shell(&argv) {
            cmd
        } else {
            external = tool_command(&argv)?;
            &external
        };
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if hz <= 0 {
            return None;
        }
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
            return None;
        }
        let boot_ns = ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64;
        let age = boot_ns.checked_sub((ticks as u128 * 1_000_000_000 / hz as u128) as u64)?;
        let start = (crate::now_ns() as u64).checked_sub(age)?;
        let inner = snapshot_command(cmd);
        commands
            .started(pid, start, inner.as_deref().unwrap_or(cmd))
            .then_some(fd)
    }

    fn discover(parent: u32, active: &mut HashMap<u32, OwnedFd>, commands: &mut Commands) {
        let Ok(tasks) = fs::read_dir(format!("/proc/{parent}/task")) else {
            return;
        };
        for task in tasks.flatten() {
            let Ok(children) = fs::read_to_string(task.path().join("children")) else {
                continue;
            };
            for pid in children
                .split_whitespace()
                .filter_map(|s| s.parse::<u32>().ok())
            {
                if let std::collections::hash_map::Entry::Vacant(slot) = active.entry(pid)
                    && let Some(fd) = observe(parent, pid, commands)
                {
                    slot.insert(fd);
                }
            }
        }
    }

    fn drain(active: &mut HashMap<u32, OwnedFd>, commands: &mut Commands) {
        active.retain(|pid, fd| {
            let mut p = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe { libc::poll(&mut p, 1, 0) } <= 0 {
                return true;
            }
            commands.exited(*pid, crate::now_ns() as u64, status(fd));
            false
        });
    }

    pub fn watch(parent: u32, rx: Receiver<()>) -> Commands {
        let mut commands = Commands::default();
        let mut active = HashMap::new();
        // Stop walking /proc once the requested shells have been found.
        // Keep only pidfds for active processes, even for long commands.
        let mut pending = 0usize;
        let mut since = Instant::now();
        loop {
            if pending > 0 && since.elapsed() >= Duration::from_secs(2) {
                commands.mark_partial();
                pending = 0;
            }
            let scanning = pending > 0;
            let wait = if scanning && since.elapsed() < Duration::from_millis(100) {
                Duration::from_millis(1)
            } else {
                Duration::from_millis(5)
            };
            let event = if scanning || !active.is_empty() {
                rx.recv_timeout(wait)
            } else {
                rx.recv().map_err(|_| RecvTimeoutError::Disconnected)
            };
            drain(&mut active, &mut commands);
            match event {
                Err(RecvTimeoutError::Disconnected) => break,
                Ok(()) => {
                    pending = (pending + 1).min(256);
                    since = Instant::now();
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            if pending > 0 {
                let before = active.len();
                discover(parent, &mut active, &mut commands);
                pending = pending.saturating_sub(active.len() - before);
            }
        }
        if pending > 0 || !active.is_empty() {
            commands.mark_partial();
        }
        commands
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn json_tool_argv_requires_complete_known_invocation() {
            let script = b"/bin/sh\0/tmp/bin/shell\0{\"command\":\"pwd\"}\0";
            assert_eq!(tool_command(script).as_deref(), Some("pwd"));
            assert_eq!(tool_command(b"exec_command\0{\"cmd\":\"pwd\"}\0").as_deref(), Some("pwd"));
            assert!(tool_command(&script[..script.len()-1]).is_none());
            assert!(tool_command(b"shell\0{\0").is_none());
            assert!(tool_command(b"other\0{\"command\":\"pwd\"}\0").is_none());
        }

        #[test]
        fn reject_truncated_argv_and_unrelated_processes() {
            assert_eq!(shell(b"/bin/bash\0-lc\0echo x\0"), Some("echo x"));
            assert_eq!(shell(b"sh\0-c\0echo"), None);
            assert_eq!(
                snapshot_command("__CODEX_SNAPSHOT_X=1\nexec '/bin/bash' -c 'exit 7'").as_deref(),
                Some("exit 7")
            );
            assert!(snapshot_command("echo x\nexec bash -c 'exit 7'").is_none());
            assert!(snapshot_command("__CODEX_SNAPSHOT_X=1\nexec bash -c 'truncated").is_none());
            assert_eq!(shell(b"other\0-c\0echo\0"), None);
            assert_eq!(start_ticks("1 (x) y) S 9 2", 9), None);
            assert_eq!(
                start_ticks(
                    "1 (x) y) S 9 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 42",
                    9
                ),
                Some(42)
            );
        }
    }
}
