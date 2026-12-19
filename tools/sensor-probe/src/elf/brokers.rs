//! Derive broker entry points from the application's own function symbols.
//! Never use a symbol map from a different link, even for the same crate set.
use super::{ElfInfo, Section, cstr, sections, u16_at, u32_at, u64_at};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn bytes<'a>(file: &'a [u8], section: &Section<'_>) -> Option<&'a [u8]> {
    file.get(section.offset..section.offset.checked_add(section.size)?)
}

fn build_id(file: &[u8]) -> Option<&[u8]> {
    let sections = sections(file);
    let note = bytes(
        file,
        sections
            .iter()
            .find(|s| s.name == ".note.gnu.build-id" && s.kind == 7)?,
    )?;
    let len = u32_at(note, 4)? as usize;
    if u32_at(note, 0)? != 4 || u32_at(note, 8)? != 3 || note.get(12..16)? != b"GNU\0" || len < 16 {
        return None;
    }
    note.get(16..16 + len)
}

fn same_link(app: &[u8], symbols: &[u8]) -> bool {
    app.get(..6) == Some(b"\x7fELF\x02\x01")
        && app.get(..6) == symbols.get(..6)
        && u16_at(app, 18) == u16_at(symbols, 18)
        && build_id(app).is_some_and(|id| Some(id) == build_id(symbols))
}

// Tokio runs its scheduler loop inside a blocking task. Its poll measures
// worker lifetime, including idle waits, rather than async executor latency.
fn worker_poll(name: &str) -> bool {
    name.starts_with("tokio::runtime::task::raw::poll::<tokio::runtime::blocking::task::BlockingTask<<tokio::runtime::scheduler::multi_thread::worker::Launch>::launch::")
        && name.ends_with(">, tokio::runtime::blocking::schedule::BlockingSchedule>")
}

#[test]
fn distinguishes_scheduler_loop_from_user_tasks() {
    let worker = "tokio::runtime::task::raw::poll::<tokio::runtime::blocking::task::BlockingTask<<tokio::runtime::scheduler::multi_thread::worker::Launch>::launch::{closure#0}>, tokio::runtime::blocking::schedule::BlockingSchedule>";
    assert!(worker_poll(worker));
    assert!(!worker_poll(&worker.replace("worker::Launch", "app::Launch")));
    assert!(!worker_poll(&worker[..worker.len() - 1]));
}

fn entry(raw: &str) -> Option<&'static str> {
    match raw {
        "rd_kafka_msg_new0" => return Some("bk_new"),
        "rd_kafka_msg_partitioner" => return Some("bk_partition"),
        "rd_kafka_headers_new" => return Some("bk_headers"),
        "rd_kafka_headers_destroy" => return Some("bk_destroy"),
        "rd_kafka_header_add" => return Some("bk_add"),
        "rd_kafka_header_get_last" => return Some("bk_last"),
        "rd_kafka_header_remove" => return Some("bk_remove"),
        _ => {}
    }
    if !raw.contains("PlaintextSink")
        && !raw.contains("take_received_plaintext")
        && !(raw.contains("tokio") && raw.contains("poll"))
    {
        return None;
    }
    let name = format!("{:#}", rustc_demangle::try_demangle(raw).ok()?);
    if name.starts_with("tokio::runtime::task::raw::poll::") {
        return Some("bt_poll");
    }
    if name == "<rustls::common_state::CommonState>::take_received_plaintext"
        || name == "rustls::common_state::CommonState::take_received_plaintext"
    {
        return Some("bn_read");
    }
    if !name.starts_with("<rustls::conn::ConnectionCommon<")
        || !name.contains("::ClientConnectionData> as rustls::conn::connection::PlaintextSink>::")
    {
        return None;
    }
    match name.rsplit("::").next()? {
        "write" => Some("bn_write"),
        "write_vectored" => Some("bn_vector"),
        "flush" => Some("bn_flush"),
        _ => None,
    }
}

fn companion_path(root: &Path, app: &[u8]) -> Option<PathBuf> {
    let hex = super::encode_hex(build_id(app).filter(|id| id.len() <= 64)?);
    Some(
        root.join(".build-id")
            .join(&hex[..2])
            .join(format!("{}.debug", &hex[2..])),
    )
}

pub fn discover(info: &mut ElfInfo, app: &[u8], scheduler_only: bool) -> Result<(), String> {
    let explicit = std::env::var_os("RUST_AGENT_BROKER_SYMBOLS").filter(|p| !p.is_empty());
    let root = std::env::var_os("RUST_AGENT_DEBUG_ROOT")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/lib/debug"));
    let file = if !scheduler_only && let Some(path) = explicit {
        Some(std::fs::read(path).map_err(|e| e.to_string())?)
    } else if !info.has_symtab
        && let Some(path) = companion_path(&root, app)
    {
        match std::fs::read(&path) {
            Ok(data) => Some(data),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    } else {
        None
    };
    resolve(info, app, file.as_deref(), scheduler_only, None)
}

// STT_TLS values are offsets in the main executable's TLS module, not code.
// Source paths identify the crate, not its ABI. The stripped profiles
// still require matching instruction sequences and a bounded TLS cell.
fn crate_path(app: &[u8], name: &[u8], suffix: &[u8]) -> bool {
    app.windows(name.len()).enumerate().any(|(i, part)| {
        if part != name { return false; }
        let tail = &app[i + name.len()..];
        if tail.starts_with(suffix) { return true; }
        let Some(version) = tail.strip_prefix(b"-") else { return false; };
        let Some(end) = version.iter().take(96).position(|&b| b == b'/') else { return false; };
        version[end..].starts_with(suffix)
            && version[0].is_ascii_digit()
            && version[..end].iter().all(|b| b.is_ascii_alphanumeric() || b".-+".contains(b))
    })
}

#[test]
fn crate_paths_accept_release_and_prerelease_versions() {
    for s in ["tokio-1.54.1/src/runtime", "tokio-2.0.0-rc.2/src/runtime", "tokio/src/runtime"] {
        assert!(crate_path(s.as_bytes(), b"tokio", b"/src/runtime"));
    }
    for s in ["tokio-util-1.0/src/runtime", "tokio-1.54.2/src/run", "tokio-1.54.2/x/src/runtime"] {
        assert!(!crate_path(s.as_bytes(), b"tokio", b"/src/runtime"));
    }
}

mod companion;
mod stripped;
pub use companion::generate;

fn condvar_symbol(name: &str) -> bool {
    name.starts_with("<tokio::loom::std::parking_lot::Condvar>::wait::")
        || name == "<parking_lot::condvar::Condvar>::wait_until_internal"
        || name == "<std::sys::sync::condvar::futex::Condvar>::wait"
}

fn resolve(
    info: &mut ElfInfo,
    app: &[u8],
    companion: Option<&[u8]>,
    scheduler_only: bool,
    mut keep: Option<&mut BTreeSet<String>>,
) -> Result<(), String> {
    let (data, source) = match companion {
        Some(file) if same_link(app, file) => (file, "build-id"),
        Some(_) => return Err("broker symbol file does not match executable GNU Build ID".into()),
        None => (app, "symtab"),
    };
    let native = (keep.is_some()
        || matches!(
            std::env::var("RUST_AGENT_NATIVE_OTEL").as_deref(),
            Ok("1" | "true")
        ))
        && matches!(u16_at(app, 18), Some(183 | 62))
        && crate_path(app, b"opentelemetry", b"/src/context.rs");
    if companion.is_none() && !info.has_symtab && keep.is_none() && (native || scheduler_only) {
        stripped::discover(info, app, native && !scheduler_only);
    }
    let secs = sections(data);
    let mut candidates = BTreeMap::<_, BTreeSet<u64>>::new();
    let mut waits = BTreeMap::<u8, BTreeSet<(u64, u64)>>::new();
    for sym in secs.iter().filter(|s| matches!(s.kind, 2 | 11)) {
        let Some(strings) = secs.get(sym.link).and_then(|s| bytes(data, s)) else {
            continue;
        };
        let Some(table) = bytes(data, sym) else {
            continue;
        };
        for row in table.chunks_exact(24) {
            // A parked Tokio worker waits on a condition variable. It is
            // not contending for the mutex that protects the scheduler.
            if row[4] & 15 == 2
                && u16_at(row, 6) != Some(0)
                && let Some(n) = cstr(strings, u32_at(row, 0).unwrap() as usize)
                && n.contains("Condvar")
                && let Ok(d) = rustc_demangle::try_demangle(n)
                && condvar_symbol(&format!("{d:#}"))
                && let (Some(pc), Some(size)) = (u64_at(row, 8), u64_at(row, 16))
                && size > 0
                && pc.checked_add(size).is_some()
            {
                // Prefer the Tokio wrapper when available. Release builds inline
                // it into the scheduler and retain parking_lot's inner wait.
                let priority = if n.contains("tokio") {
                    0
                } else if n.contains("parking_lot") {
                    1
                } else {
                    2
                };
                waits.entry(priority).or_default().insert((pc, pc + size));
                if let Some(names) = &mut keep {
                    names.insert(n.into());
                }
                continue;
            }
            if !scheduler_only && native
                && row[4] & 15 == 6
                && u16_at(row, 6) != Some(0)
                && u64_at(row, 16) == Some(64)
                && let Some(n) = cstr(strings, u32_at(row, 0).unwrap() as usize)
                && n.contains("13opentelemetry7context15CURRENT_CONTEXT")
                && n.ends_with("___RUST_STD_INTERNAL_VAL")
            {
                if let Some(names) = &mut keep {
                    names.insert(n.into());
                }
                candidates
                    .entry("otel_tls")
                    .or_default()
                    .insert(u64_at(row, 8).unwrap());
            }
            if row[4] & 15 != 2 || u16_at(row, 6) == Some(0) {
                continue;
            }
            let va = u64_at(row, 8).unwrap();
            let Some(raw) = cstr(strings, u32_at(row, 0).unwrap() as usize) else {
                continue;
            };
            if scheduler_only && !(raw.contains("tokio") && raw.contains("poll")) {
                continue;
            }
            let Some(name) = entry(raw) else {
                continue;
            };
            if scheduler_only && name != "bt_poll" {
                continue;
            }
            if va == 0
                || (matches!(name, "bk_new" | "bk_partition" | "bn_read")
                    && u64_at(row, 16).unwrap() < 32)
            {
                continue;
            }
            if name == "bt_poll"
                && let Some(names) = &mut keep
            {
                names.insert(raw.into());
            }
            if name == "bt_poll" && raw.contains("Launch")
                && let Ok(symbol) = rustc_demangle::try_demangle(raw)
                && worker_poll(&format!("{symbol:#}"))
            {
                candidates.entry("bt_worker").or_default().insert(va);
            }
            candidates.entry(name).or_default().insert(va);
        }
    }
    if let Some(ranges) = waits.values().next()
        && ranges.len() == 1
    {
        let &(pc, end) = ranges.first().unwrap();
        candidates.entry("condvar_pc").or_default().insert(pc);
        candidates.entry("condvar_end").or_default().insert(end);
    }
    for (name, values) in candidates {
        let poll = matches!(name, "bt_poll" | "bt_worker");
        if (!poll && values.len() != 1) || values.len() > 1024 {
            continue;
        }
        for (i, va) in values.into_iter().enumerate() {
            let key = if poll {
                format!("{name}{i}")
            } else {
                name.to_string()
            };
            info.hook_sources.insert(key.clone(), source.into());
            info.hook_vaddrs.insert(key, va);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_foreign_and_missing_id() {
        let app = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        assert!(same_link(&app, &app));
        let id = build_id(&app).unwrap();
        let mut other = app.clone();
        let at = id.as_ptr() as usize - app.as_ptr() as usize;
        other[at] ^= 1;
        assert!(!same_link(&app, &other));
        assert!(!same_link(&[], &[]));
    }
    #[test]
    fn symbols_only_does_not_scan_instructions() {
        let app = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let elf = super::super::parse_with_signatures(&app, &[], false).unwrap();
        assert!(elf.hook_sources.is_empty());
        assert!(elf.rustls_ring_offsets.is_empty());
    }
    #[test]
    fn condvar_wait_excludes_mutex_and_unrelated_functions() {
        assert!(condvar_symbol(
            "<parking_lot::condvar::Condvar>::wait_until_internal"
        ));
        assert!(!condvar_symbol(
            "<parking_lot::condvar::Condvar>::wait_until_internal_extra"
        ));
        assert!(super::condvar_symbol(
            "<std::sys::sync::condvar::futex::Condvar>::wait"
        ));
        assert!(super::condvar_symbol(
            "<tokio::loom::std::parking_lot::Condvar>::wait::<()>"
        ));
        assert!(!super::condvar_symbol(
            "<std::sys::sync::mutex::futex::Mutex>::lock_contended"
        ));
        assert!(!super::condvar_symbol("<app::Condvar>::wait"));
    }
    #[test]
    fn only_exact_c_functions() {
        assert_eq!(entry("rd_kafka_msg_new0"), Some("bk_new"));
        assert_eq!(entry("rd_kafka_msg_new0.constprop.0"), None);
        assert_eq!(entry("other::PlaintextSink::write"), None);
    }
}
