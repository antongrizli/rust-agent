//! Derive broker entry points from the application's own function symbols.
//! Never use a symbol map from a different link, even for the same crate set.
use super::{ElfInfo, Section, cstr, sections, u16_at, u32_at, u64_at};
use std::collections::{BTreeMap, BTreeSet};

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

pub fn discover(info: &mut ElfInfo, app: &[u8]) -> Result<(), String> {
    let path = std::env::var_os("RUST_AGENT_BROKER_SYMBOLS").filter(|p| !p.is_empty());
    let file = if let Some(path) = path {
        Some(std::fs::read(path).map_err(|e| e.to_string())?)
    } else if !info.has_symtab
        && let Some(id) = build_id(app).filter(|id| id.len() <= 64)
    {
        let hex = super::encode_hex(id);
        let path = format!("/usr/lib/debug/.build-id/{}/{}.debug", &hex[..2], &hex[2..]);
        std::fs::read(path).ok()
    } else {
        None
    };
    resolve(info, app, file.as_deref())
}

fn resolve(info: &mut ElfInfo, app: &[u8], companion: Option<&[u8]>) -> Result<(), String> {
    let (data, source) = match companion {
        Some(file) if same_link(app, file) => (file, "build-id"),
        Some(_) => return Err("broker symbol file does not match executable GNU Build ID".into()),
        None => (app, "symtab"),
    };
    let secs = sections(data);
    let mut candidates = BTreeMap::<_, BTreeSet<u64>>::new();
    for sym in secs.iter().filter(|s| matches!(s.kind, 2 | 11)) {
        let Some(strings) = secs.get(sym.link).and_then(|s| bytes(data, s)) else {
            continue;
        };
        let Some(table) = bytes(data, sym) else {
            continue;
        };
        for row in table.chunks_exact(24) {
            if row[4] & 15 != 2 || u16_at(row, 6) == Some(0) {
                continue;
            }
            let va = u64_at(row, 8).unwrap();
            let Some(name) = cstr(strings, u32_at(row, 0).unwrap() as usize).and_then(entry) else {
                continue;
            };
            if va == 0
                || (matches!(name, "bk_new" | "bk_partition" | "bn_read")
                    && u64_at(row, 16).unwrap() < 32)
            {
                continue;
            }
            candidates.entry(name).or_default().insert(va);
        }
    }
    for (name, values) in candidates {
        let poll = name == "bt_poll";
        if (!poll && values.len() != 1) || values.len() > 1024 {
            continue;
        }
        for (i, va) in values.into_iter().enumerate() {
            let key = if poll {
                format!("bt_poll{i}")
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
    fn only_exact_c_functions() {
        assert_eq!(entry("rd_kafka_msg_new0"), Some("bk_new"));
        assert_eq!(entry("rd_kafka_msg_new0.constprop.0"), None);
        assert_eq!(entry("other::PlaintextSink::write"), None);
    }
}
