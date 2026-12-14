//! Bounds-checked read-only ELF64 little-endian inspector. No external crates.
use serde::Serialize;
use std::collections::BTreeMap;

const IO_IMPORTS: [&str; 8] = [
    "accept4", "close", "connect", "epoll_wait", "eventfd", "recv", "send", "writev",
];
const RUST_SYMS: [&str; 8] = [
    "axum", "hyper", "reqwest", "tokio", "2h2", "tower_http", "rustls", "tracing_core",
];
const MARKERS: [&str; 12] = [
    "tower_http::trace::on_response",
    "tower_http::trace::on_request",
    "tracing_subscriber::fmt",
    "tracing_core::",
    "h2::codec",
    "h2::proto",
    "hyper::proto",
    "reqwest::",
    "axum::",
    "rustls::",
    "tokio-runtime-w",
    "runtime.spawn",
];

const RING_AARCH64_SIGS: [(&str, &[u8]); 4] = [
    (
        "aes_gcm_enc_kernel",
        &[
            0xfd, 0x7b, 0xb8, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0xf3, 0x53, 0x01, 0xa9, 0xf0, 0x03, 0x04, 0xaa,
            0xe8, 0x03, 0x05, 0xaa, 0xf5, 0x5b, 0x02, 0xa9, 0xf7, 0x63, 0x03, 0xa9, 0xe8, 0x27, 0x04, 0x6d,
            0xea, 0x2f, 0x05, 0x6d, 0xec, 0x37, 0x06, 0x6d, 0xee, 0x3f, 0x07, 0x6d, 0x11, 0xf1, 0x40, 0xb9,
            0x13, 0x11, 0x11, 0x8b, 0x6d, 0x3a, 0x40, 0xa9, 0x7f, 0x02, 0xdf, 0x3c, 0x04, 0x0c, 0x41, 0x8b,
        ],
    ),
    (
        "aes_gcm_dec_kernel",
        &[
            0xfd, 0x7b, 0xb8, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0xf3, 0x53, 0x01, 0xa9, 0xf0, 0x03, 0x04, 0xaa,
            0xe8, 0x03, 0x05, 0xaa, 0xf5, 0x5b, 0x02, 0xa9, 0xf7, 0x63, 0x03, 0xa9, 0xe8, 0x27, 0x04, 0x6d,
            0xea, 0x2f, 0x05, 0x6d, 0xec, 0x37, 0x06, 0x6d, 0xee, 0x3f, 0x07, 0x6d, 0x11, 0xf1, 0x40, 0xb9,
            0x13, 0x11, 0x11, 0x8b, 0x6d, 0x3a, 0x40, 0xa9, 0x7f, 0x02, 0xdf, 0x3c, 0x25, 0xfc, 0x43, 0xd3,
        ],
    ),
    (
        "gcm_gmult_clmul",
        &[
            0x11, 0x7c, 0x40, 0x4c, 0x33, 0xe4, 0x07, 0x4f, 0x34, 0xac, 0x40, 0x4c, 0x73, 0x56, 0x79, 0x4f,
            0x31, 0x0a, 0x20, 0x4e, 0x23, 0x42, 0x11, 0x6e, 0x80, 0xe2, 0xe3, 0x0e, 0x31, 0x1e, 0x23, 0x6e,
            0x82, 0xe2, 0xe3, 0x4e, 0xa1, 0xe2, 0xf1, 0x0e, 0x11, 0x40, 0x02, 0x6e, 0x12, 0x1c, 0x22, 0x6e,
        ],
    ),
    (
        "gcm_gmult_clmul",
        &[
            0x11, 0x7c, 0x40, 0x4c, 0x33, 0xe4, 0x07, 0x4f, 0x34, 0xac, 0x40, 0x4c, 0x94, 0x42, 0x14, 0x6e,
            0x73, 0x56, 0x79, 0x4f, 0x31, 0x0a, 0x20, 0x4e, 0x23, 0x42, 0x11, 0x6e, 0x80, 0xe2, 0xe3, 0x0e,
            0x31, 0x1e, 0x23, 0x6e, 0x82, 0xe2, 0xe3, 0x4e, 0xa1, 0xe2, 0xf1, 0x0e, 0x11, 0x40, 0x02, 0x6e,
        ],
    ),
];

#[derive(Debug, Default, Serialize)]
pub struct ElfInfo {
    pub machine: u16,
    pub elf_type: u16,
    pub has_pt_interp: bool,
    pub interp: Option<String>,
    pub dt_needed: Vec<String>,
    pub has_symtab: bool,
    pub has_dynsym: bool,
    pub has_debug_info: bool,
    pub has_eh_frame: bool,
    pub has_build_id: bool,
    pub has_rodata: bool,
    pub libc_io_imports: Vec<String>,
    pub rust_symbols: BTreeMap<String, usize>,
    pub markers: BTreeMap<String, bool>,
    pub rustls_ring_offsets: BTreeMap<String, u64>,
}

fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(o..o.checked_add(2)?)?.try_into().ok()?))
}
fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(o..o.checked_add(4)?)?.try_into().ok()?))
}
fn u64_at(d: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(o..o.checked_add(8)?)?.try_into().ok()?))
}
fn cstr(d: &[u8], o: usize) -> Option<&str> {
    let tail = d.get(o..)?;
    let end = tail.iter().position(|b| *b == 0)?;
    std::str::from_utf8(&tail[..end]).ok()
}
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    let Some((&first, _)) = needle.split_first() else { return true };
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        match hay[i..hay.len() - needle.len() + 1].iter().position(|b| *b == first) {
            None => return false,
            Some(p) => {
                i += p;
                if &hay[i..i + needle.len()] == needle {
                    return true;
                }
                i += 1;
            }
        }
    }
    false
}

struct Section<'a> {
    name: &'a str,
    kind: u32,
    offset: usize,
    size: usize,
    link: usize,
}

fn sections(d: &[u8]) -> Vec<Section<'_>> {
    let (Some(shoff), Some(shentsize), Some(shnum), Some(shstrndx)) =
        (u64_at(d, 0x28), u16_at(d, 0x3A), u16_at(d, 0x3C), u16_at(d, 0x3E))
    else {
        return vec![];
    };
    let (shoff, shentsize, shnum) = (shoff as usize, shentsize as usize, shnum as usize);
    if shnum == 0 || shentsize < 64 || shnum > 65535 {
        return vec![];
    }
    let hdr = |i: usize| -> Option<(u32, u32, usize, usize, usize)> {
        let b = shoff.checked_add(i.checked_mul(shentsize)?)?;
        Some((
            u32_at(d, b)?,
            u32_at(d, b + 4)?,
            u64_at(d, b + 24)? as usize,
            u64_at(d, b + 32)? as usize,
            u32_at(d, b + 40)? as usize,
        ))
    };
    let Some((_, _, stroff, _, _)) = hdr(shstrndx as usize) else { return vec![] };
    let mut out = vec![];
    for i in 0..shnum {
        let Some((name, kind, offset, size, link)) = hdr(i) else { break };
        let name = cstr(d, stroff.saturating_add(name as usize)).unwrap_or("");
        out.push(Section { name, kind, offset, size, link });
    }
    out
}

/// Symbol names of a symtab section; `undefined_only` keeps imports.
fn symbols<'a>(d: &'a [u8], secs: &[Section<'a>], s: &Section<'a>, undefined_only: bool) -> Vec<&'a str> {
    let Some(strtab) = secs.get(s.link) else { return vec![] };
    let mut out = vec![];
    for i in 0..s.size / 24 {
        let b = s.offset + i * 24;
        let (Some(name), Some(shndx)) = (u32_at(d, b), u16_at(d, b + 6)) else { break };
        if undefined_only && shndx != 0 {
            continue;
        }
        if let Some(n) = cstr(d, strtab.offset.saturating_add(name as usize)) {
            out.push(n);
        }
    }
    out
}

fn dynamic(d: &[u8], info: &mut ElfInfo) {
    let (Some(phoff), Some(phentsize), Some(phnum)) = (u64_at(d, 0x20), u16_at(d, 0x36), u16_at(d, 0x38)) else {
        return;
    };
    let (phoff, phentsize, phnum) = (phoff as usize, phentsize as usize, phnum as usize);
    if phentsize < 56 || phnum > 4096 {
        return;
    }
    let mut loads: Vec<(u64, u64, u64)> = vec![];
    let mut dyn_seg = None;
    for i in 0..phnum {
        let b = phoff + i * phentsize;
        let (Some(kind), Some(off), Some(va), Some(fsz)) =
            (u32_at(d, b), u64_at(d, b + 8), u64_at(d, b + 16), u64_at(d, b + 32))
        else {
            break;
        };
        match kind {
            1 => loads.push((va, off, fsz)),
            2 => dyn_seg = Some((off as usize, fsz as usize)),
            3 => {
                info.has_pt_interp = true;
                info.interp = cstr(d, off as usize).map(str::to_owned);
            }
            _ => {}
        }
    }
    let Some((doff, dsz)) = dyn_seg else { return };
    let to_off = |va: u64| {
        loads
            .iter()
            .find(|(v, _, f)| va >= *v && va - *v < *f)
            .map(|(v, o, _)| (va - v + o) as usize)
    };
    let mut needed = vec![];
    let mut strtab = None;
    for i in 0..dsz / 16 {
        let (Some(tag), Some(val)) = (u64_at(d, doff + i * 16), u64_at(d, doff + i * 16 + 8)) else { break };
        match tag {
            0 => break,
            1 => needed.push(val as usize),
            5 => strtab = to_off(val),
            _ => {}
        }
    }
    if let Some(st) = strtab {
        info.dt_needed = needed
            .into_iter()
            .filter_map(|n| cstr(d, st.saturating_add(n)).map(str::to_owned))
            .collect();
    }
}

pub fn parse(d: &[u8]) -> Result<ElfInfo, String> {
    if d.get(..4) != Some(b"\x7fELF") || d.get(4) != Some(&2) || d.get(5) != Some(&1) {
        return Err("not an ELF64 little-endian file".into());
    }
    let mut info = ElfInfo {
        elf_type: u16_at(d, 16).unwrap_or(0),
        machine: u16_at(d, 18).unwrap_or(0),
        ..Default::default()
    };
    dynamic(d, &mut info);
    let secs = sections(d);
    let has = |n: &str| secs.iter().any(|s| s.name == n);
    info.has_symtab = has(".symtab");
    info.has_dynsym = has(".dynsym");
    info.has_debug_info = has(".debug_info");
    info.has_eh_frame = has(".eh_frame");
    info.has_build_id = has(".note.gnu.build-id");
    info.has_rodata = has(".rodata");
    if let Some(s) = secs.iter().find(|s| s.kind == 11) {
        let mut found: Vec<String> = symbols(d, &secs, s, true)
            .into_iter()
            .filter(|n| IO_IMPORTS.contains(n))
            .map(str::to_owned)
            .collect();
        found.sort();
        found.dedup();
        info.libc_io_imports = found;
    }
    for p in RUST_SYMS {
        info.rust_symbols.insert(p.trim_start_matches('2').into(), 0);
    }
    if let Some(s) = secs.iter().find(|s| s.name == ".symtab") {
        for n in symbols(d, &secs, s, false) {
            for p in RUST_SYMS {
                if n.contains(p) {
                    *info.rust_symbols.entry(p.trim_start_matches('2').into()).or_default() += 1;
                }
            }
        }
    }
    let scan = secs
        .iter()
        .find(|s| s.name == ".rodata")
        .and_then(|s| d.get(s.offset..s.offset.checked_add(s.size)?))
        .unwrap_or(d);
    for m in MARKERS {
        info.markers.insert(m.into(), contains(scan, m.as_bytes()));
    }
    if info.machine == 183 {
        for (name, sig) in &RING_AARCH64_SIGS {
            if !info.rustls_ring_offsets.contains_key(*name)
                && let Some(off) = find_unique(d, sig)
            {
                info.rustls_ring_offsets.insert((*name).into(), off as u64);
            }
        }
    }
    Ok(info)
}

fn find_unique(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let mut i = 0;
    let mut found = None;
    while i + needle.len() <= hay.len() {
        match hay[i..hay.len() - needle.len() + 1].iter().position(|b| *b == first) {
            None => break,
            Some(p) => {
                i += p;
                if &hay[i..i + needle.len()] == needle {
                    if found.is_some() {
                        return None;
                    }
                    found = Some(i);
                }
                i += 1;
            }
        }
    }
    found
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Minimal ELF64 image: PT_LOAD over the whole file, optional PT_INTERP and PT_DYNAMIC.
    pub fn image(interp: bool, needed: &[&str]) -> Vec<u8> {
        let mut phdrs: Vec<(u32, u64, u64)> = vec![(1, 0, 0)]; // kind, offset, size
        let n = 1 + interp as usize + !needed.is_empty() as usize;
        let mut body = vec![];
        let base = 64 + 56 * n;
        let mut interp_off = 0;
        if interp {
            interp_off = base + body.len();
            body.extend_from_slice(b"/lib/ld.so\0");
        }
        let mut strtab = vec![0u8];
        let mut offs = vec![];
        for s in needed {
            offs.push(strtab.len());
            strtab.extend_from_slice(s.as_bytes());
            strtab.push(0);
        }
        let str_off = base + body.len();
        body.extend_from_slice(&strtab);
        let dyn_off = base + body.len();
        let mut dynt = vec![];
        for o in &offs {
            dynt.extend_from_slice(&1u64.to_le_bytes());
            dynt.extend_from_slice(&(*o as u64).to_le_bytes());
        }
        dynt.extend_from_slice(&5u64.to_le_bytes());
        dynt.extend_from_slice(&(str_off as u64).to_le_bytes());
        dynt.extend_from_slice(&[0u8; 16]);
        if !needed.is_empty() {
            body.extend_from_slice(&dynt);
        }
        body.extend_from_slice(b"tower_http::trace::on_response tracing_subscriber::fmt");
        let total = base + body.len();
        phdrs[0].2 = total as u64;
        if interp {
            phdrs.push((3, interp_off as u64, 11));
        }
        if !needed.is_empty() {
            phdrs.push((2, dyn_off as u64, dynt.len() as u64));
        }
        let mut f = vec![0u8; 64];
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 2;
        f[5] = 1;
        f[16] = 3;
        f[18] = 183;
        f[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        f[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        f[0x38..0x3A].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
        for (k, o, s) in phdrs {
            let mut p = vec![0u8; 56];
            p[..4].copy_from_slice(&k.to_le_bytes());
            p[8..16].copy_from_slice(&o.to_le_bytes());
            p[16..24].copy_from_slice(&(if k == 1 { 0 } else { o }).to_le_bytes());
            p[32..40].copy_from_slice(&s.to_le_bytes());
            f.extend_from_slice(&p);
        }
        f.extend_from_slice(&body);
        f
    }

    #[test]
    fn static_has_no_interp() {
        let i = parse(&image(false, &[])).unwrap();
        assert!(!i.has_pt_interp && i.dt_needed.is_empty() && !i.has_symtab);
        assert_eq!(i.machine, 183);
        assert!(i.markers["tower_http::trace::on_response"]);
        assert!(!i.markers["h2::codec"]);
    }

    #[test]
    fn dynamic_reads_needed() {
        let i = parse(&image(true, &["libc.so.6", "libssl.so.3"])).unwrap();
        assert!(i.has_pt_interp);
        assert_eq!(i.interp.as_deref(), Some("/lib/ld.so"));
        assert_eq!(i.dt_needed, ["libc.so.6", "libssl.so.3"]);
    }

    #[test]
    fn rejects_garbage_and_truncation() {
        assert!(parse(b"hello").is_err());
        let img = image(true, &["libc.so.6"]);
        for n in [5, 20, 70, 130, img.len() - 3] {
            let _ = parse(&img[..n]);
        }
    }

    #[test]
    fn finds_unique_ring_signatures() {
        let mut img = image(false, &[]);
        assert!(parse(&img).unwrap().rustls_ring_offsets.is_empty());
        let enc_off = img.len() as u64;
        img.extend_from_slice(&RING_AARCH64_SIGS[0].1);
        let dec_off = img.len() as u64;
        img.extend_from_slice(RING_AARCH64_SIGS[1].1);
        let gmult_off = img.len() as u64;
        img.extend_from_slice(RING_AARCH64_SIGS[2].1);
        let info = parse(&img).unwrap();
        assert_eq!(info.rustls_ring_offsets.get("aes_gcm_enc_kernel"), Some(&enc_off));
        assert_eq!(info.rustls_ring_offsets.get("aes_gcm_dec_kernel"), Some(&dec_off));
        assert_eq!(info.rustls_ring_offsets.get("gcm_gmult_clmul"), Some(&gmult_off));
        // Duplicate enc signature must be rejected as ambiguous.
        img.extend_from_slice(RING_AARCH64_SIGS[0].1);
        let dup = parse(&img).unwrap();
        assert!(!dup.rustls_ring_offsets.contains_key("aes_gcm_enc_kernel"));
        assert_eq!(dup.rustls_ring_offsets.get("aes_gcm_dec_kernel"), Some(&dec_off));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_own_test_binary() {
        let d = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let i = parse(&d).unwrap();
        assert!(i.has_pt_interp && i.has_dynsym);
        assert!(i.dt_needed.iter().any(|n| n.starts_with("libc.so")));
        assert!(!i.libc_io_imports.is_empty());
    }
}
