//! Bounds-checked read-only ELF64 little-endian inspector. No external crates.
use serde::Serialize;
use std::collections::BTreeMap;

const IO_IMPORTS: [&str; 8] = [
    "accept4", "close", "connect", "epoll_wait", "eventfd", "recv", "send", "writev",
];
const RUST_SYMS: [&str; 8] = [
    "axum", "hyper", "reqwest", "tokio", "2h2", "tower_http", "rustls", "tracing_core",
];
const MARKERS: [&str; 30] = [
    "/chat/completions",
    "tool_calls",
    "no-stream",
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
    "/src/runtime/task/harness.rs",
    "SQLite format 3",
    "BoringSSL",
    "pingora::",
    "rama::",
    "rayon-core",
    "rayon::",
    "quinn_proto::",
    "h3::",
    "async_task::",
    "async_executor::",
    "smol::",
    "actix_rt::",
    "monoio::",
    "compio::",
];

struct SigPattern {
    name: &'static str,
    bytes: &'static [u8],
    /// Optional byte range [skip_start..skip_end) ignored for PC-relative ADRP/RIP immediates.
    skip: Option<(usize, usize)>,
}

const RING_AARCH64_SIGS: [SigPattern; 7] = [
    SigPattern {
        name: "aes_gcm_enc_kernel",
        bytes: &[
            0xfd, 0x7b, 0xb8, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0xf3, 0x53, 0x01, 0xa9, 0xf0, 0x03, 0x04, 0xaa,
            0xe8, 0x03, 0x05, 0xaa, 0xf5, 0x5b, 0x02, 0xa9, 0xf7, 0x63, 0x03, 0xa9, 0xe8, 0x27, 0x04, 0x6d,
            0xea, 0x2f, 0x05, 0x6d, 0xec, 0x37, 0x06, 0x6d, 0xee, 0x3f, 0x07, 0x6d, 0x11, 0xf1, 0x40, 0xb9,
            0x13, 0x11, 0x11, 0x8b, 0x6d, 0x3a, 0x40, 0xa9, 0x7f, 0x02, 0xdf, 0x3c, 0x04, 0x0c, 0x41, 0x8b,
        ],
        skip: None,
    },
    SigPattern {
        name: "aes_gcm_dec_kernel",
        bytes: &[
            0xfd, 0x7b, 0xb8, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0xf3, 0x53, 0x01, 0xa9, 0xf0, 0x03, 0x04, 0xaa,
            0xe8, 0x03, 0x05, 0xaa, 0xf5, 0x5b, 0x02, 0xa9, 0xf7, 0x63, 0x03, 0xa9, 0xe8, 0x27, 0x04, 0x6d,
            0xea, 0x2f, 0x05, 0x6d, 0xec, 0x37, 0x06, 0x6d, 0xee, 0x3f, 0x07, 0x6d, 0x11, 0xf1, 0x40, 0xb9,
            0x13, 0x11, 0x11, 0x8b, 0x6d, 0x3a, 0x40, 0xa9, 0x7f, 0x02, 0xdf, 0x3c, 0x25, 0xfc, 0x43, 0xd3,
        ],
        skip: None,
    },
    SigPattern {
        name: "gcm_gmult_clmul",
        bytes: &[
            0x11, 0x7c, 0x40, 0x4c, 0x33, 0xe4, 0x07, 0x4f, 0x34, 0xac, 0x40, 0x4c, 0x73, 0x56, 0x79, 0x4f,
            0x31, 0x0a, 0x20, 0x4e, 0x23, 0x42, 0x11, 0x6e, 0x80, 0xe2, 0xe3, 0x0e, 0x31, 0x1e, 0x23, 0x6e,
            0x82, 0xe2, 0xe3, 0x4e, 0xa1, 0xe2, 0xf1, 0x0e, 0x11, 0x40, 0x02, 0x6e, 0x12, 0x1c, 0x22, 0x6e,
        ],
        skip: None,
    },
    SigPattern {
        name: "gcm_gmult_clmul",
        bytes: &[
            0x11, 0x7c, 0x40, 0x4c, 0x33, 0xe4, 0x07, 0x4f, 0x34, 0xac, 0x40, 0x4c, 0x94, 0x42, 0x14, 0x6e,
            0x73, 0x56, 0x79, 0x4f, 0x31, 0x0a, 0x20, 0x4e, 0x23, 0x42, 0x11, 0x6e, 0x80, 0xe2, 0xe3, 0x0e,
            0x31, 0x1e, 0x23, 0x6e, 0x82, 0xe2, 0xe3, 0x4e, 0xa1, 0xe2, 0xf1, 0x0e, 0x11, 0x40, 0x02, 0x6e,
        ],
        skip: None,
    },
    SigPattern {
        name: "chacha20_poly1305_seal",
        bytes: &[
            0xfd, 0x7b, 0xbb, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0xe8, 0x27, 0x01, 0x6d, 0xea, 0x2f, 0x02, 0x6d,
            0xec, 0x37, 0x03, 0x6d, 0xee, 0x3f, 0x04, 0x6d, 0x00, 0x00, 0x00, 0x00, 0x6b, 0x01, 0x02, 0x91,
            0x78, 0x21, 0x40, 0x4c, 0xbc, 0x60, 0x40, 0x4c, 0x2f, 0x00, 0x80, 0xd2, 0x08, 0x00, 0x80, 0xd2,
            0x09, 0x00, 0x80, 0xd2, 0x0a, 0x00, 0x80, 0xd2, 0xac, 0x1c, 0x40, 0xf9, 0x8c, 0x01, 0x02, 0x8b,
        ],
        skip: Some((24, 28)),
    },
    SigPattern {
        name: "chacha20_poly1305_open",
        bytes: &[
            0xfd, 0x7b, 0xbb, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0xe8, 0x27, 0x01, 0x6d, 0xea, 0x2f, 0x02, 0x6d,
            0xec, 0x37, 0x03, 0x6d, 0xee, 0x3f, 0x04, 0x6d, 0x00, 0x00, 0x00, 0x00, 0x6b, 0x01, 0x02, 0x91,
            0x78, 0x21, 0x40, 0x4c, 0xbc, 0x60, 0x40, 0x4c, 0x2f, 0x00, 0x80, 0xd2, 0x08, 0x00, 0x80, 0xd2,
            0x09, 0x00, 0x80, 0xd2, 0x0a, 0x00, 0x80, 0xd2, 0x9f, 0x1c, 0x08, 0x4e, 0x5f, 0x1c, 0x18, 0x4e,
        ],
        skip: Some((24, 28)),
    },
    SigPattern {
        name: "aes_hw_ctr32_encrypt_blocks",
        bytes: &[
            0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0x65, 0xf0, 0x40, 0xb9, 0x88, 0x0c, 0x40, 0xb9,
            0x80, 0x78, 0x40, 0x4c, 0x70, 0xa8, 0x40, 0x4c, 0xa5, 0x10, 0x00, 0x51, 0x0c, 0x02, 0x80, 0xd2,
            0x5f, 0x08, 0x00, 0xf1, 0x67, 0x10, 0x05, 0x8b, 0xa5, 0x08, 0x00, 0x51, 0xf4, 0xa8, 0xdf, 0x4c,
        ],
        skip: None,
    },
];

const RING_X86_64_SIGS: [SigPattern; 11] = [
    SigPattern {
        name: "aesni_gcm_encrypt",
        bytes: &[
            0x48, 0x31, 0xc0, 0x48, 0x81, 0xfa, 0x20, 0x01, 0x00, 0x00, 0x0f, 0x82, 0x1c, 0x04, 0x00, 0x00,
            0x55, 0x48, 0x89, 0xe5, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0xc5, 0xf8, 0x77,
            0xc4, 0xc1, 0x7a, 0x6f, 0x08, 0x48, 0x83, 0xc4, 0x80, 0x41, 0x8b, 0x58, 0x0c, 0x4c, 0x8d, 0x1d,
        ],
        skip: None,
    },
    SigPattern {
        name: "aesni_gcm_decrypt",
        bytes: &[
            0x48, 0x31, 0xc0, 0x48, 0x83, 0xfa, 0x60, 0x0f, 0x82, 0x1b, 0x01, 0x00, 0x00, 0x55, 0x48, 0x89,
            0xe5, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0xc5, 0xf8, 0x77, 0x4c, 0x8b, 0x65,
            0x10, 0xc4, 0xc1, 0x7a, 0x6f, 0x08, 0x48, 0x83, 0xc4, 0x80, 0x41, 0x8b, 0x58, 0x0c, 0x4c, 0x8d,
        ],
        skip: None,
    },
    SigPattern {
        name: "chacha20_poly1305_seal_avx2",
        bytes: &[
            0x55, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x41, 0x51, 0x48, 0x81, 0xec, 0x40,
            0x01, 0x00, 0x00, 0x48, 0x8d, 0x6c, 0x24, 0x20, 0x48, 0x83, 0xe5, 0xe0, 0x49, 0x8b, 0x59, 0x38,
            0x48, 0x01, 0xd3, 0x4c, 0x89, 0x45, 0x20, 0x48, 0x89, 0x5d, 0x28, 0x48, 0x89, 0xd3, 0xc5, 0xf8,
        ],
        skip: None,
    },
    SigPattern {
        name: "chacha20_poly1305_seal_sse41",
        bytes: &[
            0x55, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x41, 0x51, 0x48, 0x81, 0xec, 0x40,
            0x01, 0x00, 0x00, 0x48, 0x8d, 0x6c, 0x24, 0x20, 0x48, 0x83, 0xe5, 0xe0, 0x49, 0x8b, 0x59, 0x38,
            0x48, 0x01, 0xd3, 0x4c, 0x89, 0x45, 0x20, 0x48, 0x89, 0x5d, 0x28, 0x48, 0x89, 0xd3, 0x48, 0x81,
        ],
        skip: None,
    },
    SigPattern {
        name: "chacha20_poly1305_open_sse41",
        bytes: &[
            0x55, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x41, 0x51, 0x48, 0x81, 0xec, 0x40,
            0x01, 0x00, 0x00, 0x48, 0x8d, 0x6c, 0x24, 0x20, 0x48, 0x83, 0xe5, 0xe0, 0x48, 0x89, 0xd3, 0x4c,
            0x89, 0x45, 0x20, 0x48, 0x89, 0x5d, 0x28, 0x48, 0x81, 0xfb, 0x80, 0x00, 0x00, 0x00, 0x0f, 0x86,
        ],
        skip: None,
    },
    SigPattern {
        name: "chacha20_poly1305_open_avx2",
        bytes: &[
            0x55, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x41, 0x51, 0x48, 0x81, 0xec, 0x40,
            0x01, 0x00, 0x00, 0x48, 0x8d, 0x6c, 0x24, 0x20, 0x48, 0x83, 0xe5, 0xe0, 0x48, 0x89, 0xd3, 0x4c,
            0x89, 0x45, 0x20, 0x48, 0x89, 0x5d, 0x28, 0xc5, 0xf8, 0x77, 0x4c, 0x8d,
        ],
        skip: None,
    },
    SigPattern {
        name: "aes_hw_ctr32_encrypt_blocks",
        bytes: &[
            0x48, 0x83, 0xfa, 0x01, 0x75, 0x4a, 0x49, 0x8b, 0x40, 0x08, 0x49, 0x8b, 0x10, 0x48, 0x89, 0x04,
            0x24, 0x48, 0x89, 0x54, 0x24, 0x08, 0xf3, 0x0f, 0x6f, 0x14, 0x24, 0xf3, 0x0f, 0x6f, 0x27, 0x8b,
            0x81, 0xf0, 0x00, 0x00, 0x00, 0xf3, 0x0f, 0x6f, 0x01, 0xf3, 0x0f, 0x6f, 0x49, 0x10, 0x66, 0x0f,
        ],
        skip: None,
    },
    SigPattern {
        name: "chacha20_poly1305_open_avx2",
        bytes: &[
            0x55, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x41, 0x51, 0x48, 0x81, 0xec, 0x40,
            0x01, 0x00, 0x00, 0x48, 0x8d, 0x6c, 0x24, 0x20, 0x48, 0x83, 0xe5, 0xe0, 0x48, 0x89, 0xd3, 0x4c,
            0x89, 0x45, 0x20, 0x48, 0x89, 0x5d, 0x28, 0xc5, 0xf8, 0x77, 0xc5, 0xfd,
        ],
        skip: None,
    },
    SigPattern {
        name: "aes_hw_ctr32_encrypt_blocks",
        bytes: &[
            0x48, 0x83, 0xfa, 0x01, 0x75, 0x4a, 0x41, 0x0f, 0x10, 0x10, 0x0f, 0x10, 0x1f, 0x8b, 0x91, 0xf0,
            0x00, 0x00, 0x00, 0x0f, 0x10, 0x01, 0x0f, 0x10, 0x49, 0x10, 0x48, 0x8d, 0x49, 0x20, 0x0f, 0x57,
            0xd0, 0x66, 0x0f, 0x38, 0xdc, 0xd1, 0xff, 0xca, 0x0f, 0x10, 0x09, 0x48, 0x8d, 0x49, 0x10, 0x75,
        ],
        skip: None,
    },
    SigPattern {
        name: "aes_gcm_enc_update_vaes_avx2",
        bytes: &[
            0x41, 0x54, 0x4c, 0x8b, 0x64, 0x24, 0x10, 0xc4, 0xe2, 0x7d, 0x5a, 0x05, 0x30, 0xbf, 0xde, 0xff,
            0xc4, 0xc1, 0x7a, 0x6f, 0x0c, 0x24, 0xc4, 0xe2, 0x71, 0x00, 0xc8, 0xc4, 0x42, 0x7d, 0x5a, 0x18,
            0xc4, 0x62, 0x25, 0x00, 0xd8, 0x44, 0x8b, 0x91, 0xf0, 0x00, 0x00, 0x00, 0x46, 0x8d, 0x14, 0x95,
            0xec, 0xff, 0xff, 0xff, 0x4e, 0x8d, 0x5c, 0x91, 0x60, 0xc4, 0x62, 0x7d, 0x5a, 0x09, 0xc4, 0x42,
            0x7d, 0x5a, 0x13, 0xc5, 0x25, 0xfe, 0x1d, 0x35, 0xbf, 0xde, 0xff, 0x48, 0x83, 0xfa, 0x7f, 0x0f,
            0x86, 0xf4, 0x04, 0x00, 0x00, 0xc4, 0xc1, 0x7e, 0x6f, 0xb9, 0x80, 0x00, 0x00, 0x00, 0xc4, 0x41,
            0x7e, 0x6f, 0x81, 0xa0, 0x00, 0x00, 0x00,
        ],
        // Ignore the RIP-relative constant loads. The short-input branch distinguishes seal from open.
        skip: Some((12, 75)),
    },
    SigPattern {
        name: "aes_gcm_dec_update_vaes_avx2",
        bytes: &[
            0x41, 0x54, 0x4c, 0x8b, 0x64, 0x24, 0x10, 0xc4, 0xe2, 0x7d, 0x5a, 0x05, 0x30, 0xbf, 0xde, 0xff,
            0xc4, 0xc1, 0x7a, 0x6f, 0x0c, 0x24, 0xc4, 0xe2, 0x71, 0x00, 0xc8, 0xc4, 0x42, 0x7d, 0x5a, 0x18,
            0xc4, 0x62, 0x25, 0x00, 0xd8, 0x44, 0x8b, 0x91, 0xf0, 0x00, 0x00, 0x00, 0x46, 0x8d, 0x14, 0x95,
            0xec, 0xff, 0xff, 0xff, 0x4e, 0x8d, 0x5c, 0x91, 0x60, 0xc4, 0x62, 0x7d, 0x5a, 0x09, 0xc4, 0x42,
            0x7d, 0x5a, 0x13, 0xc5, 0x25, 0xfe, 0x1d, 0x35, 0xbf, 0xde, 0xff, 0x48, 0x83, 0xfa, 0x7f, 0x0f,
            0x86, 0x31, 0x03, 0x00, 0x00, 0xc4, 0xc1, 0x7e, 0x6f, 0xb9, 0x80, 0x00, 0x00, 0x00, 0xc4, 0x41,
            0x7e, 0x6f, 0x81, 0xa0, 0x00, 0x00, 0x00,
        ],
        // Ignore the RIP-relative constant loads. The short-input branch distinguishes seal from open.
        skip: Some((12, 75)),
    },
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
    pub hook_vaddrs: BTreeMap<String, u64>,
    pub hook_sources: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct ExternalSig {
    pub arch: String,
    pub kind: String,
    pub bytes: Vec<u8>,
    pub mask: Vec<u8>,
}

const CANONICAL_SUFFIXES: [(&str, &str); 21] = [
    ("_aes_gcm_enc_kernel", "aes_gcm_enc_kernel"),
    ("_aes_gcm_dec_kernel", "aes_gcm_dec_kernel"),
    ("_gcm_gmult_clmul", "gcm_gmult_clmul"),
    ("_gcm_gmult_v8", "gcm_gmult_clmul"),
    ("_chacha20_poly1305_seal", "chacha20_poly1305_seal"),
    ("_chacha20_poly1305_open", "chacha20_poly1305_open"),
    ("_aesni_gcm_encrypt", "aesni_gcm_encrypt"),
    ("_aes_gcm_enc_update_vaes_avx2", "aes_gcm_enc_update_vaes_avx2"),
    ("_aes_gcm_dec_update_vaes_avx2", "aes_gcm_dec_update_vaes_avx2"),
    ("_aesni_gcm_decrypt", "aesni_gcm_decrypt"),
    ("_aes_hw_ctr32_encrypt_blocks", "aes_hw_ctr32_encrypt_blocks"),
    ("_chacha20_poly1305_seal_sse41", "chacha20_poly1305_seal_sse41"),
    ("_chacha20_poly1305_seal_avx2", "chacha20_poly1305_seal_avx2"),
    ("_chacha20_poly1305_open_sse41", "chacha20_poly1305_open_sse41"),
    ("_chacha20_poly1305_open_avx2", "chacha20_poly1305_open_avx2"),
    ("sqlite3_prepare_v2", "sqlite3_prepare_v2"),
    ("sqlite3_prepare_v3", "sqlite3_prepare_v3"),
    ("sqlite3_step", "sqlite3_step"),
    ("sqlite3_reset", "sqlite3_reset"),
    ("sqlite3_finalize", "sqlite3_finalize"),
    ("sqlite3_exec", "sqlite3_exec"),
];

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let b = u8::from_str_radix(&clean[i..i + 2], 16).map_err(|e| format!("bad hex: {e}"))?;
        out.push(b);
    }
    Ok(out)
}

fn encode_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn parse_signatures_json(raw: &str) -> Result<Vec<ExternalSig>, String> {
    let v: serde_json::Value = serde_json::from_str(raw).map_err(|e| format!("signatures JSON: {e}"))?;
    let arr = v
        .as_array()
        .or_else(|| v.get("signatures").and_then(serde_json::Value::as_array))
        .ok_or("signatures JSON must be an array or {\"signatures\": [...]}")?;
    let mut out = Vec::new();
    for item in arr {
        let Some(arch) = item.get("arch").and_then(serde_json::Value::as_str) else { continue };
        let Some(kind) = item.get("kind").and_then(serde_json::Value::as_str) else { continue };
        let Some(hex) = item.get("hex").and_then(serde_json::Value::as_str) else { continue };
        let bytes = decode_hex(hex)?;
        let mask = match item.get("mask").and_then(serde_json::Value::as_str) {
            Some(m) => decode_hex(m)?,
            None => vec![0xff; bytes.len()],
        };
        if bytes.len() >= 16 && bytes.len() == mask.len() {
            out.push(ExternalSig {
                arch: arch.to_owned(),
                kind: kind.to_owned(),
                bytes,
                mask,
            });
        }
    }
    Ok(out)
}

pub fn signatures_to_json(sigs: &[ExternalSig]) -> serde_json::Value {
    let items: Vec<serde_json::Value> = sigs
        .iter()
        .map(|s| {
            serde_json::json!({
                "arch": s.arch,
                "kind": s.kind,
                "hex": encode_hex(&s.bytes),
                "mask": encode_hex(&s.mask),
            })
        })
        .collect();
    serde_json::json!({ "signatures": items })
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

pub mod brokers;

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

fn dynamic(d: &[u8], info: &mut ElfInfo) -> Vec<(u64, u64, u64)> {
    let (Some(phoff), Some(phentsize), Some(phnum)) = (u64_at(d, 0x20), u16_at(d, 0x36), u16_at(d, 0x38)) else {
        return vec![];
    };
    let (phoff, phentsize, phnum) = (phoff as usize, phentsize as usize, phnum as usize);
    if phentsize < 56 || phnum > 4096 {
        return vec![];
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
    let Some((doff, dsz)) = dyn_seg else { return loads };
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
    loads
}

fn symtab_crypto_vaddrs<'a>(d: &'a [u8], secs: &[Section<'a>]) -> BTreeMap<&'static str, u64> {
    let mut out = BTreeMap::new();
    for s in secs.iter().filter(|s| s.kind == 2 || s.kind == 11) {
        let Some(strtab) = secs.get(s.link) else { continue };
        for i in 0..s.size / 24 {
            let b = s.offset + i * 24;
            let (Some(name_off), Some(shndx), Some(value)) =
                (u32_at(d, b), u16_at(d, b + 6), u64_at(d, b + 8))
            else {
                break;
            };
            if shndx == 0 || value == 0 {
                continue;
            }
            let Some(name) = cstr(d, strtab.offset.saturating_add(name_off as usize)) else { continue };
            // Skip Rust-mangled wrappers; match C/asm BoringSSL symbols (ring_core_*, aws_lc_*, etc.).
            if name.starts_with("_R") || name.starts_with("_ZN") {
                continue;
            }
            for &(suffix, canonical) in &CANONICAL_SUFFIXES {
                if name.ends_with(suffix) {
                    out.entry(canonical).or_insert(value);
                    break;
                }
            }
        }
    }
    out
}

#[cfg(test)]
pub fn parse(d: &[u8]) -> Result<ElfInfo, String> {
    parse_with_signatures(d, &[], true)
}

pub fn parse_with_signatures(d: &[u8], external: &[ExternalSig], scan_code: bool) -> Result<ElfInfo, String> {
    if d.get(..4) != Some(b"\x7fELF") || d.get(4) != Some(&2) || d.get(5) != Some(&1) {
        return Err("not an ELF64 little-endian file".into());
    }
    let mut info = ElfInfo {
        elf_type: u16_at(d, 16).unwrap_or(0),
        machine: u16_at(d, 18).unwrap_or(0),
        ..Default::default()
    };
    let loads = dynamic(d, &mut info);
    let va_to_off = |va: u64| -> Option<u64> {
        loads
            .iter()
            .find(|(v, _, f)| va >= *v && va - *v < *f)
            .map(|(v, o, _)| va - v + o)
    };
    let off_to_va = |off: u64| -> Option<u64> {
        loads
            .iter()
            .find(|(_, o, f)| off >= *o && off - *o < *f)
            .map(|(v, o, _)| off - o + v)
    };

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

    if !scan_code { return Ok(info); }

    // Level 1: .symtab / .dynsym canonical suffix resolution (version-independent!).
    for (kind, va) in symtab_crypto_vaddrs(d, &secs) {
        if let Some(off) = va_to_off(va) {
            info.rustls_ring_offsets.insert(kind.into(), off);
            info.hook_vaddrs.insert(kind.into(), va);
            info.hook_sources.insert(kind.into(), "symtab".into());
        }
    }

    // Level 2: Built-in BoringSSL perlasm masked signatures (for stripped binaries).
    let sigs: &[SigPattern] = match info.machine {
        183 => &RING_AARCH64_SIGS,
        62 => &RING_X86_64_SIGS,
        _ => &[],
    };
    for sig in sigs {
        if !info.rustls_ring_offsets.contains_key(sig.name)
            && let Some(off) = find_unique(d, sig.bytes, sig.skip)
        {
            let off = off as u64;
            info.rustls_ring_offsets.insert(sig.name.into(), off);
            if let Some(va) = off_to_va(off) {
                info.hook_vaddrs.insert(sig.name.into(), va);
            }
            info.hook_sources.insert(sig.name.into(), "builtin_sig".into());
        }
    }

    // A stripped static executable can link several crypto libraries. Resolve
    // duplicates only as a complete family around one unique multiply routine.
    if info.machine == 183 && !info.has_pt_interp {
        resolve_arm64_family(d, &mut info);
    }

    // Level 3: External signatures.json (updatable without rebuilding the agent).
    let arch_name = match info.machine {
        183 => "aarch64",
        62 => "x86_64",
        _ => "",
    };
    for sig in external.iter().filter(|s| s.arch == arch_name) {
        if !info.rustls_ring_offsets.contains_key(&sig.kind)
            && let Some(off) = find_unique_masked(d, &sig.bytes, &sig.mask)
        {
            let off = off as u64;
            info.rustls_ring_offsets.insert(sig.kind.clone(), off);
            if let Some(va) = off_to_va(off) {
                info.hook_vaddrs.insert(sig.kind.clone(), va);
            }
            info.hook_sources.insert(sig.kind.clone(), "external_sig".into());
        }
    }
    Ok(info)
}

/// Automatically extracts masked signatures from an unstripped binary (for `signatures.json`).
pub fn learn_signatures(d: &[u8]) -> Result<Vec<ExternalSig>, String> {
    if d.get(..4) != Some(b"\x7fELF") || d.get(4) != Some(&2) || d.get(5) != Some(&1) {
        return Err("not an ELF64 little-endian file".into());
    }
    let machine = u16_at(d, 18).unwrap_or(0);
    let arch = match machine {
        183 => "aarch64",
        62 => "x86_64",
        other => return Err(format!("unsupported ELF machine: {other}")),
    };
    let mut dummy = ElfInfo::default();
    let loads = dynamic(d, &mut dummy);
    let va_to_off = |va: u64| -> Option<usize> {
        loads
            .iter()
            .find(|(v, _, f)| va >= *v && va - *v < *f)
            .map(|(v, o, _)| (va - v + o) as usize)
    };
    let secs = sections(d);
    let syms = symtab_crypto_vaddrs(d, &secs);
    let mut out = Vec::new();
    for (kind, va) in syms {
        let Some(off) = va_to_off(va) else { continue };
        for sig_len in [48usize, 64, 96] {
            let Some(slice) = d.get(off..off + sig_len) else { break };
            let mut bytes = slice.to_vec();
            let mut mask = vec![0xffu8; bytes.len()];
            if machine == 183 {
                // Mask AArch64 PC-relative ADRP/ADR instructions (bits [30:24] == 0x10 or 0x90).
                for chunk in (0..bytes.len()).step_by(4) {
                    let insn = u32::from_le_bytes(bytes[chunk..chunk + 4].try_into().unwrap());
                    if (insn & 0x9f00_0000) == 0x9000_0000 || (insn & 0x9f00_0000) == 0x1000_0000 {
                        for k in 0..4 {
                            bytes[chunk + k] = 0;
                            mask[chunk + k] = 0;
                        }
                    }
                }
            } else if machine == 62 {
                // Mask x86_64 RIP-relative LEA (48/4c 8d [mod=00, rm=101]) disp32 and 0f 8x rel32 branches.
                let mut i = 0;
                while i + 6 < bytes.len() {
                    if (bytes[i] == 0x48 || bytes[i] == 0x4c)
                        && bytes[i + 1] == 0x8d
                        && (bytes[i + 2] & 0xc7) == 0x05
                        && i + 7 <= bytes.len()
                    {
                        for k in 3..7 {
                            bytes[i + k] = 0;
                            mask[i + k] = 0;
                        }
                        i += 7;
                    } else if bytes[i] == 0x0f && (bytes[i + 1] & 0xf0) == 0x80 && i + 6 <= bytes.len() {
                        for k in 2..6 {
                            bytes[i + k] = 0;
                            mask[i + k] = 0;
                        }
                        i += 6;
                    } else {
                        i += 1;
                    }
                }
            }
            if find_unique_masked(d, &bytes, &mask) == Some(off) {
                out.push(ExternalSig {
                    arch: arch.to_owned(),
                    kind: kind.to_owned(),
                    bytes,
                    mask,
                });
                break;
            }
        }
    }
    Ok(out)
}

fn find_unique_masked(hay: &[u8], needle: &[u8], mask: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() != mask.len() {
        return None;
    }
    let anchor = mask.iter().position(|&m| m == 0xff)?;
    let first = needle[anchor];
    let mut i = 0;
    let mut found = None;
    while i + needle.len() <= hay.len() {
        let search_start = i + anchor;
        let search_end = hay.len() - (needle.len() - anchor) + 1;
        match hay[search_start..search_end].iter().position(|&b| b == first) {
            None => break,
            Some(p) => {
                i += p;
                let matched = (0..needle.len()).all(|k| (hay[i + k] & mask[k]) == (needle[k] & mask[k]));
                if matched {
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

fn resolve_arm64_family(d: &[u8], info: &mut ElfInfo) {
    let Some(&anchor) = info.rustls_ring_offsets.get("gcm_gmult_clmul") else { return };
    let family = [6, 0, 1].map(|i| &RING_AARCH64_SIGS[i]);
    if family.iter().any(|sig| info.rustls_ring_offsets.contains_key(sig.name)) {
        return;
    }
    let Some(phoff) = u64_at(d, 32) else { return };
    let stride = u16_at(d, 54).unwrap_or_default() as usize;
    for i in 0..u16_at(d, 56).unwrap_or_default().min(4096) as usize {
        let Some(p) = (phoff as usize).checked_add(i * stride) else { return };
        let Some(ph) = d.get(p..).and_then(|b| b.get(..56)) else { return };
        if u32_at(ph, 0) != Some(1) || u32_at(ph, 4).unwrap_or_default() & 1 == 0 { continue; }
        let start = u64_at(ph, 8).unwrap();
        let base = u64_at(ph, 16).unwrap();
        let end = start.saturating_add(u64_at(ph, 32).unwrap());
        if !(start..end).contains(&anchor) { continue; }
        // Keep the search inside one executable segment and a bounded
        // linker neighbourhood. Never pick the first of multiple matches.
        let lo = start.max(anchor.saturating_sub(65536));
        let hi = end.min(anchor.saturating_add(65536));
        let Some(text) = d.get(lo as usize..hi as usize) else { return };
        let mut hits = Vec::new();
        for sig in family {
            let Some(at) = find_unique(text, sig.bytes, sig.skip) else { return };
            let off = lo + at as u64;
            let Some(va) = base.checked_add(off - start) else { return };
            if va % 4 != 0 { return; }
            hits.push((sig.name, off, va));
        }
        if !(hits[0].1 < hits[1].1 && hits[1].1 < hits[2].1 && hits[2].1 < anchor) { return; }
        for (name, off, va) in hits {
            info.rustls_ring_offsets.insert(name.into(), off);
            info.hook_vaddrs.insert(name.into(), va);
            info.hook_sources.insert(name.into(), "arm64_gcm_family".into());
        }
        return;
    }
}

fn find_unique(hay: &[u8], needle: &[u8], skip: Option<(usize, usize)>) -> Option<usize> {
    let first = *needle.first()?;
    let mut i = 0;
    let mut found = None;
    while i + needle.len() <= hay.len() {
        match hay[i..hay.len() - needle.len() + 1].iter().position(|b| *b == first) {
            None => break,
            Some(p) => {
                i += p;
                let matched = match skip {
                    None => &hay[i..i + needle.len()] == needle,
                    Some((s, e)) => {
                        hay[i..i + s] == needle[..s] && hay[i + e..i + needle.len()] == needle[e..]
                    }
                };
                if matched {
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
        img.extend_from_slice(RING_AARCH64_SIGS[0].bytes);
        let dec_off = img.len() as u64;
        img.extend_from_slice(RING_AARCH64_SIGS[1].bytes);
        let gmult_off = img.len() as u64;
        img.extend_from_slice(RING_AARCH64_SIGS[2].bytes);
        let chacha_off = img.len() as u64;
        let mut chacha = RING_AARCH64_SIGS[4].bytes.to_vec();
        chacha[24..28].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        img.extend_from_slice(&chacha);
        let ctr32_off = img.len() as u64;
        let ctr32_bytes: [u8; 48] = [
            0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0x65, 0xf0, 0x40, 0xb9, 0x88, 0x0c, 0x40, 0xb9,
            0x80, 0x78, 0x40, 0x4c, 0x70, 0xa8, 0x40, 0x4c, 0xa5, 0x10, 0x00, 0x51, 0x0c, 0x02, 0x80, 0xd2,
            0x5f, 0x08, 0x00, 0xf1, 0x67, 0x10, 0x05, 0x8b, 0xa5, 0x08, 0x00, 0x51, 0xf4, 0xa8, 0xdf, 0x4c,
        ];
        img.extend_from_slice(&ctr32_bytes);
        let info = parse(&img).unwrap();
        assert_eq!(info.rustls_ring_offsets.get("aes_gcm_enc_kernel"), Some(&enc_off));
        assert_eq!(info.rustls_ring_offsets.get("aes_gcm_dec_kernel"), Some(&dec_off));
        assert_eq!(info.rustls_ring_offsets.get("gcm_gmult_clmul"), Some(&gmult_off));
        assert_eq!(info.rustls_ring_offsets.get("chacha20_poly1305_seal"), Some(&chacha_off));
        assert_eq!(info.rustls_ring_offsets.get("aes_hw_ctr32_encrypt_blocks"), Some(&ctr32_off));
        // Duplicate enc & ctr32 signatures must be rejected as ambiguous.
        img.extend_from_slice(RING_AARCH64_SIGS[0].bytes);
        img.extend_from_slice(&ctr32_bytes);
        let dup = parse(&img).unwrap();
        assert!(!dup.rustls_ring_offsets.contains_key("aes_gcm_enc_kernel"));
        assert!(!dup.rustls_ring_offsets.contains_key("aes_hw_ctr32_encrypt_blocks"));
        assert_eq!(dup.rustls_ring_offsets.get("aes_gcm_dec_kernel"), Some(&dec_off));
    }

    #[test]
    fn finds_ring_x86_64_avx2_open_and_ctr32_signatures() {
        let mut img = image(false, &[]);
        img[18..20].copy_from_slice(&62u16.to_le_bytes());
        // ring 0.17.14, with no symbol table.
        let open_offset = img.len() as u64;
        img.extend_from_slice(&[
            0x55, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x41, 0x51, 0x48, 0x81, 0xec, 0x40,
            0x01, 0x00, 0x00, 0x48, 0x8d, 0x6c, 0x24, 0x20, 0x48, 0x83, 0xe5, 0xe0, 0x48, 0x89, 0xd3, 0x4c,
            0x89, 0x45, 0x20, 0x48, 0x89, 0x5d, 0x28, 0xc5, 0xf8, 0x77, 0xc5, 0xfd, 0x6f,
        ]);
        let ctr32_offset = img.len() as u64;
        img.extend_from_slice(&[
            0x48, 0x83, 0xfa, 0x01, 0x75, 0x4a, 0x41, 0x0f, 0x10, 0x10, 0x0f, 0x10, 0x1f, 0x8b, 0x91, 0xf0,
            0x00, 0x00, 0x00, 0x0f, 0x10, 0x01, 0x0f, 0x10, 0x49, 0x10, 0x48, 0x8d, 0x49, 0x20, 0x0f, 0x57,
            0xd0, 0x66, 0x0f, 0x38, 0xdc, 0xd1, 0xff, 0xca, 0x0f, 0x10, 0x09, 0x48, 0x8d, 0x49, 0x10, 0x75,
        ]);
        let info = parse(&img).unwrap();
        assert_eq!(info.rustls_ring_offsets.get("chacha20_poly1305_open_avx2"), Some(&open_offset));
        assert_eq!(info.rustls_ring_offsets.get("aes_hw_ctr32_encrypt_blocks"), Some(&ctr32_offset));
    }

    #[test]
    fn distinguishes_stripped_vaes_seal_and_open() {
        let mut img = image(false, &[]);
        img[18..20].copy_from_slice(&62u16.to_le_bytes());
        let mut expected = Vec::new();
        for sig in RING_X86_64_SIGS.iter().filter(|sig| sig.name.ends_with("_vaes_avx2")) {
            expected.push((sig.name, img.len() as u64));
            let mut bytes = sig.bytes.to_vec();
            bytes[12..16].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
            bytes[71..75].copy_from_slice(&[0x55, 0x66, 0x77, 0x88]);
            img.extend_from_slice(&bytes);
        }
        let info = parse(&img).unwrap();
        assert_eq!(expected.len(), 2);
        for (name, offset) in expected {
            assert_eq!(info.rustls_ring_offsets.get(name), Some(&offset));
        }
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

#[test]
fn arm64_prefers_a_complete_unique_local_family_over_distant_duplicates() {
    let mut image = tests::image(false, &[]);
    image[68] = 5; // RX
    image.resize(4096, 0);
    for i in [6, 0, 1, 3] {
        image.extend_from_slice(RING_AARCH64_SIGS[i].bytes);
    }
    image.resize(100_000, 0);
    for i in [6, 0, 1, 2] {
        image.extend_from_slice(RING_AARCH64_SIGS[i].bytes);
    }
    image.resize(110_000, 0);
    image.extend_from_slice(RING_AARCH64_SIGS[2].bytes);
    let len = image.len() as u64;
    image[96..104].copy_from_slice(&len.to_le_bytes());
    assert_eq!(parse(&image).unwrap().hook_vaddrs.get("aes_gcm_enc_kernel"), Some(&4144));
    image[68] = 4;
    assert!(!parse(&image).unwrap().hook_vaddrs.contains_key("aes_gcm_enc_kernel"));
    image[68] = 5;
    image[2048..2112].copy_from_slice(RING_AARCH64_SIGS[0].bytes);
    assert!(!parse(&image).unwrap().hook_vaddrs.contains_key("aes_gcm_enc_kernel"));
}
