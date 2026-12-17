//! Identify the complete AArch64 GCM update ABI in a stripped executable.
//! The kernel call alone only sees the aligned prefix of an update.
use super::r32;

// Non-PC-relative frame prologue, input length in x4, ctx in x0.
const ENTRY: [u32; 14] = [
    0xa9ba7bfd, 0xa9016ffc, 0xa90267fa, 0xa9035ff8, 0xa90457f6, 0xa9054ff4, 0x910003fd, 0xf9401c08,
    0xb27b7bea, 0xaa0003f3, 0x2a1f03e0, 0xab040108, 0x1a9f37e9, 0xeb0a011f,
];
const ARGS: [u32; 6] = [
    0xa9556e78, 0xaa0503f7, 0xb9417669, 0xaa0303f4, 0xaa0203f5, 0xaa0103f6,
];
const CALL: [u32; 7] = [
    0xd37df301, 0x91010263, 0x91014266, 0xaa1503e0, 0xaa1403e2, 0xaa1303e4, 0xaa1603e5,
];
const REST: [u32; 3] = [0x8b1802b5, 0x8b180294, 0xcb18035a];

fn matches(code: &[u8], at: usize, words: &[u32]) -> bool {
    at + words.len() * 4 <= code.len()
        && words
            .iter()
            .enumerate()
            .all(|(i, w)| r32(code, at + 4 * i) == *w)
}

pub(super) fn updates(code: &[u8], base: u64, kernels: [u64; 2]) -> Option<[u64; 2]> {
    let mut found = [None, None];
    if kernels[0] == kernels[1]
        || !kernels
            .iter()
            .all(|&k| k >= base && k - base < code.len() as u64)
    {
        return None;
    }
    // Only inspect nearby direct BL callers in this same executable segment.
    let lo = ((kernels[0].min(kernels[1]) - base) as usize).saturating_sub(1024 * 1024);
    let hi = code
        .len()
        .min((kernels[0].max(kernels[1]) - base) as usize + 1024 * 1024);
    for at in (lo..hi.saturating_sub(3)).step_by(4) {
        let ins = r32(code, at);
        if ins >> 26 != 0x25 {
            continue;
        }
        let delta = ((ins << 6) as i32 >> 4) as i64;
        let target = base.checked_add(at as u64)?.checked_add_signed(delta)?;
        let Some(idx) = kernels.iter().position(|k| *k == target) else {
            continue;
        };
        if at < 28 || !matches(code, at - 28, &CALL) || !matches(code, at + 4, &REST) {
            continue;
        }
        for start in (at.saturating_sub(512)..at).step_by(4) {
            if matches(code, start, &ENTRY)
                && matches(code, start + 64, &ARGS)
                && found[idx]
                    .replace(base.checked_add(start as u64)?)
                    .is_some()
            {
                return None;
            }
        }
    }
    let pair = [found[0]?, found[1]?];
    (pair[0] != pair[1]).then_some(pair)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn caller(buf: &mut [u8], start: usize, kernel: usize) {
        let call = start + 256;
        let bl = 0x94000000 | ((kernel - call) / 4) as u32;
        for (off, words) in [
            (start, &ENTRY[..]),
            (start + 64, &ARGS),
            (call - 28, &CALL),
            (call, &[bl]),
            (call + 4, &REST),
        ] {
            for (dst, word) in buf[off..].chunks_exact_mut(4).zip(words) {
                dst.copy_from_slice(&word.to_le_bytes())
            }
        }
    }
    #[test]
    fn requires_both_unique_callers_and_verified_argument_layout() {
        let mut code = vec![0; 4096];
        let k = [0x1c00, 0x1e00];
        caller(&mut code, 32, 3072);
        assert!(updates(&code, 4096, k).is_none());
        caller(&mut code, 1024, 3584);
        assert_eq!(updates(&code, 4096, k), Some([4128, 5120]));
        code[32 + 76] ^= 1;
        assert!(updates(&code, 4096, k).is_none());
        code[32 + 76] ^= 1;
        caller(&mut code, 2048, 3072);
        assert!(updates(&code, 4096, k).is_none());
    }
}
