//! Linux GNU and musl release profiles. All instruction offsets below are
//! relative to the loaded code, independent of symbol names and build IDs.
mod x86_64;
use super::{ElfInfo, u16_at, u32_at, u64_at};
use super::crate_path;

// Lazy Storage<RefCell<ContextStack>>::get_or_init_slow. The tag at 56,
// initialized return path and storage copy distinguish other TLS objects.
const INIT: &[u32] = &[
    0xd10183ff, 0xa9047bfd, 0xf9002bf3, 0x910103fd, 0x3940e008, 0x34000108, 0x7100051f, 0x54000040,
    0xaa1f03e0, 0xa9447bfd, 0xf9402bf3, 0x910183ff, 0xd65f03c0, 0xaa0003f3, 0xb40001e1, 0xf9400028,
    0xf900003f, 0xf100051f, 0x54000161, 0x3cc08020, 0x3cc18021, 0x52800029, 0x3cc28022, 0xf9401c28,
    0x3900e009, 0xad000400, 0x3d800802,
];

fn matches(code: &[u8], pos: usize, words: &[u32]) -> bool {
    words
        .iter()
        .enumerate()
        .all(|(i, w)| u32_at(code, pos + 4 * i) == Some(*w))
}

fn accessor(code: &[u8], i: usize, tls_size: u64) -> Option<(u64, usize)> {
    // Linker-relaxed TLSDESC: MOVZ/MOVK, two NOPs, TPIDR_EL0, ADD.
    let mov = u32_at(code, i + 4)?;
    if mov & !0x1fffe0 != 0xf2800000 || !matches(code, i + 8, &[0xd503201f, 0xd503201f]) {
        return None;
    }
    // Main module follows the 16-byte AArch64 TCB for p_align <= 16.
    let offset = u64::from((mov >> 5) & 0xffff).checked_sub(16)?;
    if offset == 0 || offset % 8 != 0 || offset + 64 > tls_size {
        return None;
    }
    // A non-inlined accessor returns the cell directly or tail-calls
    // the same initializer after restoring the frame pointer.
    if matches(
        code,
        i + 16,
        &[
            0xd53bd049, 0x8b000120, 0x3940e009, 0x7100053f, 0x54000061, 0xa8c17bfd, 0xd65f03c0,
            0xaa0803e1, 0xa8c17bfd,
        ],
    ) {
        let branch = u32_at(code, i + 52)?;
        if branch >> 26 != 5 {
            return None;
        }
        let init = (i + 52).checked_add_signed(((branch as i32) << 6 >> 6) as isize * 4)?;
        return matches(code, init, INIT).then_some((offset, init));
    }
    if u32_at(code, i + 16)? != 0xd53bd048 {
        return None;
    }
    let reg = u32_at(code, i + 20)? & 31;
    if !matches!(reg, 19 | 20)
        || !matches(
            code,
            i + 20,
            &[0x8b000100 | reg, 0x3940e008 | (reg << 5), 0x7100051f],
        )
        || u32_at(code, i + 36)? != 0xf9400008 | (reg << 5)
    {
        return None;
    }
    slow_path(code, i + 32, reg, offset)
}

// ThinLTO can materialize the TPOFF in x8 instead of a relaxed TLSDESC
// in x0. Validate both the high half and the full TP-relative dataflow.
fn local_exec(code: &[u8], i: usize, tls_size: u64) -> Option<(u64, usize)> {
    let mov = u32_at(code, i)?;
    if mov & !0x1fffe0 != 0xf2800008 {
        return None;
    }
    let prev = u32_at(code, i.checked_sub(4)?)?;
    if prev != 0xd2a00008 && !(prev == 0xaa0003f4 && u32_at(code, i.checked_sub(8)?)? == 0xd2a00008)
    {
        return None;
    }
    let offset = u64::from((mov >> 5) & 0xffff).checked_sub(16)?;
    if offset == 0 || offset % 8 != 0 || offset + 64 > tls_size {
        return None;
    }
    if matches(
        code,
        i + 4,
        &[
            0xd53bd049, 0x8b080128, 0x3940e109, 0x7100053f, 0x54000061, 0xaa0803e0, 0xd65f03c0,
            0xaa0003e1, 0xaa0803e0,
        ],
    ) {
        let branch = u32_at(code, i + 40)?;
        if branch >> 26 != 5 {
            return None;
        }
        let init = (i + 40).checked_add_signed(((branch as i32) << 6 >> 6) as isize * 4)?;
        return matches(code, init, INIT).then_some((offset, init));
    }
    if !matches(
        code,
        i + 4,
        &[0xd53bd049, 0x8b080133, 0x3940e268, 0x7100051f],
    ) || u32_at(code, i + 24)? != 0xf9400268
    {
        return None;
    }
    slow_path(code, i + 20, 19, offset)
}

fn slow_path(code: &[u8], branch_pc: usize, reg: u32, offset: u64) -> Option<(u64, usize)> {
    let branch = u32_at(code, branch_pc)?;
    if branch & 0xff00001f != 0x54000001 {
        return None;
    }
    // B.NE to cold path, then BL to a common lazy initializer.
    let cold = branch_pc.checked_add_signed(((branch as i32) << 8 >> 13) as isize * 4)?;
    if !matches(code, cold, &[0xaa0003e0 | (reg << 16), 0xaa1f03e1]) {
        return None;
    }
    let call = u32_at(code, cold + 8)?;
    if call >> 26 != 0x25 || u32_at(code, cold + 12)? != 0xaa0003e0 | reg {
        return None;
    }
    let init = (cold + 8).checked_add_signed(((call as i32) << 6 >> 6) as isize * 4)?;
    matches(code, init, INIT).then_some((offset, init))
}

// With fat LTO the compiler folds TLS address calculation into two ADDs
// and drops the unused optional initializer argument.
fn fat_accessor(code: &[u8], i: usize, size: u64) -> Option<(u64, usize)> {
    let high = u32_at(code, i + 4)?;
    // An intervening save of the input argument leaves x8 unchanged.
    let j = if matches!(high, 0xaa0003f4 | 0xaa0003f9 | 0xaa0003fa) {
        i + 8
    } else {
        i + 4
    };
    let add = u32_at(code, j + 4)?;
    let reg = add & 31;
    if u32_at(code, j)? != 0x91400108
        || add & !0x3ffc1f != 0x91000100
        || !matches!(reg, 19 | 20)
        || !matches(code, j + 8, &[0x3940e008 | (reg << 5), 0x7100051f])
        || u32_at(code, j + 20)? != 0xf9400008 | (reg << 5)
    {
        return None;
    }
    let offset = u64::from((add >> 10) & 0xfff).checked_sub(16)?;
    if offset == 0 || offset % 8 != 0 || offset + 64 > size {
        return None;
    }
    let pc = j + 16;
    let branch = u32_at(code, pc)?;
    if branch & 0xff00001f != 0x54000001 {
        return None;
    }
    let cold = pc.checked_add_signed(((branch as i32) << 8 >> 13) as isize * 4)?;
    // 1.99 retains the optional argument and the normal initializer.
    if u32_at(code, cold + 4)? == 0xaa1f03e1 {
        return slow_path(code, pc, reg, offset);
    }
    let call = u32_at(code, cold + 4)?;
    if u32_at(code, cold)? != 0xaa0003e0 | (reg << 16)
        || call >> 26 != 0x25
        || u32_at(code, cold + 8)? != 0xaa0003e0 | reg
    {
        return None;
    }
    let init = (cold + 4).checked_add_signed(((call as i32) << 6 >> 6) as isize * 4)?;
    // The specialized ContextStack constructor allocates 192 bytes,
    // clears the current span and marks the cell initialized.
    if !matches(code, init, &INIT[..14])
        || u32_at(code, init + 56)? != 0x52801800
        || u32_at(code, init + 60)? >> 26 != 0x25
        || !matches(
            code,
            init + 76,
            &[0xf9401a69, 0x3dc00a62, 0xa9017e60, 0xa9027e7f],
        )
        || !matches(code, init + 124, &[0x3900c27f, 0x3900e26a])
    {
        return None;
    }
    Some((offset, init))
}

fn context(code: &[u8], tls_size: u64) -> Option<u64> {
    let mut found = None;
    let mut count = 0;
    for (i, w) in code.chunks_exact(4).enumerate() {
        let word = u32::from_le_bytes(w.try_into().ok()?);
        let hit = if word == 0xd2a00000 {
            accessor(code, i * 4, tls_size)
        } else if word == 0xd53bd048 {
            fat_accessor(code, i * 4, tls_size)
        } else if word & !0x1fffe0 == 0xf2800008 {
            local_exec(code, i * 4, tls_size)
        } else {
            continue;
        };
        if let Some(candidate) = hit {
            if found.is_some_and(|prev| prev != candidate) {
                return None;
            }
            found = Some(candidate);
            count += 1;
        }
    }
    found.filter(|_| count >= 2).map(|p| p.0)
}

// Match just the futex call inside parking_lot's wait_until_internal.
// A nested mutex acquisition elsewhere in the function must remain visible.
fn condvar(code: &[u8]) -> Option<usize> {
    let mut found = None;
    for (i, w) in code.chunks_exact(4).enumerate() {
        // The frame size varies after inlining. Match the complete wait
        // and its notification reload instead of assuming a prologue offset.
        if w != 0x910082a1u32.to_le_bytes() {
            continue;
        }
        let call = i * 4 + 20;
        if matches(
            code,
            call - 20,
            &[0x910082a1, 0x52800c40, 0x52801002, 0x52800023, 0xaa1f03e4],
        ) && u32_at(code, call)? >> 26 == 0x25
            && matches(code, call + 4, &[0x88dfff28, 0x35ffff28])
        {
            if found.is_some() {
                return None;
            }
            found = Some(call);
        }
    }
    found
}

// std::sys::sync::condvar::futex::Condvar::wait releases the mutex,
// checks the notification counter, then waits with FUTEX_WAIT_BITSET.
// Checking the operation alone would also match real mutex contention.
const STD_WAIT: &[u32] = &[
    0xb9400288, 0x6b15011f, 0x54000201, 0xb9400be8, 0x52800c40, 0xaa1403e1, 0x52801122, 0x2a1503e3,
    0xaa1f03e5, 0x7100011f, 0x12800006, 0x9a9f12c4,
];

fn std_condvar(code: &[u8]) -> Option<usize> {
    let mut found = None;
    for (i, w) in code.chunks_exact(4).enumerate() {
        if w != STD_WAIT[0].to_le_bytes() || !matches(code, i * 4, STD_WAIT) {
            continue;
        }
        let call = i * 4 + STD_WAIT.len() * 4;
        if u32_at(code, call)? >> 26 == 0x25 && u32_at(code, call + 4)? == 0xb6f800a0 {
            if found.is_some() {
                return None;
            }
            found = Some(call);
        }
    }
    found
}

// Rust 1.100 System allocator shims. Require a unique group of four
// tail calls, a matching allocator body and its adjacent deallocator.
fn static_alloc(code: &[u8], x86: bool) -> Option<(usize, usize, usize)> {
    let mut result = None;
    let stride = if x86 { 8 } else { 4 };
    let target = |i: usize| -> Option<usize> {
        let dst = if x86 {
            if *code.get(i)? != 0xe9 {
                return None;
            }
            (i + 5).checked_add_signed(u32_at(code, i + 1)? as i32 as isize)?
        } else {
            let ins = u32_at(code, i)?;
            if ins >> 26 != 5 {
                return None;
            }
            i.checked_add_signed(((ins << 6) as i32 >> 4) as isize)?
        };
        (dst < code.len()).then_some(dst)
    };
    for i in (0..code.len().saturating_sub(4 * stride)).step_by(if x86 { 1 } else { 4 }) {
        if code[i] != 0xe9 && x86 {
            continue;
        }
        let Some(a) = target(i) else { continue };
        let Some(d) = target(i + stride) else {
            continue;
        };
        if target(i + 2 * stride).is_none() || target(i + 3 * stride).is_none() {
            continue;
        }
        let valid = if x86 {
            code[i + 29] == 0xc3
                && d == a + 96
                && code.get(d..d + 2) == Some(&[0xff, 0x25][..])
                && code[a..].starts_with(&[
                    0x48, 0x89, 0xfa, 0x48, 0x83, 0xfe, 0x11, 0x0f, 0x92, 0xc0, 0x48, 0x39, 0xfe,
                    0x0f, 0x96, 0xc1, 0x84, 0xc8, 0x74, 9, 0x48, 0x89, 0xd7, 0xff, 0x25,
                ])
        } else {
            u32_at(code, i + 16) == Some(0xd65f03c0)
                && d == a + 84
                && target(d).is_some()
                && matches(
                    code,
                    a,
                    &[0xeb00003f, 0xaa0003e2, 0xfa519822, 0x54000062, 0xaa0203e0],
                )
        };
        if valid && result.replace((i, a, d)).is_some() {
            return None;
        }
    }
    result
}

fn release_profile(machine: u16, interp: Option<&str>) -> Option<&'static str> {
    // Static binaries have no loader. The TLS signature still needs to
    // validate independently before any offset is reported.
    let loader = match interp {
        Some(path) => Some(path.rsplit_once('/')?.1),
        None => None,
    };
    match (machine, loader) {
        (183, None | Some("ld-linux-aarch64.so.1" | "ld-musl-aarch64.so.1")) => {
            Some("aarch64_release")
        }
        (62, None | Some("ld-linux-x86-64.so.2" | "ld-musl-x86_64.so.1")) => Some("x86_64_release"),
        _ => None,
    }
}

pub(super) fn discover(info: &mut ElfInfo, app: &[u8], native: bool) -> Option<()> {
    let source = release_profile(u16_at(app, 18)?, info.interp.as_deref())?;
    if !crate_path(app, b"tokio", b"/src/runtime/task/harness.rs") {
        return None;
    }
    let ph = usize::try_from(u64_at(app, 32)?).ok()?;
    if u16_at(app, 54)? != 56 {
        return None;
    }
    let headers = app.get(ph..ph.checked_add(56 * usize::from(u16_at(app, 56)?))?)?;
    let mut text = None;
    let mut tls = None;
    for h in headers.chunks_exact(56) {
        match u32_at(h, 0)? {
            1 if u32_at(h, 4)? == 5 => {
                if text.is_some() {
                    return None;
                }
                let off = usize::try_from(u64_at(h, 8)?).ok()?;
                let size = usize::try_from(u64_at(h, 32)?).ok()?;
                let va = u64_at(h, 16)?;
                va.checked_add(size as u64)?;
                text = Some((va, app.get(off..off.checked_add(size)?)?));
            }
            7 => {
                let align = u64_at(h, 48)?;
                if tls.is_some()
                    || !matches!(align, 1 | 2 | 4 | 8 | 16)
                    || u64_at(h, 16)? % align != 0
                {
                    return None;
                }
                tls = Some((u64_at(h, 40)?, align));
            }
            _ => {}
        }
    }
    let (base, code) = text?;
    if info.interp.is_none() {
        if !native {
            return None;
        }
        let (size, align) = tls?;
        let x86 = source == "x86_64_release";
        let offset = if x86 {
            x86_64::context(code, size, align)?
        } else {
            context(code, size)?
        };
        let (shim, alloc, free) = static_alloc(code, x86)?;
        let tp = if x86 {
            offset.wrapping_sub(size.checked_next_multiple_of(align)?)
        } else {
            offset + 16
        };
        for (k, v) in [
            ("otel_tls", offset),
            ("otel_tp", tp),
            ("otel_alloc_shim", base + shim as u64),
            ("otel_alloc", base + alloc as u64),
            ("otel_dealloc", base + free as u64),
        ] {
            info.hook_vaddrs.insert(k.into(), v);
            info.hook_sources.insert(k.into(), source.into());
        }
        return Some(());
    }
    let mut record = |k: &str, v| {
        info.hook_vaddrs.insert(k.into(), v);
        info.hook_sources.insert(k.into(), source.into());
    };
    if source == "x86_64_release" {
        let (size, align) = tls?;
        if native && let Some(offset) = x86_64::context(code, size, align) {
            record("otel_tls", offset);
        }
        if crate_path(app, b"parking_lot", b"/src/condvar.rs")
            && let Some(ret) = x86_64::wait_return(code)
        {
            record("condvar_pc", base + ret as u64 - 1);
            record("condvar_end", base + ret as u64);
        }
        for (i, ret) in x86_64::inline_parks(code).take(64).enumerate() {
            record(&format!("inline_park{i}"), base + ret as u64);
        }
        if let Some(ret) = x86_64::channel_park_return(code) {
            record("channel_park_return", base + ret as u64);
        }
        if let Some(ret) = x86_64::park_return(code) {
            record("thread_park_return", base + ret as u64);
        }
        return Some(());
    }
    if native && let Some(offset) = context(code, tls?.0) {
        record("otel_tls", offset);
    }
    let wait = if crate_path(app, b"parking_lot", b"/src/condvar.rs") {
        condvar(code)
    } else {
        std_condvar(code)
    };
    if let Some(pc) = wait {
        record("condvar_pc", base + pc as u64);
        record("condvar_end", base + pc as u64 + 4);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn static_shims_require_matching_bodies_and_unique_targets() {
        let mut arm = vec![0u32; 48];
        arm[..5].copy_from_slice(&[0x14000008, 0x1400001c, 0x1400001c, 0x1400001f, 0xd65f03c0]);
        arm[8..13].copy_from_slice(&[0xeb00003f, 0xaa0003e2, 0xfa519822, 0x54000062, 0xaa0203e0]);
        arm[29] = 0x14000001;
        let arm = bytes(&arm);
        assert_eq!(static_alloc(&arm, false), Some((0, 32, 116)));
        let mut x = vec![0u8; 170];
        for (i, dst) in [(0, 40i32), (8, 136), (16, 144), (24, 152)] {
            x[i] = 0xe9;
            x[i + 1..i + 5].copy_from_slice(&(dst - i as i32 - 5).to_le_bytes());
        }
        x[29] = 0xc3;
        x[40..65].copy_from_slice(&[
            0x48, 0x89, 0xfa, 0x48, 0x83, 0xfe, 0x11, 0x0f, 0x92, 0xc0, 0x48, 0x39, 0xfe, 0x0f,
            0x96, 0xc1, 0x84, 0xc8, 0x74, 9, 0x48, 0x89, 0xd7, 0xff, 0x25,
        ]);
        x[136..138].copy_from_slice(&[0xff, 0x25]);
        assert_eq!(static_alloc(&x, true), Some((0, 40, 136)));
        for (mut code, x86) in [(arm, false), (x, true)] {
            assert_eq!(static_alloc(&code[..40], x86), None);
            assert_eq!(
                static_alloc(&[code.as_slice(), code.as_slice()].concat(), x86),
                None
            );
            code[0] ^= 1;
            assert_eq!(static_alloc(&code, x86), None);
        }
    }

    #[test]
    fn loader_must_match_machine() {
        for (machine, other, loader) in [
            (183, 62, "/lib/ld-musl-aarch64.so.1"),
            (62, 183, "/lib/ld-musl-x86_64.so.1"),
        ] {
            assert!(release_profile(machine, Some(loader)).is_some());
            assert!(release_profile(machine, None).is_some());
            assert!(release_profile(other, Some(loader)).is_none());
            assert!(release_profile(machine, Some(&loader[..loader.len() - 1])).is_none());
        }
        assert!(release_profile(40, None).is_none());
    }
    fn bytes(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }
    fn caller(slot: u32, pos: usize) -> Vec<u8> {
        let delta = -((pos + 52) as i32 / 4);
        bytes(&[
            0xd2a00000,
            0xf2800000 | ((slot + 16) << 5),
            0xd503201f,
            0xd503201f,
            0xd53bd049,
            0x8b000120,
            0x3940e009,
            0x7100053f,
            0x54000061,
            0xa8c17bfd,
            0xd65f03c0,
            0xaa0803e1,
            0xa8c17bfd,
            0x14000000 | (delta as u32 & 0x3ffffff),
        ])
    }
    #[test]
    fn requires_agreement_bounds_and_complete_initializer() {
        let mut code = bytes(INIT);
        code.extend(caller(96, code.len()));
        assert_eq!(context(&code, 160), None);
        code.extend(caller(96, code.len()));
        assert_eq!(context(&code, 160), Some(96));
        assert_eq!(context(&code, 159), None);
        for n in 0..code.len() {
            assert_eq!(context(&code[..n], 160), None);
        }
        code[0] ^= 1;
        assert_eq!(context(&code, 160), None);
        code[0] ^= 1;
        code.extend(caller(48, code.len()));
        assert_eq!(context(&code, 160), None);
    }
    #[test]
    fn std_wait_requires_unique_complete_call() {
        let mut code = bytes(STD_WAIT);
        code.extend(bytes(&[0x94001234, 0xb6f800a0]));
        assert_eq!(std_condvar(&code), Some(48));
        assert_eq!(std_condvar(&code[..55]), None);
        assert_eq!(std_condvar(&code.repeat(2)), None);
        code[4] ^= 1;
        assert_eq!(std_condvar(&code), None);
    }

    #[test]
    fn inline_and_tail_accessors_must_share_an_initializer() {
        let mut code = bytes(INIT);
        let at = code.len();
        let delta = -((at + 48) as i32 / 4);
        code.extend(bytes(&[
            0xd2a00000,
            0xf2800e00,
            0xd503201f,
            0xd503201f,
            0xd53bd048,
            0x8b000113,
            0x3940e268,
            0x7100051f,
            0x54000041,
            0xf9400268,
            0xaa1303e0,
            0xaa1f03e1,
            0x94000000 | (delta as u32 & 0x3ffffff),
            0xaa0003f3,
        ]));
        code.extend(caller(96, code.len()));
        assert_eq!(context(&code, 160), Some(96));
        code[at + 32] ^= 1;
        assert_eq!(context(&code, 160), None);
    }

    #[test]
    fn parking_lot_matches_only_the_futex_call_site() {
        let mut code = bytes(&[
            0xd10303ff, 0xa9067bfd, 0xa9076ffc, 0xa90867fa, 0xa9095ff8, 0xa90a57f6, 0xa90b4ff4,
            0x910183fd, 0x2a0303f6, 0xaa0203f7, 0xa9007fe1, 0xaa0003f4,
        ]);
        code.resize(0x270 - 20, 0);
        code.extend(bytes(&[
            0x910082a1, 0x52800c40, 0x52801002, 0x52800023, 0xaa1f03e4, 0x97e1b864, 0x88dfff28,
            0x35ffff28,
        ]));
        assert_eq!(condvar(&code), Some(0x270));
        assert_eq!(condvar(&code.repeat(2)), None);
        assert_eq!(condvar(&code[..0x270]), None);
        code[0x270 - 8] ^= 1;
        assert_eq!(condvar(&code), None);
    }

    #[test]
    fn thin_lto_accessors_agree_on_slot_and_initializer() {
        let mut code = bytes(INIT);
        let bl = -((code.len() + 44) as i32 / 4);
        code.extend(bytes(&[
            0xd2a00008,
            0xf2804408,
            0xd53bd049,
            0x8b080133,
            0x3940e268,
            0x7100051f,
            0x54000061,
            0xf9400268,
            0xd65f03c0,
            0xaa1303e0,
            0xaa1f03e1,
            0x94000000 | (bl as u32 & 0x3ffffff),
            0xaa0003f3,
        ]));
        let b = -((code.len() + 44) as i32 / 4);
        code.extend(bytes(&[
            0xd2a00008,
            0xf2804408,
            0xd53bd049,
            0x8b080128,
            0x3940e109,
            0x7100053f,
            0x54000061,
            0xaa0803e0,
            0xd65f03c0,
            0xaa0003e1,
            0xaa0803e0,
            0x14000000 | (b as u32 & 0x3ffffff),
        ]));
        assert_eq!(context(&code, 1024), Some(528));
        assert_eq!(context(&code, 591), None);
        code[INIT.len() * 4 + 4] ^= 1;
        assert_eq!(context(&code, 1024), None);
    }

    #[test]
    fn fat_lto_requires_specialized_constructor_and_both_calls() {
        let mut init = INIT[..14].to_vec();
        init.resize(34, 0);
        init[14..16].copy_from_slice(&[0x52801800, 0x97ffa431]);
        init[19..23].copy_from_slice(&[0xf9401a69, 0x3dc00a62, 0xa9017e60, 0xa9027e7f]);
        init[31..33].copy_from_slice(&[0x3900c27f, 0x3900e26a]);
        let mut code = bytes(&init);
        for _ in 0..2 {
            let bl = -((code.len() + 32) as i32 / 4);
            code.extend(bytes(&[
                0xd53bd048,
                0x91400108,
                0x91078113,
                0x3940e268,
                0x7100051f,
                0x54000041,
                0xf9400268,
                0xaa1303e0,
                0x94000000 | (bl as u32 & 0x3ffffff),
                0xaa0003f3,
            ]));
        }
        assert_eq!(context(&code, 1024), Some(464));
        code[124] ^= 1;
        assert_eq!(context(&code, 1024), None);
    }
}
