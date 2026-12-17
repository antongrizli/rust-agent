//! x86-64 glibc and musl release profile for opentelemetry 0.33.1.
//! Decode only the supported linker-relaxed local-exec sequences.
const LOAD: &[u8] = &[0x64, 0x48, 0x8b, 4, 0x25, 0, 0, 0, 0, 0x48, 0x8d, 0x80];
const TAG: &[u8] = &[0x80, 0x78, 0x38, 1];
// Lazy RefCell<ContextStack> checks its tag at byte 56 before initializing.
const INIT: &[u8] = &[
    0x53, 0x48, 0x83, 0xec, 0x50, 0x48, 0x89, 0xfb, 0x0f, 0xb6, 0x47, 0x38, 0x85, 0xc0, 0x74, 0x10,
    0x83, 0xf8, 1, 0x74, 2, 0x31, 0xdb, 0x48, 0x89, 0xd8, 0x48, 0x83, 0xc4, 0x50, 0x5b, 0xc3, 0x48,
    0x85, 0xf6, 0x74, 0x38, 0x48, 0x8b, 6, 0x48, 0xc7, 6, 0, 0, 0, 0, 0x48, 0x83, 0xf8, 1,
];

fn displacement(bytes: &[u8]) -> Option<i32> {
    Some(i32::from_le_bytes(bytes.get(..4)?.try_into().ok()?))
}

fn accessor(code: &[u8], at: usize, block: u64, size: u64) -> Option<(u64, usize)> {
    let bytes = code.get(at..)?;
    let (tail, local) = if let Some(t) = bytes.strip_prefix(LOAD) {
        (t, false)
    } else {
        (bytes.strip_prefix(&[0x48, 0xc7, 0xc0])?, true)
    };
    // FS:0 + signed TPOFF addresses the cell. The C reader consumes an
    // offset relative to dlpi_tls_data, as for a defined STT_TLS symbol.
    let disp = displacement(tail)?;
    let slot = block.checked_add_signed(i64::from(disp))?;
    if disp >= 0 || slot == 0 || slot % 8 != 0 || slot.checked_add(64)? > size {
        return None;
    }
    let tag = tail.get(4..)?;
    // Fat LTO reads the initialized tag at FS:[TPOFF+56] directly.
    // Require both displacements to describe the very same TLS cell.
    let absolute = tag.strip_prefix(&[0x64, 0x80, 0x3c, 0x25]);
    let branch = if let Some(tag) = absolute {
        if local || displacement(tag)? != disp.checked_add(56)? || *tag.get(4)? != 1 {
            return None;
        }
        tag.get(5..)?
    } else {
        (if local {
            tag.strip_prefix(&[0x64])?
        } else {
            tag
        })
        .strip_prefix(TAG)?
    };
    let jump = code.len() - branch.len();
    let cold = match branch {
        [0x75, delta, ..] => (jump + 2).checked_add_signed(*delta as i8 as isize)?,
        [0x0f, 0x85, rest @ ..] => (jump + 6).checked_add_signed(displacement(rest)? as isize)?,
        _ => return None,
    };
    let rel = if local {
        // ThinLTO compares the tag directly through FS. The cold path must
        // independently reconstruct the same TPOFF before calling the SDK.
        let path = code.get(cold..)?;
        let path = path.strip_prefix(&[0x48, 0x89, 0xfe]).unwrap_or(path);
        let arg =
            path.strip_prefix(&[0x64, 0x48, 0x8b, 0x3c, 0x25, 0, 0, 0, 0, 0x48, 0x8d, 0xbf])?;
        if displacement(arg)? != disp {
            return None;
        }
        match arg.get(4..)? {
            [0x31, 0xf6, 0xe8, ..] => code.len() - arg.len() + 7,
            [0xe9, ..] => code.len() - arg.len() + 5,
            _ => return None,
        }
    } else {
        match code.get(cold..)? {
            [0x48, 0x89, 0xc7, 0x31, 0xf6, 0xe8, ..] => cold + 6,
            [0x48, 0x89, 0xc7, 0x48, 0x89, 0xde, 0x5b, 0xe9, ..] => cold + 8,
            _ => return None,
        }
    };
    let init = (rel + 4).checked_add_signed(displacement(code.get(rel..)?)? as isize)?;
    let body = code.get(init..)?;
    let valid = if absolute.is_some() {
        body.starts_with(&INIT[..36])
            && body.get(36..)?.starts_with(&[
                0x35, 0x48, 0x8b, 6, 0x48, 0xc7, 6, 0, 0, 0, 0, 0x48, 0x83, 0xf8, 1, 0x75, 0x25,
                0x48, 0x8b, 0x46, 0x38, 0x48, 0x89, 0x43, 0x30,
            ])
    } else {
        body.starts_with(INIT)
    };
    valid.then_some((slot, init))
}

pub(super) fn context(code: &[u8], size: u64, align: u64) -> Option<u64> {
    let block = size.checked_next_multiple_of(align)?;
    let mut found = None;
    let mut count = 0;
    for (i, &byte) in code.iter().enumerate() {
        if (byte == LOAD[0] || byte == 0x48)
            && let Some(candidate) = accessor(code, i, block, size)
        {
            if found.is_some_and(|prev| prev != candidate) {
                return None;
            }
            found = Some(candidate);
            count += 1;
        }
    }
    found.filter(|_| count >= 2).map(|p| p.0)
}

// parking_lot 0.12.5 wait_until_internal: the untimed private wait
// reads the notification word again and loops while it is still set.
const WAIT: &[u8] = &[
    0xbf, 0xca, 0, 0, 0, 0x4c, 0x89, 0xf6, 0xba, 0x80, 0, 0, 0, 0xb9, 1, 0, 0, 0, 0x45, 0x31, 0xc0,
    0x31, 0xc0, 0xff, 0xd3, 0x41, 0x8b, 6, 0x85, 0xc0, 0x75, 0xe0,
];
// std::thread::park in the SDK batch exporter waits for a notification
// with FUTEX_WAIT_BITSET_PRIVATE. Verify the loop, not just its futex value.
const PARK: &[u8] = &[
    0xc7, 4, 0x24, 0xff, 0xff, 0xff, 0xff, 0xbf, 0xca, 0, 0, 0, 0x4c, 0x89, 0xf6, 0xba, 0x89, 0, 0,
    0, 0xb9, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0x31, 0xc0, 0x41, 0xff, 0xd5, 0x48, 0x85,
    0xc0, 0x79, 0xa4, 0xff, 0xd3, 0x83, 0x38, 4, 0x74, 0xbd,
];

// Thread::park as used by std::sync::mpmc during Actix worker startup.
// The compiler uses a different register allocation from thread::park.
const CHANNEL_PARK: &[u8] = &[
    0xc7, 4, 0x24, 0xff, 0xff, 0xff, 0xff, 0xbf, 0xca, 0, 0, 0, 0x48, 0x89, 0xde, 0xba, 0x89, 0, 0,
    0, 0xb9, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0x31, 0xc0, 0x41, 0xff, 0xd4, 0x48, 0x85,
    0xc0, 0x79, 0xa5, 0x41, 0xff, 0xd5, 0x83, 0x38, 4, 0x74, 0xbd,
];

// ThinLTO inlines the same std park loop into several channel receivers.
// Only the return instruction within each complete loop is a park site.
const INLINE_CHANNEL: &[u8] = &[
    0xc7, 4, 0x24, 0xff, 0xff, 0xff, 0xff, 0xbf, 0xca, 0, 0, 0, 0x48, 0x89, 0xde, 0xba, 0x89, 0, 0,
    0, 0xb9, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0x31, 0xc0, 0x41, 0xff, 0xd5, 0x48, 0x85,
    0xc0, 0x79, 0xa4, 0xff, 0xd5, 0x83, 0x38, 4, 0x74, 0xbd, 0xeb, 0x9b,
];
const INLINE_EXPORT: &[u8] = &[
    0xc7, 4, 0x24, 0xff, 0xff, 0xff, 0xff, 0xbf, 0xca, 0, 0, 0, 0x4c, 0x89, 0xf6, 0xba, 0x89, 0, 0,
    0, 0xb9, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0x31, 0xc0, 0xff, 0xd5, 0x48, 0x85, 0xc0,
    0x79, 0xa4, 0x41, 0xff, 0xd4, 0x83, 0x38, 4, 0x74, 0xbc, 0xeb, 0x9a,
];
const FAT_EXPORT: &[u8] = &[
    0xc7, 4, 0x24, 0xff, 0xff, 0xff, 0xff, 0xbf, 0xca, 0, 0, 0, 0x4c, 0x89, 0xf6, 0xba, 0x89, 0, 0,
    0, 0xb9, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0x31, 0xc0, 0x41, 0xff, 0xd7, 0x48, 0x85,
    0xc0, 0x79, 0xa0, 0x41, 0xff, 0xd4, 0x83, 0x38, 4, 0x74, 0xb8, 0xeb, 0x96,
];
pub(super) fn inline_parks(code: &[u8]) -> impl Iterator<Item = usize> + '_ {
    code.iter().enumerate().filter_map(|(i, &first)| {
        if first != 0xc7 {
            return None;
        }
        if code[i..].starts_with(INLINE_CHANNEL) || code[i..].starts_with(FAT_EXPORT) {
            Some(i + 33)
        } else if code[i..].starts_with(INLINE_EXPORT) {
            Some(i + 32)
        } else {
            None
        }
    })
}

pub(super) fn channel_park_return(code: &[u8]) -> Option<usize> {
    unique(code, CHANNEL_PARK, 33)
}

pub(super) fn park_return(code: &[u8]) -> Option<usize> {
    unique(code, PARK, 33)
}
const FAT_WAIT: &[u8] = &[
    0xbf, 0xca, 0, 0, 0, 0x4c, 0x89, 0xee, 0xba, 0x80, 0, 0, 0, 0xb9, 1, 0, 0, 0, 0x45, 0x31, 0xc0,
    0x31, 0xc0, 0xff, 0xd3, 0x41, 0x8b, 0x45, 0, 0x85, 0xc0, 0x75, 0xdf,
];
pub(super) fn wait_return(code: &[u8]) -> Option<usize> {
    // Fat LTO emits the same futex loop inside RawRwLock. Require
    // Condvar's timeout branch and alignment before this particular loop.
    let mut hits = code.iter().enumerate().filter(|&(i, &b)| {
        b == 0xbf
            && (code[i..].starts_with(WAIT)
                || (i >= 22
                    && code[i..].starts_with(FAT_WAIT)
                    && code[i - 22..].starts_with(&[0x85, 0xc0, 0x0f, 0x84])
                    && code[i - 14..].starts_with(&[0x48, 0x8b, 0x1d])
                    && code[i - 7..i] == [0x0f, 0x1f, 0x80, 0, 0, 0, 0]))
    });
    let pc = hits.next()?.0;
    hits.next().is_none().then_some(pc + 25)
}
fn unique(code: &[u8], pattern: &[u8], ret: usize) -> Option<usize> {
    let mut hits = code
        .windows(pattern.len())
        .enumerate()
        .filter(|(_, w)| *w == pattern);
    let pc = hits.next()?.0;
    hits.next().is_none().then_some(pc + ret)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn append(code: &mut Vec<u8>, disp: i32, tail: bool, init: usize) {
        code.extend(LOAD);
        code.extend(disp.to_le_bytes());
        code.extend(TAG);
        code.extend([0x75, 2, 0x5b, 0xc3]);
        if tail {
            code.extend([0x48, 0x89, 0xc7, 0x48, 0x89, 0xde, 0x5b, 0xe9]);
        } else {
            code.extend([0x48, 0x89, 0xc7, 0x31, 0xf6, 0xe8]);
        }
        code.extend((init as i32 - code.len() as i32 - 4).to_le_bytes());
    }

    #[test]
    fn signed_tpoff_and_segment_alignment() {
        let mut code = INIT.to_vec();
        append(&mut code, -96, false, 0);
        assert_eq!(context(&code, 189, 8), None);
        append(&mut code, -96, true, 0);
        assert_eq!(context(&code, 189, 8), Some(96));
        for n in 0..code.len() {
            assert_eq!(context(&code[..n], 189, 8), None);
        }
        code[0] ^= 1;
        assert_eq!(context(&code, 189, 8), None);
    }

    #[test]
    fn rejects_conflicts_and_invalid_offsets() {
        for disp in [-200, -192, -95, -56, 0, 96, i32::MIN] {
            let mut code = INIT.to_vec();
            append(&mut code, disp, false, 0);
            append(&mut code, disp, true, 0);
            assert_eq!(context(&code, 192, 8), None);
        }
        for (disp, init) in [(-104, 0), (-96, INIT.len())] {
            let mut code = INIT.repeat(2);
            append(&mut code, -96, false, 0);
            append(&mut code, disp, true, init);
            assert_eq!(context(&code, 192, 8), None);
        }
    }

    #[test]
    fn exact_unique_park_and_wait_only() {
        assert_eq!(park_return(PARK), Some(33));
        assert_eq!(channel_park_return(CHANNEL_PARK), Some(33));
        assert_eq!(channel_park_return(PARK), None);
        assert_eq!(channel_park_return(&CHANNEL_PARK.repeat(2)), None);
        assert_eq!(wait_return(WAIT), Some(25));
        assert_eq!(park_return(WAIT), None);
        assert_eq!(wait_return(PARK), None);
        assert_eq!(park_return(&PARK.repeat(2)), None);
        assert_eq!(wait_return(&WAIT[..WAIT.len() - 1]), None);
        let mut other = WAIT.to_vec();
        other[14] = 2;
        assert_eq!(wait_return(&other), None);
    }

    #[test]
    fn thin_lto_checks_both_displacements() {
        let mut code = INIT.to_vec();
        for _ in 0..2 {
            code.extend([0x48, 0xc7, 0xc0]);
            code.extend((-96i32).to_le_bytes());
            code.push(0x64);
            code.extend(TAG);
            code.extend([
                0x75, 2, 0x5b, 0xc3, 0x64, 0x48, 0x8b, 0x3c, 0x25, 0, 0, 0, 0, 0x48, 0x8d, 0xbf,
            ]);
            code.extend((-96i32).to_le_bytes());
            code.extend([0x31, 0xf6, 0xe8]);
            code.extend((-(code.len() as i32) - 4).to_le_bytes());
        }
        assert_eq!(context(&code, 192, 8), Some(96));
        let n = code.len();
        code[n - 11] ^= 8;
        assert_eq!(context(&code, 192, 8), None);
    }
    #[test]
    fn inline_parks_preserve_each_distinct_return_address() {
        let code = [INLINE_EXPORT, INLINE_CHANNEL, FAT_EXPORT].concat();
        assert_eq!(
            inline_parks(&code).collect::<Vec<_>>(),
            vec![
                32,
                INLINE_EXPORT.len() + 33,
                INLINE_EXPORT.len() + INLINE_CHANNEL.len() + 33
            ]
        );
        assert_eq!(inline_parks(&INLINE_EXPORT[..30]).count(), 0);
    }

    #[test]
    fn rwlock_and_condvar_can_share_the_same_wait_loop() {
        let mut code = vec![
            0x4c, 0x8d, 0x6b, 0x20, 0x41, 0x8b, 0x45, 0, 0x85, 0xc0, 0x48, 0x8b, 0x1d, 1, 2, 3, 4,
            0x74, 0x25, 0x0f, 0x1f, 0x40, 0,
        ];
        code.extend(FAT_WAIT);
        assert_eq!(wait_return(&code), None);
        code.extend([
            0x85, 0xc0, 0x0f, 0x84, 0xaa, 1, 0, 0, 0x48, 0x8b, 0x1d, 1, 2, 3, 4, 0x0f, 0x1f, 0x80,
            0, 0, 0, 0,
        ]);
        let pc = code.len() + 25;
        code.extend(FAT_WAIT);
        assert_eq!(wait_return(&code), Some(pc));
    }
    #[test]
    fn fat_lto_tag_must_belong_to_the_same_slot() {
        let mut code = INIT[..36].to_vec();
        code.extend([
            0x35, 0x48, 0x8b, 6, 0x48, 0xc7, 6, 0, 0, 0, 0, 0x48, 0x83, 0xf8, 1, 0x75, 0x25, 0x48,
            0x8b, 0x46, 0x38, 0x48, 0x89, 0x43, 0x30,
        ]);
        let tag = code.len() + LOAD.len() + 8;
        for _ in 0..2 {
            code.extend(LOAD);
            code.extend((-96i32).to_le_bytes());
            code.extend([0x64, 0x80, 0x3c, 0x25]);
            code.extend((-40i32).to_le_bytes());
            code.extend([
                1, 0x0f, 0x85, 0, 0, 0, 0, 0x48, 0x89, 0xc7, 0x31, 0xf6, 0xe8,
            ]);
            code.extend((-(code.len() as i32) - 4).to_le_bytes());
        }
        assert_eq!(context(&code, 192, 8), Some(96));
        code[tag] ^= 1;
        assert_eq!(context(&code, 192, 8), None);
    }
}
