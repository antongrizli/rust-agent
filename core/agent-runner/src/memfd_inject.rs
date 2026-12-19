//! Launch-time ELF64 in-memory injector for static binaries without PT_INTERP.
//!
//! Copies a static ELF (`ET_DYN` static-PIE or `ET_EXEC`) into an anonymous `memfd`,
//! relocates the Program Header Table into a new `PT_LOAD` segment containing
//! `StaticSensorConfig` + freestanding PIC `static-sensor.bin`, updates `PT_PHDR`
//! and `e_entry`, and executes it via `execveat(fd, "", argv, envp, AT_EMPTY_PATH)`.
//! Requires zero Linux capabilities, zero eBPF, and works on read-only `FROM scratch`.

use std::ffi::CString;
mod gcm;

pub const STATIC_SENSOR_MAGIC: u64 = 0x3130_3030_5347_4152; // "RAGS0001" LE
pub const CFG_OFFSET_IN_SEG: u64 = 0x1000;
pub const CODE_OFFSET_IN_SEG: u64 = 0x2000;
pub const SENSOR_BSS_SIZE: u64 = 640 * 1024;
const SEG_ALIGN: u64 = 0x10000; // 64 KiB safe for 4K/16K/64K pages

pub const FLAG_RUSTLS: u64 = 1 << 0;
pub const FLAG_INJECT_W3C: u64 = 1 << 1;
pub const FLAG_PLAIN_HTTP: u64 = 1 << 2;
pub const FLAG_TOKIO_CORR: u64 = 1 << 3;
pub const FLAG_SECCOMP_TRAP: u64 = 1 << 4;
pub const FLAG_CLI_IO: u64 = 1 << 5;
pub const FLAG_RESPONSES: u64 = 1 << 6;

// AArch64 musl's non-cancellable syscall_cp implementation. Require the
// complete register shuffle, svc, ret and the adjacent tail branch to it.
const MUSL_CP: [u8; 40] = [
    0xe8, 0x03, 0x00, 0xaa, 0xe0, 0x03, 0x01, 0xaa,
    0xe1, 0x03, 0x02, 0xaa, 0xe2, 0x03, 0x03, 0xaa,
    0xe3, 0x03, 0x04, 0xaa, 0xe4, 0x03, 0x05, 0xaa,
    0xe5, 0x03, 0x06, 0xaa, 0x01, 0x00, 0x00, 0xd4,
    0xc0, 0x03, 0x5f, 0xd6, 0xf7, 0xff, 0xff, 0x17,
];

fn unique_cp(code: &[u8]) -> Option<usize> {
    let mut hits = code.windows(MUSL_CP.len()).step_by(4).enumerate()
        .filter(|(_, bytes)| *bytes == MUSL_CP);
    let offset = hits.next()?.0 * 4;
    hits.next().is_none().then_some(offset)
}

const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct StaticSensorConfig {
    pub magic: u64,
    pub orig_entry_vaddr: u64,
    pub sensor_vaddr: u64,
    pub sensor_memsz: u64,
    pub is_pie: u64,
    pub out_fd: u64,
    pub flags: u64,
    pub relro_vaddr: u64,
    pub relro_memsz: u64,
    pub text_vaddr: u64,
    pub text_memsz: u64,
    pub enc_vaddr: u64,
    pub dec_vaddr: u64,
    pub gmult_vaddr: u64,
    pub cc_seal_vaddr: u64,
    pub cc_open_vaddr: u64,
    pub cc_seal_avx2: u64,
    pub cc_open_avx2: u64,
    pub syscall_cp_vaddr: u64,
    pub ctr32_vaddr: u64,
    pub otel_tp: u64,
    pub otel_alloc_shim: u64,
    pub otel_alloc: u64,
    pub otel_dealloc: u64,
    pub cli_trace: [u8; 32],
    pub cli_flags: u8,
    pub gcm_updates: [u64; 2],
}

impl StaticSensorConfig {
    pub fn to_bytes(&self) -> [u8; 256] {
        let mut buf = [0u8; 256];
        let fields = [
            self.magic,
            self.orig_entry_vaddr,
            self.sensor_vaddr,
            self.sensor_memsz,
            self.is_pie,
            self.out_fd,
            self.flags,
            self.relro_vaddr,
            self.relro_memsz,
            self.text_vaddr,
            self.text_memsz,
            self.enc_vaddr,
            self.dec_vaddr,
            self.gmult_vaddr,
            self.cc_seal_vaddr,
            self.cc_open_vaddr,
            self.cc_seal_avx2,
            self.cc_open_avx2,
            self.syscall_cp_vaddr,
            self.ctr32_vaddr,
            self.otel_tp, self.otel_alloc_shim, self.otel_alloc, self.otel_dealloc,
        ];
        for (i, v) in fields.iter().enumerate() {
            buf[i * 8..(i + 1) * 8].copy_from_slice(&v.to_le_bytes());
        }
        buf[192..224].copy_from_slice(&self.cli_trace);
        buf[224] = self.cli_flags;
        buf[232..240].copy_from_slice(&self.gcm_updates[0].to_le_bytes());
        buf[240..248].copy_from_slice(&self.gcm_updates[1].to_le_bytes());
        buf
    }
}

fn r16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn r32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn r64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7],
    ])
}
fn w16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn w32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn w64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

fn align_up(v: u64, align: u64) -> u64 {
    (v + align - 1) & !(align - 1)
}

fn encode_phdr(
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
) -> [u8; 56] {
    let mut p = [0u8; 56];
    w32(&mut p, 0, p_type);
    w32(&mut p, 4, p_flags);
    w64(&mut p, 8, p_offset);
    w64(&mut p, 16, p_vaddr);
    w64(&mut p, 24, p_paddr);
    w64(&mut p, 32, p_filesz);
    w64(&mut p, 40, p_memsz);
    w64(&mut p, 48, p_align);
    p
}

/// Patch a static ELF64 little-endian image in memory, appending a new `PT_LOAD`
/// segment containing the relocated PHT, `StaticSensorConfig`, and `payload`.
pub fn inject_static_elf(
    elf: &[u8],
    payload: &[u8],
    mut cfg: StaticSensorConfig,
) -> Result<Vec<u8>, String> {
    if elf.len() < 64 || &elf[0..4] != b"\x7fELF" || elf[4] != 2 || elf[5] != 1 {
        return Err("not an ELF64 little-endian binary".into());
    }
    if payload.is_empty() {
        return Err("empty static sensor payload".into());
    }
    let e_type = r16(elf, 16);
    if e_type != ET_DYN && e_type != ET_EXEC {
        return Err(format!("unsupported ELF type {e_type}"));
    }
    let orig_entry = r64(elf, 24);
    let e_phoff = r64(elf, 32) as usize;
    let e_phentsize = r16(elf, 54) as usize;
    let e_phnum = r16(elf, 56) as usize;
    if e_phentsize != 56 || e_phnum == 0 || e_phoff + e_phnum * 56 > elf.len() {
        return Err("invalid ELF program header table".into());
    }

    let mut max_vaddr_end: u64 = 0;
    let mut has_pt_phdr = false;
    let mut phdrs: Vec<[u8; 56]> = Vec::with_capacity(e_phnum + 2);
    for i in 0..e_phnum {
        let off = e_phoff + i * 56;
        let mut ph = [0u8; 56];
        ph.copy_from_slice(&elf[off..off + 56]);
        let p_type = r32(&ph, 0);
        let p_flags = r32(&ph, 4);
        let p_vaddr = r64(&ph, 16);
        let p_memsz = r64(&ph, 40);
        if p_type == PT_INTERP {
            return Err("binary has PT_INTERP (dynamic); use LD_PRELOAD instead".into());
        }
        if p_type == PT_PHDR {
            has_pt_phdr = true;
        }
        if p_type == PT_LOAD {
            max_vaddr_end = max_vaddr_end.max(p_vaddr.saturating_add(p_memsz));
            if (p_flags & PF_X) != 0 && cfg.text_vaddr == 0 {
                cfg.text_vaddr = p_vaddr;
                cfg.text_memsz = p_memsz;
                if cfg.flags & FLAG_CLI_IO != 0 && r16(elf, 18) == 183 && p_vaddr % 4 == 0 {
                    let start = r64(&ph, 8) as usize;
                    let len = r64(&ph, 32).min(p_memsz) as usize;
                    if let Some(code) = elf.get(start..start.saturating_add(len))
                        && let Some(offset) = unique_cp(code)
                    {
                        cfg.syscall_cp_vaddr = p_vaddr.saturating_add(offset as u64);
                        if cfg.flags & FLAG_RESPONSES != 0 && cfg.flags & FLAG_RUSTLS != 0 {
                            cfg.gcm_updates = gcm::updates(code, p_vaddr, [cfg.enc_vaddr, cfg.dec_vaddr]).unwrap_or_default();
                        }
                    }
                }
            }
        }
        if p_type == PT_GNU_RELRO {
            cfg.relro_vaddr = p_vaddr;
            cfg.relro_memsz = p_memsz;
        }
        phdrs.push(ph);
    }
    if max_vaddr_end == 0 {
        return Err("ELF has no PT_LOAD segments".into());
    }

    let new_phnum = e_phnum + 1 + usize::from(!has_pt_phdr);
    let new_pht_size = (new_phnum * 56) as u64;
    if new_pht_size > CFG_OFFSET_IN_SEG {
        return Err(format!("program header table too large ({new_pht_size} bytes)"));
    }

    let seg_off = align_up(elf.len() as u64, SEG_ALIGN);
    let seg_vaddr = align_up(max_vaddr_end, SEG_ALIGN);
    let seg_filesz = CODE_OFFSET_IN_SEG + payload.len() as u64;
    let seg_memsz = align_up(seg_filesz + SENSOR_BSS_SIZE, 0x1000);

    // Update or prepend PT_PHDR so the kernel sets AT_PHDR = load_bias + seg_vaddr.
    let pt_phdr_entry = encode_phdr(
        PT_PHDR,
        PF_R,
        seg_off,
        seg_vaddr,
        seg_vaddr,
        new_pht_size,
        new_pht_size,
        8,
    );
    if has_pt_phdr {
        for ph in &mut phdrs {
            if r32(ph, 0) == PT_PHDR {
                *ph = pt_phdr_entry;
                break;
            }
        }
    } else {
        phdrs.insert(0, pt_phdr_entry);
    }

    // Append our new PT_LOAD covering the relocated PHT + config + PIC payload + BSS.
    phdrs.push(encode_phdr(
        PT_LOAD,
        PF_R | PF_W | PF_X,
        seg_off,
        seg_vaddr,
        seg_vaddr,
        seg_filesz,
        seg_memsz,
        SEG_ALIGN,
    ));

    cfg.magic = STATIC_SENSOR_MAGIC;
    cfg.orig_entry_vaddr = orig_entry;
    cfg.sensor_vaddr = seg_vaddr + CFG_OFFSET_IN_SEG;
    cfg.sensor_memsz = seg_memsz - CFG_OFFSET_IN_SEG;
    cfg.is_pie = u64::from(e_type == ET_DYN);

    let mut out = Vec::with_capacity((seg_off + seg_filesz) as usize);
    out.extend_from_slice(elf);
    out.resize((seg_off + seg_filesz) as usize, 0);

    // Patch ELF header: e_entry, e_phoff, e_phnum.
    w64(&mut out, 24, seg_vaddr + CODE_OFFSET_IN_SEG);
    w64(&mut out, 32, seg_off);
    w16(&mut out, 56, new_phnum as u16);

    // Write relocated PHT at seg_off.
    for (i, ph) in phdrs.iter().enumerate() {
        let o = seg_off as usize + i * 56;
        out[o..o + 56].copy_from_slice(ph);
    }

    // Write StaticSensorConfig at seg_off + 0x1000 and payload at seg_off + 0x1100.
    let cfg_off = (seg_off + CFG_OFFSET_IN_SEG) as usize;
    out[cfg_off..cfg_off + 256].copy_from_slice(&cfg.to_bytes());
    let code_off = (seg_off + CODE_OFFSET_IN_SEG) as usize;
    out[code_off..code_off + payload.len()].copy_from_slice(payload);

    Ok(out)
}

/// Create an anonymous `memfd` containing `patched_elf` (closed on successful exec).
#[cfg(target_os = "linux")]
pub fn write_memfd(patched_elf: &[u8]) -> Result<i32, String> {
    #[cfg(target_arch = "aarch64")]
    const SYS_MEMFD_CREATE: i64 = 279;
    #[cfg(target_arch = "x86_64")]
    const SYS_MEMFD_CREATE: i64 = 319;
    const MFD_CLOEXEC: u32 = 1;

    unsafe extern "C" {
        fn syscall(num: i64, ...) -> i64;
        fn write(fd: i32, buf: *const std::ffi::c_void, count: usize) -> isize;
        fn close(fd: i32) -> i32;
    }

    let name = CString::new("rust-agent-app").unwrap();
    let fd = unsafe { syscall(SYS_MEMFD_CREATE, name.as_ptr(), MFD_CLOEXEC as i64) } as i32;
    if fd < 0 {
        return Err(format!("memfd_create failed: {}", std::io::Error::last_os_error()));
    }
    let mut written = 0usize;
    while written < patched_elf.len() {
        let n = unsafe {
            write(
                fd,
                patched_elf[written..].as_ptr().cast::<std::ffi::c_void>(),
                patched_elf.len() - written,
            )
        };
        if n <= 0 {
            let err = std::io::Error::last_os_error();
            unsafe { close(fd) };
            return Err(format!("memfd write failed: {err}"));
        }
        written += n as usize;
    }
    Ok(fd)
}

/// Execute `memfd` via `execveat(fd, "", argv, envp, AT_EMPTY_PATH)` — works without `/proc` in `FROM scratch`.
#[cfg(target_os = "linux")]
pub fn exec_memfd(memfd: i32, argv: &[CString], envp: &[CString]) -> std::io::Result<()> {
    #[cfg(target_arch = "aarch64")]
    const SYS_EXECVEAT: i64 = 281;
    #[cfg(target_arch = "x86_64")]
    const SYS_EXECVEAT: i64 = 322;
    const AT_EMPTY_PATH: i64 = 0x1000;

    unsafe extern "C" {
        fn syscall(num: i64, ...) -> i64;
    }

    let empty = b"\0";
    let mut argv_ptrs: Vec<*const std::ffi::c_char> = argv.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    let mut envp_ptrs: Vec<*const std::ffi::c_char> = envp.iter().map(|s| s.as_ptr()).collect();
    envp_ptrs.push(std::ptr::null());

    unsafe {
        syscall(
            SYS_EXECVEAT,
            memfd as i64,
            empty.as_ptr(),
            argv_ptrs.as_ptr(),
            envp_ptrs.as_ptr(),
            AT_EMPTY_PATH,
        );
    }
    Err(std::io::Error::last_os_error())
}

#[cfg(target_os = "linux")]
pub fn create_pipe() -> Result<(std::fs::File, i32), String> {
    use std::os::unix::io::FromRawFd;
    const F_SETFD: i32 = 2;
    const FD_CLOEXEC: i32 = 1;
    unsafe extern "C" {
        fn pipe(fds: *mut i32) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    }
    let mut fds = [0i32; 2];
    if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
        return Err(format!("pipe failed: {}", std::io::Error::last_os_error()));
    }
    // Close read end on exec; keep write end open for the injected sensor!
    unsafe { fcntl(fds[0], F_SETFD, FD_CLOEXEC) };
    let read_file = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    Ok((read_file, fds[1]))
}

#[cfg(target_os = "linux")]
pub fn close_fd(fd: i32) {
    unsafe extern "C" {
        fn close(fd: i32) -> i32;
    }
    if fd >= 0 {
        unsafe { close(fd) };
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub fn write_memfd(_patched_elf: &[u8]) -> Result<i32, String> {
    Err("memfd_create is only supported on Linux".into())
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub fn exec_memfd(_memfd: i32, _argv: &[CString], _envp: &[CString]) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub fn create_pipe() -> Result<(std::fs::File, i32), String> {
    Err("pipe is only supported on Linux".into())
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub fn close_fd(_fd: i32) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_exec_preserves_raw_errno() {
        let err = exec_memfd(-1, &[CString::new("test").unwrap()], &[]).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    }

    fn synthetic_static_elf(e_type: u16, include_pt_phdr: bool) -> Vec<u8> {
        let mut elf = vec![0u8; 0x3000];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        w16(&mut elf, 16, e_type);
        w16(&mut elf, 18, 183); // EM_AARCH64
        w32(&mut elf, 20, 1);
        w64(&mut elf, 24, 0x1234); // e_entry
        w64(&mut elf, 32, 64); // e_phoff
        w16(&mut elf, 52, 64); // e_ehsize
        w16(&mut elf, 54, 56); // e_phentsize

        let mut phdrs = vec![];
        if include_pt_phdr {
            phdrs.push(encode_phdr(PT_PHDR, PF_R, 64, 64, 64, 168, 168, 8));
        }
        phdrs.push(encode_phdr(PT_LOAD, PF_R | PF_X, 0, 0, 0, 0x2000, 0x2000, 0x10000));
        phdrs.push(encode_phdr(PT_GNU_RELRO, PF_R, 0x2000, 0x12000, 0x12000, 0x800, 0x800, 8));
        phdrs.push(encode_phdr(PT_LOAD, PF_R | PF_W, 0x2000, 0x12000, 0x12000, 0x1000, 0x1800, 0x10000));

        w16(&mut elf, 56, phdrs.len() as u16);
        for (i, ph) in phdrs.iter().enumerate() {
            elf[64 + i * 56..64 + (i + 1) * 56].copy_from_slice(ph);
        }
        elf
    }

    #[test]
    fn injects_pt_load_and_relocates_pht_for_static_pie() {
        let orig = synthetic_static_elf(ET_DYN, false);
        let payload = [0xd6, 0x5f, 0x03, 0xc0]; // ret
        let cfg = StaticSensorConfig {
            out_fd: 7,
            flags: FLAG_RUSTLS | FLAG_SECCOMP_TRAP,
            enc_vaddr: 0x1400,
            dec_vaddr: 0x1800,
            ..Default::default()
        };
        let patched = inject_static_elf(&orig, &payload, cfg).unwrap();

        let new_entry = r64(&patched, 24);
        let new_phoff = r64(&patched, 32);
        let new_phnum = r16(&patched, 56) as usize;
        // Original 3 phdrs + 1 new PT_PHDR + 1 new PT_LOAD = 5
        assert_eq!(new_phnum, 5);
        assert_eq!(new_phoff % SEG_ALIGN, 0);
        // max_vaddr_end was 0x12000 + 0x1800 = 0x13800 -> aligned up to 0x20000
        assert_eq!(new_entry, 0x20000 + CODE_OFFSET_IN_SEG);

        // First phdr is PT_PHDR pointing to new_phoff / 0x20000
        let ph0 = &patched[new_phoff as usize..new_phoff as usize + 56];
        assert_eq!(r32(ph0, 0), PT_PHDR);
        assert_eq!(r64(ph0, 8), new_phoff);
        assert_eq!(r64(ph0, 16), 0x20000);

        // Last phdr is our new PT_LOAD (RWX)
        let ph_last = &patched[new_phoff as usize + (new_phnum - 1) * 56..new_phoff as usize + new_phnum * 56];
        assert_eq!(r32(ph_last, 0), PT_LOAD);
        assert_eq!(r32(ph_last, 4), PF_R | PF_W | PF_X);
        assert_eq!(r64(ph_last, 16), 0x20000);
        assert!(r64(ph_last, 40) >= CODE_OFFSET_IN_SEG + payload.len() as u64 + SENSOR_BSS_SIZE);

        // Verify StaticSensorConfig written at new_phoff + 0x1000
        let cfg_off = (new_phoff + CFG_OFFSET_IN_SEG) as usize;
        assert_eq!(r64(&patched, cfg_off), STATIC_SENSOR_MAGIC);
        assert_eq!(r64(&patched, cfg_off + 8), 0x1234); // orig_entry_vaddr
        assert_eq!(r64(&patched, cfg_off + 16), 0x20000 + CFG_OFFSET_IN_SEG); // sensor_vaddr
        assert_eq!(r64(&patched, cfg_off + 32), 1); // is_pie
        assert_eq!(r64(&patched, cfg_off + 40), 7); // out_fd
        assert_eq!(r64(&patched, cfg_off + 56), 0x12000); // relro_vaddr
        assert_eq!(r64(&patched, cfg_off + 72), 0); // text_vaddr
        assert_eq!(r64(&patched, cfg_off + 88), 0x1400); // enc_vaddr
        // Verify payload bytes at new_phoff + 0x1100
        let code_off = (new_phoff + CODE_OFFSET_IN_SEG) as usize;
        assert_eq!(&patched[code_off..code_off + 4], &payload);
    }

    #[test]
    fn updates_existing_pt_phdr_and_handles_et_exec() {
        let orig = synthetic_static_elf(ET_EXEC, true);
        let patched = inject_static_elf(&orig, &[0x90, 0xc3], StaticSensorConfig::default()).unwrap();
        let new_phnum = r16(&patched, 56) as usize;
        // Original 4 phdrs (including PT_PHDR) + 1 new PT_LOAD = 5
        assert_eq!(new_phnum, 5);
        let new_phoff = r64(&patched, 32);
        let cfg_off = (new_phoff + CFG_OFFSET_IN_SEG) as usize;
        assert_eq!(r64(&patched, cfg_off + 32), 0); // is_pie = 0 for ET_EXEC
    }

    #[test]
    fn rejects_dynamic_elf_with_pt_interp() {
        let mut elf = synthetic_static_elf(ET_DYN, false);
        // Overwrite PT_GNU_RELRO with PT_INTERP
        w32(&mut elf, 64 + 56, PT_INTERP);
        let err = inject_static_elf(&elf, &[0xc3], StaticSensorConfig::default()).unwrap_err();
        assert!(err.contains("PT_INTERP"), "{err}");
    }

    #[test]
    fn serializes_ctr32_vaddr_at_abi_offset_152() {
        let cfg = StaticSensorConfig {
            ctr32_vaddr: 0x18c240,
            otel_tp: (-728i64) as u64,
            otel_alloc_shim: 0x1120,
            otel_alloc: 0x1840,
            otel_dealloc: 0x18a0,
            ..Default::default()
        };
        let bytes = cfg.to_bytes();
        assert_eq!(bytes.len(), 256);
        assert_eq!(r64(&bytes, 152), 0x18c240);
        assert_eq!(r64(&bytes, 160) as i64, -728);
        assert_eq!(r64(&bytes, 168), 0x1120);
        assert_eq!(r64(&bytes, 176), 0x1840);
        assert_eq!(r64(&bytes, 184), 0x18a0);
    }
}

#[test]
fn cli_wrapper_requires_one_complete_aligned_match() {
    let mut code = vec![0; 8];
    code.extend_from_slice(&MUSL_CP);
    assert_eq!(unique_cp(&code), Some(8));
    assert_eq!(unique_cp(&code[1..]), None);
    assert_eq!(unique_cp(&code[..code.len()-1]), None);
    code.extend_from_slice(&MUSL_CP);
    assert_eq!(unique_cp(&code), None);
}
