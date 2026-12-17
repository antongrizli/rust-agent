#pragma once
#include <stddef.h>
#include <stdint.h>

/* Shared ABI with core/agent-runner/src/memfd_inject.rs (256 bytes, LE). */
#define STATIC_SENSOR_MAGIC 0x3130303053474152ULL /* "RAGS0001" */

#define FLAG_RUSTLS       (1ULL << 0)
#define FLAG_INJECT_W3C   (1ULL << 1)
#define FLAG_PLAIN_HTTP   (1ULL << 2)
#define FLAG_TOKIO_CORR   (1ULL << 3)
#define FLAG_SECCOMP_TRAP (1ULL << 4)
#define FLAG_CLI_IO       (1ULL << 5)
#define FLAG_RESPONSES       (1ULL << 6)

struct static_sensor_cfg {
    uint64_t magic;
    uint64_t orig_entry_vaddr;
    uint64_t sensor_vaddr;
    uint64_t sensor_memsz;
    uint64_t is_pie;
    uint64_t out_fd;
    uint64_t flags;
    uint64_t relro_vaddr;
    uint64_t relro_memsz;
    uint64_t text_vaddr;
    uint64_t text_memsz;
    uint64_t enc_vaddr;
    uint64_t dec_vaddr;
    uint64_t gmult_vaddr;
    uint64_t cc_seal_vaddr;
    uint64_t cc_open_vaddr;
    uint64_t cc_seal_avx2;
    uint64_t cc_open_avx2;
    uint64_t syscall_cp_vaddr;
    uint64_t ctr32_vaddr;
    uint64_t otel_tp, otel_alloc_shim, otel_alloc, otel_dealloc;
    uint8_t cli_trace[32];
    uint8_t cli_flags, reserved[7];
    uint64_t update_enc, update_dec, reserved_tail;
};
_Static_assert(sizeof(struct static_sensor_cfg) == 256, "static_sensor_cfg must be 256 bytes");

/* Implemented in entry.S inside [sensor_lo, sensor_hi) so seccomp allows it. */
__attribute__((visibility("hidden")))
extern int64_t raw_syscall6_untrapped(
    int64_t nr, int64_t a0, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5);

/* Linux syscall numbers per arch. */
#if defined(__aarch64__)
#define S_SYS_read          63
#define S_SYS_write         64
#define S_SYS_readv         65
#define S_SYS_writev        66
#define S_SYS_fcntl         25
#define S_SYS_close         57
#define S_SYS_clock_gettime 113
#define S_SYS_rt_sigaction  134
#define S_SYS_prctl         167
#define S_SYS_gettid        178
#define S_SYS_socket        198
#define S_SYS_connect       203
#define S_SYS_getpeername   205
#define S_SYS_getsockopt    209
#define S_SYS_sendto        206
#define S_SYS_recvfrom      207
#define S_SYS_accept4       242
#define S_SYS_clone         220
#define S_SYS_mmap          222
#define S_SYS_mprotect      226
#define S_SYS_seccomp       277
#define S_SYS_getrandom     278
#define S_SYS_clone3        435
#define S_AUDIT_ARCH        0xC00000B7U /* AUDIT_ARCH_AARCH64 */
#elif defined(__x86_64__)
#define S_SYS_read          0
#define S_SYS_write         1
#define S_SYS_fcntl         72
#define S_SYS_close         3
#define S_SYS_mmap          9
#define S_SYS_mprotect      10
#define S_SYS_rt_sigaction  13
#define S_SYS_readv         19
#define S_SYS_writev        20
#define S_SYS_socket        41
#define S_SYS_connect       42
#define S_SYS_accept        43
#define S_SYS_sendto        44
#define S_SYS_recvfrom      45
#define S_SYS_getpeername   52
#define S_SYS_clone         56
#define S_SYS_prctl         157
#define S_SYS_gettid        186
#define S_SYS_clock_gettime 228
#define S_SYS_accept4       288
#define S_SYS_seccomp       317
#define S_SYS_getrandom     318
#define S_SYS_clone3        435
#define S_AUDIT_ARCH        0xC000003EU /* AUDIT_ARCH_X86_64 */
#endif

static inline int64_t sc0(int64_t nr) {
    return raw_syscall6_untrapped(nr, 0, 0, 0, 0, 0, 0);
}
static inline int64_t sc2(int64_t nr, int64_t a0, int64_t a1) {
    return raw_syscall6_untrapped(nr, a0, a1, 0, 0, 0, 0);
}
static inline int64_t sc3(int64_t nr, int64_t a0, int64_t a1, int64_t a2) {
    return raw_syscall6_untrapped(nr, a0, a1, a2, 0, 0, 0);
}
static inline int64_t sc4(int64_t nr, int64_t a0, int64_t a1, int64_t a2, int64_t a3) {
    return raw_syscall6_untrapped(nr, a0, a1, a2, a3, 0, 0);
}
static inline int64_t sc5(int64_t nr, int64_t a0, int64_t a1, int64_t a2, int64_t a3, int64_t a4) {
    return raw_syscall6_untrapped(nr, a0, a1, a2, a3, a4, 0);
}

static inline void s_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++)
        d[i] = s[i];
}

static inline void s_memset(void *dst, uint8_t v, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++)
        d[i] = v;
}

static inline int s_memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *x = (const uint8_t *)a;
    const uint8_t *y = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (x[i] != y[i])
            return (int)x[i] - (int)y[i];
    }
    return 0;
}

static inline uint64_t s_now_mono_ns(void) {
    struct { int64_t tv_sec; int64_t tv_nsec; } ts = { 0, 0 };
    sc2(S_SYS_clock_gettime, 1 /* CLOCK_MONOTONIC */, (int64_t)(uintptr_t)&ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline int64_t s_gettid(void) {
    return sc0(S_SYS_gettid);
}

static inline size_t fmt_u64(char *out, uint64_t v) {
    char tmp[24];
    size_t n = 0;
    if (v == 0) {
        out[0] = '0';
        return 1;
    }
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    for (size_t i = 0; i < n; i++)
        out[i] = tmp[n - 1 - i];
    return n;
}

static inline size_t fmt_hex_ptr(char *out, uint64_t v) {
    static const char hx[] = "0123456789abcdef";
    out[0] = '0';
    out[1] = 'x';
    if (v == 0) {
        out[2] = '0';
        return 3;
    }
    char tmp[16];
    size_t n = 0;
    while (v > 0) {
        tmp[n++] = hx[v & 0xf];
        v >>= 4;
    }
    for (size_t i = 0; i < n; i++)
        out[2 + i] = tmp[n - 1 - i];
    return 2 + n;
}
