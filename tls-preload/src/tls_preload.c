/* Unprivileged launch-time TLS plaintext capture & W3C injection (AArch64 Linux).
 * Loaded via LD_PRELOAD before main() (single-threaded .init_array):
 *  1. Dynamic OpenSSL/native-tls: standard RTLD_NEXT interposition on SSL_write(_ex)/SSL_read(_ex)
 *     + optional active outgoing W3C traceparent injection (RUST_AGENT_INJECT_W3C=1).
 *  2. Static rustls (ring / aws-lc-rs): position-independent 16-byte AArch64 trampolines on
 *     aes_gcm_enc_kernel, aes_gcm_dec_kernel, and gcm_gmult_clmul / gcm_gmult_v8 (tail bytes!)
 *     located by code signatures in PT_LOAD.
 * Requires NO --privileged, NO CAP_BPF, NO --pid=host, NO tracefs, NO eBPF.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define CAP 4096

static int out_fd = -1;
static int inject_w3c = 0;

static uint64_t now_mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void emit_event(char dir, const uint8_t *buf, size_t len, const void *key)
{
    if (out_fd < 0 || !buf || len == 0)
        return;
    size_t cap = len > CAP ? CAP : len;
    char line[CAP * 4 + 128];
    int pos = snprintf(line, sizeof(line), "%c %llu %ld %p %zu ",
                       dir, (unsigned long long)now_mono_ns(),
                       (long)syscall(SYS_gettid), key, len);
    if (pos <= 0 || (size_t)pos >= sizeof(line) - 16)
        return;
    for (size_t i = 0; i < cap && (size_t)pos + 5 < sizeof(line); i++) {
        uint8_t c = buf[i];
        if (c == '\\') {
            line[pos++] = '\\';
            line[pos++] = '\\';
        } else if (c >= 0x20 && c < 0x7f) {
            line[pos++] = (char)c;
        } else {
            static const char hex[] = "0123456789abcdef";
            line[pos++] = '\\';
            line[pos++] = 'x';
            line[pos++] = hex[c >> 4];
            line[pos++] = hex[c & 0xf];
        }
    }
    line[pos++] = '\n';
    ssize_t _ = write(out_fd, line, (size_t)pos);
    (void)_;
}

/* ---------- Active W3C traceparent injection for outgoing HTTP/1.1 ---------- */
static void rand_hex(char *dst, size_t nbytes)
{
    uint8_t raw[16];
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    ssize_t r = fd >= 0 ? read(fd, raw, nbytes) : -1;
    if (fd >= 0)
        close(fd);
    if (r != (ssize_t)nbytes) {
        uint64_t t = now_mono_ns() ^ ((uint64_t)getpid() << 32);
        for (size_t i = 0; i < nbytes; i++)
            raw[i] = (uint8_t)((t >> ((i % 8) * 8)) ^ (i * 37 + 1));
    }
    raw[0] |= 1; /* ensure non-zero */
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < nbytes; i++) {
        dst[i * 2] = hex[raw[i] >> 4];
        dst[i * 2 + 1] = hex[raw[i] & 0xf];
    }
}

static int is_http1_request(const uint8_t *buf, size_t len)
{
    if (len < 16)
        return 0;
    return (memcmp(buf, "GET ", 4) == 0 || memcmp(buf, "POST ", 5) == 0 ||
            memcmp(buf, "PUT ", 4) == 0 || memcmp(buf, "DELETE ", 7) == 0 ||
            memcmp(buf, "PATCH ", 6) == 0 || memcmp(buf, "HEAD ", 5) == 0);
}

/* If buf is an HTTP/1.1 request without traceparent, returns newly allocated modified buffer. */
static uint8_t *maybe_inject_traceparent(const uint8_t *buf, size_t len, size_t *out_len)
{
    if (!inject_w3c || !is_http1_request(buf, len) || len > 16384)
        return NULL;
    const uint8_t *end = NULL;
    for (size_t i = 0; i + 4 <= len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            end = buf + i;
            break;
        }
    }
    if (!end)
        return NULL;
    size_t hdr_len = (size_t)(end - buf);
    /* Do not duplicate if traceparent is already present. */
    for (size_t i = 0; i + 12 <= hdr_len; i++) {
        if (strncasecmp((const char *)(buf + i), "traceparent:", 12) == 0)
            return NULL;
    }
    char tid[33], sid[17], hdr[96];
    rand_hex(tid, 16); tid[32] = '\0';
    rand_hex(sid, 8);  sid[16] = '\0';
    int hlen = snprintf(hdr, sizeof(hdr), "\r\ntraceparent: 00-%s-%s-01", tid, sid);
    if (hlen <= 0)
        return NULL;
    uint8_t *copy = (uint8_t *)malloc(len + (size_t)hlen);
    if (!copy)
        return NULL;
    memcpy(copy, buf, hdr_len);
    memcpy(copy + hdr_len, hdr, (size_t)hlen);
    memcpy(copy + hdr_len + (size_t)hlen, end, len - hdr_len);
    *out_len = len + (size_t)hlen;
    return copy;
}

/* ---------- 1. Standard LD_PRELOAD interposition for OpenSSL / native-tls ---------- */
typedef int (*ssl_write_fn)(void *, const void *, int);
typedef int (*ssl_write_ex_fn)(void *, const void *, size_t, size_t *);
typedef int (*ssl_read_fn)(void *, void *, int);
typedef int (*ssl_read_ex_fn)(void *, void *, size_t, size_t *);

static ssl_write_fn real_ssl_write;
static ssl_write_ex_fn real_ssl_write_ex;
static ssl_read_fn real_ssl_read;
static ssl_read_ex_fn real_ssl_read_ex;

int SSL_write(void *ssl, const void *buf, int num)
{
    if (!real_ssl_write)
        real_ssl_write = (ssl_write_fn)dlsym(RTLD_NEXT, "SSL_write");
    if (!real_ssl_write)
        return -1;
    if (num > 0) {
        size_t mod_len = 0;
        uint8_t *mod = maybe_inject_traceparent((const uint8_t *)buf, (size_t)num, &mod_len);
        if (mod) {
            emit_event('W', mod, mod_len, ssl);
            int r = real_ssl_write(ssl, mod, (int)mod_len);
            free(mod);
            return (r == (int)mod_len) ? num : r;
        }
        emit_event('W', (const uint8_t *)buf, (size_t)num, ssl);
    }
    return real_ssl_write(ssl, buf, num);
}

int SSL_write_ex(void *ssl, const void *buf, size_t num, size_t *written)
{
    if (!real_ssl_write_ex)
        real_ssl_write_ex = (ssl_write_ex_fn)dlsym(RTLD_NEXT, "SSL_write_ex");
    if (!real_ssl_write_ex)
        return 0;
    if (num > 0) {
        size_t mod_len = 0;
        uint8_t *mod = maybe_inject_traceparent((const uint8_t *)buf, num, &mod_len);
        if (mod) {
            emit_event('W', mod, mod_len, ssl);
            size_t w = 0;
            int r = real_ssl_write_ex(ssl, mod, mod_len, &w);
            free(mod);
            if (written)
                *written = (r == 1 && w == mod_len) ? num : w;
            return r;
        }
        emit_event('W', (const uint8_t *)buf, num, ssl);
    }
    return real_ssl_write_ex(ssl, buf, num, written);
}

int SSL_read(void *ssl, void *buf, int num)
{
    if (!real_ssl_read)
        real_ssl_read = (ssl_read_fn)dlsym(RTLD_NEXT, "SSL_read");
    int r = real_ssl_read ? real_ssl_read(ssl, buf, num) : -1;
    if (r > 0)
        emit_event('R', (const uint8_t *)buf, (size_t)r, ssl);
    return r;
}

int SSL_read_ex(void *ssl, void *buf, size_t num, size_t *readbytes)
{
    if (!real_ssl_read_ex)
        real_ssl_read_ex = (ssl_read_ex_fn)dlsym(RTLD_NEXT, "SSL_read_ex");
    int r = real_ssl_read_ex ? real_ssl_read_ex(ssl, buf, num, readbytes) : 0;
    if (r == 1 && readbytes && *readbytes > 0)
        emit_event('R', (const uint8_t *)buf, *readbytes, ssl);
    return r;
}

/* ---------- 2. Unprivileged AArch64 trampolines for static rustls (ring / aws-lc-rs) ---------- */
#if defined(__aarch64__)
static const uint8_t SIG_ENC[64] = {
    0xfd,0x7b,0xb8,0xa9,0xfd,0x03,0x00,0x91,0xf3,0x53,0x01,0xa9,0xf0,0x03,0x04,0xaa,
    0xe8,0x03,0x05,0xaa,0xf5,0x5b,0x02,0xa9,0xf7,0x63,0x03,0xa9,0xe8,0x27,0x04,0x6d,
    0xea,0x2f,0x05,0x6d,0xec,0x37,0x06,0x6d,0xee,0x3f,0x07,0x6d,0x11,0xf1,0x40,0xb9,
    0x13,0x11,0x11,0x8b,0x6d,0x3a,0x40,0xa9,0x7f,0x02,0xdf,0x3c,0x04,0x0c,0x41,0x8b
};
static const uint8_t SIG_DEC[64] = {
    0xfd,0x7b,0xb8,0xa9,0xfd,0x03,0x00,0x91,0xf3,0x53,0x01,0xa9,0xf0,0x03,0x04,0xaa,
    0xe8,0x03,0x05,0xaa,0xf5,0x5b,0x02,0xa9,0xf7,0x63,0x03,0xa9,0xe8,0x27,0x04,0x6d,
    0xea,0x2f,0x05,0x6d,0xec,0x37,0x06,0x6d,0xee,0x3f,0x07,0x6d,0x11,0xf1,0x40,0xb9,
    0x13,0x11,0x11,0x8b,0x6d,0x3a,0x40,0xa9,0x7f,0x02,0xdf,0x3c,0x25,0xfc,0x43,0xd3
};
static const uint8_t SIG_GMULT_RING[48] = {
    0x11,0x7c,0x40,0x4c,0x33,0xe4,0x07,0x4f,0x34,0xac,0x40,0x4c,0x73,0x56,0x79,0x4f,
    0x31,0x0a,0x20,0x4e,0x23,0x42,0x11,0x6e,0x80,0xe2,0xe3,0x0e,0x31,0x1e,0x23,0x6e,
    0x82,0xe2,0xe3,0x4e,0xa1,0xe2,0xf1,0x0e,0x11,0x40,0x02,0x6e,0x12,0x1c,0x22,0x6e
};
static const uint8_t SIG_GMULT_AWSLC[48] = {
    0x11,0x7c,0x40,0x4c,0x33,0xe4,0x07,0x4f,0x34,0xac,0x40,0x4c,0x94,0x42,0x14,0x6e,
    0x73,0x56,0x79,0x4f,0x31,0x0a,0x20,0x4e,0x23,0x42,0x11,0x6e,0x80,0xe2,0xe3,0x0e,
    0x31,0x1e,0x23,0x6e,0x82,0xe2,0xe3,0x4e,0xa1,0xe2,0xf1,0x0e,0x11,0x40,0x02,0x6e
};

typedef uint64_t (*gcm_kernel_fn)(const uint8_t *in, uint64_t in_bits, uint8_t *out,
                                  uint64_t *xi, uint8_t *ivec, const void *key, const void *htable);
typedef void (*gcm_gmult_fn)(uint64_t *xi, const void *htable);

static gcm_kernel_fn orig_enc;
static gcm_kernel_fn orig_dec;
static gcm_gmult_fn orig_gmult;

/* Thread-local decrypt state (zero locks) to emit decrypted tail bytes on gcm_gmult. */
static __thread struct {
    const uint8_t *out;
    const void *key;
    size_t len;
    int state;
} tls_dec;

static uint64_t hook_enc(const uint8_t *in, uint64_t in_bits, uint8_t *out,
                         uint64_t *xi, uint8_t *ivec, const void *key, const void *htable)
{
    size_t len = (size_t)(in_bits >> 3);
    if (len > 0)
        emit_event('W', in, len + 15, key);
    return orig_enc(in, in_bits, out, xi, ivec, key, htable);
}

static uint64_t hook_dec(const uint8_t *in, uint64_t in_bits, uint8_t *out,
                         uint64_t *xi, uint8_t *ivec, const void *key, const void *htable)
{
    size_t len = (size_t)(in_bits >> 3);
    tls_dec.out = out;
    tls_dec.key = key;
    tls_dec.len = len;
    tls_dec.state = 0;
    uint64_t r = orig_dec(in, in_bits, out, xi, ivec, key, htable);
    if (len > 0) {
        if (orig_gmult) {
            tls_dec.state = 1;
        } else {
            emit_event('R', out, len, key);
        }
    }
    return r;
}

static void hook_gmult(uint64_t *xi, const void *htable)
{
    if (tls_dec.state == 1) {
        emit_event('R', tls_dec.out, tls_dec.len + 15, tls_dec.key);
        tls_dec.state = 2;
    } else if (tls_dec.state == 2) {
        emit_event('R', tls_dec.out, tls_dec.len + 15, tls_dec.key);
        tls_dec.state = 0;
    }
    orig_gmult(xi, htable);
}

static uint8_t *find_unique(uint8_t *base, size_t size, const uint8_t *sig, size_t sig_len)
{
    uint8_t *found = NULL;
    for (size_t i = 0; i + sig_len <= size; i += 4) {
        if (memcmp(base + i, sig, sig_len) == 0) {
            if (found)
                return NULL;
            found = base + i;
        }
    }
    return found;
}

static void write_jump16(uint8_t *at, void *target)
{
    uint32_t insns[2] = { 0x58000051u, 0xd61f0220u };
    uint64_t addr = (uint64_t)(uintptr_t)target;
    memcpy(at, insns, 8);
    memcpy(at + 8, &addr, 8);
    __builtin___clear_cache((char *)at, (char *)(at + 16));
}

static void *install_trampoline(uint8_t *target_fn, void *hook_fn, uint8_t *tramp_slot)
{
    memcpy(tramp_slot, target_fn, 16);
    write_jump16(tramp_slot + 16, target_fn + 16);
    long ps = sysconf(_SC_PAGESIZE);
    uintptr_t page = (uintptr_t)target_fn & ~((uintptr_t)ps - 1);
    size_t span = ((uintptr_t)(target_fn + 16) - page + (size_t)ps - 1) & ~((size_t)ps - 1);
    if (mprotect((void *)page, span, PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
        return NULL;
    write_jump16(target_fn, hook_fn);
    mprotect((void *)page, span, PROT_READ | PROT_EXEC);
    return tramp_slot;
}

struct phdr_ctx {
    uint8_t *enc;
    uint8_t *dec;
    uint8_t *gmult;
};

static int scan_main_exe(struct dl_phdr_info *info, size_t size, void *data)
{
    (void)size;
    if (info->dlpi_name && info->dlpi_name[0] != '\0')
        return 0;
    struct phdr_ctx *ctx = (struct phdr_ctx *)data;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X)) {
            uint8_t *seg = (uint8_t *)(info->dlpi_addr + ph->p_vaddr);
            if (!ctx->enc)
                ctx->enc = find_unique(seg, ph->p_filesz, SIG_ENC, sizeof(SIG_ENC));
            if (!ctx->dec)
                ctx->dec = find_unique(seg, ph->p_filesz, SIG_DEC, sizeof(SIG_DEC));
            if (!ctx->gmult)
                ctx->gmult = find_unique(seg, ph->p_filesz, SIG_GMULT_RING, sizeof(SIG_GMULT_RING));
            if (!ctx->gmult)
                ctx->gmult = find_unique(seg, ph->p_filesz, SIG_GMULT_AWSLC, sizeof(SIG_GMULT_AWSLC));
        }
    }
    return 1;
}
#endif

/* Async-signal-safe crash marker: writes one line and re-raises the original signal
 * so core dumps and exit status (128 + sig) are preserved untouched. */
static void on_fatal_signal(int sig)
{
    if (out_fd >= 0) {
        char buf[32];
        const char *pfx = "CRASH ";
        int i = 0;
        while (pfx[i]) { buf[i] = pfx[i]; i++; }
        if (sig >= 10) buf[i++] = (char)('0' + (sig / 10) % 10);
        buf[i++] = (char)('0' + (sig % 10));
        buf[i++] = '\n';
        ssize_t _ = write(out_fd, buf, (size_t)i);
        (void)_;
    }
    raise(sig);
}

static void install_crash_markers(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_fatal_signal;
    sa.sa_flags = SA_RESETHAND | SA_NODEFER;
    int sigs[4] = { SIGSEGV, SIGABRT, SIGBUS, SIGFPE };
    for (int i = 0; i < 4; i++)
        sigaction(sigs[i], &sa, NULL);
}

__attribute__((constructor))
static void agent_tls_preload_init(void)
{
    const char *inj = getenv("RUST_AGENT_INJECT_W3C");
    if (inj && inj[0] == '1')
        inject_w3c = 1;
    const char *path = getenv("RUST_AGENT_TLS_EVENTS");
    if (!path || !path[0])
        return;
    /* Open non-blocking if FIFO/pipe so a slow consumer never stalls the application. */
    out_fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NONBLOCK, 0600);
    if (out_fd < 0)
        return;
    install_crash_markers();
#if defined(__aarch64__)
    struct phdr_ctx ctx = { 0, 0, 0 };
    dl_iterate_phdr(scan_main_exe, &ctx);
    if (ctx.enc && ctx.dec) {
        uint8_t *tramp = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (tramp != MAP_FAILED) {
            orig_enc = (gcm_kernel_fn)install_trampoline(ctx.enc, (void *)hook_enc, tramp);
            orig_dec = (gcm_kernel_fn)install_trampoline(ctx.dec, (void *)hook_dec, tramp + 64);
            if (ctx.gmult)
                orig_gmult = (gcm_gmult_fn)install_trampoline(ctx.gmult, (void *)hook_gmult, tramp + 128);
        }
    }
#endif
}
