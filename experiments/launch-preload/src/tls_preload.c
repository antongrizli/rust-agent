/* Unprivileged launch-time TLS plaintext capture (AArch64 Linux).
 * Loaded via LD_PRELOAD before main() (single-threaded .init_array):
 *  1. Dynamic OpenSSL/native-tls: standard RTLD_NEXT interposition on SSL_write(_ex)/SSL_read(_ex).
 *  2. Static rustls (ring / aws-lc-rs): position-independent 16-byte AArch64 trampoline on
 *     aes_gcm_enc_kernel and aes_gcm_dec_kernel located by 64-byte code signature in PT_LOAD.
 * Requires NO --privileged, NO CAP_BPF, NO --pid=host, NO tracefs.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define CAP 4096

static int out_fd = -1;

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
    /* Format matches agent-runner/src/http1.rs & http2.rs: <W|R> <ts> <tid> <key> <len> <escaped>\n */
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
    if (num > 0)
        emit_event('W', (const uint8_t *)buf, (size_t)num, ssl);
    return real_ssl_write ? real_ssl_write(ssl, buf, num) : -1;
}

int SSL_write_ex(void *ssl, const void *buf, size_t num, size_t *written)
{
    if (!real_ssl_write_ex)
        real_ssl_write_ex = (ssl_write_ex_fn)dlsym(RTLD_NEXT, "SSL_write_ex");
    if (num > 0)
        emit_event('W', (const uint8_t *)buf, num, ssl);
    return real_ssl_write_ex ? real_ssl_write_ex(ssl, buf, num, written) : 0;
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

/* ---------- 2. Unprivileged AArch64 trampoline for static rustls (ring / aws-lc-rs) ---------- */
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

typedef uint64_t (*gcm_kernel_fn)(const uint8_t *in, uint64_t in_bits, uint8_t *out,
                                  uint64_t *xi, uint8_t *ivec, const void *key, const void *htable);

static gcm_kernel_fn orig_enc;
static gcm_kernel_fn orig_dec;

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
    uint64_t r = orig_dec(in, in_bits, out, xi, ivec, key, htable);
    size_t len = (size_t)(in_bits >> 3);
    if (len > 0)
        emit_event('R', out, len, key);
    return r;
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

/* Installs a 16-byte AArch64 absolute branch using scratch register x17:
 *   ldr x17, [pc, #8]   (0x58000051)
 *   br  x17             (0xd61f0220)
 *   .quad target
 */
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
    /* First 16 bytes of aes_gcm_enc/dec_kernel are position-independent. */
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
};

static int scan_main_exe(struct dl_phdr_info *info, size_t size, void *data)
{
    (void)size;
    if (info->dlpi_name && info->dlpi_name[0] != '\0')
        return 0; /* Only scan the main executable. */
    struct phdr_ctx *ctx = (struct phdr_ctx *)data;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X)) {
            uint8_t *seg = (uint8_t *)(info->dlpi_addr + ph->p_vaddr);
            if (!ctx->enc)
                ctx->enc = find_unique(seg, ph->p_filesz, SIG_ENC, sizeof(SIG_ENC));
            if (!ctx->dec)
                ctx->dec = find_unique(seg, ph->p_filesz, SIG_DEC, sizeof(SIG_DEC));
        }
    }
    return 1;
}
#endif

__attribute__((constructor))
static void agent_tls_preload_init(void)
{
    const char *path = getenv("RUST_AGENT_TLS_EVENTS");
    if (!path || !path[0])
        return;
    out_fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (out_fd < 0)
        return;
#if defined(__aarch64__)
    struct phdr_ctx ctx = { 0, 0 };
    dl_iterate_phdr(scan_main_exe, &ctx);
    if (ctx.enc && ctx.dec) {
        uint8_t *tramp = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (tramp != MAP_FAILED) {
            orig_enc = (gcm_kernel_fn)install_trampoline(ctx.enc, (void *)hook_enc, tramp);
            orig_dec = (gcm_kernel_fn)install_trampoline(ctx.dec, (void *)hook_dec, tramp + 64);
        }
    }
#endif
}
