/* Freestanding PIC sensor injected into static ELF binaries via memfd_create.
 * Zero libc dependency, zero dynamic relocations, zero privileges required.
 *
 * Captures:
 *  - rustls (ring / aws-lc-rs) plaintext via AArch64 / x86_64 in-memory trampolines
 *  - Raw network syscalls (HTTP/1/2, Postgres, Redis, NATS, Kafka, AMQP, etc.)
 *    via seccomp(SECCOMP_RET_TRAP) + SIGSYS filtered by instruction_pointer
 *  - Lazy Tokio Vtable patching in PT_GNU_RELRO (after _dlstart_c finishes)
 */
#define _GNU_SOURCE
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <ucontext.h>

#include "syscalls.h"

#define CAP 4096
#define MAX_FD_TRACK 4096
#define TID_SLOTS 64

static struct static_sensor_cfg *g_cfg;
static uint64_t g_load_bias;
static int g_out_fd = -1;
static uint64_t g_flags;
static uint64_t g_sensor_lo;
static uint64_t g_sensor_hi;

/* Lock-free socket & peer fd bitmaps (zero-initialized in .bss). */
static uint8_t fd_is_socket[MAX_FD_TRACK];
static uint8_t fd_peer_sent[MAX_FD_TRACK];

/* Direct-mapped per-TID state (avoids __thread TLS relocations in -nostdlib). */
struct tid_ctx_state {
    int64_t tid;
    uint64_t cur_task;
    int active;
    char trace_id[33];
    char span_id[17];
    uint8_t flags;
    int disp_active;
    char disp_tid[33];
    char disp_sid[17];
    uint8_t disp_flags;
};
static struct tid_ctx_state tid_ctx[TID_SLOTS];

static inline struct tid_ctx_state *my_ctx(void) {
    int64_t t = s_gettid();
    struct tid_ctx_state *c = &tid_ctx[(uint64_t)t & (TID_SLOTS - 1)];
    if (c->tid != t) {
        c->tid = t;
        c->cur_task = 0;
        c->active = 0;
        c->disp_active = 0;
    }
    return c;
}

/* ---------- Layer 3: Lazy Tokio Vtable + RawWakerVTable patching (after _dlstart_c) ---------- */

#define TOKIO_MAX_HOOKS 512
#define TOKIO_SLOTS 2048

typedef void (*tokio_poll_fn)(uint64_t *);

static struct {
    uint64_t *table;
    tokio_poll_fn poll;
    tokio_poll_fn dealloc;
} tokio_hooks[TOKIO_MAX_HOOKS];
static unsigned tokio_hook_count;
static tokio_poll_fn tokio_wake_val;
static tokio_poll_fn tokio_wake_ref;
static int tokio_init_done;
static int tokio_lock_word;

struct tokio_task_entry {
    uint64_t key;
    int active;
    char trace_id[33];
    char span_id[17];
    uint8_t flags;
    int disp_active;
    char disp_tid[33];
    char disp_sid[17];
    uint8_t disp_flags;
};
static struct tokio_task_entry tokio_tasks[TOKIO_SLOTS];

static inline void tk_lock(void) {
    while (__atomic_exchange_n(&tokio_lock_word, 1, __ATOMIC_ACQUIRE) != 0) {
#if defined(__aarch64__)
        __asm__ volatile("yield" ::: "memory");
#elif defined(__x86_64__)
        __asm__ volatile("pause" ::: "memory");
#endif
    }
}
static inline void tk_unlock(void) {
    __atomic_store_n(&tokio_lock_word, 0, __ATOMIC_RELEASE);
}

static inline struct tokio_task_entry *tk_slot(uint64_t p) {
    uint32_t h = (uint32_t)(((p >> 6) * 11400714819323198485ULL) >> 53) & (TOKIO_SLOTS - 1);
    struct tokio_task_entry *empty = NULL;
    for (uint32_t i = 0; i < 16; i++) {
        struct tokio_task_entry *e = &tokio_tasks[(h + i) & (TOKIO_SLOTS - 1)];
        if (e->key == p)
            return e;
        if (!empty && e->key == 0)
            empty = e;
    }
    return empty ? empty : &tokio_tasks[h];
}

static void tokio_bind_current(const char tid[33], const char sid[17], uint8_t fl) {
    struct tid_ctx_state *c = my_ctx();
    s_memcpy(c->trace_id, tid, 33);
    s_memcpy(c->span_id, sid, 17);
    c->flags = fl;
    c->active = 1;
    if (c->cur_task) {
        tk_lock();
        struct tokio_task_entry *e = tk_slot(c->cur_task);
        e->key = c->cur_task;
        s_memcpy(e->trace_id, tid, 33);
        s_memcpy(e->span_id, sid, 17);
        e->flags = fl;
        e->active = 1;
        tk_unlock();
    }
}

static tokio_poll_fn tokio_find_hook(uint64_t *task, int is_dealloc) {
    uint64_t *v = (uint64_t *)task[2];
    for (unsigned i = 0; i < tokio_hook_count; i++) {
        if (tokio_hooks[i].table == v)
            return is_dealloc ? tokio_hooks[i].dealloc : tokio_hooks[i].poll;
    }
    return NULL;
}

static void tokio_observed_dealloc(uint64_t *task) {
    tokio_poll_fn fn = tokio_find_hook(task, 1);
    tk_lock();
    struct tokio_task_entry *e = tk_slot((uint64_t)(uintptr_t)task);
    if (e->key == (uint64_t)(uintptr_t)task)
        s_memset(e, 0, sizeof(*e));
    tk_unlock();
    if (fn)
        fn(task);
}

static void tokio_observed_poll(uint64_t *task) {
    tokio_poll_fn fn = tokio_find_hook(task, 0);
    if (!fn)
        return;
    struct tid_ctx_state *c = my_ctx();
    struct tid_ctx_state saved = *c;
    uint64_t key = (uint64_t)(uintptr_t)task;

    tk_lock();
    struct tokio_task_entry *e = tk_slot(key);
    c->cur_task = key;
    if (e->key == key) {
        c->active = e->active;
        if (e->active) {
            s_memcpy(c->trace_id, e->trace_id, 33);
            s_memcpy(c->span_id, e->span_id, 17);
            c->flags = e->flags;
        }
        c->disp_active = e->disp_active;
        if (e->disp_active) {
            s_memcpy(c->disp_tid, e->disp_tid, 33);
            s_memcpy(c->disp_sid, e->disp_sid, 17);
            c->disp_flags = e->disp_flags;
            e->disp_active = 0;
        }
    } else {
        e->key = key;
        e->active = 0;
        e->disp_active = 0;
        c->active = 0;
        c->disp_active = 0;
    }
    tk_unlock();

    fn(task);

    *c = saved;
}

static void tokio_propagate_wake(uint64_t *task) {
    struct tid_ctx_state *c = my_ctx();
    uint64_t target = (uint64_t)(uintptr_t)task;
    if (!target || c->cur_task == target)
        return;
    const char *src_tid = NULL, *src_sid = NULL;
    uint8_t src_fl = 1;
    if (c->active) {
        src_tid = c->trace_id; src_sid = c->span_id; src_fl = c->flags;
    } else if (c->disp_active) {
        src_tid = c->disp_tid; src_sid = c->disp_sid; src_fl = c->disp_flags;
    } else {
        return;
    }
    tk_lock();
    struct tokio_task_entry *e = tk_slot(target);
    e->key = target;
    s_memcpy(e->disp_tid, src_tid, 33);
    s_memcpy(e->disp_sid, src_sid, 17);
    e->disp_flags = src_fl;
    e->disp_active = 1;
    tk_unlock();
}

static void tokio_observed_wake(uint64_t *task) {
    tokio_propagate_wake(task);
    tokio_wake_val(task);
}

static void tokio_observed_wake_ref(uint64_t *task) {
    tokio_propagate_wake(task);
    tokio_wake_ref(task);
}

static int tokio_clone_returns_table(uint64_t pc, uint64_t table, uint64_t lo, uint64_t hi,
                                     uint64_t start, uint64_t end) {
    if (pc < lo || pc >= hi || hi - pc < 56)
        return 0;
    uint64_t ref = 0;
    int indirect = 0;
#if defined(__aarch64__)
    uint32_t c[14];
    s_memcpy(c, (void *)(uintptr_t)pc, sizeof(c));
    if (pc % 4 || c[3] != 0xaa0003f3u || c[4] != 0x52800800u ||
        c[5] != 0xaa1303e1u || (c[6] >> 26) != 0x25u || c[7] != 0xb7f800e0u ||
        (c[8] & 0x9f00001fu) != 0x90000000u || c[10] != 0xaa1303e1u ||
        c[13] != 0xd65f03c0u)
        return 0;
    int64_t pages = ((c[8] >> 29) & 3) | (((c[8] >> 5) & 0x7ffff) << 2);
    if (pages >= 0x100000) pages -= 0x200000;
    indirect = (c[9] & 0xffc003ffu) == 0xf9400000u;
    if (!indirect && (c[9] & 0xffc003ffu) != 0x91000000u)
        return 0;
    ref = ((pc + 32) & ~4095ULL) + (uint64_t)(pages * 4096) +
          ((c[9] >> 10) & 4095) * (indirect ? 8 : 1);
#elif defined(__x86_64__)
    const uint8_t *c = (const uint8_t *)(uintptr_t)pc;
    const uint8_t prefix[16] = { 0xb8, 64, 0, 0, 0, 0xf0, 0x48, 0x0f,
                                 0xc1, 7, 0x48, 0x85, 0xc0, 0x78, 11, 0x48 };
    const uint8_t tail[4] = { 0x48, 0x89, 0xfa, 0xc3 };
    if (s_memcmp(c, prefix, 16) != 0 || c[17] != 5 || s_memcmp(c + 22, tail, 4) != 0)
        return 0;
    int32_t delta = 0;
    s_memcpy(&delta, c + 18, 4);
    indirect = (c[16] == 0x8b);
    if (!indirect && c[16] != 0x8d) return 0;
    ref = pc + 22 + (uint64_t)(int64_t)delta;
#else
    (void)table; (void)start; (void)end;
    return 0;
#endif
    if (indirect) {
        if (ref < start || ref >= end || end - ref < 8 || ref % 8)
            return 0;
        s_memcpy(&ref, (void *)(uintptr_t)ref, 8);
    }
    return ref == table;
}

static void lazy_init_tokio(void) {
    if (!g_cfg || !g_cfg->relro_vaddr || !g_cfg->relro_memsz || !g_cfg->text_memsz)
        return;
    uint64_t relro_lo = g_load_bias + g_cfg->relro_vaddr;
    uint64_t relro_hi = relro_lo + g_cfg->relro_memsz;
    uint64_t text_lo = g_load_bias + g_cfg->text_vaddr;
    uint64_t text_hi = text_lo + g_cfg->text_memsz;
    if (relro_lo % 8 != 0)
        return;

    /* Pass 1: Tokio 1.28+ Vtable (7 fn ptrs in .text + trailer/scheduler/id offsets). */
    for (uint64_t *v = (uint64_t *)(uintptr_t)relro_lo; (uint64_t)(uintptr_t)(v + 10) <= relro_hi; v++) {
        if (v[7] < 32 || v[7] > 1048576 || (v[7] % 8) != 0 || v[8] > 64 || v[9] > 64 ||
            (v[8] != 32 && v[9] != 32))
            continue;
        int ok = 1;
        for (int k = 0; k < 7; k++) {
            if (v[k] < text_lo || v[k] >= text_hi) { ok = 0; break; }
        }
        if (!ok || tokio_hook_count >= TOKIO_MAX_HOOKS)
            continue;
        tokio_hooks[tokio_hook_count].table = v;
        tokio_hooks[tokio_hook_count].poll = (tokio_poll_fn)(uintptr_t)v[0];
        tokio_hooks[tokio_hook_count].dealloc = (tokio_poll_fn)(uintptr_t)v[2];
        tokio_hook_count++;
    }
    if (tokio_hook_count == 0)
        return;

    /* Optional: Tokio RawWakerVTable for cross-task wake propagation (e.g. tokio-postgres). */
    uint64_t *waker = NULL;
    for (uint64_t *v = (uint64_t *)(uintptr_t)relro_lo; (uint64_t)(uintptr_t)(v + 4) <= relro_hi; v++) {
        if (v[1] < text_lo || v[1] >= text_hi || v[2] < text_lo || v[2] >= text_hi ||
            v[3] < text_lo || v[3] >= text_hi)
            continue;
        if (!tokio_clone_returns_table(v[0], (uint64_t)(uintptr_t)v, text_lo, text_hi, relro_lo, relro_hi))
            continue;
        if (waker) { waker = NULL; break; }
        waker = v;
    }

    uint64_t p_start = relro_lo & ~0xfffULL;
    uint64_t p_end = (relro_hi + 0xfffULL) & ~0xfffULL;
    if (sc3(S_SYS_mprotect, (int64_t)p_start, (int64_t)(p_end - p_start), 3 /* RW */) != 0) {
        tokio_hook_count = 0;
        return;
    }
    for (unsigned i = 0; i < tokio_hook_count; i++) {
        tokio_hooks[i].table[0] = (uint64_t)(uintptr_t)tokio_observed_poll;
        tokio_hooks[i].table[2] = (uint64_t)(uintptr_t)tokio_observed_dealloc;
    }
    if (waker) {
        tokio_wake_val = (tokio_poll_fn)(uintptr_t)waker[1];
        tokio_wake_ref = (tokio_poll_fn)(uintptr_t)waker[2];
        /* A vectorized constant pair embeds link-time addresses in this
         * relocation-free blob. Force individual PC-relative stores. */
        volatile uint64_t *slots = waker;
        slots[1] = (uint64_t)(uintptr_t)tokio_observed_wake;
        slots[2] = (uint64_t)(uintptr_t)tokio_observed_wake_ref;
    }
    (void)sc3(S_SYS_mprotect, (int64_t)p_start, (int64_t)(p_end - p_start), 1 /* R */);
}

/* ---------- Wire formatting & HTTP/1.1 traceparent helpers ---------- */

static uint64_t rand_seed;

static void fast_rand_hex(char *dst, size_t nbytes) {
    uint8_t raw[16];
    if (sc3(S_SYS_getrandom, (int64_t)(uintptr_t)raw, (int64_t)nbytes, 1 /* GRND_NONBLOCK */) != (int64_t)nbytes) {
        uint64_t x = __atomic_add_fetch(&rand_seed, 0x9e3779b97f4a7c15ULL, __ATOMIC_RELAXED)
                     ^ s_now_mono_ns() ^ ((uint64_t)s_gettid() << 32);
        for (size_t i = 0; i < nbytes; i++) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            raw[i] = (uint8_t)((x * 0x2545F4914F6CDD1DULL) >> 56);
        }
    }
    raw[0] |= 1;
    const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < nbytes; i++) {
        dst[i * 2] = hx[raw[i] >> 4];
        dst[i * 2 + 1] = hx[raw[i] & 0xf];
    }
    dst[nbytes * 2] = '\0';
}

static int is_http1_request(const uint8_t *b, size_t len) {
    if (len < 16)
        return 0;
    if ((b[0] == 'G' && b[1] == 'E' && b[2] == 'T' && b[3] == ' ') ||
        (b[0] == 'P' && b[1] == 'O' && b[2] == 'S' && b[3] == 'T' && b[4] == ' ') ||
        (b[0] == 'P' && b[1] == 'U' && b[2] == 'T' && b[3] == ' ') ||
        (b[0] == 'D' && b[1] == 'E' && b[2] == 'L' && b[3] == 'E' && b[4] == 'T' && b[5] == 'E' && b[6] == ' ') ||
        (b[0] == 'P' && b[1] == 'A' && b[2] == 'T' && b[3] == 'C' && b[4] == 'H' && b[5] == ' ') ||
        (b[0] == 'H' && b[1] == 'E' && b[2] == 'A' && b[3] == 'D' && b[4] == ' '))
        return 1;
    return 0;
}

static int is_hex_str(const uint8_t *s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        uint8_t c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return 0;
    }
    return 1;
}

static int parse_http1_traceparent(const uint8_t *buf, size_t len, char tid_out[33], uint8_t *fl_out) {
    const char hdr[] = "traceparent:";
    size_t scan = len < 2048 ? len : 2048;
    for (size_t i = 0; i + 66 <= scan; i++) {
        int match = 1;
        for (size_t j = 0; j < 12; j++) {
            uint8_t c = buf[i + j];
            if (c >= 'A' && c <= 'Z') c += 32;
            if (c != (uint8_t)hdr[j]) { match = 0; break; }
        }
        if (!match) continue;
        size_t v = i + 12;
        while (v < scan && (buf[v] == ' ' || buf[v] == '\t')) v++;
        if (v + 55 <= scan && buf[v] == '0' && buf[v + 1] == '0' && buf[v + 2] == '-' &&
            buf[v + 35] == '-' && buf[v + 52] == '-' &&
            is_hex_str(buf + v + 3, 32) && is_hex_str(buf + v + 36, 16)) {
            for (size_t k = 0; k < 32; k++) {
                uint8_t c = buf[v + 3 + k];
                if (c >= 'A' && c <= 'Z') c += 32;
                tid_out[k] = (char)c;
            }
            tid_out[32] = '\0';
            uint8_t hi = buf[v + 53], lo = buf[v + 54];
            uint8_t fl = (uint8_t)((hi >= 'a' ? hi - 'a' + 10 : hi - '0') * 16 +
                                   (lo >= 'a' ? lo - 'a' + 10 : lo - '0'));
            *fl_out = fl & 1;
            return 1;
        }
    }
    return 0;
}

#include "native_otel.h"

static void emit_event(char dir, const uint8_t *buf, size_t len, const void *key) {
    if (g_out_fd < 0 || !buf || len == 0)
        return;

    struct tid_ctx_state *ctx = my_ctx();
    if (dir == 'R' && (g_flags & FLAG_TOKIO_CORR) && is_http1_request(buf, len)) {
        char tid[33], sid[17];
        uint8_t fl = 1;
        if (!parse_http1_traceparent(buf, len, tid, &fl))
            fast_rand_hex(tid, 16);
        fast_rand_hex(sid, 8);
        tokio_bind_current(tid, sid, fl);
    }

    int use_ctx = ctx->active ? 1 : (dir == 'W' && ctx->disp_active ? 2 : 0);

    struct tid_ctx_state local;
    if (g_cfg->otel_tp && dir == 'W' && is_http1_request(buf,len)) {
        local = *ctx;
        if (native_write(&local)) {
            ctx = &local;
            use_ctx = 1;
        }
    }

    /* Format: <dir> <mono_ns> <tid>[@<tid32>-<sid16>-<fl2>] <key_hex> <len> <escaped>\n */
    char line[CAP * 4 + 192];
    size_t pos = 0;
    line[pos++] = dir;
    line[pos++] = ' ';
    pos += fmt_u64(line + pos, s_now_mono_ns());
    line[pos++] = ' ';
    int64_t tid = s_gettid();
    pos += fmt_u64(line + pos, tid > 0 ? (uint64_t)tid : 0);
    if (use_ctx) {
        const char hx[] = "0123456789abcdef";
        const char *ctid = (use_ctx == 1) ? ctx->trace_id : ctx->disp_tid;
        const char *csid = (use_ctx == 1) ? ctx->span_id : ctx->disp_sid;
        uint8_t cfl = (use_ctx == 1) ? ctx->flags : ctx->disp_flags;
        line[pos++] = '@';
        s_memcpy(line + pos, ctid, 32); pos += 32;
        line[pos++] = '-';
        s_memcpy(line + pos, csid, 16); pos += 16;
        line[pos++] = '-';
        line[pos++] = hx[(cfl >> 4) & 0xf];
        line[pos++] = hx[cfl & 0xf];
    }
    line[pos++] = ' ';
    pos += fmt_hex_ptr(line + pos, (uint64_t)(uintptr_t)key);
    line[pos++] = ' ';
    pos += fmt_u64(line + pos, (uint64_t)len);
    line[pos++] = ' ';

    size_t cap = len > CAP ? CAP : len;
    const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < cap && pos + 6 < sizeof(line); i++) {
        uint8_t c = buf[i];
        if (c == '\\') {
            line[pos++] = '\\';
            line[pos++] = '\\';
        } else if (c >= 0x20 && c < 0x7f) {
            line[pos++] = (char)c;
        } else {
            line[pos++] = '\\';
            line[pos++] = 'x';
            line[pos++] = hx[c >> 4];
            line[pos++] = hx[c & 0xf];
        }
    }
    line[pos++] = '\n';
    (void)sc3(S_SYS_write, g_out_fd, (int64_t)(uintptr_t)line, (int64_t)pos);
}

static void maybe_patch_w3c_inplace(uint8_t *buf, size_t len) {
    if (!(g_flags & FLAG_INJECT_W3C) || !buf || len < 70 || !is_http1_request(buf, len))
        return;
    struct tid_ctx_state *ctx = my_ctx();
    const char *tid = ctx->active ? ctx->trace_id : (ctx->disp_active ? ctx->disp_tid : NULL);
    uint8_t fl = ctx->active ? ctx->flags : ctx->disp_flags;
    if (!tid)
        return;
    const char hdr[] = "traceparent:";
    const char hx[] = "0123456789abcdef";
    size_t scan = len < 2048 ? len : 2048;
    for (size_t i = 0; i + 66 <= scan; i++) {
        int match = 1;
        for (size_t j = 0; j < 12; j++) {
            uint8_t c = buf[i + j];
            if (c >= 'A' && c <= 'Z') c += 32;
            if (c != (uint8_t)hdr[j]) { match = 0; break; }
        }
        if (!match) continue;
        size_t v = i + 12;
        while (v < scan && (buf[v] == ' ' || buf[v] == '\t')) v++;
        if (v + 55 <= scan && buf[v] == '0' && buf[v + 1] == '0' && buf[v + 2] == '-' &&
            buf[v + 35] == '-' && buf[v + 52] == '-') {
            char child_sid[17];
            fast_rand_hex(child_sid, 8);
            s_memcpy(buf + v + 3, tid, 32);
            s_memcpy(buf + v + 36, child_sid, 16);
            buf[v + 53] = (uint8_t)hx[((fl & 1) >> 4) & 0xf];
            buf[v + 54] = (uint8_t)hx[fl & 1];
            return;
        }
    }
}

static void maybe_emit_peer(int fd) {
    if (fd < 3 || fd >= MAX_FD_TRACK || fd == g_out_fd || fd_peer_sent[fd] || g_out_fd < 0)
        return;
    fd_peer_sent[fd] = 1;
    uint8_t ss[128];
    uint32_t slen = sizeof(ss);
    if (sc3(S_SYS_getpeername, fd, (int64_t)(uintptr_t)ss, (int64_t)(uintptr_t)&slen) != 0)
        return;
    uint16_t family = (uint16_t)ss[0] | ((uint16_t)ss[1] << 8);
    uint16_t port = ((uint16_t)ss[2] << 8) | (uint16_t)ss[3];
    if (port == 0)
        return;
    char rec[96];
    size_t pos = 0;
    const char pfx[] = "PEER ";
    s_memcpy(rec, pfx, 5);
    pos = 5;
    if (family == 2 /* AF_INET */ && slen >= 8) {
        for (int i = 0; i < 4; i++) {
            if (i > 0) rec[pos++] = '.';
            pos += fmt_u64(rec + pos, ss[4 + i]);
        }
    } else if (family == 10 /* AF_INET6 */ && slen >= 24) {
        const char hx[] = "0123456789abcdef";
        for (int i = 0; i < 8; i++) {
            if (i > 0) rec[pos++] = ':';
            uint16_t w = ((uint16_t)ss[8 + i * 2] << 8) | (uint16_t)ss[8 + i * 2 + 1];
            rec[pos++] = hx[(w >> 12) & 0xf];
            rec[pos++] = hx[(w >> 8) & 0xf];
            rec[pos++] = hx[(w >> 4) & 0xf];
            rec[pos++] = hx[w & 0xf];
        }
    } else {
        return;
    }
    rec[pos++] = ' ';
    pos += fmt_u64(rec + pos, port);
    emit_event('W', (const uint8_t *)rec, pos, (const void *)(uintptr_t)(0x100000000ULL | (uint32_t)fd));
}

/* ---------- Layer 1: rustls (ring / aws-lc-rs) in-memory trampolines ---------- */

static uint8_t tramp_pool[1024] __attribute__((aligned(64)));

#if defined(__aarch64__)
typedef uint64_t (*gcm_kernel_fn)(const uint8_t *in, uint64_t in_bits, uint8_t *out,
                                  uint64_t *xi, uint8_t *ivec, const void *key, const void *htable);
typedef void (*chacha_fn)(uint8_t *out, const uint8_t *in, size_t len,
                          const uint8_t *ad, size_t ad_len, void *data);

static gcm_kernel_fn orig_enc;
static gcm_kernel_fn orig_dec;
static chacha_fn orig_cc_seal;
static chacha_fn orig_cc_open;

#include "responses.h"
/* Keep escaped pipe writes below PIPE_BUF even with non-ASCII input.
 * The final part uses the ordinary block marker. */
static void emit_parts(char dir, const uint8_t *tag, const uint8_t *src, size_t n) {
    uint8_t part[16 + 896];
    s_memcpy(part, tag, 16);
    while (n) {
        size_t take = n>896 ? 896 : n;
        s_memcpy(part+16,src,take);
        emit_event(dir,part,16+take,(const void *)(uintptr_t)
            (take<n ? 0x544c540000000000ULL : 0x544c530000000000ULL));
        src+=take;
        n-=take;
    }
}

/* Only retain the negotiated extension and directional history flags. */
static size_t ws_extension(uint8_t *dst, const uint8_t *src, size_t n) {
    const char name[] = "sec-websocket-extensions:";
    const char tokens[][27] = {"permessage-deflate", "server_no_context_takeover", "client_no_context_takeover"};
    size_t sizes[] = {18,26,26};
    for (size_t i=0; i+sizeof(name)<=n; i++) {
        if (i && src[i-1]!='\n') continue;
        size_t k=0;
        while (k<sizeof(name)-1 && (src[i+k]|32)==name[k]) k++;
        if (k!=sizeof(name)-1) continue;
        size_t end=i+k;
        while (end<n && src[end]!='\r' && src[end]!='\n') end++;
        size_t used=0;
        for (size_t t=0;t<3;t++) {
            for (size_t j=i+k;j+sizes[t]<=end;j++){
                size_t m=0;
                while (m<sizes[t] && (src[j+m]|32)==(tokens[t][m]|32)) m++;
                if (m!=sizes[t]) continue;
                if (!t) {
                    s_memcpy(dst,name,k);
                    used=k;
                } else dst[used++]=';';
                s_memcpy(dst+used,tokens[t],m);
                used+=m;
                break;
            }
            if (!used) break;
        }
        if (used) {
            s_memcpy(dst+used,"\r\n",2);
            return used+2;
        }
    }
    return 0;
}

static void emit_response(const uint8_t *tag, const uint8_t *src, size_t n) {
    uint8_t part[16 + 896];
    s_memcpy(part, tag, 16);
    if (n >= 5 && !s_memcmp(src,"HTTP/",5)) {
        size_t first = 0, end = 0;
        while (first < n && first < 768 && src[first++] != '\n') {}
        for (size_t i=0; i+4<=n; i++) {
            if (!s_memcmp(src+i,"\r\n\r\n",4)) { end=i+4; break; }
        }
        s_memcpy(part+16,src,first);
        if (end && n>=12 && !s_memcmp(src+9,"101",3))
            first+=ws_extension(part+16+first,src,end);
        s_memcpy(part+16+first,"\r\n",2);
        emit_event('R',part,18+first,(const void *)(uintptr_t)
            (end && end<n ? 0x544c540000000000ULL : 0x544c530000000000ULL));
        if (!end || end>=n) return;
        src+=end;
        n-=end;
    }
    emit_parts('R', tag, src, n);
}

#define GCM_COPY(d, s, n) s_memcpy(d, s, n)
#define GCM_CMP(a, b, n) s_memcmp(a, b, n)
#include "arm64_gcm.h"

static arm64_ctr32_fn orig_ctr32;
static arm64_gmult_fn orig_gmult;

/* Use the ciphertext block as an ephemeral join key. Capture the start
 * line for HTTP/1 and a bounded model prefix on Responses requests. */
static size_t record_prefix(uint8_t *dst, const uint8_t *src, size_t n) {
    size_t take = n < 16 ? n : 16;
    if (is_http1_request(src, n) || (n >= 5 && !s_memcmp(src, "HTTP/", 5))) {
        take = 0;
        while (take < n && take < 768 && src[take++] != '\n') {}
    }
    s_memcpy(dst, src, take);
    if (take > 0 && dst[take-1] == '\n' && take < 740 && is_http1_request(src, n)) {
        const char field[] = "upgrade: websocket";
        for (size_t i = take; i + sizeof(field) <= n && i < 4096; ++i) {
            if (src[i-1] != '\n') continue;
            if (src[i] == '\r') break;
            size_t k = 0;
            while (k < sizeof(field)-1 && (src[i+k] | 32) == field[k]) ++k;
            if (k == sizeof(field)-1 && src[i+k] == '\r') {
                s_memcpy(dst + take, src + i, k);
                take += k;
                break;
            }
        }
    }
    return take;
}

/* Model is typically at the start of response.create. Never forward
 * authorization headers. Only a bounded prefix crosses the private pipe. */
static size_t request_prefix(uint8_t *dst, const uint8_t *src, size_t n, int api) {
    size_t take = record_prefix(dst, src, n);
    if (!(g_flags & FLAG_RESPONSES)) return take;
    if (api && src[0]=='P') {
        for (size_t i=0; i+4<n && take<512; i++) {
            if (!s_memcmp(src+i,"\r\n\r\n",4)) {
                size_t len=n-i-4;
                if (len>240) len=240;
                s_memcpy(dst+take,"\r\n",2);
                s_memcpy(dst+take+2,src+i+4,len);
                return take+2+len;
            }
        }
    } else if (n>=48 && src[0]==0x81 && (src[1]&128)) {
        size_t hdr=(src[1]&127)==127 ? 14 : (src[1]&127)==126 ? 8 : 6;
        const char prefix[]="{\"type\":\"response.create\"";
        for (size_t i=0;i<sizeof(prefix)-1;i++)
            if ((src[hdr+i]^src[hdr-4+i%4]) != (uint8_t)prefix[i]) return take;
        take=n>256 ? 256 : n;
        s_memcpy(dst,src,take);
    }
    return take;
}

#include "gcm_update.h"

static int match_tls_records(void) {
    return (g_flags & FLAG_CLI_IO) && g_cfg->syscall_cp_vaddr;
}

static uint64_t hook_enc(const uint8_t *in, uint64_t in_bits, uint8_t *out,
                         uint64_t *xi, uint8_t *ivec, const void *key, const void *htable)
{
    size_t len = (size_t)(in_bits >> 3);
    if (match_tls_records() && len >= 16) {
        uint8_t event[16 + 768];
        int api = responses_request(in, len);
        size_t n = request_prefix(event + 16, in, len, api);
        uint64_t r = orig_enc(in, in_bits, out, xi, ivec, key, htable);
        if ((g_flags & FLAG_RESPONSES) && is_http1_request(event + 16, n)) mark_request(out, api);
        s_memcpy(event, out, 16);
        emit_event('W', event, n + 16, (const void *)0x544c530000000000ULL);
        return r;
    }
    if (len > 0) {
        if (in == out)
            maybe_patch_w3c_inplace((uint8_t *)in, len);
        uint64_t t = gcm_self();
        gcm_flush_mine(t);
        if (orig_ctr32 && orig_gmult && ivec && xi && htable && len <= CAP - 16) {
            struct arm64_gcm_pending *p = gcm_claim(t);
            if (p) {
                gcm_stage(p, in, len);   /* before in-place encryption */
                uint64_t r = orig_enc(in, in_bits, out, xi, ivec, key, htable);
                gcm_arm(p, 'W', key, htable, xi, ivec);
                return r;
            }
        }
        /* Only the declared whole blocks belong to this call. */
        emit_event('W', in, len, key);
    }
    return orig_enc(in, in_bits, out, xi, ivec, key, htable);
}

static uint64_t hook_dec(const uint8_t *in, uint64_t in_bits, uint8_t *out,
                         uint64_t *xi, uint8_t *ivec, const void *key, const void *htable)
{
    size_t len = (size_t)(in_bits >> 3);
    if (match_tls_records() && len >= 16) {
        uint8_t event[16 + 768];
        s_memcpy(event, in, 16);
        uint64_t r = orig_dec(in, in_bits, out, xi, ivec, key, htable);
        if (response_block(event) && len <= 16384) {
            emit_response(event, out, len);
            return r;
        }
        size_t n = record_prefix(event + 16, out, len);
        emit_event('R', event, n + 16, (const void *)0x544c530000000000ULL);
        return r;
    }
    uint64_t r = orig_dec(in, in_bits, out, xi, ivec, key, htable);
    /* Never retain a caller-owned buffer past the end of the call. */
    if (len > 0) {
        uint64_t t = gcm_self();
        gcm_flush_mine(t);
        if (orig_ctr32 && orig_gmult && ivec && xi && htable && len <= CAP - 16) {
            struct arm64_gcm_pending *p = gcm_claim(t);
            if (p) {
                gcm_stage(p, out, len);
                gcm_arm(p, 'R', key, htable, xi, ivec);
                return r;
            }
        }
        emit_event('R', out, len, key);
    }
    return r;
}

static void hook_ctr32(const uint8_t *in, uint8_t *out, size_t blocks,
                       const void *key, const uint8_t *ivec)
{
    gcm_ctr32(orig_ctr32, in, out, blocks, key, ivec);
}

static void hook_gmult(uint64_t *xi, const void *htable)
{
    gcm_gmult(orig_gmult, xi, htable);
}

static void hook_cc_seal(uint8_t *out, const uint8_t *in, size_t len,
                         const uint8_t *ad, size_t ad_len, void *data) {
    if (len > 0) {
        if (in == out)
            maybe_patch_w3c_inplace((uint8_t *)in, len);
        emit_event('W', in, len, data);
    }
    orig_cc_seal(out, in, len, ad, ad_len, data);
}

static void hook_cc_open(uint8_t *out, const uint8_t *in, size_t len,
                         const uint8_t *ad, size_t ad_len, void *data) {
    orig_cc_open(out, in, len, ad, ad_len, data);
    if (len > 0)
        emit_event('R', out, len, data);
}

static void s_clear_icache(void *start, void *end) {
    uintptr_t p = (uintptr_t)start & ~63ULL;
    uintptr_t e = (uintptr_t)end;
    for (uintptr_t a = p; a < e; a += 64)
        __asm__ volatile("dc cvau, %0" :: "r"(a) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    for (uintptr_t a = p; a < e; a += 64)
        __asm__ volatile("ic ivau, %0" :: "r"(a) : "memory");
    __asm__ volatile("dsb ish\nisb" ::: "memory");
}

static void write_jump16(uint8_t *at, void *target) {
    uint32_t insns[2] = { 0x58000051u, 0xd61f0220u }; /* ldr x17, +8; br x17 */
    uint64_t addr = (uint64_t)(uintptr_t)target;
    s_memcpy(at, insns, 8);
    s_memcpy(at + 8, &addr, 8);
    s_clear_icache(at, at + 16);
}

static void *install_tramp(uint8_t *target_fn, void *hook_fn, uint8_t *slot) {
    s_memcpy(slot, target_fn, 16);
    write_jump16(slot + 16, target_fn + 16);
    s_clear_icache(slot, slot + 32);
    uintptr_t page = (uintptr_t)target_fn & ~0xfffULL;
    size_t span = (((uintptr_t)(target_fn + 16) - page) + 0xfffULL) & ~0xfffULL;
    if (sc3(S_SYS_mprotect, (int64_t)page, (int64_t)span, 7 /* RWX */) != 0)
        return NULL;
    write_jump16(target_fn, hook_fn);
    (void)sc3(S_SYS_mprotect, (int64_t)page, (int64_t)span, 5 /* RX */);
    return slot;
}

static void install_rustls_hooks(void) {
    if (match_tls_records() && g_cfg->update_enc && g_cfg->update_dec) {
        update_enc = (update_fn)install_tramp(
            (uint8_t *)(g_load_bias + g_cfg->update_enc), (void *)capture_update_enc, tramp_pool);
        update_dec = (update_fn)install_tramp(
            (uint8_t *)(g_load_bias + g_cfg->update_dec), (void *)capture_update_dec, tramp_pool + 64);
    } else if (g_cfg->enc_vaddr && g_cfg->dec_vaddr) {
        orig_enc = (gcm_kernel_fn)install_tramp(
            (uint8_t *)(g_load_bias + g_cfg->enc_vaddr), (void *)hook_enc, tramp_pool + 0);
        orig_dec = (gcm_kernel_fn)install_tramp(
            (uint8_t *)(g_load_bias + g_cfg->dec_vaddr), (void *)hook_dec, tramp_pool + 64);
        if (g_cfg->ctr32_vaddr && g_cfg->gmult_vaddr) {
            orig_gmult = (arm64_gmult_fn)install_tramp(
                (uint8_t *)(g_load_bias + g_cfg->gmult_vaddr), (void *)hook_gmult, tramp_pool + 128);
            orig_ctr32 = (arm64_ctr32_fn)install_tramp(
                (uint8_t *)(g_load_bias + g_cfg->ctr32_vaddr), (void *)hook_ctr32, tramp_pool + 320);
        }
    }
    if (g_cfg->cc_seal_vaddr && g_cfg->cc_open_vaddr) {
        orig_cc_seal = (chacha_fn)install_tramp(
            (uint8_t *)(g_load_bias + g_cfg->cc_seal_vaddr), (void *)hook_cc_seal, tramp_pool + 192);
        orig_cc_open = (chacha_fn)install_tramp(
            (uint8_t *)(g_load_bias + g_cfg->cc_open_vaddr), (void *)hook_cc_open, tramp_pool + 256);
    }
}

#elif defined(__x86_64__)
typedef size_t (*x86_aesni_fn)(const uint8_t *in, uint8_t *out, size_t len,
                               const void *key, uint8_t *ivec, uint64_t *xi, const void *htable);
typedef void (*x86_chacha_fn)(uint8_t *out, const uint8_t *in, size_t len,
                              const uint8_t *ad, size_t ad_len, void *data);

static x86_aesni_fn orig_x86_enc;
static x86_aesni_fn orig_x86_dec;
static x86_chacha_fn orig_x86_cc_seal;
static x86_chacha_fn orig_x86_cc_open;

static size_t hook_x86_enc(const uint8_t *in, uint8_t *out, size_t len,
                           const void *key, uint8_t *ivec, uint64_t *xi, const void *htable) {
    if (len > 0) {
        if (in == out)
            maybe_patch_w3c_inplace((uint8_t *)in, len);
        emit_event('W', in, len, key);
    }
    return orig_x86_enc(in, out, len, key, ivec, xi, htable);
}

static size_t hook_x86_dec(const uint8_t *in, uint8_t *out, size_t len,
                           const void *key, uint8_t *ivec, uint64_t *xi, const void *htable) {
    size_t r = orig_x86_dec(in, out, len, key, ivec, xi, htable);
    if (len > 0)
        emit_event('R', out, len, key);
    return r;
}

static void hook_x86_cc_seal(uint8_t *out, const uint8_t *in, size_t len,
                             const uint8_t *ad, size_t ad_len, void *data) {
    if (len > 0) {
        if (in == out)
            maybe_patch_w3c_inplace((uint8_t *)in, len);
        emit_event('W', in, len, data);
    }
    orig_x86_cc_seal(out, in, len, ad, ad_len, data);
}

static void hook_x86_cc_open(uint8_t *out, const uint8_t *in, size_t len,
                             const uint8_t *ad, size_t ad_len, void *data) {
    orig_x86_cc_open(out, in, len, ad, ad_len, data);
    if (len > 0)
        emit_event('R', out, len, data);
}

static void write_jump14_x86(uint8_t *at, void *target) {
    uint8_t jmp[6] = { 0xff, 0x25, 0x00, 0x00, 0x00, 0x00 }; /* jmp qword ptr [rip+0] */
    uint64_t addr = (uint64_t)(uintptr_t)target;
    s_memcpy(at, jmp, 6);
    s_memcpy(at + 6, &addr, 8);
}

static void *install_x86_tramp(uint8_t *target_fn, size_t copy_len, void *hook_fn, uint8_t *slot) {
    s_memcpy(slot, target_fn, copy_len);
    /* AES-GCM short records take a relative JB. Relocate its destination
     * via a second absolute jump in the same 64-byte trampoline slot. */
    if (copy_len == 16 || copy_len == 14) {
        size_t next = copy_len == 16 ? 16 : 13;
        if (slot[next-6] != 0x0f || slot[next-5] != 0x82) return NULL;
        int32_t displacement, local = (int32_t)(32-next);
        s_memcpy(&displacement, slot+next-4, sizeof displacement);
        s_memcpy(slot+next-4, &local, sizeof local);
        write_jump14_x86(slot+32, target_fn+next+displacement);
    }
    write_jump14_x86(slot + copy_len, target_fn + copy_len);
    uintptr_t page = (uintptr_t)target_fn & ~0xfffULL;
    size_t span = (((uintptr_t)(target_fn + copy_len) - page) + 0xfffULL) & ~0xfffULL;
    if (sc3(S_SYS_mprotect, (int64_t)page, (int64_t)span, 7 /* RWX */) != 0)
        return NULL;
    write_jump14_x86(target_fn, hook_fn);
    (void)sc3(S_SYS_mprotect, (int64_t)page, (int64_t)span, 5 /* RX */);
    return slot;
}

static void install_rustls_hooks(void) {
    /* aesni_gcm_encrypt/decrypt start with: xor rax,rax; cmp rdx,...; jb ... (16B/13B -> safe copy 16/14B). */
    if (g_cfg->enc_vaddr && g_cfg->dec_vaddr) {
        orig_x86_enc = (x86_aesni_fn)install_x86_tramp(
            (uint8_t *)(g_load_bias + g_cfg->enc_vaddr), 16, (void *)hook_x86_enc, tramp_pool + 0);
        orig_x86_dec = (x86_aesni_fn)install_x86_tramp(
            (uint8_t *)(g_load_bias + g_cfg->dec_vaddr), 14, (void *)hook_x86_dec, tramp_pool + 64);
    }
    if (g_cfg->cc_seal_vaddr && g_cfg->cc_open_vaddr) {
        orig_x86_cc_seal = (x86_chacha_fn)install_x86_tramp(
            (uint8_t *)(g_load_bias + g_cfg->cc_seal_vaddr), 19, (void *)hook_x86_cc_seal, tramp_pool + 128);
        orig_x86_cc_open = (x86_chacha_fn)install_x86_tramp(
            (uint8_t *)(g_load_bias + g_cfg->cc_open_vaddr), 19, (void *)hook_x86_cc_open, tramp_pool + 192);
    }
}
#endif

/* ---------- Layer 2: SECCOMP_RET_TRAP (SIGSYS) raw syscall interception ---------- */

struct s_iovec {
    void *iov_base;
    size_t iov_len;
};

static void emit_iovec(char dir, int64_t fd, const struct s_iovec *iov, int64_t iovcnt, int64_t total) {
    if (!iov || iovcnt <= 0 || total <= 0)
        return;
    uint8_t buf[CAP];
    size_t copied = 0;
    size_t limit = (size_t)total < CAP ? (size_t)total : CAP;
    for (int64_t i = 0; i < iovcnt && copied < limit; i++) {
        if (!iov[i].iov_base || iov[i].iov_len == 0)
            continue;
        size_t take = iov[i].iov_len;
        if (copied + take > limit)
            take = limit - copied;
        s_memcpy(buf + copied, iov[i].iov_base, take);
        copied += take;
    }
    if (copied > 0)
        emit_event(dir, buf, copied, (const void *)(uintptr_t)(0x100000000ULL | (uint32_t)fd));
}

static void observe_io(int64_t nr, int64_t a0, int64_t a1, int64_t a2, int64_t ret) {
    if (nr == S_SYS_socket) {
        if ((g_flags & FLAG_TOKIO_CORR) &&
            __atomic_exchange_n(&tokio_init_done, 1, __ATOMIC_ACQ_REL) == 0) {
            lazy_init_tokio();
        }
        if (ret >= 0 && ret < MAX_FD_TRACK && ret != g_out_fd)
            fd_is_socket[ret] = 1;
    } else if (nr == S_SYS_accept4
#if defined(__x86_64__)
               || nr == S_SYS_accept
#endif
    ) {
        if (ret >= 0 && ret < MAX_FD_TRACK && ret != g_out_fd)
            fd_is_socket[ret] = 1;
    } else if (nr == S_SYS_connect) {
        if (a0 >= 0 && a0 < MAX_FD_TRACK && a0 != g_out_fd)
            fd_is_socket[a0] = 1;
    } else if (nr == S_SYS_close) {
        if (a0 >= 0 && a0 < MAX_FD_TRACK) {
            fd_is_socket[a0] = 0;
            fd_peer_sent[a0] = 0;
        }
    } else if ((g_flags & FLAG_PLAIN_HTTP) && a0 >= 0 && a0 < MAX_FD_TRACK &&
               a0 != g_out_fd && fd_is_socket[a0]) {
        if ((nr == S_SYS_sendto || nr == S_SYS_write) && ret > 0 && a1) {
            maybe_emit_peer((int)a0);
            emit_event('W', (const uint8_t *)(uintptr_t)a1, (size_t)ret,
                       (const void *)(uintptr_t)(0x100000000ULL | (uint32_t)a0));
        } else if ((nr == S_SYS_recvfrom || nr == S_SYS_read) && ret > 0 && a1) {
            emit_event('R', (const uint8_t *)(uintptr_t)a1, (size_t)ret,
                       (const void *)(uintptr_t)(0x100000000ULL | (uint32_t)a0));
        } else if (nr == S_SYS_writev && ret > 0 && a1) {
            maybe_emit_peer((int)a0);
            emit_iovec('W', a0, (const struct s_iovec *)(uintptr_t)a1, a2, ret);
        } else if (nr == S_SYS_readv && ret > 0 && a1) {
            emit_iovec('R', a0, (const struct s_iovec *)(uintptr_t)a1, a2, ret);
        }
    }
}

#if defined(__aarch64__)
#define VEC_COPY s_memcpy
#define VEC_AGAIN() (-11) /* raw -EAGAIN */
#include "../../vectored.h"

#define CLI_FDS 1024
static struct h2_retry cli_retry[CLI_FDS];

/* Restrict active edits to connected TCP sockets with a stable identity.
 * Hyper puts a complete HTTP/1 header in the first iovec. Leave the body
 * with the caller, including on short writes and EAGAIN. */
static int cli_write(int64_t nr, int fd, int64_t buf, int64_t len, int64_t flags,
                     int64_t *result) {
    struct h2_retry *state = &cli_retry[fd];
    if (!buf || len <= 0 || (!state->cookie && nr != S_SYS_writev))
        return 0;
    uint64_t cookie = 0;
    uint32_t size = sizeof(cookie);
    if (sc5(S_SYS_getsockopt, fd, 1, 57 /* SO_COOKIE */, (uintptr_t)&cookie, (uintptr_t)&size) ||
        !cookie)
        return 0;
    if (cookie != state->cookie)
        state->cookie = 0;
    const uint8_t *src = (const uint8_t *)(uintptr_t)buf;
    if (nr == S_SYS_writev) {
        const struct s_iovec *iov = (const struct s_iovec *)src;
        src = iov[0].iov_base;
        len = (int64_t)iov[0].iov_len;
    }
    if (!src || len <= 0)
        return 0;
    uint8_t wire[CAP];
    size_t n, prefix = 0;
    if (state->cookie) {
        n = h2_retry_data(state, src, (size_t)len, wire);
    } else {
        if (nr != S_SYS_writev || len > CAP - 69 || !is_http1_request(src, len))
            return 0;
        uint32_t protocol = 0;
        size = sizeof(protocol);
        if (sc5(S_SYS_getsockopt, fd, 1, 38 /* SO_PROTOCOL */, (uintptr_t)&protocol,
                (uintptr_t)&size) || protocol != 6)
            return 0;
        prefix = http1_insert_at(src, (size_t)len);
        if (!prefix) return 0;
        s_memcpy(wire, src, prefix);
        s_memcpy(wire + prefix, "\r\ntraceparent:00-", 17);
        s_memcpy(wire + prefix + 17, g_cfg->cli_trace, 32);
        wire[prefix + 49] = '-';
        fast_rand_hex((char *)wire + prefix + 50, 8);
        s_memcpy(wire + prefix + 66, g_cfg->cli_flags ? "-01" : "-00", 3);
        s_memcpy(wire + prefix + 69, src + prefix, 4);
        n = prefix + 73;
    }
    int64_t written = sc4(S_SYS_sendto, fd, (uintptr_t)wire, n, nr == S_SYS_sendto ? flags : 0);
    if (written > 0) {
        maybe_emit_peer(fd);
        emit_event('W', wire, written, (const void *)(uintptr_t)(0x100000000ULL | (uint32_t)fd));
    }
    *result = state->cookie ? h2_progress(state, written)
                            : vectored_progress(state, cookie, wire, prefix, written);
    return 1;
}

#include "tls_record.h"
struct tls_socket {
    uint64_t cookie;
    struct tls_record streams[2];
};
static struct tls_socket tls_sockets[CLI_FDS];

static int socket_records(int fd, int64_t nr, uintptr_t buf, int64_t count, size_t n) {
    if (fd >= CLI_FDS || ((!orig_enc || !orig_dec) && (!update_enc || !update_dec))) return 0;
    uint64_t cookie = 0;
    uint32_t size = sizeof(cookie);
    if (sc5(S_SYS_getsockopt, fd, 1, 57 /* SO_COOKIE */, (uintptr_t)&cookie, (uintptr_t)&size) ||
        !cookie) return 0;
    struct tls_socket *s = &tls_sockets[fd];
    if (s->cookie != cookie) {
        s_memset(s->streams, 0, sizeof(s->streams));
        s->cookie = cookie;
    }
    char dir = nr == S_SYS_writev || nr == S_SYS_sendto || nr == S_SYS_write ? 'W' : 'R';
    struct tls_record *stream = &s->streams[dir == 'W'];
    if (nr != S_SYS_writev && nr != S_SYS_readv)
        return tls_feed(stream, dir, cookie, (const uint8_t *)buf, n);
    const struct s_iovec *iov = (const struct s_iovec *)buf;
    for (int64_t i = 0; i < count && n; ++i) {
        size_t part = iov[i].iov_len < n ? iov[i].iov_len : n;
        if (!tls_feed(stream, dir, cookie, iov[i].iov_base, part)) return 0;
        n -= part;
    }
    return 1;
}

/* The matched musl leaf has exactly the raw_syscall6_untrapped ABI.
 * Do not install an inheritable SIGSYS filter on subprocess-launching CLIs.
 * Check the live peer before copying data: socket/close may bypass this leaf. */
static int64_t cli_io(int64_t nr, int64_t fd, int64_t buf, int64_t len,
                      int64_t a3, int64_t a4, int64_t a5) {
    int64_t ret;
    if ((g_flags & FLAG_INJECT_W3C) && (g_flags & FLAG_PLAIN_HTTP) && fd >= 3 && fd < CLI_FDS && fd != g_out_fd &&
        (nr == S_SYS_writev || nr == S_SYS_write || nr == S_SYS_sendto) &&
        cli_write(nr, fd, buf, len, a3, &ret))
        return ret;
    ret = raw_syscall6_untrapped(nr, fd, buf, len, a3, a4, a5);
    if (fd < 3 || fd >= MAX_FD_TRACK || fd == g_out_fd)
        return ret;
    if (nr == S_SYS_close || nr == S_SYS_connect) {
        fd_peer_sent[fd] = 0;
    } else if (ret > 0 && (nr == S_SYS_writev || nr == S_SYS_readv ||
               nr == S_SYS_sendto || nr == S_SYS_recvfrom ||
               nr == S_SYS_read || nr == S_SYS_write)) {
        uint16_t family = 0;
        uint32_t size = sizeof(family);
        if (!sc3(S_SYS_getpeername, fd, (uintptr_t)&family, (uintptr_t)&size) &&
            (family == 2 || family == 10)) {
            fd_is_socket[fd] = 1;
            if (!socket_records(fd, nr, buf, len, ret))
                observe_io(nr, fd, buf, len, ret);
        }
    }
    return ret;
}
#endif

static void sigsys_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)uctx;
#if defined(__aarch64__)
    int64_t nr = (int64_t)uc->uc_mcontext.regs[8];
    int64_t a0 = (int64_t)uc->uc_mcontext.regs[0];
    int64_t a1 = (int64_t)uc->uc_mcontext.regs[1];
    int64_t a2 = (int64_t)uc->uc_mcontext.regs[2];
    int64_t a3 = (int64_t)uc->uc_mcontext.regs[3];
    int64_t a4 = (int64_t)uc->uc_mcontext.regs[4];
    int64_t a5 = (int64_t)uc->uc_mcontext.regs[5];
#elif defined(__x86_64__)
    int64_t nr = (int64_t)uc->uc_mcontext.gregs[REG_RAX];
    int64_t a0 = (int64_t)uc->uc_mcontext.gregs[REG_RDI];
    int64_t a1 = (int64_t)uc->uc_mcontext.gregs[REG_RSI];
    int64_t a2 = (int64_t)uc->uc_mcontext.gregs[REG_RDX];
    int64_t a3 = (int64_t)uc->uc_mcontext.gregs[REG_R10];
    int64_t a4 = (int64_t)uc->uc_mcontext.gregs[REG_R8];
    int64_t a5 = (int64_t)uc->uc_mcontext.gregs[REG_R9];
#endif

    int64_t ret = raw_syscall6_untrapped(nr, a0, a1, a2, a3, a4, a5);

#if defined(__aarch64__)
    uc->uc_mcontext.regs[0] = (uint64_t)ret;
#elif defined(__x86_64__)
    uc->uc_mcontext.gregs[REG_RAX] = ret;
#endif

    observe_io(nr, a0, a1, a2, ret);
}

#if defined(__x86_64__)
__attribute__((visibility("hidden")))
extern void s_sigreturn_tramp(void);
#endif

/* Kernel rt_sigaction struct (matches Linux asm-generic/signal.h). */
struct k_sigaction {
    void (*sa_handler_fn)(int, siginfo_t *, void *);
    unsigned long sa_flags;
#if defined(__x86_64__)
    void (*sa_restorer)(void);
#endif
    uint64_t sa_mask;
};

static void install_seccomp_trap(void) {
    /* 1. Install SIGSYS handler. */
    struct k_sigaction ksa;
    s_memset(&ksa, 0, sizeof(ksa));
    ksa.sa_handler_fn = sigsys_handler;
    ksa.sa_flags = 4 /* SA_SIGINFO */ | 0x40000000UL /* SA_NODEFER */;
#if defined(__x86_64__)
    ksa.sa_flags |= 0x04000000UL /* SA_RESTORER */;
    ksa.sa_restorer = s_sigreturn_tramp;
#endif
    if (sc4(S_SYS_rt_sigaction, 31 /* SIGSYS */, (int64_t)(uintptr_t)&ksa, 0, 8) != 0)
        return;

    /* 2. PR_SET_NO_NEW_PRIVS (required for unprivileged seccomp). */
    if (sc5(S_SYS_prctl, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0) != 0)
        return;

    /* 3. Build cBPF filter:
     *    - Allow if arch != S_AUDIT_ARCH
     *    - Allow if instruction_pointer in [g_sensor_lo, g_sensor_hi)
     *    - Trap only network fds syscalls; allow everything else. */
    uint32_t lo_hi = (uint32_t)(g_sensor_lo >> 32);
    uint32_t lo_lo = (uint32_t)(g_sensor_lo & 0xffffffffU);
    uint32_t hi_hi = (uint32_t)(g_sensor_hi >> 32);
    uint32_t hi_lo = (uint32_t)(g_sensor_hi & 0xffffffffU);

    struct sock_filter f[48];
    size_t n = 0;

    /* Check arch == S_AUDIT_ARCH (offset 4). */
    f[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 4);
    f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, S_AUDIT_ARCH, 1, 0);
    f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    /* Check instruction_pointer in [g_sensor_lo, g_sensor_hi) (lo at 8, hi at 12). */
    if (lo_hi == hi_hi) {
        f[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 12);
        f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, lo_hi, 0, 4);
        f[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 8);
        f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo_lo, 0, 2);
        f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, hi_lo, 1, 0);
        f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    }

    /* Load syscall nr (offset 0) and match network syscalls. */
    f[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0);
    const uint32_t syscalls[] = {
        S_SYS_socket, S_SYS_connect, S_SYS_accept4,
#if defined(__x86_64__)
        S_SYS_accept,
#endif
        S_SYS_sendto, S_SYS_recvfrom, S_SYS_write, S_SYS_read,
        S_SYS_writev, S_SYS_readv, S_SYS_close,
    };
    size_t sc_cnt = sizeof(syscalls) / sizeof(syscalls[0]);
    for (size_t i = 0; i < sc_cnt; i++) {
        uint8_t jt = (uint8_t)(sc_cnt - i); /* jump to SECCOMP_RET_TRAP */
        f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, syscalls[i], jt, 0);
    }
    f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);

    struct sock_fprog prog = { .len = (uint16_t)n, .filter = f };
    (void)sc3(S_SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, (int64_t)(uintptr_t)&prog);
}

/* Redirect only the verified Rust allocator tail calls, before any
 * threads start. Leave the allocator bodies and the on-disk ELF intact. */
static void install_native(void) {
    uintptr_t pc = g_load_bias + g_cfg->otel_alloc_shim;
    volatile uintptr_t dest[2];
    dest[0] = (uintptr_t)native_alloc;
    dest[1] = (uintptr_t)native_dealloc;
    uintptr_t orig[] = {g_load_bias + g_cfg->otel_alloc, g_load_bias + g_cfg->otel_dealloc};
    uint32_t branches[2];
    uintptr_t lo = g_load_bias + g_cfg->text_vaddr;
    if (pc < lo || g_cfg->text_memsz < 16 || pc-lo > g_cfg->text_memsz-16) return;
    for (unsigned i=0; i<2; ++i) {
        uint32_t ins;
#if defined(__aarch64__)
        uintptr_t at = pc + i*4;
        s_memcpy(&ins,(void *)at,4);
        intptr_t delta = (intptr_t)(dest[i]-at);
        if ((ins>>26) != 5 || at + ((int32_t)(ins<<6)>>4) != orig[i] ||
            delta % 4 || delta < -(1<<27) || delta >= (1<<27)) return;
        branches[i] = 0x14000000u | ((uint32_t)(delta/4)&0x3ffffff);
#else
        uintptr_t at = pc + i*8;
        s_memcpy(&ins,(void *)(at+1),4);
        intptr_t delta = (intptr_t)(dest[i]-at-5);
        if (*(uint8_t *)at != 0xe9 || at+5+(int32_t)ins != orig[i] ||
            delta != (int32_t)delta) return;
        branches[i] = (uint32_t)delta;
#endif
    }
    uintptr_t page = pc & ~4095ULL, len = ((pc+16+4095)&~4095ULL)-page;
    if (sc3(S_SYS_mprotect,page,len,3)) return;
#if defined(__aarch64__)
    s_memcpy((void *)pc,branches,8);
    s_clear_icache((void *)pc,(void *)(pc+8));
#else
    s_memcpy((void *)(pc+1),branches,4);
    s_memcpy((void *)(pc+9),branches+1,4);
#endif
    (void)sc3(S_SYS_mprotect,page,len,5);
}

/* ---------- Entry point called from entry.S ---------- */

uint64_t static_sensor_init(struct static_sensor_cfg *cfg) {
    if (!cfg || cfg->magic != STATIC_SENSOR_MAGIC)
        return 0;

    g_cfg = cfg;
    g_load_bias = cfg->is_pie ? ((uint64_t)(uintptr_t)cfg - cfg->sensor_vaddr) : 0;
    g_out_fd = (int)cfg->out_fd;
    g_flags = cfg->flags;
    g_sensor_lo = (uint64_t)(uintptr_t)cfg;
    g_sensor_hi = g_sensor_lo + cfg->sensor_memsz;

    /* Only the first exec needs the event pipe. A grandchild keeping it
     * open would prevent the supervisor from draining at command exit. */
    (void)sc3(S_SYS_fcntl, g_out_fd, 2 /* F_SETFD */, 1 /* FD_CLOEXEC */);
#if defined(__aarch64__)
    if ((g_flags & FLAG_CLI_IO) && cfg->syscall_cp_vaddr)
        install_tramp((uint8_t *)(g_load_bias + cfg->syscall_cp_vaddr),
                      (void *)cli_io, tramp_pool + 384);
#endif
    if (cfg->otel_tp) install_native();
    if (g_flags & FLAG_RUSTLS)
        install_rustls_hooks();
    if (g_flags & FLAG_SECCOMP_TRAP)
        install_seccomp_trap();

    return g_load_bias + cfg->orig_entry_vaddr;
}
