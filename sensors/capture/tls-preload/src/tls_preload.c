/* Unprivileged launch-time TLS plaintext capture & W3C injection (AArch64 Linux).
 * Loaded via LD_PRELOAD before main() (single-threaded .init_array):
 *  1. Dynamic OpenSSL/native-tls: standard RTLD_NEXT interposition on SSL_write(_ex)/SSL_read(_ex)
 *     + optional active outgoing W3C traceparent injection (RUST_AGENT_INJECT_W3C=1).
 *  2. Static rustls (ring / aws-lc-rs): position-independent 16-byte AArch64 trampolines on
 *     aes_gcm_enc_kernel and aes_gcm_dec_kernel (whole blocks only)
 *     located by code signatures in PT_LOAD.
 * Requires NO --privileged, NO CAP_BPF, NO --pid=host, NO tracefs, NO eBPF.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <netdb.h>
#include <netinet/in.h>
#include <time.h>
#include <unistd.h>

#include "peer_cache.h"
#include "cql_rows.h"
#include "quic_ids.h"

#define CAP 4096
#include "h2_vectored.h"
static struct h2_retry h2_retries[4096];

static int out_fd = -1;
static int inject_w3c = 0;
static char cli_trace[33];
static uint8_t cli_flags;
static int broker_w3c;
static uint64_t nats_cookies[4096];
static int enable_openssl = 1;
static int enable_plain = 1;
#include "chat_http.h"
static int capture_chat;
static uint64_t chat_cookies[4096];
static int capture_plain_http = 0;
static int enable_postgres = 1;
static int enable_redis = 1;
static int enable_mysql = 1;
static int enable_nats = 1;
static int enable_kafka = 1;
static int enable_rabbitmq = 1;
static int enable_mongodb = 1;
static int enable_mqtt=1,enable_tds=1;
static uint64_t data_keys[4096];
static unsigned char tds_ready[4096];
static int enable_cql = 1;
extern int rust_agent_cql_owner(const void *, size_t, char *, char *, uint8_t *) __attribute__((weak));
static int enable_websocket = 1;
static int enable_sqlite = 1;
static int enable_quic = 1;
static int enable_dns = 1;
static int enable_panic = 1;
static int enable_h2c = 1;
static int enable_rustls = 1;
static int enable_crash_handler = 1;
static int enable_binary_events = 0;
static uint8_t h2c_fds[4096];
static uint8_t mysql_fds[4096];
static uint8_t kafka_fds[4096];
static uint8_t amqp_fds[4096];
static uint8_t mongodb_fds[4096];
static uint8_t cql_fds[4096];
static uint8_t ws_fds[4096];
static uint8_t mc_fds[4096];
static uint8_t pg_fds[4096];
static uint8_t redis_fds[4096];
#include "http_status.h"
static unsigned http_status_fds[2][4096];
static unsigned http_hdr_fds[2][4096];

/* ---------- Thread-local async context bridge (C ABI for rust-agent::scope) ---------- */
struct agent_tls_ctx {
    uint8_t active;
    uint8_t flags;
    char trace_id[33];
    char span_id[17];
};

static __thread struct agent_tls_ctx tls_ctx;

/* A synchronous HTTP handler owns its thread until the final response.
 * Keep this separate from Tokio poll state, which may be cleared while
 * block_on starts its executor. Never infer ownership from a process-wide
 * "last request". Validate the cookie even if another thread closed the fd. */
static __thread struct agent_tls_ctx blocking_ctx;
static __thread int blocking_fd = -1;
static __thread uint64_t blocking_cookie;
static __thread int blocking_has_traceparent;

/* An outstanding wake is valid only for this request, including on keep-alive. */
static uint64_t request_generation, request_ticket[4096];
extern int rust_agent_take_worker_context(char *, char *, uint8_t *) __attribute__((weak));

static void expire_request(int fd)
{
    if ((unsigned)fd < 4096)
        __atomic_store_n(&request_ticket[fd], 0, __ATOMIC_RELEASE);
    if (blocking_fd == fd)
        blocking_fd = -1;
}

static int blocking_active(void)
{
    if (blocking_fd < 0)
        return 0;
    if (peer_socket_cookie(blocking_fd) == blocking_cookie)
        return 1;
    blocking_fd = -1;
    return 0;
}

__attribute__((visibility("default")))
uint64_t rust_agent_blocking_ticket(uint64_t check)
{
    if (check)
        return __atomic_load_n(&request_ticket[check & 4095], __ATOMIC_ACQUIRE) == check;
    if (tls_ctx.active || (unsigned)blocking_fd >= 4096 || !blocking_active())
        return 0;
    return __atomic_load_n(&request_ticket[blocking_fd], __ATOMIC_ACQUIRE);
}

static inline ssize_t raw_write(int fd, const void *buf, size_t len)
{
    return (ssize_t)syscall(SYS_write, fd, buf, len);
}

__attribute__((visibility("default")))
void rust_agent_set_context(const char *trace_id_hex, const char *span_id_hex, uint8_t flags)
{
    if (!trace_id_hex || !span_id_hex)
        return;
    memcpy(tls_ctx.trace_id, trace_id_hex, 32);
    tls_ctx.trace_id[32] = '\0';
    memcpy(tls_ctx.span_id, span_id_hex, 16);
    tls_ctx.span_id[16] = '\0';
    tls_ctx.flags = flags & 0x01;
    tls_ctx.active = 1;
}

__attribute__((visibility("default")))
void rust_agent_clear_context(void)
{
    tls_ctx.active = 0;
}

__attribute__((visibility("default")))
int rust_agent_get_context(char *trace_id_out, char *span_id_out, uint8_t *flags_out)
{
    const struct agent_tls_ctx *ctx = &tls_ctx;
    if (!ctx->active) {
        if (!blocking_active())
            return 0;
        ctx = &blocking_ctx;
    }
    if (trace_id_out) {
        memcpy(trace_id_out, ctx->trace_id, 33);
    }
    if (span_id_out) {
        memcpy(span_id_out, ctx->span_id, 17);
    }
    if (flags_out) {
        *flags_out = ctx->flags;
    }
    return 1;
}

__attribute__((visibility("default")))
int rust_agent_emit_span(const char *json_line, size_t len)
{
    if (out_fd < 0 || !json_line || len == 0 || len > 16000)
        return 0;
    char buf[16016];
    memcpy(buf, "SPAN ", 5);
    memcpy(buf + 5, json_line, len);
    buf[5 + len] = '\n';
    ssize_t w = raw_write(out_fd, buf, 6 + len);
    return w == (ssize_t)(6 + len) ? 1 : 0;
}

/* SDK capability bitmask: 1 = SDK owns PostgreSQL spans, 2 = SDK owns Redis spans. */
__attribute__((visibility("default")))
void rust_agent_set_sdk_mode(uint32_t mask)
{
    if (mask & 1u)
        enable_postgres = 0;
    if (mask & 2u)
        enable_redis = 0;
}

static uint64_t now_mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* ---------- Lazy C ABI hooks into optional libtokio_corr.so ---------- */
typedef int (*tokio_active_fn)(void);
typedef int (*tokio_bind_fn)(const char *, const char *, uint8_t);
typedef int (*tokio_resolve_fn)(char *, char *, uint8_t *);

static tokio_active_fn tokio_active;
static uint64_t (*background_task)(uint64_t);
static tokio_bind_fn tokio_bind;
static tokio_resolve_fn tokio_resolve;
typedef int (*http1_parent_fn)(char *, char *, uint8_t *, int);
static http1_parent_fn http1_parent;
static pthread_once_t tokio_bridge_once = PTHREAD_ONCE_INIT;

static void resolve_tokio_bridge(void)
{
    const char *background = getenv("RUST_AGENT_BACKGROUND_TASKS");
    if (background && !strcmp(background, "1"))
        background_task = dlsym(RTLD_DEFAULT, "rust_agent_background_task");
    tokio_active = (tokio_active_fn)dlsym(RTLD_DEFAULT, "rust_agent_tokio_corr_active");
    tokio_bind = (tokio_bind_fn)dlsym(RTLD_DEFAULT, "rust_agent_bind_task_context");
    http1_parent = (http1_parent_fn)dlsym(RTLD_DEFAULT, "rust_agent_http1_parent");
    tokio_resolve = (tokio_resolve_fn)dlsym(RTLD_DEFAULT, "rust_agent_resolve_outgoing_context");
}

static __thread uint64_t tls_rng_state[2];
static __thread int tls_rng_seeded;

static uint64_t fast_rand64(void)
{
    if (!tls_rng_seeded) {
        tls_rng_seeded = 1;
        uint64_t seed[2] = {0, 0};
#ifdef SYS_getrandom
        if (syscall(SYS_getrandom, seed, sizeof(seed), 0) != (ssize_t)sizeof(seed))
#endif
        {
            seed[0] = now_mono_ns() ^ ((uint64_t)getpid() << 32) ^ (uint64_t)syscall(SYS_gettid);
            seed[1] = (uintptr_t)&seed ^ 0x9e3779b97f4a7c15ULL;
        }
        tls_rng_state[0] = seed[0] | 1ULL;
        tls_rng_state[1] = seed[1] | 1ULL;
    }
    /* xorshift128+ */
    uint64_t s1 = tls_rng_state[0];
    const uint64_t s0 = tls_rng_state[1];
    tls_rng_state[0] = s0;
    s1 ^= s1 << 23;
    tls_rng_state[1] = s1 ^ s0 ^ (s1 >> 18) ^ (s0 >> 5);
    return tls_rng_state[1] + s0;
}

static void fast_rand_hex(char *dst, size_t nbytes)
{
    static const char hex[] = "0123456789abcdef";
    uint64_t v = fast_rand64();
    for (size_t i = 0; i < nbytes; i++) {
        if (i == 8)
            v = fast_rand64();
        uint8_t b = (uint8_t)((v >> ((i & 7) * 8)) & 0xff);
        if (i == 0)
            b |= 1;
        dst[i * 2] = hex[b >> 4];
        dst[i * 2 + 1] = hex[b & 0xf];
    }
    dst[nbytes * 2] = '\0';
}

static int is_hex_str(const uint8_t *p, size_t n)
{
    int any_nz = 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = p[i];
        int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok)
            return 0;
        if (c != '0')
            any_nz = 1;
    }
    return any_nz;
}

static int parse_http1_traceparent(const uint8_t *buf, size_t len, char *tid_out, uint8_t *flags_out)
{
    size_t scan = len < 2048 ? len : 2048;
    for (size_t i = 0; i + 66 <= scan; i++) {
        size_t h;
        if (i == 0) {
            h = 0;
        } else if (buf[i] == '\n') {
            h = i + 1;
        } else {
            continue;
        }
        if (h + 12 >= scan)
            break;
        if (strncasecmp((const char *)(buf + h), "traceparent:", 12) != 0)
            continue;
        size_t v = h + 12;
        while (v < scan && (buf[v] == ' ' || buf[v] == '\t'))
            v++;
        /* 00-<32hex>-<16hex>-<2hex> = 55 bytes */
        if (v + 55 <= scan && buf[v] == '0' && buf[v + 1] == '0' && buf[v + 2] == '-' &&
            buf[v + 35] == '-' && buf[v + 52] == '-' &&
            is_hex_str(buf + v + 3, 32) && is_hex_str(buf + v + 36, 16)) {
            for (size_t k = 0; k < 32; k++) {
                uint8_t c = buf[v + 3 + k];
                tid_out[k] = (c >= 'A' && c <= 'F') ? (char)(c + 32) : (char)c;
            }
            tid_out[32] = '\0';
            uint8_t fl = (buf[v + 54] == '1' || buf[v + 54] == '3' || buf[v + 54] == '5' ||
                          buf[v + 54] == '7' || buf[v + 54] == '9' || buf[v + 54] == 'b' ||
                          buf[v + 54] == 'B' || buf[v + 54] == 'd' || buf[v + 54] == 'D' ||
                          buf[v + 54] == 'f' || buf[v + 54] == 'F') ? 1 : 0;
            *flags_out = fl;
            return 1;
        }
    }
    return 0;
}

/* Scans binary or text broker frames (NATS HMSG, AMQP content-header, Kafka FetchResponse)
 * for an embedded W3C traceparent value ("00-<32hex>-<16hex>-<2hex>") preceded by "traceparent". */
static int find_broker_traceparent(const uint8_t *buf, size_t len, char *tid_out, uint8_t *flags_out)
{
    size_t scan = len < 2048 ? len : 2048;
    if (scan < 66)
        return 0;
    for (size_t i = 0; i + 66 <= scan; i++) {
        if ((buf[i] != 't' && buf[i] != 'T') || strncasecmp((const char *)(buf + i), "traceparent", 11) != 0)
            continue;
        size_t lim = i + 20;
        if (lim + 55 > scan)
            lim = scan - 55;
        for (size_t v = i + 11; v <= lim; v++) {
            if (buf[v] == '0' && buf[v + 1] == '0' && buf[v + 2] == '-' &&
                buf[v + 35] == '-' && buf[v + 52] == '-' &&
                is_hex_str(buf + v + 3, 32) && is_hex_str(buf + v + 36, 16) &&
                is_hex_str(buf + v + 53, 2)) {
                for (size_t k = 0; k < 32; k++) {
                    uint8_t c = buf[v + 3 + k];
                    tid_out[k] = (c >= 'A' && c <= 'F') ? (char)(c + 32) : (char)c;
                }
                tid_out[32] = '\0';
                char fhex[3] = {(char)buf[v + 53], (char)buf[v + 54], '\0'};
                *flags_out = (uint8_t)strtoul(fhex, NULL, 16);
                return 1;
            }
        }
    }
    return 0;
}

static int is_http1_request(const uint8_t *buf, size_t len);

#include "tls_rings.h"

static __thread long cached_tid;
static inline long get_cached_tid(void)
{
    if (!cached_tid)
        cached_tid = (long)syscall(SYS_gettid);
    return cached_tid;
}

static void emit_event(char dir, const uint8_t *buf, size_t len, const void *key)
{
    if (out_fd < 0 || !buf || len == 0)
        return;
    pthread_once(&tokio_bridge_once, resolve_tokio_bridge);
    char one_tid[33], one_sid[17];
    uint8_t one_flags = 1;
    int use_one = 0;
    uintptr_t tag = (uintptr_t)key >> 48;
    int data = tag == 0x4d35 || tag == 0x4d51 || tag == 0x5444;
    int parent = !data && dir == 'W' && http1_parent && is_http1_request(buf, len)
        ? http1_parent(one_tid, one_sid, &one_flags, 1) : -1;
    if (!data && dir == 'R' && key != (const void *)0x7 && tokio_active && tokio_bind && tokio_active() != 0) {
        if (is_http1_request(buf, len)) {
            char tid[33], sid[17];
            uint8_t fl = 1;
            if (!parse_http1_traceparent(buf, len, tid, &fl))
                fast_rand_hex(tid, 16);
            fast_rand_hex(sid, 8);
            if (tokio_bind(tid, sid, fl)) {
                rust_agent_set_context(tid, sid, fl);
            }
        } else if (tls_ctx.active) {
            /* Continuation read of split HTTP/1.1 headers (e.g. hyper auto::Builder 24B peek). */
            char tid[33];
            uint8_t fl = 1;
            if (parse_http1_traceparent(buf, len, tid, &fl)) {
                char sid[17];
                memcpy(sid, tls_ctx.span_id, 17);
                if (tokio_bind(tid, sid, fl)) {
                    rust_agent_set_context(tid, sid, fl);
                }
            }
        } else {
            /* Incoming broker CONSUMER frame (NATS HMSG, RabbitMQ AMQP, Kafka Fetch) with W3C traceparent. */
            char tid[33], sid[17];
            uint8_t fl = 1;
            if (find_broker_traceparent(buf, len, tid, &fl)) {
                fast_rand_hex(sid, 8);
                if (tokio_bind(tid, sid, fl)) {
                    rust_agent_set_context(tid, sid, fl);
                    /* Only this read owns the new consumer ID. Later reads inherit it. */
                    dir = 'B';
                }
            }
        }
    } else if (parent >= 0) {
        use_one = parent;
    } else if (dir == 'W' && !tls_ctx.active && tokio_resolve &&
               tokio_resolve(one_tid, one_sid, &one_flags)) {
        use_one = 1;
    }
    int use_tls = tls_ctx.active && parent < 0;
    if (!use_tls && !use_one && blocking_fd >= 0 &&
        ((dir == 'R' && (uintptr_t)key == (0x100000000ULL | (uint32_t)blocking_fd)) ||
         (dir == 'W' && ((len >= 5 && (!memcmp(buf, "SQLI ", 5) || (uintptr_t)key == 0x4c4d444200000001ULL)) ||
                         ((uintptr_t)key >> 32 == 1 && (uint32_t)(uintptr_t)key != (uint32_t)blocking_fd)))) && blocking_active()) {
        memcpy(one_tid, blocking_ctx.trace_id, sizeof(one_tid));
        memcpy(one_sid, blocking_ctx.span_id, sizeof(one_sid));
        one_flags = blocking_ctx.flags;
        use_one = 1;
    }
    if (!use_tls && !use_one && parent < 0 && dir == 'W' && ((uintptr_t)key >> 32) == 1 &&
        !(len >= 5 && !memcmp(buf, "PEER ", 5)) && rust_agent_take_worker_context)
        use_one = rust_agent_take_worker_context(one_tid, one_sid, &one_flags);
    if (enable_binary_events) {
        int has_ctx = use_tls ? 1 : (use_one ? 1 : 0);
        const char *ctid = use_tls ? tls_ctx.trace_id : one_tid;
        const char *csid = use_tls ? tls_ctx.span_id : one_sid;
        uint8_t cfl = use_tls ? tls_ctx.flags : one_flags;
        char marker = parent == 2 ? 'N' : dir;
        const char *owner = tls_ctx.active ? tls_ctx.span_id : NULL;
        char task_id[17];
        if (background_task && !has_ctx && dir == 'W' && parent < 0) {
            uint32_t fd = (uint32_t)(uintptr_t)key;
            if (key == (const void *)0x3 || (((uintptr_t)key >> 32) == 1 && fd < 4096 &&
                (redis_fds[fd] || pg_fds[fd] || kafka_fds[fd]))) {
                uint64_t id = background_task(fast_rand64());
                if (id) {
                    snprintf(task_id, sizeof task_id, "%016llx", (unsigned long long)id);
                    owner = task_id;
                    marker = 'T';
                }
            }
        }
        if (tls_enqueue_owned(owner, marker, now_mono_ns(), key, buf, len, has_ctx, ctid, csid, cfl))
            return;
    }
    size_t cap = len > CAP ? CAP : len;
    char line[CAP * 4 + 192];
    int pos;
    if (use_tls) {
        pos = snprintf(line, sizeof(line), "%c %llu %ld@%s-%s-%02x %p %zu ",
                       dir, (unsigned long long)now_mono_ns(),
                       get_cached_tid(),
                       tls_ctx.trace_id, tls_ctx.span_id, (unsigned)tls_ctx.flags,
                       key, len);
    } else if (use_one) {
        pos = snprintf(line, sizeof(line), "%c %llu %ld@%s-%s-%02x %p %zu ",
                       dir, (unsigned long long)now_mono_ns(),
                       get_cached_tid(),
                       one_tid, one_sid, (unsigned)one_flags,
                       key, len);
    } else {
        pos = snprintf(line, sizeof(line), "%c %llu %ld %p %zu ",
                       dir, (unsigned long long)now_mono_ns(),
                       get_cached_tid(), key, len);
    }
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
    ssize_t _ = raw_write(out_fd, line, (size_t)pos);
    (void)_;
}

__attribute__((visibility("default")))
void rust_agent_emit_runtime_event(const char *buf, size_t len)
{
    if (out_fd < 0 || !buf || len == 0 || len > 512)
        return;
    emit_event('W', (const uint8_t *)buf, len, (const void *)0x2);
}

/* The wait may finish in a different ambient context. Restore even an
 * inactive TLS slot exactly, without adopting a blocking worker fallback. */
__attribute__((visibility("default")))
void rust_agent_emit_owned_runtime_event(const char *buf, size_t len,
                                         const char *tid, const char *sid, uint8_t flags)
{
    struct agent_tls_ctx saved = tls_ctx;
    rust_agent_set_context(tid, sid, flags);
    rust_agent_emit_runtime_event(buf, len);
    tls_ctx = saved;
}

/* Key 0x7 is reserved for QUIC routing metadata and 1-RTT frames. */
static int emit_quic(char dir, const uint8_t *buf, size_t len,
                        const uint8_t *ad, size_t ad_len)
{
    uint8_t event[CAP];
    size_t header = enable_quic ? quic_ids(event, ad, ad_len) : 0;
    if (!header) return 0;
    if (event[1] == 0) {
        if (len > CAP - header)
            len = CAP - header;
        memcpy(event + header, buf, len);
        header += len;
    }
    emit_event(dir, event, header, (const void *)0x7);
    return 1;
}

__attribute__((visibility("default")))
void rust_agent_quic_v1(char dir, const uint8_t *ad, size_t ad_len,
                        const uint8_t *buf, size_t len)
{
    if (out_fd >= 0 && (dir == 'W' || dir == 'R') && buf && len)
        emit_quic(dir, buf, len, ad, ad_len);
}

/* AES-NI may return only the complete block prefix. When rustls exposes
 * the complete authenticated NATS delivery, emit it there exactly once. */
struct rustls_payload {
    size_t capacity;
    const uint8_t *data;
    size_t length;
};
static void (*original_plaintext)(void *, struct rustls_payload *);
static int nats_delivery(const uint8_t *p, size_t n) {
    return n >= 5 && !memcmp(p, "HMSG ", 5);
}
static void agent_plaintext(void *state, struct rustls_payload *payload) {
    if (payload->length <= 16384 && payload->length <= payload->capacity &&
        payload->data && nats_delivery(payload->data, payload->length))
        emit_event('R', payload->data, payload->length, state);
    original_plaintext(state, payload);
}
static int named_nats, portable_brokers;
static void emit_crypto(char dir,const uint8_t *buf,size_t len,const void *key) {
    if (original_plaintext && dir=='R' && nats_delivery(buf,len)) return;
    if (named_nats && dir=='W' && len>=5 && !memcmp(buf,"HPUB ",5)) return;
    emit_event(dir,buf,len,key);
}
static void emit_chacha(char dir, const uint8_t *buf, size_t len,
                        const uint8_t *ad, size_t ad_len, const void *fallback)
{
    if (!emit_quic(dir, buf, len, ad, ad_len))
        emit_crypto(dir, buf, len, fallback);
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

/* If buf contains an HTTP/2 client request HEADERS frame without traceparent,
 * appends an HPACK literal-without-indexing traceparent field (69 bytes, no dynamic table mutation). */
static uint8_t *maybe_inject_h2_traceparent(const uint8_t *buf, size_t len, size_t *out_len)
{
    if (!inject_w3c || len < 11 || len > 16384)
        return NULL;
    size_t pos = 0;
    if (len >= 24 && memcmp(buf, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0)
        pos = 24;
    while (pos + 9 <= len) {
        size_t flen = ((size_t)buf[pos] << 16) | ((size_t)buf[pos + 1] << 8) | (size_t)buf[pos + 2];
        uint8_t ftype = buf[pos + 3];
        uint8_t fflags = buf[pos + 4];
        uint32_t sid = (((uint32_t)buf[pos + 5] & 0x7fu) << 24) | ((uint32_t)buf[pos + 6] << 16)
                     | ((uint32_t)buf[pos + 7] << 8) | (uint32_t)buf[pos + 8];
        if (pos + 9 + flen > len)
            return NULL;
        /* Client request HEADERS: type=1, END_HEADERS=0x04, no PADDED=0x08, odd stream id > 0 */
        if (ftype == 1 && (fflags & 0x04) && !(fflags & 0x08) && sid > 0 && (sid & 1u) == 1
            && flen >= 2 && flen <= 15000) {
            size_t hdr_off = pos + 9 + ((fflags & 0x20) ? 5 : 0);
            if (hdr_off >= pos + 9 + flen)
                return NULL;
            const uint8_t *hb = buf + hdr_off;
            size_t hblen = (pos + 9 + flen) - hdr_off;
            /* Skip server responses (starting with :status indexed 0x88..0x8e or literal 0x48/0x08/0x18). */
            if ((hb[0] >= 0x88 && hb[0] <= 0x8e) || hb[0] == 0x48 || hb[0] == 0x08 || hb[0] == 0x18)
                return NULL;
            /* Skip if traceparent already present. */
            for (size_t i = 0; i + 11 <= hblen; i++) {
                if (memcmp(hb + i, "traceparent", 11) == 0)
                    return NULL;
            }
            /* Build 69-byte HPACK literal-without-indexing field: 0x00 0x0b "traceparent" 0x37 "00-..-..-01" */
            uint8_t field[69];
            char tid[33], sid_hex[17], tp[64];
            uint8_t fl = 1;
            if (tls_ctx.active) {
                memcpy(tid, tls_ctx.trace_id, 33);
                fl = tls_ctx.flags;
            } else if (cli_trace[0]) {
                memcpy(tid, cli_trace, 33);
                fl = cli_flags;
            } else {
                rand_hex(tid, 16); tid[32] = '\0';
            }
            rand_hex(sid_hex, 8); sid_hex[16] = '\0';
            snprintf(tp, sizeof(tp), "00-%s-%s-%02x", tid, sid_hex, (unsigned)fl);
            field[0] = 0x00;
            field[1] = 0x0b;
            memcpy(field + 2, "traceparent", 11);
            field[13] = 0x37;
            memcpy(field + 14, tp, 55);

            size_t insert_at = pos + 9 + flen;
            size_t new_flen = flen + sizeof(field);
            uint8_t *copy = (uint8_t *)malloc(len + sizeof(field));
            if (!copy)
                return NULL;
            memcpy(copy, buf, insert_at);
            copy[pos]     = (uint8_t)((new_flen >> 16) & 0xff);
            copy[pos + 1] = (uint8_t)((new_flen >> 8) & 0xff);
            copy[pos + 2] = (uint8_t)(new_flen & 0xff);
            memcpy(copy + insert_at, field, sizeof(field));
            if (insert_at < len)
                memcpy(copy + insert_at + sizeof(field), buf + insert_at, len - insert_at);
            *out_len = len + sizeof(field);
            return copy;
        }
        pos += 9 + flen;
    }
    return NULL;
}

/* If buf is an HTTP/1.1 or HTTP/2 client request without traceparent, returns newly allocated modified buffer. */
static uint8_t *inject_request(const uint8_t *buf, size_t len, size_t *out_len, size_t *prefix)
{
    if (!inject_w3c || len > 16384)
        return NULL;
    if (!is_http1_request(buf, len))
        return maybe_inject_h2_traceparent(buf, len, out_len);
    size_t hdr_len = http1_insert_at(buf, len);
    if (!hdr_len)
        return NULL;
    if (prefix)
        *prefix = hdr_len;
    const uint8_t *end = buf + hdr_len;
    char tid[33], sid[17], hdr[96];
    uint8_t fl = 1;
    pthread_once(&tokio_bridge_once, resolve_tokio_bridge);
    int parent = http1_parent ? http1_parent(tid, sid, &fl, 0) : -1;
    if (parent == 0)
        return NULL;
    if (parent == 1) {
        /* Use the same trace as the subsequent HTTP event. */
    } else if (tls_ctx.active) {
        memcpy(tid, tls_ctx.trace_id, 33);
        fl = tls_ctx.flags;
    } else if (tokio_resolve && tokio_resolve(tid, sid, &fl)) {
        /* Prefer the task binding over the command root. */
    } else if (cli_trace[0]) {
        memcpy(tid, cli_trace, 33);
        fl = cli_flags;
    } else {
        rand_hex(tid, 16); tid[32] = '\0';
    }
    rand_hex(sid, 8);  sid[16] = '\0';
    int hlen = snprintf(hdr, sizeof(hdr), "\r\ntraceparent:%s00-%s-%s-%02x", prefix ? "" : " ", tid, sid, (unsigned)fl);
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

static uint8_t *maybe_inject_traceparent(const uint8_t *buf, size_t len, size_t *out_len)
{
    return inject_request(buf, len, out_len, NULL);
}

/* ---------- 1. Standard LD_PRELOAD interposition for OpenSSL / native-tls ---------- */
#include "ssl_retry.h"
typedef int (*ssl_read_fn)(void *, void *, int);
typedef int (*ssl_read_ex_fn)(void *, void *, size_t, size_t *);

static ssl_write_fn real_ssl_write;
static ssl_write_ex_fn real_ssl_write_ex;
static ssl_read_fn real_ssl_read;
static ssl_read_ex_fn real_ssl_read_ex;

#include "ssl_data.h"

int SSL_write(void *ssl, const void *buf, int num)
{
    if (!real_ssl_write)
        real_ssl_write = (ssl_write_fn)dlsym(RTLD_NEXT, "SSL_write");
    if (!real_ssl_write)
        return -1;
    if (enable_openssl && num > 0) {
        struct ssl_data *s = ssl_prepare(ssl, buf, num);
        if (s) {
            int r = ssl_flush(ssl, &s->tx, real_ssl_write, NULL);
            return r == 1 ? (int)ssl_complete(ssl, s) : r;
        }
        int r = real_ssl_write(ssl,buf,num);
        if (r > 0) ssl_capture(ssl,'W',buf,r);
        return r;
    }
    return real_ssl_write(ssl, buf, num);
}

int SSL_write_ex(void *ssl, const void *buf, size_t num, size_t *written)
{
    if (!real_ssl_write_ex)
        real_ssl_write_ex = (ssl_write_ex_fn)dlsym(RTLD_NEXT, "SSL_write_ex");
    if (!real_ssl_write_ex)
        return 0;
    if (enable_openssl && num > 0) {
        struct ssl_data *s = ssl_prepare(ssl, buf, num);
        if (s) {
            int r = ssl_flush(ssl, &s->tx, NULL, real_ssl_write_ex);
            if (r == 1) *written = ssl_complete(ssl, s);
            return r;
        }
        int r = real_ssl_write_ex(ssl,buf,num,written);
        if (r == 1 && written) ssl_capture(ssl,'W',buf,*written);
        return r;
    }
    return real_ssl_write_ex(ssl, buf, num, written);
}

int SSL_read(void *ssl, void *buf, int num)
{
    if (!real_ssl_read)
        real_ssl_read = (ssl_read_fn)dlsym(RTLD_NEXT, "SSL_read");
    int r = real_ssl_read ? real_ssl_read(ssl, buf, num) : -1;
    if (enable_openssl && r > 0)
        ssl_capture(ssl,'R',buf,r);
    return r;
}

int SSL_read_ex(void *ssl, void *buf, size_t num, size_t *readbytes)
{
    if (!real_ssl_read_ex)
        real_ssl_read_ex = (ssl_read_ex_fn)dlsym(RTLD_NEXT, "SSL_read_ex");
    int r = real_ssl_read_ex ? real_ssl_read_ex(ssl, buf, num, readbytes) : 0;
    if (enable_openssl && r == 1 && readbytes && *readbytes > 0)
        ssl_capture(ssl,'R',buf,*readbytes);
    return r;
}

/* ---------- 1b. Plaintext TCP capture (PostgreSQL v3 + optional HTTP) & W3C injection ---------- */
static int looks_like_mongodb_op_msg(const uint8_t *buf, size_t len)
{
    if (len < 26)
        return 0;
    uint32_t mlen = (uint32_t)buf[0] | ((uint32_t)buf[1] << 8)
                  | ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24);
    uint32_t op   = (uint32_t)buf[12] | ((uint32_t)buf[13] << 8)
                  | ((uint32_t)buf[14] << 16) | ((uint32_t)buf[15] << 24);
    if (op != 2013u || mlen < 26u || mlen > 16u * 1024u * 1024u)
        return 0;
    return buf[20] == 0x00;
}

static int looks_like_cql_req(const uint8_t *buf, size_t len)
{
    if (len < 9)
        return 0;
    uint8_t ver = buf[0];
    uint8_t flags = buf[1];
    uint8_t op = buf[4];
    uint32_t blen = ((uint32_t)buf[5] << 24) | ((uint32_t)buf[6] << 16)
                  | ((uint32_t)buf[7] << 8) | (uint32_t)buf[8];
    if ((ver != 0x04 && ver != 0x05) || flags > 0x1f || blen > 16u * 1024u * 1024u)
        return 0;
    return op == 0x01 || op == 0x05 || op == 0x07 || op == 0x09 || op == 0x0a || op == 0x0d || op == 0x0f;
}

static int looks_like_memcached_req(const uint8_t *buf, size_t len)
{
    if (len < 6)
        return 0;
    return (memcmp(buf, "get ", 4) == 0 || memcmp(buf, "gets ", 5) == 0 ||
            memcmp(buf, "set ", 4) == 0 || memcmp(buf, "add ", 4) == 0 ||
            memcmp(buf, "replace ", 8) == 0 || memcmp(buf, "delete ", 7) == 0 ||
            memcmp(buf, "incr ", 5) == 0 || memcmp(buf, "decr ", 5) == 0);
}

static int looks_like_pg_v3(const uint8_t *buf, size_t len)
{
    if (len < 5)
        return 0;
    uint8_t tag = buf[0];
    uint32_t mlen = ((uint32_t)buf[1] << 24) | ((uint32_t)buf[2] << 16)
                  | ((uint32_t)buf[3] << 8)  | (uint32_t)buf[4];
    if (mlen < 4 || mlen > 16u * 1024u * 1024u)
        return 0;
    switch (tag) {
    case 'Q': return mlen >= 5 && buf[5] >= 0x09 && buf[5] < 0x7f;
    case 'P': return mlen >= 8 && (1u + mlen) <= len;
    case 'B': return mlen >= 8 && (1u + mlen) <= len;
    case 'E': return mlen >= 9 && (1u + mlen) <= len; /* Execute (client) or ErrorResponse (server) */
    case 'C': return mlen >= 5 && (1u + mlen) <= len; /* CommandComplete / Close */
    case 'Z': return mlen == 5 && len >= 6 && (buf[5] == 'I' || buf[5] == 'T' || buf[5] == 'E');
    case '1': case '2': case '3': case 'n': case 'I': case 'S':
        return mlen == 4 && len >= 5;
    case 'T': case 'D': case 't': case 'N': case 'A':
        return mlen >= 6 && (1u + mlen) <= len;
    default:
        return 0;
    }
}

static int looks_like_redis_resp(char dir, const uint8_t *buf, size_t len)
{
    if (len < 4)
        return 0;
    if (dir == 'W') {
        if (buf[0] != '*' || len < 8 || buf[1] < '1' || buf[1] > '9')
            return 0;
        size_t i = 1;
        while (i < len && i < 6 && buf[i] >= '0' && buf[i] <= '9')
            i++;
        return (i + 2 < len && buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '$');
    }
    /* Server reply ('R'): +OK\r\n, -ERR...\r\n, :123\r\n, $5\r\n..., $-1\r\n, *2\r\n..., _\r\n */
    uint8_t t = buf[0];
    if (t == '+' || t == '-') {
        if (buf[1] < 0x20 || buf[1] >= 0x7f)
            return 0;
    } else if (t == ':' || t == '$' || t == '*') {
        if (!(buf[1] == '-' || (buf[1] >= '0' && buf[1] <= '9')))
            return 0;
    } else if (t == '_') {
        return len >= 3 && buf[1] == '\r' && buf[2] == '\n';
    } else {
        return 0;
    }
    size_t scan = len < 64 ? len : 64;
    for (size_t i = 1; i + 1 < scan; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n')
            return 1;
    }
    return 0;
}

static int looks_like_mysql_cmd(const uint8_t *buf, size_t len)
{
    if (len < 6)
        return 0;
    uint32_t plen = (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) | ((uint32_t)buf[2] << 16);
    uint8_t seq = buf[3];
    uint8_t cmd = buf[4];
    if (seq != 0 || plen < 2 || plen > 16u * 1024u * 1024u)
        return 0;
    if (cmd == 0x03 || cmd == 0x16) {
        /* COM_QUERY / COM_STMT_PREPARE: printable SQL text after command byte */
        return plen >= 5 && buf[5] >= 0x09 && buf[5] < 0x7f;
    }
    if (cmd == 0x17) {
        /* COM_STMT_EXECUTE: min 10 bytes (cmd + stmt_id + flags + iter_count) */
        return plen >= 10 && (4u + plen) <= len;
    }
    if (cmd == 0x19) {
        /* COM_STMT_CLOSE: exact 5 bytes (cmd + stmt_id) */
        return plen == 5 && len >= 9;
    }
    return 0;
}

static int looks_like_nats(char dir, const uint8_t *buf, size_t len)
{
    if (len < 7)
        return 0;
    int match = 0;
    if (dir == 'W') {
        match = (memcmp(buf, "PUB ", 4) == 0 || memcmp(buf, "HPUB ", 5) == 0);
    } else if (dir == 'R') {
        match = (memcmp(buf, "MSG ", 4) == 0 || memcmp(buf, "HMSG ", 5) == 0);
    }
    if (!match)
        return 0;
    size_t scan = len < 256 ? len : 256;
    for (size_t i = 4; i + 1 < scan; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n')
            return 1;
    }
    return 0;
}

static int looks_like_amqp(char dir, const uint8_t *buf, size_t len)
{
    /* AMQP 0-9-1 protocol header */
    if (len >= 8 && memcmp(buf, "AMQP\x00\x00\x09\x01", 8) == 0)
        return 1;
    /* Method frame (type 1): channel(2) + size(4) + class_id(2) + method_id(2) + ... + 0xCE */
    if (len >= 12 && buf[0] == 1) {
        uint32_t fsize = ((uint32_t)buf[3] << 24) | ((uint32_t)buf[4] << 16) |
                         ((uint32_t)buf[5] << 8) | (uint32_t)buf[6];
        uint16_t class_id = ((uint16_t)buf[7] << 8) | buf[8];
        uint16_t method_id = ((uint16_t)buf[9] << 8) | buf[10];
        if (fsize >= 4 && fsize <= 65536 && (7u + fsize + 1u) <= len && buf[7u + fsize] == 0xCE) {
            if (class_id == 60 && ((dir == 'W' && method_id == 40) ||
                                   (dir == 'R' && (method_id == 60 || method_id == 71))))
                return 1;
        }
    }
    return 0;
}

static int looks_like_kafka_req(const uint8_t *buf, size_t len)
{
    /* Kafka request: size(4 BE) + api_key(2 BE) + api_ver(2 BE) + corr_id(4 BE) + client_id_len(2 BE) */
    if (len < 14)
        return 0;
    uint32_t size = ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
                    ((uint32_t)buf[2] << 8) | (uint32_t)buf[3];
    if (size < 10 || size > 16u * 1024u * 1024u)
        return 0;
    uint16_t api_key = ((uint16_t)buf[4] << 8) | buf[5];
    uint16_t api_ver = ((uint16_t)buf[6] << 8) | buf[7];
    int32_t corr_id = (int32_t)(((uint32_t)buf[8] << 24) | ((uint32_t)buf[9] << 16) |
                                ((uint32_t)buf[10] << 8) | (uint32_t)buf[11]);
    int16_t cid_len = (int16_t)(((uint16_t)buf[12] << 8) | buf[13]);
    if (corr_id < 0 || api_ver > 16)
        return 0;
    if (api_key != 0 && api_key != 1 && api_key != 3 && api_key != 18)
        return 0;
    if (cid_len == -1)
        return 1;
    if (cid_len < 0 || cid_len > 256 || (size_t)(14 + cid_len) > len)
        return 0;
    for (int i = 0; i < cid_len; i++) {
        uint8_t c = buf[14 + i];
        if (c < 0x20 || c > 0x7e)
            return 0;
    }
    return 1;
}

static int looks_like_plain_http(const uint8_t *buf, size_t len)
{
    if (is_http1_request(buf, len))
        return 1;
    if (len >= 9 && memcmp(buf, "HTTP/1.", 7) == 0)
        return 1;
    if (len >= 24 && memcmp(buf, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0)
        return 1;
    return 0;
}

static int is_tcp_socket(int fd)
{
    if (fd < 3 || fd == out_fd)
        return 0;
    int proto = 0;
    socklen_t plen = sizeof(proto);
    return getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &proto, &plen) == 0 && proto == IPPROTO_TCP;
}

static inline const void *plain_fd_key(int fd)
{
    return (const void *)(uintptr_t)(0x100000000ULL | (uint32_t)fd);
}

static void maybe_emit_peer(int fd, uint64_t cookie)
{
    if (fd < 3 || fd >= 4096 || out_fd < 0)
        return;
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    if (getpeername(fd, (struct sockaddr *)&ss, &slen) != 0)
        return;
    char ip[INET6_ADDRSTRLEN] = {0};
    uint16_t port = 0;
    if (ss.ss_family == AF_INET) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
        if (!inet_ntop(AF_INET, &s4->sin_addr, ip, sizeof(ip)))
            return;
        port = ntohs(s4->sin_port);
    } else if (ss.ss_family == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
        if (!inet_ntop(AF_INET6, &s6->sin6_addr, ip, sizeof(ip)))
            return;
        port = ntohs(s6->sin6_port);
    } else {
        return;
    }
    if (port == 0)
        return;
    char rec[128];
    int n = snprintf(rec, sizeof(rec), "PEER %s %u", ip, (unsigned)port);
    /* Only a loopback h2c socket needs a local endpoint. No on-wire changes. */
    if (h2c_fds[fd] && (!strncmp(ip, "127.", 4) || !strcmp(ip, "::1"))) {
        struct sockaddr_storage local;
        socklen_t size = sizeof(local);
        char host[INET6_ADDRSTRLEN];
        if (!getsockname(fd, (struct sockaddr *)&local, &size) && local.ss_family == ss.ss_family) {
            struct sockaddr_in *v4 = (struct sockaddr_in *)&local;
            struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&local;
            int ipv4 = local.ss_family == AF_INET;
            if (inet_ntop(local.ss_family, ipv4 ? (void *)&v4->sin_addr : (void *)&v6->sin6_addr,
                          host, sizeof(host)))
                n = snprintf(rec, sizeof(rec), "PEER %s %u %s %u", ip, (unsigned)port, host,
                             (unsigned)ntohs(ipv4 ? v4->sin_port : v6->sin6_port));
        }
    }
    if (n > 0) {
        /* Retry on the next I/O if the ring was full during publication. */
        unsigned long before = atomic_load_explicit(&tls_ring_dropped, memory_order_relaxed);
        emit_event('W', (const uint8_t *)rec, (size_t)n < sizeof(rec) ? (size_t)n : sizeof(rec) - 1, plain_fd_key(fd));
        if (before == atomic_load_explicit(&tls_ring_dropped, memory_order_relaxed))
            peer_cache_store(fd, cookie);
    }
}

/* Identify MQTT 3.1.1 and TDS once, without exporting the handshake.
 * Keep fragments on a per-socket key across fd reuse. */
static int data_protocol(char dir,int fd,const uint8_t *buf,size_t len) {
    if(fd>=4096) return 0;
    uint64_t key=data_keys[fd];
    if(!key){
        if(dir!='W' || len<8) return 0;
        uint64_t tag;
        if(enable_mqtt && mqtt_connect(buf,len)){
            tag=mqtt_connect(buf,len)=='V' ? 0x4d35 : 0x4d51;
        }else if(enable_tds && buf[0]==0x12 && buf[1]==1 && len>=14 &&
                 buf[8]==0 && buf[11]==0 && buf[12]==6){
            tag=0x5444;
        }else return 0;
        if(!is_tcp_socket(fd)) return 0;
        uint64_t cookie=peer_socket_cookie(fd);
        if(!cookie) return 0;
        data_keys[fd]=(tag<<48)|(cookie&0x7fffffffffffULL);
        tds_ready[fd]=0;
        return 1;
    }
    if((key>>48)==0x5444 && !tds_ready[fd]){
        if(dir!='W' || (buf[0]!=1 && buf[0]!=3 && buf[0]!=0x53)) return 1;
        tds_ready[fd]=1;
    }
    while(len){
        size_t used=len>CAP?CAP:len;
        emit_event(dir,buf,used,(const void *)(uintptr_t)key);
        buf+=used;
        len-=used;
    }
    return 1;
}

static void maybe_emit_plain(char dir, int fd, const uint8_t *buf, size_t len)
{
    if (out_fd < 0 || fd < 3 || fd == out_fd || !buf || len == 0)
        return;
    if (capture_plain_http && capture_chat && fd < 4096) {
        if (dir == 'W' && is_http1_request(buf, len)) {
            uint64_t owner = chat_post(buf, len) ? peer_socket_cookie(fd) : 0;
            __atomic_store_n(&chat_cookies[fd], owner, __ATOMIC_RELAXED);
        } else if (dir == 'R') {
            uint64_t owner = __atomic_load_n(&chat_cookies[fd], __ATOMIC_RELAXED);
            if (owner && owner == peer_socket_cookie(fd)) {
                while (len) {
                    size_t n = len > CAP ? CAP : len;
                    emit_event(dir, buf, n, plain_fd_key(fd));
                    buf += n;
                    len -= n;
                }
                return;
            }
        }
    }
    if (data_protocol(dir,fd,buf,len)) return;
    if (broker_w3c && enable_nats && dir == 'R' && fd < 4096 && len >= 6 &&
        !memcmp(buf, "INFO {", 6) && memmem(buf, len, "\"headers\":true", 14))
        nats_cookies[fd] = peer_socket_cookie(fd);
    if (enable_websocket && fd < 4096 && ws_fds[fd]) {
        emit_event(dir, buf, len, plain_fd_key(fd));
        return;
    }
    if (fd < 4096 && mc_fds[fd]) {
        emit_event(dir, buf, len, plain_fd_key(fd));
        return;
    }
    int is_h2c = 0;
    if (enable_h2c && fd < 4096) {
        if (h2c_fds[fd]) {
            is_h2c = 1;
        } else if (len >= 24 && memcmp(buf, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0 && is_tcp_socket(fd)) {
            h2c_fds[fd] = 1;
            maybe_emit_peer(fd, peer_socket_cookie(fd));
            emit_event(dir, buf, len, plain_fd_key(fd));
            return;
        }
    }
    int is_mysql = 0;
    if (!is_h2c && enable_mysql && fd < 4096) {
        if (mysql_fds[fd]) {
            is_mysql = 1;
        } else if (dir == 'W' && looks_like_mysql_cmd(buf, len) && is_tcp_socket(fd)) {
            mysql_fds[fd] = 1;
            emit_event(dir, buf, len, plain_fd_key(fd));
            return;
        }
    }
    int is_amqp = 0;
    if (!is_h2c && !is_mysql && enable_rabbitmq && fd < 4096) {
        if (amqp_fds[fd]) {
            is_amqp = 1;
        } else if (looks_like_amqp(dir, buf, len) && is_tcp_socket(fd)) {
            amqp_fds[fd] = 1;
            emit_event(dir, buf, len, plain_fd_key(fd));
            return;
        }
    }
    int is_kafka = 0;
    if (!is_h2c && !is_mysql && !is_amqp && enable_kafka && fd < 4096) {
        if (kafka_fds[fd]) {
            is_kafka = 1;
        } else if (dir == 'W' && looks_like_kafka_req(buf, len) && is_tcp_socket(fd)) {
            kafka_fds[fd] = 1;
            emit_event(dir, buf, len, plain_fd_key(fd));
            return;
        }
    }
    int is_mongo = 0;
    if (!is_h2c && !is_mysql && !is_amqp && !is_kafka && enable_mongodb && fd < 4096) {
        if (mongodb_fds[fd]) {
            is_mongo = 1;
        } else if (dir == 'W' && looks_like_mongodb_op_msg(buf, len) && is_tcp_socket(fd)) {
            mongodb_fds[fd] = 1;
            emit_event(dir, buf, len, plain_fd_key(fd));
            return;
        }
    }
    int is_cql = 0;
    if (!is_h2c && !is_mysql && !is_amqp && !is_kafka && !is_mongo && enable_cql && fd < 4096) {
        if (cql_fds[fd]) {
            if (dir == 'W' && rust_agent_cql_owner && len <= CAP) {
                size_t off = 0;
                while (len - off >= 9 && (buf[off] == 4 || buf[off] == 5)) {
                    const uint8_t *p = buf + off;
                    size_t n = 9ULL + ((size_t)p[5]<<24) + (p[6]<<16) + (p[7]<<8) + p[8];
                    if (n > len - off) break;
                    struct agent_tls_ctx prev = tls_ctx, owner = {0};
                    if (rust_agent_cql_owner(p,n,owner.trace_id,owner.span_id,&owner.flags)) {
                        owner.active = 1;
                        tls_ctx = owner;
                    }
                    emit_event(dir, p, n, plain_fd_key(fd));
                    tls_ctx = prev;
                    off += n;
                }
                if (off < len) emit_event(dir, buf+off, len-off, plain_fd_key(fd));
                return;
            }
            if (dir == 'R' && len > CAP) {
                uint8_t compact[CAP];
                size_t used = compact_cql_rows(buf, len, compact, sizeof(compact));
                if (used) {
                    emit_event(dir, compact, used, plain_fd_key(fd));
                    return;
                }
            }
            is_cql = 1;
        } else if (dir == 'W' && looks_like_cql_req(buf, len) && is_tcp_socket(fd)) {
            cql_fds[fd] = 1;
            emit_event(dir, buf, len, plain_fd_key(fd));
            return;
        }
    }
    int is_pg = 0;
    if (!is_h2c && !is_mysql && !is_amqp && !is_kafka && !is_mongo && !is_cql && enable_postgres) {
        if (fd < 4096 && pg_fds[fd]) {
            is_pg = 1;
        } else if (looks_like_pg_v3(buf, len) && is_tcp_socket(fd)) {
            if (fd < 4096)
                pg_fds[fd] = 1;
            emit_event(dir, buf, len, plain_fd_key(fd));
            return;
        }
    }
    int is_redis = 0;
    if (!is_h2c && !is_mysql && !is_amqp && !is_kafka && !is_mongo && !is_cql && !is_pg && enable_redis) {
        if (fd < 4096 && redis_fds[fd]) {
            is_redis = 1;
        } else if (len >= 4 && looks_like_redis_resp(dir, buf, len) && is_tcp_socket(fd)) {
            if (fd < 4096)
                redis_fds[fd] = 1;
            emit_event(dir, buf, len, plain_fd_key(fd));
            return;
        }
    }
    if (!is_h2c && !is_mysql && !is_amqp && !is_kafka && !is_mongo && !is_cql && !is_pg && !is_redis &&
        dir == 'W' && fd < 4096 && looks_like_memcached_req(buf, len) && is_tcp_socket(fd)) {
        mc_fds[fd] = 1;
        emit_event(dir, buf, len, plain_fd_key(fd));
        return;
    }
    uint8_t status[12];
    if (capture_plain_http && fd < 4096 && !is_h2c && !is_mysql && !is_amqp &&
        !is_kafka && !is_mongo && !is_cql && !is_pg && !is_redis) {
        unsigned *slot = &http_status_fds[dir == 'W'][fd];
        unsigned pending = __atomic_load_n(slot, __ATOMIC_RELAXED);
        if (pending || (len < 12 && buf[0] == 'H')) {
            int result = status_fragment(&pending, buf, len, status);
            __atomic_store_n(slot, pending, __ATOMIC_RELAXED);
            if (result == 1)
                return;
            if (result == 2) {
                buf = status;
                len = sizeof(status);
            }
        }
    }
    unsigned *header = fd < 4096 && capture_plain_http ? &http_hdr_fds[dir == 'W'][fd] : NULL;
    unsigned pending_header = header ? __atomic_load_n(header, __ATOMIC_RELAXED) : 0;
    int is_http_cont = pending_header && !is_h2c && !is_mysql && !is_amqp && !is_kafka && !is_mongo && !is_cql && !is_pg && !is_redis;
    if (!is_http_cont && !is_h2c && !is_mysql && !is_amqp && !is_kafka && !is_mongo && !is_cql && !is_pg && !is_redis && len < 4)
        return;
    int is_nats = !is_http_cont && !is_h2c && !is_mysql && !is_amqp && !is_kafka && !is_mongo && !is_cql && !is_pg && !is_redis && enable_nats && looks_like_nats(dir, buf, len);
    int is_http = is_http_cont || (!is_h2c && !is_mysql && !is_amqp && !is_kafka && !is_mongo && !is_cql && !is_pg && !is_redis && !is_nats && capture_plain_http && looks_like_plain_http(buf, len));
    if (is_http && enable_websocket && fd < 4096 && len >= 12 && memcmp(buf, "HTTP/1.1 101", 12) == 0) {
        ws_fds[fd] = 1;
    }
    if (is_http && header && (is_http_cont || is_http1_request(buf, len))) {
        unsigned next = header_fragment(pending_header, buf, len);
        __atomic_store_n(header, next, __ATOMIC_RELAXED);
    }
    if (!is_h2c && !is_mysql && !is_amqp && !is_kafka && !is_mongo && !is_cql && !is_pg && !is_redis && !is_nats && !is_http)
        return;
    uint64_t cookie = fd < 4096 ? peer_socket_cookie(fd) : 0;
    if (!cookie || !peer_cache_hit(fd, cookie)) {
        int tcp = is_tcp_socket(fd);
        if (!tcp && !is_h2c && !is_mysql && !is_amqp && !is_kafka && !is_mongo && !is_cql && !is_pg && !is_redis)
            return;
        if (tcp && fd < 4096)
            maybe_emit_peer(fd, cookie);
    }
    if (is_http && dir == 'R' && is_http1_request(buf, len) && cookie &&
        !tls_ctx.active && !(fcntl(fd, F_GETFL) & O_NONBLOCK)) {
        uint64_t ticket = (__atomic_add_fetch(&request_generation, 1, __ATOMIC_RELAXED) << 12) | (unsigned)fd;
        if ((unsigned)fd < 4096)
            __atomic_store_n(&request_ticket[fd], ticket, __ATOMIC_RELEASE);
        blocking_fd = fd;
        blocking_cookie = cookie;
        blocking_ctx.flags = 1;
        blocking_has_traceparent = parse_http1_traceparent(buf, len, blocking_ctx.trace_id, &blocking_ctx.flags);
        if (!blocking_has_traceparent)
            fast_rand_hex(blocking_ctx.trace_id, 16);
        fast_rand_hex(blocking_ctx.span_id, 8);
    } else if (is_http_cont && fd == blocking_fd && cookie == blocking_cookie && !blocking_has_traceparent) {
        blocking_has_traceparent = parse_http1_traceparent(buf, len, blocking_ctx.trace_id, &blocking_ctx.flags);
    }
    emit_event(dir, buf, len, plain_fd_key(fd));
    if (dir == 'W' && fd == blocking_fd && len >= 12 && !memcmp(buf, "HTTP/1.", 7)
        && (buf[9] != '1' || !memcmp(buf + 9, "101", 3)))
        expire_request(fd);
}

#include <errno.h>
#include "lmdb_commit.h"

static int enable_lmdb = 1;
typedef ssize_t (*pwrite_fn)(int, const void *, size_t, off_t);
static pwrite_fn real_pwrite;
static pthread_once_t pwrite_once = PTHREAD_ONCE_INIT;
static void resolve_pwrite(void)
{
    real_pwrite = (pwrite_fn)dlsym(RTLD_NEXT, "pwrite");
}

ssize_t pwrite(int fd, const void *buf, size_t count, off_t offset)
{
    int saved = errno;
    pthread_once(&pwrite_once, resolve_pwrite);
    int capture = enable_lmdb && out_fd >= 0 && lmdb_meta_write(fd, count, offset);
    uint64_t start = capture ? now_mono_ns() : 0;
    errno = saved;
    ssize_t rc = real_pwrite ? real_pwrite(fd, buf, count, offset)
                             : syscall(SYS_pwrite64, fd, buf, count, offset);
    if (capture) {
        saved = errno;
        uint64_t end = now_mono_ns();
        char rec[48];
        int n = snprintf(rec, sizeof(rec), "LMDB %llu %s",
                         (unsigned long long)(end >= start ? end - start : 0),
                         rc == (ssize_t)count ? "ok" : "error");
        if (n > 0 && (size_t)n < sizeof(rec))
            emit_event('W', (const uint8_t *)rec, (size_t)n, (const void *)0x4c4d444200000001ULL);
        errno = saved;
    }
    return rc;
}

/* ---------- 1c. In-process SQLite C ABI interposition (rusqlite / sqlx / libsql) ---------- */
#define SQLITE_SLOTS 256
#define SQLITE_SQL_CAP 256

struct sqlite_slot {
    void *stmt;
    uint64_t start_ns;
    int stepped;
    char sql[SQLITE_SQL_CAP];
};

static pthread_mutex_t sqlite_mu = PTHREAD_MUTEX_INITIALIZER;
static struct sqlite_slot sqlite_slots[SQLITE_SLOTS];

static void sqlite_record_sql(void *stmt, const char *sql, int nbyte)
{
    if (!stmt || !sql)
        return;
    size_t n = (nbyte < 0) ? strnlen(sql, SQLITE_SQL_CAP - 1) : (size_t)nbyte;
    if (n >= SQLITE_SQL_CAP)
        n = SQLITE_SQL_CAP - 1;
    pthread_mutex_lock(&sqlite_mu);
    int free_idx = -1;
    for (int i = 0; i < SQLITE_SLOTS; i++) {
        if (sqlite_slots[i].stmt == stmt) {
            free_idx = i;
            break;
        }
        if (free_idx < 0 && sqlite_slots[i].stmt == NULL)
            free_idx = i;
    }
    if (free_idx < 0)
        free_idx = (int)(((uintptr_t)stmt >> 4) & (SQLITE_SLOTS - 1));
    sqlite_slots[free_idx].stmt = stmt;
    sqlite_slots[free_idx].start_ns = 0;
    sqlite_slots[free_idx].stepped = 0;
    memcpy(sqlite_slots[free_idx].sql, sql, n);
    sqlite_slots[free_idx].sql[n] = '\0';
    for (size_t k = 0; k < n; k++) {
        if (sqlite_slots[free_idx].sql[k] == '\r' || sqlite_slots[free_idx].sql[k] == '\n')
            sqlite_slots[free_idx].sql[k] = ' ';
    }
    pthread_mutex_unlock(&sqlite_mu);
}

static void sqlite_emit_span(void *key, uint64_t dur_ns, int rc, const char *sql)
{
    if (!enable_sqlite || out_fd < 0 || !sql || !sql[0])
        return;
    char rec[SQLITE_SQL_CAP + 64];
    int n = snprintf(rec, sizeof(rec), "SQLI %llu %d %s",
                     (unsigned long long)dur_ns, rc, sql);
    if (n > 0) {
        size_t len = (size_t)n >= sizeof(rec) ? sizeof(rec) - 1 : (size_t)n;
        emit_event('W', (const uint8_t *)rec, len, key);
    }
}

typedef int (*sqlite3_prepare_v2_fn)(void *, const char *, int, void **, const char **);
typedef int (*sqlite3_prepare_v3_fn)(void *, const char *, int, unsigned int, void **, const char **);
typedef int (*sqlite3_step_fn)(void *);
typedef int (*sqlite3_reset_fn)(void *);
typedef int (*sqlite3_finalize_fn)(void *);
typedef int (*sqlite3_exec_fn)(void *, const char *, int (*)(void *, int, char **, char **), void *, char **);

static sqlite3_prepare_v2_fn real_sqlite3_prepare_v2;
static sqlite3_prepare_v3_fn real_sqlite3_prepare_v3;
static sqlite3_step_fn real_sqlite3_step;
static sqlite3_reset_fn real_sqlite3_reset;
static sqlite3_finalize_fn real_sqlite3_finalize;
static sqlite3_exec_fn real_sqlite3_exec;

int sqlite3_prepare_v2(void *db, const char *zSql, int nByte, void **ppStmt, const char **pzTail)
{
    if (!real_sqlite3_prepare_v2)
        real_sqlite3_prepare_v2 = (sqlite3_prepare_v2_fn)dlsym(RTLD_NEXT, "sqlite3_prepare_v2");
    if (!real_sqlite3_prepare_v2)
        return 1;
    int rc = real_sqlite3_prepare_v2(db, zSql, nByte, ppStmt, pzTail);
    if (enable_sqlite && rc == 0 && ppStmt && *ppStmt)
        sqlite_record_sql(*ppStmt, zSql, nByte);
    return rc;
}

int sqlite3_prepare_v3(void *db, const char *zSql, int nByte, unsigned int prepFlags, void **ppStmt, const char **pzTail)
{
    if (!real_sqlite3_prepare_v3)
        real_sqlite3_prepare_v3 = (sqlite3_prepare_v3_fn)dlsym(RTLD_NEXT, "sqlite3_prepare_v3");
    if (!real_sqlite3_prepare_v3)
        return 1;
    int rc = real_sqlite3_prepare_v3(db, zSql, nByte, prepFlags, ppStmt, pzTail);
    if (enable_sqlite && rc == 0 && ppStmt && *ppStmt)
        sqlite_record_sql(*ppStmt, zSql, nByte);
    return rc;
}

int sqlite3_step(void *pStmt)
{
    if (!real_sqlite3_step)
        real_sqlite3_step = (sqlite3_step_fn)dlsym(RTLD_NEXT, "sqlite3_step");
    if (!real_sqlite3_step)
        return 1;
    uint64_t t0 = enable_sqlite ? now_mono_ns() : 0;
    if (enable_sqlite && pStmt) {
        pthread_mutex_lock(&sqlite_mu);
        for (int i = 0; i < SQLITE_SLOTS; i++) {
            if (sqlite_slots[i].stmt == pStmt) {
                if (!sqlite_slots[i].stepped) {
                    sqlite_slots[i].start_ns = t0;
                    sqlite_slots[i].stepped = 1;
                }
                break;
            }
        }
        pthread_mutex_unlock(&sqlite_mu);
    }
    int rc = real_sqlite3_step(pStmt);
    /* Emit once per execution when step finishes (SQLITE_DONE=101) or errors (rc != SQLITE_ROW=100). */
    if (enable_sqlite && pStmt && rc != 100) {
        uint64_t t1 = now_mono_ns();
        char sql_copy[SQLITE_SQL_CAP] = {0};
        uint64_t start = 0;
        int emit = 0;
        pthread_mutex_lock(&sqlite_mu);
        for (int i = 0; i < SQLITE_SLOTS; i++) {
            if (sqlite_slots[i].stmt == pStmt && sqlite_slots[i].stepped) {
                start = sqlite_slots[i].start_ns;
                sqlite_slots[i].stepped = 0;
                memcpy(sql_copy, sqlite_slots[i].sql, sizeof(sql_copy));
                emit = 1;
                break;
            }
        }
        pthread_mutex_unlock(&sqlite_mu);
        if (emit)
            sqlite_emit_span(pStmt, t1 >= start ? t1 - start : 0, rc, sql_copy);
    }
    return rc;
}

int sqlite3_reset(void *pStmt)
{
    if (!real_sqlite3_reset)
        real_sqlite3_reset = (sqlite3_reset_fn)dlsym(RTLD_NEXT, "sqlite3_reset");
    if (!real_sqlite3_reset)
        return 1;
    if (enable_sqlite && pStmt) {
        uint64_t t1 = now_mono_ns();
        char sql_copy[SQLITE_SQL_CAP] = {0};
        uint64_t start = 0;
        int emit = 0;
        pthread_mutex_lock(&sqlite_mu);
        for (int i = 0; i < SQLITE_SLOTS; i++) {
            if (sqlite_slots[i].stmt == pStmt && sqlite_slots[i].stepped) {
                start = sqlite_slots[i].start_ns;
                sqlite_slots[i].stepped = 0;
                memcpy(sql_copy, sqlite_slots[i].sql, sizeof(sql_copy));
                emit = 1;
                break;
            }
        }
        pthread_mutex_unlock(&sqlite_mu);
        if (emit)
            sqlite_emit_span(pStmt, t1 >= start ? t1 - start : 0, 0, sql_copy);
    }
    return real_sqlite3_reset(pStmt);
}

int sqlite3_finalize(void *pStmt)
{
    if (!real_sqlite3_finalize)
        real_sqlite3_finalize = (sqlite3_finalize_fn)dlsym(RTLD_NEXT, "sqlite3_finalize");
    if (!real_sqlite3_finalize)
        return 0;
    if (enable_sqlite && pStmt) {
        uint64_t t1 = now_mono_ns();
        char sql_copy[SQLITE_SQL_CAP] = {0};
        uint64_t start = 0;
        int emit = 0;
        pthread_mutex_lock(&sqlite_mu);
        for (int i = 0; i < SQLITE_SLOTS; i++) {
            if (sqlite_slots[i].stmt == pStmt) {
                if (sqlite_slots[i].stepped) {
                    start = sqlite_slots[i].start_ns;
                    memcpy(sql_copy, sqlite_slots[i].sql, sizeof(sql_copy));
                    emit = 1;
                }
                sqlite_slots[i].stmt = NULL;
                sqlite_slots[i].stepped = 0;
                break;
            }
        }
        pthread_mutex_unlock(&sqlite_mu);
        if (emit)
            sqlite_emit_span(pStmt, t1 >= start ? t1 - start : 0, 0, sql_copy);
    }
    return real_sqlite3_finalize(pStmt);
}

int sqlite3_exec(void *db, const char *sql, int (*cb)(void *, int, char **, char **), void *arg, char **errmsg)
{
    if (!real_sqlite3_exec)
        real_sqlite3_exec = (sqlite3_exec_fn)dlsym(RTLD_NEXT, "sqlite3_exec");
    if (!real_sqlite3_exec)
        return 1;
    uint64_t t0 = enable_sqlite ? now_mono_ns() : 0;
    int rc = real_sqlite3_exec(db, sql, cb, arg, errmsg);
    if (enable_sqlite && sql && sql[0]) {
        uint64_t t1 = now_mono_ns();
        char clean[SQLITE_SQL_CAP];
        size_t n = strnlen(sql, SQLITE_SQL_CAP - 1);
        memcpy(clean, sql, n);
        clean[n] = '\0';
        for (size_t k = 0; k < n; k++) {
            if (clean[k] == '\r' || clean[k] == '\n')
                clean[k] = ' ';
        }
        sqlite_emit_span(db, t1 >= t0 ? t1 - t0 : 0, rc, clean);
    }
    return rc;
}

/* ---------- 1d. Diesel / libpq C ABI interposition (Unix socket & static-TLS dedup) ---------- */
#define PQ_SLOTS 128
#define PQ_SQL_CAP 256

struct pq_stmt_slot {
    void *conn;
    char name[64];
    char sql[PQ_SQL_CAP];
};

static pthread_mutex_t pq_mu = PTHREAD_MUTEX_INITIALIZER;
static struct pq_stmt_slot pq_slots[PQ_SLOTS];

typedef int (*pq_socket_fn)(const void *);
typedef int (*pq_result_status_fn)(const void *);
typedef void *(*pq_exec_fn)(void *, const char *);
typedef void *(*pq_exec_params_fn)(void *, const char *, int, const unsigned int *, const char *const *, const int *, const int *, int);
typedef void *(*pq_prepare_fn)(void *, const char *, const char *, int, const unsigned int *);
typedef void *(*pq_exec_prepared_fn)(void *, const char *, int, const char *const *, const int *, const int *, int);

static pq_socket_fn real_PQsocket;
static pq_result_status_fn real_PQresultStatus;
static pq_exec_fn real_PQexec;
static pq_exec_params_fn real_PQexecParams;
static pq_prepare_fn real_PQprepare;
static pq_exec_prepared_fn real_PQexecPrepared;

/* Capture connection timing only. Never copy or export the DSN. */
void *PQconnectdb(const char *dsn)
{
    void *(*connect_db)(const char *) = dlsym(RTLD_NEXT, "PQconnectdb");
    if (!connect_db)
        return NULL;
    if (!enable_postgres || out_fd < 0)
        return connect_db(dsn);
    uint64_t start = now_mono_ns();
    void *conn = connect_db(dsn);
    uint64_t elapsed = now_mono_ns() - start;
    pq_socket_fn socket_fd = (pq_socket_fn)dlsym(RTLD_NEXT, "PQsocket");
    int fd = conn && socket_fd ? socket_fd(conn) : -1;
    if (fd >= 3 && fd < 4096 && is_tcp_socket(fd)) {
        char event[48];
        int n = snprintf(event, sizeof(event), "PGOPEN %llu", (unsigned long long)elapsed);
        if (n > 0 && (size_t)n < sizeof(event))
            emit_event('W', (const uint8_t *)event, (size_t)n, plain_fd_key(fd));
    }
    return conn;
}

static int pq_already_captured_on_wire(void *conn)
{
    if (!conn)
        return 0;
    if (!real_PQsocket)
        real_PQsocket = (pq_socket_fn)dlsym(RTLD_NEXT, "PQsocket");
    if (!real_PQsocket)
        return 0;
    int sock = real_PQsocket(conn);
    return (sock >= 0 && sock < 4096 && pg_fds[sock]) ? 1 : 0;
}

static void pq_emit_span(void *conn, uint64_t dur_ns, void *res, const char *sql)
{
    if (!enable_postgres || out_fd < 0 || !sql || !sql[0])
        return;
    if (pq_already_captured_on_wire(conn))
        return;
    if (!real_PQresultStatus)
        real_PQresultStatus = (pq_result_status_fn)dlsym(RTLD_NEXT, "PQresultStatus");
    int st = (res && real_PQresultStatus) ? real_PQresultStatus(res) : 7;
    char clean[PQ_SQL_CAP];
    size_t n = strnlen(sql, PQ_SQL_CAP - 1);
    memcpy(clean, sql, n);
    clean[n] = '\0';
    for (size_t k = 0; k < n; k++) {
        if (clean[k] == '\r' || clean[k] == '\n')
            clean[k] = ' ';
    }
    char rec[PQ_SQL_CAP + 64];
    int m = snprintf(rec, sizeof(rec), "PGPQ %llu %d %s",
                     (unsigned long long)dur_ns, st, clean);
    if (m > 0) {
        size_t len = (size_t)m >= sizeof(rec) ? sizeof(rec) - 1 : (size_t)m;
        emit_event('W', (const uint8_t *)rec, len, conn);
    }
}

void *PQprepare(void *conn, const char *stmtName, const char *query, int nParams, const unsigned int *paramTypes)
{
    if (!real_PQprepare)
        real_PQprepare = (pq_prepare_fn)dlsym(RTLD_NEXT, "PQprepare");
    if (!real_PQprepare)
        return NULL;
    void *res = real_PQprepare(conn, stmtName, query, nParams, paramTypes);
    if (enable_postgres && conn && stmtName && query && query[0]) {
        pthread_mutex_lock(&pq_mu);
        int slot = -1;
        for (int i = 0; i < PQ_SLOTS; i++) {
            if (pq_slots[i].conn == conn && strncmp(pq_slots[i].name, stmtName, sizeof(pq_slots[i].name) - 1) == 0) {
                slot = i;
                break;
            }
            if (slot < 0 && pq_slots[i].conn == NULL)
                slot = i;
        }
        if (slot < 0)
            slot = (int)(((uintptr_t)conn >> 4) & (PQ_SLOTS - 1));
        pq_slots[slot].conn = conn;
        snprintf(pq_slots[slot].name, sizeof(pq_slots[slot].name), "%s", stmtName);
        snprintf(pq_slots[slot].sql, sizeof(pq_slots[slot].sql), "%s", query);
        pthread_mutex_unlock(&pq_mu);
    }
    return res;
}

void *PQexec(void *conn, const char *query)
{
    if (!real_PQexec)
        real_PQexec = (pq_exec_fn)dlsym(RTLD_NEXT, "PQexec");
    if (!real_PQexec)
        return NULL;
    uint64_t t0 = enable_postgres ? now_mono_ns() : 0;
    void *res = real_PQexec(conn, query);
    if (enable_postgres) {
        uint64_t t1 = now_mono_ns();
        pq_emit_span(conn, t1 >= t0 ? t1 - t0 : 0, res, query);
    }
    return res;
}

void *PQexecParams(void *conn, const char *command, int nParams, const unsigned int *paramTypes,
                   const char *const *paramValues, const int *paramLengths, const int *paramFormats, int resultFormat)
{
    if (!real_PQexecParams)
        real_PQexecParams = (pq_exec_params_fn)dlsym(RTLD_NEXT, "PQexecParams");
    if (!real_PQexecParams)
        return NULL;
    uint64_t t0 = enable_postgres ? now_mono_ns() : 0;
    void *res = real_PQexecParams(conn, command, nParams, paramTypes, paramValues, paramLengths, paramFormats, resultFormat);
    if (enable_postgres) {
        uint64_t t1 = now_mono_ns();
        pq_emit_span(conn, t1 >= t0 ? t1 - t0 : 0, res, command);
    }
    return res;
}

void *PQexecPrepared(void *conn, const char *stmtName, int nParams, const char *const *paramValues,
                     const int *paramLengths, const int *paramFormats, int resultFormat)
{
    if (!real_PQexecPrepared)
        real_PQexecPrepared = (pq_exec_prepared_fn)dlsym(RTLD_NEXT, "PQexecPrepared");
    if (!real_PQexecPrepared)
        return NULL;
    uint64_t t0 = enable_postgres ? now_mono_ns() : 0;
    void *res = real_PQexecPrepared(conn, stmtName, nParams, paramValues, paramLengths, paramFormats, resultFormat);
    if (enable_postgres && conn && stmtName) {
        uint64_t t1 = now_mono_ns();
        char sql_copy[PQ_SQL_CAP] = {0};
        pthread_mutex_lock(&pq_mu);
        for (int i = 0; i < PQ_SLOTS; i++) {
            if (pq_slots[i].conn == conn && strncmp(pq_slots[i].name, stmtName, sizeof(pq_slots[i].name) - 1) == 0) {
                memcpy(sql_copy, pq_slots[i].sql, sizeof(sql_copy));
                break;
            }
        }
        pthread_mutex_unlock(&pq_mu);
        if (sql_copy[0])
            pq_emit_span(conn, t1 >= t0 ? t1 - t0 : 0, res, sql_copy);
    }
    return res;
}

/* ---------- 1e. rdkafka / librdkafka C ABI interposition (Tokio-thread correlation) ---------- */
struct rdkafka_msg_abi {
    int err;
    void *rkt;
    int32_t partition;
    void *payload;
    size_t len;
    void *key;
    size_t key_len;
    int64_t offset;
    void *_private;
};

typedef const char *(*rdk_topic_name_fn)(const void *);
typedef int (*rdk_produce_fn)(void *, int32_t, int, void *, size_t, const void *, size_t, void *);
typedef struct rdkafka_msg_abi *(*rdk_consumer_poll_fn)(void *, int);

static rdk_topic_name_fn real_rd_kafka_topic_name;
static rdk_produce_fn real_rd_kafka_produce;
static rdk_consumer_poll_fn real_rd_kafka_consumer_poll;

static void rdk_emit_event(void *key, const char *op, int rc, int32_t part, int64_t offset, size_t plen, const char *topic)
{
    if (!enable_kafka || out_fd < 0 || !topic || !topic[0])
        return;
    char rec[320];
    int n = snprintf(rec, sizeof(rec), "KFKC %s %d %d %lld %zu %.180s",
                     op, rc, (int)part, (long long)offset, plen, topic);
    if (n > 0) {
        size_t len = (size_t)n >= sizeof(rec) ? sizeof(rec) - 1 : (size_t)n;
        emit_event('W', (const uint8_t *)rec, len, key);
    }
}

int rd_kafka_produce(void *rkt, int32_t partition, int msgflags, void *payload, size_t len,
                     const void *key, size_t keylen, void *msg_opaque)
{
    if (!real_rd_kafka_produce)
        real_rd_kafka_produce = (rdk_produce_fn)dlsym(RTLD_NEXT, "rd_kafka_produce");
    if (!real_rd_kafka_produce)
        return -1;
    int rc = real_rd_kafka_produce(rkt, partition, msgflags, payload, len, key, keylen, msg_opaque);
    if (enable_kafka && rkt) {
        if (!real_rd_kafka_topic_name)
            real_rd_kafka_topic_name = (rdk_topic_name_fn)dlsym(RTLD_NEXT, "rd_kafka_topic_name");
        const char *topic = real_rd_kafka_topic_name ? real_rd_kafka_topic_name(rkt) : NULL;
        rdk_emit_event(rkt, "publish", rc, partition, -1, len, topic);
    }
    return rc;
}

struct rdkafka_msg_abi *rd_kafka_consumer_poll(void *rk, int timeout_ms)
{
    if (!real_rd_kafka_consumer_poll)
        real_rd_kafka_consumer_poll = (rdk_consumer_poll_fn)dlsym(RTLD_NEXT, "rd_kafka_consumer_poll");
    if (!real_rd_kafka_consumer_poll)
        return NULL;
    struct rdkafka_msg_abi *msg = real_rd_kafka_consumer_poll(rk, timeout_ms);
    if (enable_kafka && msg && msg->rkt) {
        if (!real_rd_kafka_topic_name)
            real_rd_kafka_topic_name = (rdk_topic_name_fn)dlsym(RTLD_NEXT, "rd_kafka_topic_name");
        const char *topic = real_rd_kafka_topic_name ? real_rd_kafka_topic_name(msg->rkt) : NULL;
        rdk_emit_event(rk, "receive", msg->err, msg->partition, msg->offset, msg->len, topic);
    }
    return msg;
}

/* ---------- 1f. DNS resolution (getaddrinfo) interposition ---------- */
typedef int (*getaddrinfo_fn)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static getaddrinfo_fn real_getaddrinfo;

static int is_ip_literal(const char *s)
{
    if (!s || !s[0])
        return 1;
    int has_alpha = 0;
    for (const char *p = s; *p; p++) {
        if ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z')) {
            if (*p > 'f' && *p <= 'z')
                return 0;
            if (*p > 'F' && *p <= 'Z')
                return 0;
            has_alpha = 1;
        }
        if (*p == ':')
            return 1; /* IPv6 literal */
    }
    return !has_alpha;
}

int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res)
{
    if (!real_getaddrinfo)
        real_getaddrinfo = (getaddrinfo_fn)dlsym(RTLD_NEXT, "getaddrinfo");
    if (!real_getaddrinfo)
        return EAI_SYSTEM;
    int trace = enable_dns && out_fd >= 0 && node && node[0] &&
                (!hints || !(hints->ai_flags & AI_NUMERICHOST)) &&
                !is_ip_literal(node);
    uint64_t t0 = trace ? now_mono_ns() : 0;
    int rc = real_getaddrinfo(node, service, hints, res);
    if (trace) {
        uint64_t t1 = now_mono_ns();
        char rec[320];
        int n = snprintf(rec, sizeof(rec), "DNSR %llu %d %.240s",
                         (unsigned long long)(t1 >= t0 ? t1 - t0 : 0), rc, node);
        if (n > 0) {
            size_t len = (size_t)n >= sizeof(rec) ? sizeof(rec) - 1 : (size_t)n;
            emit_event('W', (const uint8_t *)rec, len, (const void *)0x3);
        }
    }
    return rc;
}

/* ---------- 1g. Rust caught & uncaught panic capture (_Unwind_RaiseException) ---------- */
typedef int (*unwind_raise_fn)(void *);
static unwind_raise_fn real_unwind_raise;
static __thread int in_unwind_hook;

int _Unwind_RaiseException(void *exc)
{
    if (!real_unwind_raise)
        real_unwind_raise = (unwind_raise_fn)dlsym(RTLD_NEXT, "_Unwind_RaiseException");
    if (enable_panic && out_fd >= 0 && !in_unwind_hook) {
        in_unwind_hook = 1;
        char rec[64];
        int n = snprintf(rec, sizeof(rec), "PANC %p", exc);
        if (n > 0) {
            size_t len = (size_t)n >= sizeof(rec) ? sizeof(rec) - 1 : (size_t)n;
            emit_event('W', (const uint8_t *)rec, len, (const void *)0x4);
        }
        in_unwind_hook = 0;
    }
    return real_unwind_raise ? real_unwind_raise(exc) : 5;
}

#include "broker_send.h"

typedef int (*close_fn)(int);
static close_fn real_close;

int close(int fd)
{
    expire_request(fd);
    if (!real_close)
        real_close = (close_fn)dlsym(RTLD_NEXT, "close");
    if (fd >= 0 && fd < 4096) {
        if (broker_w3c) broker_clear(fd);
        nats_cookies[fd] = 0;
        h2c_fds[fd] = 0;
        h2_retries[fd].cookie = 0;
        mysql_fds[fd] = 0;
        amqp_fds[fd] = 0;
        mongodb_fds[fd] = 0;
        cql_fds[fd] = 0;
        data_keys[fd] = 0;
        __atomic_store_n(&chat_cookies[fd], 0, __ATOMIC_RELAXED);
        ws_fds[fd] = 0;
        mc_fds[fd] = 0;
        kafka_fds[fd] = 0;
        pg_fds[fd] = 0;
        redis_fds[fd] = 0;
        for (int i = 0; i < 2; ++i)
            __atomic_store_n(&http_status_fds[i][fd], 0, __ATOMIC_RELAXED);
        for (int i = 0; i < 2; ++i)
            __atomic_store_n(&http_hdr_fds[i][fd], 0, __ATOMIC_RELAXED);
        peer_cache_store(fd, 0);
    }
    return real_close ? real_close(fd) : -1;
}

typedef ssize_t (*send_fn)(int, const void *, size_t, int);
typedef ssize_t (*recv_fn)(int, void *, size_t, int);
typedef ssize_t (*write_fn)(int, const void *, size_t);
typedef ssize_t (*read_fn)(int, void *, size_t);
typedef ssize_t (*writev_fn)(int, const struct iovec *, int);
typedef ssize_t (*readv_fn)(int, const struct iovec *, int);

static send_fn real_send;
static recv_fn real_recv;
static write_fn real_write_fn;
static read_fn real_read_fn;
static writev_fn real_writev;
static readv_fn real_readv;

/* librdkafka uses scatter/gather I/O even for a single segment. */
static void observe_kafka_msg(int fd, const struct msghdr *msg, ssize_t n, char dir)
{
    if (!enable_plain || !enable_kafka || fd < 3 || fd >= 4096 ||
        fd == out_fd || n <= 0 || !msg || (dir == 'R' && !kafka_fds[fd]))
        return;
    uint8_t flat[CAP];
    size_t total = 0, limit = (size_t)n > CAP ? CAP : (size_t)n;
    for (size_t i = 0; i < msg->msg_iovlen && total < limit; ++i) {
        size_t take = msg->msg_iov[i].iov_len;
        if (take > limit-total) take = limit-total;
        if (take) memcpy(flat+total, msg->msg_iov[i].iov_base, take);
        total += take;
    }
    if (total && (kafka_fds[fd] || looks_like_kafka_req(flat,total)))
        maybe_emit_plain(dir, fd, flat, total);
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
    static ssize_t (*real)(int, const struct msghdr *, int);
    if (!real) real = dlsym(RTLD_NEXT, "sendmsg");
    if (!real) { errno = ENOSYS; return -1; }
    if (broker_w3c && fd >= 3 && fd < 4096 && kafka_fds[fd] && msg && !msg->msg_name && !msg->msg_controllen && msg->msg_iovlen<=128) {
        uint8_t flat[CAP];
        size_t used=0;
        for (size_t j=0;j<msg->msg_iovlen;j++) {
            size_t size=msg->msg_iov[j].iov_len;
            if(size>CAP-used){used=0;break;}
            if(size) memcpy(flat+used,msg->msg_iov[j].iov_base,size);
            used+=size;
        }
        ssize_t r=broker_send(fd,flat,used,flags,msg->msg_iov,msg->msg_iovlen);
        if(r!=-2) return r;
    }
    ssize_t n = real(fd,msg,flags);
    int saved = errno;
    observe_kafka_msg(fd,msg,n,'W');
    errno = saved;
    return n;
}

ssize_t recvmsg(int fd, struct msghdr *msg, int flags)
{
    static ssize_t (*real)(int, struct msghdr *, int);
    if (!real) real = dlsym(RTLD_NEXT, "recvmsg");
    if (!real) { errno = ENOSYS; return -1; }
    ssize_t n = real(fd,msg,flags);
    int saved = errno;
    if (!(flags & (MSG_PEEK | MSG_ERRQUEUE | MSG_TRUNC)))
        observe_kafka_msg(fd,msg,n,'R');
    errno = saved;
    return n;
}

static int h2_retry_active(int fd)
{
    if (fd >= 4096 || !h2_retries[fd].cookie)
        return 0;
    if (peer_socket_cookie(fd) == h2_retries[fd].cookie)
        return 1;
    h2_retries[fd].cookie = 0;
    return 0;
}

static ssize_t resume_h2(int fd, const uint8_t *buf, size_t len, int flags)
{
    uint8_t data[CAP];
    struct h2_retry *s = &h2_retries[fd];
    size_t n = h2_retry_data(s, buf, len, data);
    ssize_t written = syscall(SYS_sendto, fd, data, n, flags, NULL, 0);
    if (written > 0)
        maybe_emit_plain('W', fd, data, (size_t)written);
    return h2_progress(s, written);
}

ssize_t send(int fd, const void *buf, size_t len, int flags)
{
    if (!real_send)
        real_send = (send_fn)dlsym(RTLD_NEXT, "send");
    if (!real_send)
        return -1;
    if (enable_plain && len > 0 && fd >= 3 && fd != out_fd) {
        if (h2_retry_active(fd))
            return resume_h2(fd, buf, len, flags);
        if (broker_w3c) {
            ssize_t r=broker_send(fd,buf,len,flags,NULL,0);
            if(r!=-2) return r;
        }
        if (inject_w3c) {
            size_t mod_len = 0;
            uint8_t *mod = maybe_inject_traceparent((const uint8_t *)buf, len, &mod_len);
            if (mod) {
                maybe_emit_plain('W', fd, mod, mod_len);
                ssize_t r = real_send(fd, mod, mod_len, flags);
                free(mod);
                return (r == (ssize_t)mod_len) ? (ssize_t)len : r;
            }
        }
        maybe_emit_plain('W', fd, (const uint8_t *)buf, len);
    }
    return real_send(fd, buf, len, flags);
}

ssize_t recv(int fd, void *buf, size_t len, int flags)
{
    if (!real_recv)
        real_recv = (recv_fn)dlsym(RTLD_NEXT, "recv");
    if (!real_recv)
        return -1;
    ssize_t r = real_recv(fd, buf, len, flags);
    if (enable_plain && r > 0 && fd >= 3 && fd != out_fd)
        maybe_emit_plain('R', fd, (const uint8_t *)buf, (size_t)r);
    return r;
}

ssize_t write(int fd, const void *buf, size_t len)
{
    if (!real_write_fn)
        real_write_fn = (write_fn)dlsym(RTLD_NEXT, "write");
    if (!real_write_fn)
        return raw_write(fd, buf, len);
    if (enable_plain && len > 0 && fd >= 3 && fd != out_fd) {
        if (h2_retry_active(fd))
            return resume_h2(fd, buf, len, 0);
        if (broker_w3c) {
            ssize_t r=broker_send(fd,buf,len,0,NULL,0);
            if(r!=-2) return r;
        }
        if (inject_w3c && (is_http1_request((const uint8_t *)buf, len)
            || (enable_h2c && fd < 4096 && (h2c_fds[fd]
                || (len >= 24 && memcmp(buf, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0))))
            && is_tcp_socket(fd)) {
            size_t mod_len = 0;
            uint8_t *mod = maybe_inject_traceparent((const uint8_t *)buf, len, &mod_len);
            if (mod) {
                maybe_emit_plain('W', fd, mod, mod_len);
                ssize_t r = real_write_fn(fd, mod, mod_len);
                free(mod);
                return (r == (ssize_t)mod_len) ? (ssize_t)len : r;
            }
        }
        maybe_emit_plain('W', fd, (const uint8_t *)buf, len);
    }
    return real_write_fn(fd, buf, len);
}

ssize_t read(int fd, void *buf, size_t len)
{
    if (!real_read_fn)
        real_read_fn = (read_fn)dlsym(RTLD_NEXT, "read");
    if (!real_read_fn)
        return -1;
    ssize_t r = real_read_fn(fd, buf, len);
    if (enable_plain && r > 0 && fd >= 3 && fd != out_fd)
        maybe_emit_plain('R', fd, (const uint8_t *)buf, (size_t)r);
    return r;
}

ssize_t writev(int fd, const struct iovec *iov, int iovcnt)
{
    if (!real_writev)
        real_writev = (writev_fn)dlsym(RTLD_NEXT, "writev");
    if (!real_writev)
        return -1;
    if (enable_plain && iov && iovcnt > 0 && fd >= 3 && fd != out_fd) {
        uint8_t flat[CAP];
        size_t total = 0;
        for (int i = 0; i < iovcnt && total < CAP; i++) {
            size_t take = iov[i].iov_len;
            if (take > CAP - total)
                take = CAP - total;
            if (take > 0 && iov[i].iov_base) {
                memcpy(flat + total, iov[i].iov_base, take);
                total += take;
            }
        }
        if (total > 0 && h2_retry_active(fd))
            return resume_h2(fd, flat, total, 0);
        if (broker_w3c && total < CAP) {
            ssize_t r=broker_send(fd,flat,total,0,iov,iovcnt);
            if(r!=-2) return r;
        }
        /* Hyper commonly writes headers and a large body in separate
         * vectors. Only edit a complete header within the bounded prefix. */
        size_t edit_len = total < CAP - 69 ? total : CAP - 69;
        int h1 = cli_trace[0] && inject_w3c && capture_plain_http && edit_len >= 4 &&
                 is_http1_request(flat, edit_len);
        if (inject_w3c && fd < 4096 && (h1 || (iovcnt == 1 && total == iov[0].iov_len &&
            h2c_fds[fd] && tonic_headers(flat, total)))) {
            uint64_t cookie = peer_socket_cookie(fd);
            size_t wire_len = 0, prefix = total;
            uint8_t *wire = cookie && (!h1 || is_tcp_socket(fd))
                ? inject_request(flat, edit_len, &wire_len, &prefix) : NULL;
            if (wire) {
                struct iovec vec = { .iov_base = wire, .iov_len = wire_len };
                ssize_t n = real_writev(fd, &vec, 1);
                int saved = errno;
                if (n > 0) {
                    maybe_emit_plain('W', fd, wire, (size_t)n);
                    n = vectored_progress(&h2_retries[fd], cookie, wire, prefix, n);
                    if (n < 0)
                        saved = errno;
                }
                free(wire);
                errno = saved;
                return n;
            }
        }
        if (total > 0)
            maybe_emit_plain('W', fd, flat, total);
    }
    return real_writev(fd, iov, iovcnt);
}

ssize_t readv(int fd, const struct iovec *iov, int iovcnt)
{
    if (!real_readv)
        real_readv = (readv_fn)dlsym(RTLD_NEXT, "readv");
    if (!real_readv)
        return -1;
    ssize_t r = real_readv(fd, iov, iovcnt);
    if (enable_plain && r > 0 && iov && iovcnt > 0 && fd >= 3 && fd != out_fd) {
        uint8_t local[CAP];
        /* Let the CQL compactor inspect complete vectored batches. */
        uint8_t *batch = fd < 4096 && cql_fds[fd] && r > CAP && r <= 65536
            ? malloc((size_t)r) : NULL;
        size_t limit = batch ? (size_t)r : CAP;
        uint8_t *flat = batch ? batch : local;
        size_t rem = (size_t)r;
        size_t total = 0;
        for (int i = 0; i < iovcnt && rem > 0 && total < limit; i++) {
            size_t take = iov[i].iov_len < rem ? iov[i].iov_len : rem;
            if (take > limit - total)
                take = limit - total;
            if (take > 0 && iov[i].iov_base) {
                memcpy(flat + total, iov[i].iov_base, take);
                total += take;
                rem -= take;
            }
        }
        if (total > 0)
            maybe_emit_plain('R', fd, flat, total);
        free(batch);
    }
    return r;
}

#include "../../tokio-corr/src/nats_pad.h"
extern int rust_agent_take_pad(const void *, char *, char *, uint8_t *) __attribute__((weak));
static void patch_nats_padding(uint8_t *p, size_t n) {
    struct nats_pad pad;
    size_t pos=0;
    while (pos<n && nats_padding(p+pos,n-pos,&pad)) {
        uint8_t *hdr=p+pos+pad.value;
        struct agent_tls_ctx owner={.active=1};
        if (rust_agent_take_pad && rust_agent_take_pad(hdr,owner.trace_id,owner.span_id,&owner.flags)) {
            char sid[17], value[69];
            fast_rand_hex(sid,8);
            snprintf(value,sizeof(value),"traceparent: 00-%.32s-%.16s-%02x",
                     owner.trace_id,sid,owner.flags&1);
            memcpy(hdr,value,68);
            struct agent_tls_ctx prev=tls_ctx;
            tls_ctx=owner;
            emit_event('W',(const uint8_t *)sid,16,(void *)0x4e41000000000001ULL);
            tls_ctx=prev;
        }
        pos+=pad.body+pad.size+2;
    }
}

/* Optional Cargo adapters call this on the submitting task, before the
 * broker's IO worker compresses or encrypts the publication. Only the child
 * ID is exported locally. No application data crosses this ABI. */
__attribute__((visibility("default")))
int rust_agent_broker_parent_v1(unsigned char protocol, char *out, size_t capacity)
{
    if (!broker_w3c || out_fd < 0 || !out || capacity < 56)
        return 0;
    uintptr_t key;
    if (protocol == 'K' && enable_kafka) key = 0x4b46000000000001ULL;
    else if (protocol == 'N' && enable_nats) key = 0x4e41000000000001ULL;
    else return 0;

    struct agent_tls_ctx owner = {.active = 1};
    if (!rust_agent_get_context(owner.trace_id, owner.span_id, &owner.flags))
        return 0;
    char sid[17];
    fast_rand_hex(sid, 8);
    snprintf(out, capacity, "00-%.32s-%.16s-%02x", owner.trace_id, sid, owner.flags & 1);
    struct agent_tls_ctx previous = tls_ctx;
    tls_ctx = owner;
    emit_event('W', (const uint8_t *)sid, 16, (const void *)key);
    tls_ctx = previous;
    return 1;
}

/* Safe fixed-length in-place W3C traceparent update for rustls AEAD buffers (in == out).
 * Preserves exact TLS record length and GCM/Poly1305 AAD (0 bytes added/removed). */
static void maybe_patch_rustls_traceparent(uint8_t *buf, size_t len)
{
    if (broker_w3c && enable_nats && buf && len>90 && !memcmp(buf,"HPUB ",5)) {
        patch_nats_padding(buf,len);
        return;
    }
    if (!inject_w3c || !buf || len < 70 || !is_http1_request(buf, len))
        return;
    pthread_once(&tokio_bridge_once, resolve_tokio_bridge);
    char tid[33], psid[17];
    uint8_t fl = 1;
    int parent = http1_parent ? http1_parent(tid, psid, &fl, 0) : -1;
    if (parent == 0)
        return;
    if (parent == 1) {
        /* Per-request parent of a pooled HTTP/1 connection. */
    } else if (tls_ctx.active) {
        memcpy(tid, tls_ctx.trace_id, 33);
        fl = tls_ctx.flags;
    } else if (tokio_resolve && tokio_resolve(tid, psid, &fl)) {
        /* inherited from Tokio/thread/Rayon */
    } else {
        return;
    }
    size_t scan = len < 2048 ? len : 2048;
    for (size_t i = 0; i + 66 <= scan; i++) {
        if ((buf[i] != 't' && buf[i] != 'T') || strncasecmp((const char *)(buf + i), "traceparent:", 12) != 0)
            continue;
        size_t v = i + 12;
        while (v < scan && (buf[v] == ' ' || buf[v] == '\t'))
            v++;
        if (v + 55 <= scan && buf[v] == '0' && buf[v + 1] == '0' && buf[v + 2] == '-' &&
            buf[v + 35] == '-' && buf[v + 52] == '-') {
            char child_sid[17];
            fast_rand_hex(child_sid, 8);
            char repl[56];
            snprintf(repl, sizeof(repl), "00-%s-%s-%02x", tid, child_sid, (unsigned)(fl & 0x01));
            memcpy(buf + v, repl, 55);
            return;
        }
    }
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
static const uint8_t SIG_CHACHA_SEAL[64] = {
    0xfd,0x7b,0xbb,0xa9,0xfd,0x03,0x00,0x91,0xe8,0x27,0x01,0x6d,0xea,0x2f,0x02,0x6d,
    0xec,0x37,0x03,0x6d,0xee,0x3f,0x04,0x6d,0x00,0x00,0x00,0x00,0x6b,0x01,0x02,0x91,
    0x78,0x21,0x40,0x4c,0xbc,0x60,0x40,0x4c,0x2f,0x00,0x80,0xd2,0x08,0x00,0x80,0xd2,
    0x09,0x00,0x80,0xd2,0x0a,0x00,0x80,0xd2,0xac,0x1c,0x40,0xf9,0x8c,0x01,0x02,0x8b
};
static const uint8_t SIG_CHACHA_OPEN[64] = {
    0xfd,0x7b,0xbb,0xa9,0xfd,0x03,0x00,0x91,0xe8,0x27,0x01,0x6d,0xea,0x2f,0x02,0x6d,
    0xec,0x37,0x03,0x6d,0xee,0x3f,0x04,0x6d,0x00,0x00,0x00,0x00,0x6b,0x01,0x02,0x91,
    0x78,0x21,0x40,0x4c,0xbc,0x60,0x40,0x4c,0x2f,0x00,0x80,0xd2,0x08,0x00,0x80,0xd2,
    0x09,0x00,0x80,0xd2,0x0a,0x00,0x80,0xd2,0x9f,0x1c,0x08,0x4e,0x5f,0x1c,0x18,0x4e
};

static const uint8_t SIG_CTR32[48] = {
    0xfd,0x7b,0xbf,0xa9,0xfd,0x03,0x00,0x91,0x65,0xf0,0x40,0xb9,0x88,0x0c,0x40,0xb9,
    0x80,0x78,0x40,0x4c,0x70,0xa8,0x40,0x4c,0xa5,0x10,0x00,0x51,0x0c,0x02,0x80,0xd2,
    0x5f,0x08,0x00,0xf1,0x67,0x10,0x05,0x8b,0xa5,0x08,0x00,0x51,0xf4,0xa8,0xdf,0x4c
};
static const uint8_t SIG_GMULT[48] = {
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
typedef void (*chacha_fn)(uint8_t *out, const uint8_t *in, size_t len,
                          const uint8_t *ad, size_t ad_len, void *data);

static gcm_kernel_fn orig_enc;
static gcm_kernel_fn orig_dec;
static chacha_fn orig_chacha_seal;
static chacha_fn orig_chacha_open;

#define GCM_COPY(d, s, n) memcpy(d, s, n)
#define GCM_CMP(a, b, n) memcmp(a, b, n)
#define emit_event emit_crypto
#include "../../static-sensor/src/arm64_gcm.h"
#undef emit_event

static arm64_ctr32_fn orig_ctr32;
static arm64_gmult_fn orig_gmult;

static uint64_t hook_enc(const uint8_t *in, uint64_t in_bits, uint8_t *out,
                         uint64_t *xi, uint8_t *ivec, const void *key, const void *htable)
{
    size_t len = (size_t)(in_bits >> 3);
    if (len > 0) {
        if (inject_w3c && in == out)
            maybe_patch_rustls_traceparent((uint8_t *)in, len);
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
        emit_crypto('W', in, len, key);
    }
    return orig_enc(in, in_bits, out, xi, ivec, key, htable);
}

static uint64_t hook_dec(const uint8_t *in, uint64_t in_bits, uint8_t *out,
                         uint64_t *xi, uint8_t *ivec, const void *key, const void *htable)
{
    size_t len = (size_t)(in_bits >> 3);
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
        emit_crypto('R', out, len, key);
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

static void hook_chacha_seal(uint8_t *out, const uint8_t *in, size_t len,
                             const uint8_t *ad, size_t ad_len, void *data)
{
    if (len > 0) {
        if (inject_w3c && in == out)
            maybe_patch_rustls_traceparent((uint8_t *)in, len);
        emit_chacha('W', in, len, ad, ad_len, data);
    }
    orig_chacha_seal(out, in, len, ad, ad_len, data);
}

static void hook_chacha_open(uint8_t *out, const uint8_t *in, size_t len,
                             const uint8_t *ad, size_t ad_len, void *data)
{
    orig_chacha_open(out, in, len, ad, ad_len, data);
    if (len > 0)
        emit_chacha('R', out, len, ad, ad_len, data);
}

static uint8_t *find_unique_masked(uint8_t *base, size_t size, const uint8_t *sig, size_t sig_len,
                                   size_t skip_s, size_t skip_e)
{
    uint8_t *found = NULL;
    for (size_t i = 0; i + sig_len <= size; i += 4) {
        int ok = (skip_s == skip_e)
            ? (memcmp(base + i, sig, sig_len) == 0)
            : (memcmp(base + i, sig, skip_s) == 0 &&
               memcmp(base + i + skip_e, sig + skip_e, sig_len - skip_e) == 0);
        if (ok) {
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
    uint8_t *ctr32;
    uint8_t *gmult;
    uint8_t *cc_seal;
    uint8_t *cc_open;
};

static int scan_main_exe(struct dl_phdr_info *info, size_t size, void *data)
{
    (void)size;
    /* First dl_iterate_phdr entry is always the main executable (dlpi_name is "" on glibc, argv[0] on musl). */
    struct phdr_ctx *ctx = (struct phdr_ctx *)data;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X)) {
            uint8_t *seg = (uint8_t *)(info->dlpi_addr + ph->p_vaddr);
            if (!ctx->enc)
                ctx->enc = find_unique_masked(seg, ph->p_filesz, SIG_ENC, sizeof(SIG_ENC), 0, 0);
            if (!ctx->dec)
                ctx->dec = find_unique_masked(seg, ph->p_filesz, SIG_DEC, sizeof(SIG_DEC), 0, 0);
            if (!ctx->ctr32)
                ctx->ctr32 = find_unique_masked(seg, ph->p_filesz, SIG_CTR32, sizeof(SIG_CTR32), 0, 0);
            if (!ctx->gmult)
                ctx->gmult = find_unique_masked(seg, ph->p_filesz, SIG_GMULT, sizeof(SIG_GMULT), 0, 0);
            if (!ctx->gmult)
                ctx->gmult = find_unique_masked(seg, ph->p_filesz, SIG_GMULT_AWSLC, sizeof(SIG_GMULT_AWSLC), 0, 0);
            if (!ctx->cc_seal)
                ctx->cc_seal = find_unique_masked(seg, ph->p_filesz, SIG_CHACHA_SEAL, sizeof(SIG_CHACHA_SEAL), 24, 28);
            if (!ctx->cc_open)
                ctx->cc_open = find_unique_masked(seg, ph->p_filesz, SIG_CHACHA_OPEN, sizeof(SIG_CHACHA_OPEN), 24, 28);
        }
    }
    return 1;
}
#elif defined(__x86_64__)
static const uint8_t SIG_X86_AESNI_ENC[48] = {
    0x48,0x31,0xc0,0x48,0x81,0xfa,0x20,0x01,0x00,0x00,0x0f,0x82,0x1c,0x04,0x00,0x00,
    0x55,0x48,0x89,0xe5,0x53,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57,0xc5,0xf8,0x77,
    0xc4,0xc1,0x7a,0x6f,0x08,0x48,0x83,0xc4,0x80,0x41,0x8b,0x58,0x0c,0x4c,0x8d,0x1d
};
static const uint8_t SIG_X86_AESNI_DEC[48] = {
    0x48,0x31,0xc0,0x48,0x83,0xfa,0x60,0x0f,0x82,0x1b,0x01,0x00,0x00,0x55,0x48,0x89,
    0xe5,0x53,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57,0xc5,0xf8,0x77,0x4c,0x8b,0x65,
    0x10,0xc4,0xc1,0x7a,0x6f,0x08,0x48,0x83,0xc4,0x80,0x41,0x8b,0x58,0x0c,0x4c,0x8d
};
static const uint8_t SIG_X86_CC_SEAL_SSE[48] = {
    0x55,0x53,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57,0x41,0x51,0x48,0x81,0xec,0x40,
    0x01,0x00,0x00,0x48,0x8d,0x6c,0x24,0x20,0x48,0x83,0xe5,0xe0,0x49,0x8b,0x59,0x38,
    0x48,0x01,0xd3,0x4c,0x89,0x45,0x20,0x48,0x89,0x5d,0x28,0x48,0x89,0xd3,0x48,0x81
};
static const uint8_t SIG_X86_CC_SEAL_AVX2[48] = {
    0x55,0x53,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57,0x41,0x51,0x48,0x81,0xec,0x40,
    0x01,0x00,0x00,0x48,0x8d,0x6c,0x24,0x20,0x48,0x83,0xe5,0xe0,0x49,0x8b,0x59,0x38,
    0x48,0x01,0xd3,0x4c,0x89,0x45,0x20,0x48,0x89,0x5d,0x28,0x48,0x89,0xd3,0xc5,0xf8
};
static const uint8_t SIG_X86_CC_OPEN_SSE[48] = {
    0x55,0x53,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57,0x41,0x51,0x48,0x81,0xec,0x40,
    0x01,0x00,0x00,0x48,0x8d,0x6c,0x24,0x20,0x48,0x83,0xe5,0xe0,0x48,0x89,0xd3,0x4c,
    0x89,0x45,0x20,0x48,0x89,0x5d,0x28,0x48,0x81,0xfb,0x80,0x00,0x00,0x00,0x0f,0x86
};
static const uint8_t SIG_X86_CC_OPEN_AVX2[44] = {
    0x55,0x53,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57,0x41,0x51,0x48,0x81,0xec,0x40,
    0x01,0x00,0x00,0x48,0x8d,0x6c,0x24,0x20,0x48,0x83,0xe5,0xe0,0x48,0x89,0xd3,0x4c,
    0x89,0x45,0x20,0x48,0x89,0x5d,0x28,0xc5,0xf8,0x77,0xc5,0xfd
};
static const uint8_t SIG_X86_CTR32[48] = {
    0x48,0x83,0xfa,0x01,0x75,0x4a,0x41,0x0f,0x10,0x10,0x0f,0x10,0x1f,0x8b,0x91,0xf0,
    0x00,0x00,0x00,0x0f,0x10,0x01,0x0f,0x10,0x49,0x10,0x48,0x8d,0x49,0x20,0x0f,0x57,
    0xd0,0x66,0x0f,0x38,0xdc,0xd1,0xff,0xca,0x0f,0x10,0x09,0x48,0x8d,0x49,0x10,0x75
};

typedef size_t (*x86_aesni_fn)(const uint8_t *in, uint8_t *out, size_t len,
                               const void *key, uint8_t *ivec, uint64_t *xi, const void *htable);
typedef void (*x86_ctr32_fn)(const uint8_t *in, uint8_t *out, size_t blocks,
                             const void *key, const uint8_t *ivec);
typedef void (*x86_chacha_fn)(uint8_t *out, const uint8_t *in, size_t len,
                              const uint8_t *ad, size_t ad_len, void *data);

static x86_aesni_fn orig_x86_enc;
static x86_aesni_fn orig_x86_dec;
typedef void (*x86_vaes_fn)(const uint8_t *in, uint8_t *out, size_t len,
                            const void *key, void *ivec, const void *htable, void *xi);
static x86_vaes_fn orig_x86_vaes_enc, orig_x86_vaes_dec;
static x86_ctr32_fn orig_x86_ctr32_1;
static x86_ctr32_fn orig_x86_ctr32_n;
static x86_chacha_fn orig_x86_cc_seal_sse;
static x86_chacha_fn orig_x86_cc_seal_avx2;
static x86_chacha_fn orig_x86_cc_open_sse;
static x86_chacha_fn orig_x86_cc_open_avx2;

static void hook_x86_ctr32(const uint8_t *in, uint8_t *out, size_t blocks,
                           const void *key, const uint8_t *ivec)
{
    if (blocks == 1) {
        orig_x86_ctr32_1(in, out, blocks, key, ivec);
        return;
    }
    orig_x86_ctr32_n(in, out, blocks, key, ivec);
    size_t len = blocks * 16;
    /* Capture decrypted short (<96B) HTTP/1.1 messages skipped by aesni_gcm_decrypt. */
    if (len >= 16 && (memcmp(out, "HTTP/1.", 7) == 0 || is_http1_request(out, len)))
        emit_crypto('R', out, len, key);
}

static size_t hook_x86_enc(const uint8_t *in, uint8_t *out, size_t len,
                           const void *key, uint8_t *ivec, uint64_t *xi, const void *htable)
{
    if (len > 0) {
        if (inject_w3c && in == out)
            maybe_patch_rustls_traceparent((uint8_t *)in, len);
        emit_crypto('W', in, len, key);
    }
    if (len < 0x120)
        return 0;
    return orig_x86_enc(in, out, len, key, ivec, xi, htable);
}

static size_t hook_x86_dec(const uint8_t *in, uint8_t *out, size_t len,
                           const void *key, uint8_t *ivec, uint64_t *xi, const void *htable)
{
    if (len < 0x60)
        return 0;
    size_t r = orig_x86_dec(in, out, len, key, ivec, xi, htable);
    if (r > 0 && !(original_plaintext && nats_delivery(out, r)))
        emit_event('R', out, r, key);
    return r;
}

static void hook_x86_vaes_enc(const uint8_t *in, uint8_t *out, size_t len,
                             const void *key, void *ivec, const void *htable, void *xi)
{
    if (len > 0) {
        if (inject_w3c && in == out)
            maybe_patch_rustls_traceparent((uint8_t *)in, len);
        emit_crypto('W', in, len, key);
    }
    orig_x86_vaes_enc(in, out, len, key, ivec, htable, xi);
}

static void hook_x86_vaes_dec(const uint8_t *in, uint8_t *out, size_t len,
                             const void *key, void *ivec, const void *htable, void *xi)
{
    orig_x86_vaes_dec(in, out, len, key, ivec, htable, xi);
    if (len > 0)
        emit_crypto('R', out, len, key);
}

static void hook_x86_cc_seal_sse(uint8_t *out, const uint8_t *in, size_t len,
                                 const uint8_t *ad, size_t ad_len, void *data)
{
    if (len > 0) emit_chacha('W', in, len, ad, ad_len, data);
    orig_x86_cc_seal_sse(out, in, len, ad, ad_len, data);
}
static void hook_x86_cc_seal_avx2(uint8_t *out, const uint8_t *in, size_t len,
                                  const uint8_t *ad, size_t ad_len, void *data)
{
    if (len > 0) emit_chacha('W', in, len, ad, ad_len, data);
    orig_x86_cc_seal_avx2(out, in, len, ad, ad_len, data);
}
static void hook_x86_cc_open_sse(uint8_t *out, const uint8_t *in, size_t len,
                                 const uint8_t *ad, size_t ad_len, void *data)
{
    orig_x86_cc_open_sse(out, in, len, ad, ad_len, data);
    if (len > 0 && !(original_plaintext && nats_delivery(out, len)))
        emit_chacha('R', out, len, ad, ad_len, data);
}
static void hook_x86_cc_open_avx2(uint8_t *out, const uint8_t *in, size_t len,
                                  const uint8_t *ad, size_t ad_len, void *data)
{
    orig_x86_cc_open_avx2(out, in, len, ad, ad_len, data);
    if (len > 0 && !(original_plaintext && nats_delivery(out, len)))
        emit_chacha('R', out, len, ad, ad_len, data);
}

static uint8_t *find_unique_x86(uint8_t *base, size_t size, const uint8_t *sig, size_t sig_len)
{
    uint8_t *found = NULL;
    for (size_t i = 0; i + sig_len <= size; i++) {
        if (memcmp(base + i, sig, sig_len) == 0) {
            if (found) return NULL;
            found = base + i;
        }
    }
    return found;
}

/* 14-byte x86_64 absolute indirect jump: ff 25 00 00 00 00 <8-byte addr> */
static void write_jump14_x86(uint8_t *at, void *target)
{
    static const uint8_t jmp[6] = { 0xff, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t addr = (uint64_t)(uintptr_t)target;
    memcpy(at, jmp, 6);
    memcpy(at + 6, &addr, 8);
}

static int redirect_x86_entry(uint8_t *target_fn, void *hook_fn)
{
    long ps = sysconf(_SC_PAGESIZE);
    uintptr_t page = (uintptr_t)target_fn & ~((uintptr_t)ps - 1);
    size_t span = ((uintptr_t)(target_fn + 16) - page + (size_t)ps - 1) & ~((size_t)ps - 1);
    if (mprotect((void *)page, span, PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
        return 0;
    write_jump14_x86(target_fn, hook_fn);
    mprotect((void *)page, span, PROT_READ | PROT_EXEC);
    return 1;
}

static void *install_x86_trampoline(uint8_t *target_fn, size_t copy_off, size_t copy_len,
                                    void *hook_fn, uint8_t *tramp_slot)
{
    if (copy_len > 0)
        memcpy(tramp_slot, target_fn + copy_off, copy_len);
    write_jump14_x86(tramp_slot + copy_len, target_fn + copy_off + copy_len);
    return redirect_x86_entry(target_fn, hook_fn) ? tramp_slot : NULL;
}

static x86_vaes_fn install_x86_vaes(uint8_t *target_fn, x86_vaes_fn hook, uint8_t *slot)
{
    // push r12; mov 16(rsp), r12; vbroadcasti128 disp32(rip), ymm0
    static const uint8_t prefix[] = {0x41,0x54,0x4c,0x8b,0x64,0x24,0x10,0xc4,0xe2,0x7d,0x5a,0x05};
    if (memcmp(target_fn, prefix, sizeof prefix) != 0)
        return NULL;

    int32_t displacement;
    memcpy(&displacement, target_fn + 12, sizeof displacement);
    uint64_t table = (uintptr_t)(target_fn + 16) + displacement;

    // Replay the first two instructions, then load the original table via
    // r11 because the trampoline may be outside the 32-bit RIP-relative range.
    static const uint8_t movabs_r11[] = {0x49,0xbb};
    static const uint8_t broadcast_r11[] = {0xc4,0xc2,0x7d,0x5a,0x03};
    memcpy(slot, target_fn, 7);
    memcpy(slot + 7, movabs_r11, sizeof movabs_r11);
    memcpy(slot + 9, &table, sizeof table);
    memcpy(slot + 17, broadcast_r11, sizeof broadcast_r11);
    write_jump14_x86(slot + 22, target_fn + 16);
    return redirect_x86_entry(target_fn, (void *)hook) ? (x86_vaes_fn)slot : NULL;
}

struct x86_ctx {
    uint8_t *enc, *dec, *ctr32, *cc_seal_sse, *cc_seal_avx2, *cc_open_sse, *cc_open_avx2;
    uint8_t *vaes_enc, *vaes_dec;
};

static int scan_main_exe_x86(struct dl_phdr_info *info, size_t size, void *data)
{
    (void)size;
    /* First dl_iterate_phdr entry is always the main executable (dlpi_name is "" on glibc, argv[0] on musl). */
    struct x86_ctx *c = (struct x86_ctx *)data;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X)) {
            uint8_t *seg = (uint8_t *)(info->dlpi_addr + ph->p_vaddr);
            if (!c->enc) c->enc = find_unique_x86(seg, ph->p_filesz, SIG_X86_AESNI_ENC, 48);
            if (!c->dec) c->dec = find_unique_x86(seg, ph->p_filesz, SIG_X86_AESNI_DEC, 48);
            if (!c->ctr32) c->ctr32 = find_unique_x86(seg, ph->p_filesz, SIG_X86_CTR32, 48);
            if (!c->cc_seal_sse) c->cc_seal_sse = find_unique_x86(seg, ph->p_filesz, SIG_X86_CC_SEAL_SSE, 48);
            if (!c->cc_seal_avx2) c->cc_seal_avx2 = find_unique_x86(seg, ph->p_filesz, SIG_X86_CC_SEAL_AVX2, 48);
            if (!c->cc_open_sse) c->cc_open_sse = find_unique_x86(seg, ph->p_filesz, SIG_X86_CC_OPEN_SSE, 48);
            if (!c->cc_open_avx2) c->cc_open_avx2 = find_unique_x86(seg, ph->p_filesz, SIG_X86_CC_OPEN_AVX2, 44);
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
        ssize_t _ = raw_write(out_fd, buf, (size_t)i);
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

static uint64_t parse_hook_vaddr(const char *env, const char *key)
{
    if (!env || !env[0])
        return 0;
    size_t klen = strlen(key);
    const char *p = env;
    while (*p) {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            return (uint64_t)strtoull(p + klen + 1, NULL, 16);
        }
        const char *comma = strchr(p, ',');
        if (!comma)
            break;
        p = comma + 1;
    }
    return 0;
}

static uint8_t *resolve_exec_vaddr(struct dl_phdr_info *info, uint64_t vaddr)
{
    if (vaddr == 0)
        return NULL;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X)
            && vaddr >= ph->p_vaddr && vaddr < ph->p_vaddr + ph->p_filesz) {
            return (uint8_t *)(info->dlpi_addr + vaddr);
        }
    }
    return NULL;
}

#if defined(__aarch64__)
struct sqlite_phdr_ctx {
    uint8_t *prep2;
    uint8_t *step;
    uint8_t *reset;
    uint8_t *fin;
    uint8_t *exec;
};

static int resolve_sqlite_env_cb(struct dl_phdr_info *info, size_t size, void *data)
{
    (void)size;
    /* First dl_iterate_phdr entry is always the main executable (dlpi_name is "" on glibc, argv[0] on musl). */
    const char *env = getenv("RUST_AGENT_HOOK_OFFSETS");
    if (!env || !env[0])
        return 1;
    struct sqlite_phdr_ctx *ctx = (struct sqlite_phdr_ctx *)data;
    ctx->prep2 = resolve_exec_vaddr(info, parse_hook_vaddr(env, "sqlite3_prepare_v2"));
    ctx->step  = resolve_exec_vaddr(info, parse_hook_vaddr(env, "sqlite3_step"));
    ctx->reset = resolve_exec_vaddr(info, parse_hook_vaddr(env, "sqlite3_reset"));
    ctx->fin   = resolve_exec_vaddr(info, parse_hook_vaddr(env, "sqlite3_finalize"));
    ctx->exec  = resolve_exec_vaddr(info, parse_hook_vaddr(env, "sqlite3_exec"));
    return 1;
}
#endif

static int resolve_from_env_cb(struct dl_phdr_info *info, size_t size, void *data)
{
    (void)size;
    /* First dl_iterate_phdr entry is always the main executable (dlpi_name is "" on glibc, argv[0] on musl). */
    const char *env = getenv("RUST_AGENT_HOOK_OFFSETS");
    if (!env || !env[0])
        return 1;
#if defined(__aarch64__)
    struct phdr_ctx *ctx = (struct phdr_ctx *)data;
    ctx->enc     = resolve_exec_vaddr(info, parse_hook_vaddr(env, "aes_gcm_enc_kernel"));
    ctx->dec     = resolve_exec_vaddr(info, parse_hook_vaddr(env, "aes_gcm_dec_kernel"));
    ctx->ctr32   = resolve_exec_vaddr(info, parse_hook_vaddr(env, "aes_hw_ctr32_encrypt_blocks"));
    ctx->gmult   = resolve_exec_vaddr(info, parse_hook_vaddr(env, "gcm_gmult_clmul"));
    ctx->cc_seal = resolve_exec_vaddr(info, parse_hook_vaddr(env, "chacha20_poly1305_seal"));
    ctx->cc_open = resolve_exec_vaddr(info, parse_hook_vaddr(env, "chacha20_poly1305_open"));
#elif defined(__x86_64__)
    struct x86_ctx *ctx = (struct x86_ctx *)data;
    ctx->enc          = resolve_exec_vaddr(info, parse_hook_vaddr(env, "aesni_gcm_encrypt"));
    ctx->dec          = resolve_exec_vaddr(info, parse_hook_vaddr(env, "aesni_gcm_decrypt"));
    ctx->vaes_enc     = resolve_exec_vaddr(info, parse_hook_vaddr(env, "aes_gcm_enc_update_vaes_avx2"));
    ctx->vaes_dec     = resolve_exec_vaddr(info, parse_hook_vaddr(env, "aes_gcm_dec_update_vaes_avx2"));
    ctx->ctr32        = resolve_exec_vaddr(info, parse_hook_vaddr(env, "aes_hw_ctr32_encrypt_blocks"));
    ctx->cc_seal_sse  = resolve_exec_vaddr(info, parse_hook_vaddr(env, "chacha20_poly1305_seal_sse41"));
    ctx->cc_seal_avx2 = resolve_exec_vaddr(info, parse_hook_vaddr(env, "chacha20_poly1305_seal_avx2"));
    ctx->cc_open_sse  = resolve_exec_vaddr(info, parse_hook_vaddr(env, "chacha20_poly1305_open_sse41"));
    ctx->cc_open_avx2 = resolve_exec_vaddr(info, parse_hook_vaddr(env, "chacha20_poly1305_open_avx2"));
#else
    (void)data;
#endif
    return 1;
}

#if defined(__aarch64__) || defined(__x86_64__)
#include "broker_native.h"
#endif

__attribute__((constructor))
static void agent_tls_preload_init(void)
{
    const char *chat = getenv("RUST_AGENT_CAPTURE_CHAT");
    capture_chat = chat && !strcmp(chat, "1");
    const char *cli = getenv("RUST_AGENT_CLI_TRACE_ID");
    if (cli && strlen(cli) == 35 && strspn(cli, "0123456789abcdef") == 32 &&
        (!strcmp(cli + 32, "-01") || !strcmp(cli + 32, "-00"))) {
        memcpy(cli_trace, cli, 32);
        cli_flags = cli[34] == '1';
    }
    const char *inj = getenv("RUST_AGENT_INJECT_W3C");
    if (inj && inj[0] == '1')
        inject_w3c = 1;
    const char *bw = getenv("RUST_AGENT_BROKER_W3C");
    broker_w3c = inject_w3c && rust_agent_message_owner && bw && !strcmp(bw, "1");
    const char *portable = getenv("RUST_AGENT_BROKER_PORTABLE");
    portable_brokers = broker_w3c && portable && !strcmp(portable,"1");
    const char *d_ssl = getenv("RUST_AGENT_DISABLE_OPENSSL");
    if (d_ssl && d_ssl[0] == '1')
        enable_openssl = 0;
    const char *d_plain = getenv("RUST_AGENT_DISABLE_PLAIN");
    if (d_plain && d_plain[0] == '1')
        enable_plain = 0;
    const char *c_http = getenv("RUST_AGENT_CAPTURE_PLAIN_HTTP");
    if (c_http && c_http[0] == '1')
        capture_plain_http = 1;
    const char *d_pg = getenv("RUST_AGENT_DISABLE_POSTGRES");
    if (d_pg && d_pg[0] == '1')
        enable_postgres = 0;
    const char *d_mongo = getenv("RUST_AGENT_DISABLE_MONGODB");
    if (d_mongo && d_mongo[0] == '1')
        enable_mongodb = 0;
    enable_mqtt = !getenv("RUST_AGENT_DISABLE_MQTT");
    enable_tds = !getenv("RUST_AGENT_DISABLE_TDS");
    const char *d_cql = getenv("RUST_AGENT_DISABLE_CQL");
    if (d_cql && d_cql[0] == '1')
        enable_cql = 0;
    const char *d_ws = getenv("RUST_AGENT_DISABLE_WEBSOCKET");
    if (d_ws && d_ws[0] == '1')
        enable_websocket = 0;
    const char *d_lmdb = getenv("RUST_AGENT_DISABLE_LMDB");
    enable_lmdb = !d_lmdb || d_lmdb[0] != '1';
    const char *d_sq = getenv("RUST_AGENT_DISABLE_SQLITE");
    if (d_sq && d_sq[0] == '1')
        enable_sqlite = 0;
    const char *d_quic = getenv("RUST_AGENT_DISABLE_QUIC");
    if (d_quic && d_quic[0] == '1')
        enable_quic = 0;
    const char *d_dns = getenv("RUST_AGENT_DISABLE_DNS");
    if (d_dns && d_dns[0] == '1')
        enable_dns = 0;
    const char *d_panic = getenv("RUST_AGENT_DISABLE_PANIC");
    if (d_panic && d_panic[0] == '1')
        enable_panic = 0;
    const char *d_redis = getenv("RUST_AGENT_DISABLE_REDIS");
    if (d_redis && d_redis[0] == '1')
        enable_redis = 0;
    const char *d_mysql = getenv("RUST_AGENT_DISABLE_MYSQL");
    if (d_mysql && d_mysql[0] == '1')
        enable_mysql = 0;
    const char *d_nats = getenv("RUST_AGENT_DISABLE_NATS");
    if (d_nats && d_nats[0] == '1')
        enable_nats = 0;
    const char *d_kafka = getenv("RUST_AGENT_DISABLE_KAFKA");
    if (d_kafka && d_kafka[0] == '1')
        enable_kafka = 0;
    const char *d_rabbitmq = getenv("RUST_AGENT_DISABLE_RABBITMQ");
    if (d_rabbitmq && d_rabbitmq[0] == '1')
        enable_rabbitmq = 0;
    const char *d_grpc = getenv("RUST_AGENT_DISABLE_GRPC");
    if (d_grpc && d_grpc[0] == '1')
        enable_h2c = 0;
    const char *d_rustls = getenv("RUST_AGENT_DISABLE_RUSTLS");
    if (d_rustls && d_rustls[0] == '1')
        enable_rustls = 0;
    const char *d_crash = getenv("RUST_AGENT_DISABLE_CRASH_HANDLER");
    if (d_crash && d_crash[0] == '1')
        enable_crash_handler = 0;
    const char *path = getenv("RUST_AGENT_TLS_EVENTS");
    if (!path || !path[0])
        return;
    /* Open non-blocking if FIFO/pipe so a slow consumer never stalls the application. */
    out_fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NONBLOCK, 0600);
    if (out_fd < 0)
        return;
    const char *bin_ev = getenv("RUST_AGENT_BINARY_EVENTS");
    if (bin_ev && bin_ev[0] == '1') {
        enable_binary_events = 1;
        tls_start_rings();
    }
    if (enable_crash_handler)
        install_crash_markers();
#if defined(__aarch64__) || defined(__x86_64__)
    if (broker_w3c && (enable_kafka || (enable_nats && enable_rustls)))
        dl_iterate_phdr(native_brokers, NULL);
#endif
    const char *only = getenv("RUST_AGENT_BROKER_SYMBOLS_ONLY");
    if (portable_brokers || !enable_rustls || (broker_w3c && only && !strcmp(only,"1")))
        return;
    const char *hook_env = getenv("RUST_AGENT_HOOK_OFFSETS");
#if defined(__aarch64__)
    struct phdr_ctx ctx = { 0 };
    if (hook_env && hook_env[0])
        dl_iterate_phdr(resolve_from_env_cb, &ctx);
    else
        dl_iterate_phdr(scan_main_exe, &ctx);
    if ((ctx.enc && ctx.dec) || (ctx.cc_seal && ctx.cc_open)) {
        uint8_t *tramp = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (tramp != MAP_FAILED) {
            if (ctx.enc && ctx.dec) {
                orig_enc = (gcm_kernel_fn)install_trampoline(ctx.enc, (void *)hook_enc, tramp);
                orig_dec = (gcm_kernel_fn)install_trampoline(ctx.dec, (void *)hook_dec, tramp + 64);
                if (ctx.ctr32 && ctx.gmult) {
                    orig_gmult = (arm64_gmult_fn)install_trampoline(ctx.gmult, (void *)hook_gmult, tramp + 128);
                    orig_ctr32 = (arm64_ctr32_fn)install_trampoline(ctx.ctr32, (void *)hook_ctr32, tramp + 320);
                }
            }
            if (ctx.cc_seal && ctx.cc_open) {
                orig_chacha_seal = (chacha_fn)install_trampoline(ctx.cc_seal, (void *)hook_chacha_seal, tramp + 192);
                orig_chacha_open = (chacha_fn)install_trampoline(ctx.cc_open, (void *)hook_chacha_open, tramp + 256);
            }
        }
    }
    if (enable_sqlite && hook_env && hook_env[0]) {
        struct sqlite_phdr_ctx sctx = { 0, 0, 0, 0, 0 };
        dl_iterate_phdr(resolve_sqlite_env_cb, &sctx);
        if (sctx.prep2 || sctx.step || sctx.exec) {
            uint8_t *stramp = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (stramp != MAP_FAILED) {
                if (sctx.prep2)
                    real_sqlite3_prepare_v2 = (sqlite3_prepare_v2_fn)install_trampoline(sctx.prep2, (void *)sqlite3_prepare_v2, stramp);
                if (sctx.step)
                    real_sqlite3_step = (sqlite3_step_fn)install_trampoline(sctx.step, (void *)sqlite3_step, stramp + 64);
                if (sctx.reset)
                    real_sqlite3_reset = (sqlite3_reset_fn)install_trampoline(sctx.reset, (void *)sqlite3_reset, stramp + 128);
                if (sctx.fin)
                    real_sqlite3_finalize = (sqlite3_finalize_fn)install_trampoline(sctx.fin, (void *)sqlite3_finalize, stramp + 192);
                if (sctx.exec)
                    real_sqlite3_exec = (sqlite3_exec_fn)install_trampoline(sctx.exec, (void *)sqlite3_exec, stramp + 256);
            }
        }
    }
#elif defined(__x86_64__)
    struct x86_ctx ctx = {0};
    if (hook_env && hook_env[0])
        dl_iterate_phdr(resolve_from_env_cb, &ctx);
    else
        dl_iterate_phdr(scan_main_exe_x86, &ctx);
    if (ctx.enc || ctx.dec || ctx.ctr32 || ctx.vaes_enc || ctx.vaes_dec ||
        ctx.cc_seal_sse || ctx.cc_seal_avx2 || ctx.cc_open_sse || ctx.cc_open_avx2) {
        uint8_t *tramp = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (tramp != MAP_FAILED) {
            if (ctx.enc)
                orig_x86_enc = (x86_aesni_fn)install_x86_trampoline(ctx.enc, 16, 0, (void *)hook_x86_enc, tramp);
            if (ctx.dec)
                orig_x86_dec = (x86_aesni_fn)install_x86_trampoline(ctx.dec, 13, 4, (void *)hook_x86_dec, tramp + 64);
            if (ctx.vaes_enc)
                orig_x86_vaes_enc = install_x86_vaes(ctx.vaes_enc, hook_x86_vaes_enc, tramp + 448);
            if (ctx.vaes_dec)
                orig_x86_vaes_dec = install_x86_vaes(ctx.vaes_dec, hook_x86_vaes_dec, tramp + 512);
            if (ctx.ctr32) {
                orig_x86_ctr32_n = (x86_ctr32_fn)(ctx.ctr32 + 0x50);
                orig_x86_ctr32_1 = (x86_ctr32_fn)install_x86_trampoline(ctx.ctr32, 6, 13, (void *)hook_x86_ctr32, tramp + 384);
            }
            if (ctx.cc_seal_sse)
                orig_x86_cc_seal_sse = (x86_chacha_fn)install_x86_trampoline(ctx.cc_seal_sse, 0, 19, (void *)hook_x86_cc_seal_sse, tramp + 128);
            if (ctx.cc_seal_avx2)
                orig_x86_cc_seal_avx2 = (x86_chacha_fn)install_x86_trampoline(ctx.cc_seal_avx2, 0, 19, (void *)hook_x86_cc_seal_avx2, tramp + 192);
            if (ctx.cc_open_sse)
                orig_x86_cc_open_sse = (x86_chacha_fn)install_x86_trampoline(ctx.cc_open_sse, 0, 19, (void *)hook_x86_cc_open_sse, tramp + 256);
            if (ctx.cc_open_avx2)
                orig_x86_cc_open_avx2 = (x86_chacha_fn)install_x86_trampoline(ctx.cc_open_avx2, 0, 19, (void *)hook_x86_cc_open_avx2, tramp + 320);
        }
    }
#endif
}
