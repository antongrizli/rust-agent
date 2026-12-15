/*
 * Lock-free per-thread SPSC ring buffers and TLS1 binary batch writer for libtls_preload.so.
 * Eliminates snprintf, byte-by-byte hex escaping, and synchronous write() syscalls
 * from instrumented application worker threads.
 */
#ifndef RUST_AGENT_TLS_RINGS_H
#define RUST_AGENT_TLS_RINGS_H

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define TLS_LANES 32
#define TLS_RING_CAP 256
#define TLS_BATCH_SIZE 65536

struct tls_ring_item {
    uint64_t ts;
    uint64_t key;
    uint32_t total_len;
    uint16_t cap_len;
    uint8_t dir;
    uint8_t has_ctx;
    uint8_t flags;
    char trace_id[32];
    char span_id[16];
    uint8_t payload[CAP];
};

struct tls_lane {
    _Alignas(128) _Atomic unsigned head;
    _Atomic int claimed;
    _Alignas(128) _Atomic unsigned tail;
    struct tls_ring_item *items; /* lazily mmap'd on first claim */
};

static struct tls_lane tls_lanes[TLS_LANES];
static __thread struct tls_lane *tls_local_lane;
static pthread_key_t tls_lane_key;
static pthread_t tls_writer_thread;
static _Atomic unsigned long tls_ring_dropped;
static _Atomic int tls_ring_stopping;
static _Atomic int tls_ring_active;
static pid_t tls_ring_owner;

static void tls_release_lane(void *p)
{
    struct tls_lane *q = (struct tls_lane *)p;
    tls_local_lane = NULL;
    atomic_store_explicit(&q->claimed, 0, memory_order_release);
}

static struct tls_lane *tls_claim_lane(void)
{
    for (unsigned i = 0; i < TLS_LANES; i++) {
        struct tls_lane *q = &tls_lanes[i];
        int free_slot = 0;
        if (!atomic_compare_exchange_strong(&q->claimed, &free_slot, 1))
            continue;
        if (!q->items) {
            size_t bytes = sizeof(struct tls_ring_item) * TLS_RING_CAP;
            void *mem = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (mem == MAP_FAILED) {
                atomic_store_explicit(&q->claimed, 0, memory_order_release);
                return NULL;
            }
            q->items = (struct tls_ring_item *)mem;
        }
        if (pthread_setspecific(tls_lane_key, q)) {
            tls_release_lane(q);
            return NULL;
        }
        return tls_local_lane = q;
    }
    return NULL;
}

static int tls_enqueue_binary(char dir, uint64_t ts, const void *key,
                              const uint8_t *buf, size_t total_len,
                              int has_ctx, const char *tid, const char *sid,
                              uint8_t flags)
{
    if (!atomic_load_explicit(&tls_ring_active, memory_order_acquire) ||
        tls_ring_owner != getpid() ||
        atomic_load_explicit(&tls_ring_stopping, memory_order_relaxed))
        return 0;
    struct tls_lane *q = tls_local_lane ? tls_local_lane : tls_claim_lane();
    if (!q || !q->items) {
        atomic_fetch_add_explicit(&tls_ring_dropped, 1, memory_order_relaxed);
        return 1;
    }
    unsigned pos = atomic_load_explicit(&q->head, memory_order_relaxed);
    unsigned tail = atomic_load_explicit(&q->tail, memory_order_acquire);
    if (pos - tail >= TLS_RING_CAP) {
        atomic_fetch_add_explicit(&tls_ring_dropped, 1, memory_order_relaxed);
        return 1;
    }
    struct tls_ring_item *r = &q->items[pos & (TLS_RING_CAP - 1)];
    size_t cap = total_len > CAP ? CAP : total_len;
    r->ts = ts;
    r->key = (uint64_t)(uintptr_t)key;
    r->total_len = (uint32_t)total_len;
    r->cap_len = (uint16_t)cap;
    r->dir = (uint8_t)dir;
    r->has_ctx = (uint8_t)(has_ctx ? 1 : 0);
    r->flags = flags;
    if (has_ctx) {
        memcpy(r->trace_id, tid, 32);
        memcpy(r->span_id, sid, 16);
    }
    memcpy(r->payload, buf, cap);
    atomic_store_explicit(&q->head, pos + 1, memory_order_release);
    return 1;
}

static size_t tls_encode_frame(uint8_t *dst, const struct tls_ring_item *r)
{
    /* TLS1 header: 32 bytes LE + optional 48 bytes ctx + cap_len raw bytes. */
    dst[0] = 0x1e;
    dst[1] = 'T';
    dst[2] = 'L';
    dst[3] = '1';
    dst[4] = r->dir;
    dst[5] = r->has_ctx;
    dst[6] = r->flags;
    dst[7] = 0;
    memcpy(dst + 8, &r->ts, 8);
    memcpy(dst + 16, &r->key, 8);
    memcpy(dst + 24, &r->total_len, 4);
    memcpy(dst + 28, &r->cap_len, 2);
    dst[30] = 0;
    dst[31] = 0;
    size_t off = 32;
    if (r->has_ctx) {
        memcpy(dst + off, r->trace_id, 32);
        off += 32;
        memcpy(dst + off, r->span_id, 16);
        off += 16;
    }
    memcpy(dst + off, r->payload, r->cap_len);
    return off + r->cap_len;
}

static int tls_write_batch(const uint8_t *buf, size_t len)
{
    while (len) {
        ssize_t n = raw_write(out_fd, buf, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (atomic_load_explicit(&tls_ring_stopping, memory_order_acquire))
                return 0;
            struct pollfd pfd = {.fd = out_fd, .events = POLLOUT};
            int rc = poll(&pfd, 1, 20);
            if (rc < 0 && errno != EINTR)
                return 0;
            if (rc > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)))
                return 0;
            continue;
        }
        if (n <= 0)
            return 0;
        buf += n;
        len -= (size_t)n;
    }
    return 1;
}

static void *tls_flush_loop(void *unused)
{
    (void)unused;
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &blocked, NULL);
    uint8_t *batch = (uint8_t *)mmap(NULL, TLS_BATCH_SIZE, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (batch == MAP_FAILED) {
        atomic_store(&tls_ring_stopping, 1);
        return NULL;
    }
    /* Only the runner opts into mixed text/TLS1 frames. Keep formatting
       off the application threads and send cumulative counts on changes. */
    const int report_drops = getenv("RUST_AGENT_RING_STATS") != NULL;
    unsigned long last_drops = 0;
    for (;;) {
        int done = atomic_load_explicit(&tls_ring_stopping, memory_order_acquire);
        unsigned heads[TLS_LANES] = {0};
        unsigned tails[TLS_LANES] = {0};
        unsigned active_idx[TLS_LANES];
        unsigned orig_idx[TLS_LANES];
        unsigned active_n = 0;
        for (unsigned i = 0; i < TLS_LANES; i++) {
            struct tls_lane *q = &tls_lanes[i];
            if (!q->items)
                continue;
            unsigned t = atomic_load_explicit(&q->tail, memory_order_relaxed);
            unsigned h = atomic_load_explicit(&q->head, memory_order_acquire);
            if (h != t) {
                tails[i] = t;
                heads[i] = h;
                active_idx[active_n] = i;
                orig_idx[active_n] = i;
                active_n++;
            }
        }
        unsigned orig_n = active_n;
        unsigned total = 0;
        size_t used = 0;
        if (report_drops) {
            unsigned long drops = atomic_load_explicit(&tls_ring_dropped, memory_order_relaxed);
            if (drops != last_drops) {
                used = (size_t)snprintf((char *)batch, TLS_BATCH_SIZE, "RING_DROPPED %lu\n", drops);
                last_drops = drops;
            }
        }
        /* K-way merge by monotonic timestamp across active lanes to preserve causal R->W order. */
        while (total < 256 && active_n > 0) {
            unsigned best_pos = 0;
            unsigned best_lane = active_idx[0];
            uint64_t best_ts = tls_lanes[best_lane].items[tails[best_lane] & (TLS_RING_CAP - 1)].ts;
            for (unsigned k = 1; k < active_n; k++) {
                unsigned ln = active_idx[k];
                uint64_t ts = tls_lanes[ln].items[tails[ln] & (TLS_RING_CAP - 1)].ts;
                if (ts < best_ts) {
                    best_ts = ts;
                    best_lane = ln;
                    best_pos = k;
                }
            }
            const struct tls_ring_item *it =
                &tls_lanes[best_lane].items[tails[best_lane] & (TLS_RING_CAP - 1)];
            size_t need = 32 + (it->has_ctx ? 48 : 0) + it->cap_len;
            if (TLS_BATCH_SIZE - used < need) {
                if (!tls_write_batch(batch, used))
                    goto failed;
                used = 0;
            }
            used += tls_encode_frame(batch + used, it);
            tails[best_lane]++;
            total++;
            if (tails[best_lane] == heads[best_lane]) {
                active_idx[best_pos] = active_idx[--active_n];
            }
        }
        for (unsigned k = 0; k < orig_n; k++) {
            unsigned ln = orig_idx[k];
            atomic_store_explicit(&tls_lanes[ln].tail, tails[ln], memory_order_release);
        }
        if (used && !tls_write_batch(batch, used))
            goto failed;
        if (done && !total)
            break;
        if (!done && total < 32) {
            struct timespec ts = {.tv_sec = 0, .tv_nsec = 500000};
            nanosleep(&ts, NULL);
        }
    }
    munmap(batch, TLS_BATCH_SIZE);
    return NULL;
failed:
    atomic_store(&tls_ring_stopping, 1);
    munmap(batch, TLS_BATCH_SIZE);
    return NULL;
}

static void tls_finish_rings(void)
{
    if (tls_ring_owner != getpid() || !atomic_load(&tls_ring_active))
        return;
    atomic_store_explicit(&tls_ring_stopping, 1, memory_order_release);
    pthread_join(tls_writer_thread, NULL);
}

static void tls_start_rings(void)
{
    if (out_fd < 0)
        return;
    if (pthread_key_create(&tls_lane_key, tls_release_lane))
        return;
    tls_ring_owner = getpid();
    if (!pthread_create(&tls_writer_thread, NULL, tls_flush_loop, NULL)) {
        atomic_store_explicit(&tls_ring_active, 1, memory_order_release);
        atexit(tls_finish_rings);
    }
}

#endif
