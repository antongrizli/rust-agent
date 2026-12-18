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
#define TLS_FRAME_MAX (80u + CAP)
#define TLS_RING_BYTES (256u * TLS_FRAME_MAX + 1u)
#define TLS_BATCH_SIZE 65536

/* Keep one byte free to distinguish full from empty. A frame
 * crossing the physical end stays contiguous in a single-frame extension.
 * Its full length counts against capacity, so the next start skips the
 * corresponding prefix and unread frames are never overwritten. */
static inline unsigned tls_advance(unsigned pos, unsigned need)
{
    pos += need;
    return pos >= TLS_RING_BYTES ? pos - TLS_RING_BYTES : pos;
}

_Static_assert(TLS_FRAME_MAX <= TLS_RING_BYTES && TLS_FRAME_MAX <= TLS_BATCH_SIZE,
               "frame must fit both buffers");

struct tls_lane {
    _Alignas(128) _Atomic unsigned head;
    _Atomic int claimed;
    _Alignas(128) _Atomic unsigned tail;
    uint8_t *items; /* lazily mmap'd on first claim */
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
            size_t bytes = TLS_RING_BYTES + TLS_FRAME_MAX;
            void *mem = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (mem == MAP_FAILED) {
                atomic_store_explicit(&q->claimed, 0, memory_order_release);
                return NULL;
            }
            q->items = mem;
        }
        if (pthread_setspecific(tls_lane_key, q)) {
            tls_release_lane(q);
            return NULL;
        }
        return tls_local_lane = q;
    }
    return NULL;
}

static int tls_enqueue_owned(const char *request_sid, char dir, uint64_t ts, const void *key,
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
    uint16_t cap = total_len > CAP ? CAP : (uint16_t)total_len;
    /* An SDK write can also carry the request ID restored by Tokio.
     * Keep the two identities atomic even if another ring overflows. */
    unsigned extra = ((dir == 'N' && has_ctx) || (dir == 'T' && !has_ctx)) && request_sid ? 16 : 0;
    // A task token uses space otherwise reserved for the 48-byte W3C context.
    if (has_ctx && cap > CAP - extra) cap = CAP - extra;
    unsigned off = has_ctx ? 80u : 32u;
    unsigned need = off + cap + extra;
    unsigned available = (tail > pos ? tail : tail + TLS_RING_BYTES) - pos;
    if (need >= available) {
        atomic_fetch_add_explicit(&tls_ring_dropped, 1, memory_order_relaxed);
        return 1;
    }
    /* Store the final TLS1 wire image once. No alignment requirement. */
    uint8_t *dst = q->items + pos;
    uint64_t id = (uintptr_t)key;
    uint32_t len = (uint32_t)total_len;
    memcpy(dst, "\036TL1", 4);
    /* Byte 7 marks a broker read (1), SDK write (2), or SDK write
     * with a 16-byte request SID at the end of the captured data (3),\n     * or an unbound background write with a local task ID suffix (4). */
    dst[4] = (uint8_t)(dir == 'B' ? 'R' : (dir == 'N' || dir == 'T') ? 'W' : dir);
    dst[5] = has_ctx != 0;
    dst[6] = flags;
    dst[7] = extra ? (dir == 'T' ? 4 : 3) : dir == 'N' ? 2 : dir == 'B';
    memcpy(dst + 8, &ts, 8);
    memcpy(dst + 16, &id, 8);
    memcpy(dst + 24, &len, 4);
    uint16_t frame_len = cap + extra;
    memcpy(dst + 28, &frame_len, 2);
    dst[30] = dst[31] = 0;
    if (has_ctx) {
        memcpy(dst + 32, tid, 32);
        memcpy(dst + 64, sid, 16);
    }
    if (cap)
        memcpy(dst + off, buf, cap);
    if (extra)
        memcpy(dst + off + cap, request_sid, extra);
    atomic_store_explicit(&q->head, tls_advance(pos, need), memory_order_release);
    return 1;
}

static inline const uint8_t *tls_frame_at(unsigned lane, unsigned tail)
{
    return tls_lanes[lane].items + tail;
}

static inline uint64_t tls_frame_ts(unsigned lane, unsigned tail)
{
    uint64_t ts;
    memcpy(&ts, tls_frame_at(lane, tail) + 8, sizeof(ts));
    return ts;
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
            /* Acquire head before observing the lazily published items pointer. */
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
            uint64_t best_ts = tls_frame_ts(best_lane, tails[best_lane]);
            for (unsigned k = 1; k < active_n; k++) {
                unsigned ln = active_idx[k];
                uint64_t ts = tls_frame_ts(ln, tails[ln]);
                if (ts < best_ts) {
                    best_ts = ts;
                    best_lane = ln;
                    best_pos = k;
                }
            }
            const uint8_t *frame = tls_frame_at(best_lane, tails[best_lane]);
            uint16_t cap;
            memcpy(&cap, frame + 28, sizeof(cap));
            unsigned need = (frame[5] ? 80u : 32u) + cap;
            if (TLS_BATCH_SIZE - used < need) {
                if (!tls_write_batch(batch, used))
                    goto failed;
                used = 0;
            }
            memcpy(batch + used, frame, need);
            used += need;
            tails[best_lane] = tls_advance(tails[best_lane], need);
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
