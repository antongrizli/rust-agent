/* Unit tests for tls_rings.h: k-way monotonic ts merge across lanes + no inactive-lane replay. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CAP 4096
static int out_fd = -1;
static inline ssize_t raw_write(int fd, const void *buf, size_t len)
{
    return (ssize_t)syscall(SYS_write, fd, buf, len);
}

#include "tls_rings.h"
#include "peer_cache.h"
#include "http_status.h"
#include "chat_http.h"
#include "h2_vectored.h"
#include "cql_rows.h"
#include "quic_ids.h"

struct worker_arg {
    uint64_t ts1;
    uint64_t ts2;
    const char *msg1;
    const char *msg2;
};

static pthread_barrier_t both_claimed;

static void *worker_fn(void *p)
{
    struct worker_arg *a = (struct worker_arg *)p;
    const char *tid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const char *sid = "1111111111111111";
    struct tls_lane *lane = tls_claim_lane();
    assert(lane != NULL);
    /* Force the first header across the boundary and the second into the prefix. */
    atomic_store(&lane->tail, TLS_RING_BYTES - 7);
    atomic_store(&lane->head, TLS_RING_BYTES - 7);
    pthread_barrier_wait(&both_claimed);
    assert(tls_enqueue_owned(NULL, a->ts1 == 1000 ? 'B' : 'R', a->ts1, (const void *)0x100000004ULL,
                              (const uint8_t *)a->msg1, strlen(a->msg1), 1, tid, sid, 1) == 1);
    assert(tls_enqueue_owned(NULL, 'W', a->ts2, (const void *)0x100000004ULL,
                              (const uint8_t *)a->msg2, strlen(a->msg2), 0, NULL, NULL, 0) == 1);
    return NULL;
}

static void test_peer_identity(void)
{
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    int fd = pair[0];
    assert(fd < 4096);
    uint64_t cookie = peer_socket_cookie(fd);
    assert(!peer_cache_hit(fd, 0));
    peer_cache_store(fd, cookie);
    if (cookie != 0) {
        assert(peer_cache_hit(fd, peer_socket_cookie(fd)));
        /* Replace the socket without invoking an interposed close. */
        assert(dup2(pair[1], fd) == fd);
        assert(!peer_cache_hit(fd, peer_socket_cookie(fd)));
    }
    peer_cache_store(fd, 0);
    assert(!peer_cache_hit(fd, cookie));
    close(fd);
    close(pair[1]);
}

/* Short events can burst beyond 256 entries without a concurrent reader.
 * Repeated passes cross the end in both the payload and the header. */
static void test_short_bursts(struct tls_lane *lane)
{
    uint8_t bytes[128];
    for (unsigned round = 0; round < 8; round++) {
        unsigned start = atomic_load(&lane->tail);
        for (unsigned i = 0; i < 4096; i++) {
            memset(bytes, i, sizeof(bytes));
            assert(tls_enqueue_owned(NULL, 'R', i, NULL, bytes, 1 + i % sizeof(bytes),
                                      0, NULL, NULL, 0));
        }
        assert(!atomic_load(&tls_ring_dropped));
        for (unsigned i = 0; i < 4096; i++) {
            unsigned len = 1 + i % sizeof(bytes);
            const uint8_t *frame = tls_frame_at(0, start);
            assert(tls_frame_ts(0, start) == i);
            memset(bytes, i, sizeof(bytes));
            assert(!memcmp(frame + 32, bytes, len));
            start = tls_advance(start, 32 + len);
        }
        assert(start == atomic_load(&lane->head));
        atomic_store(&lane->tail, start);
    }
    atomic_store(&lane->head, 0);
    atomic_store(&lane->tail, 0);
}

static void test_quic_ids(void)
{
    uint8_t dst[42];
    const uint8_t handshake[] = {0xe0,0,0,0,1,2,10,11,1,20,0x40,90,1};
    for (size_t n = 0; n < sizeof(handshake); ++n)
        assert(!quic_ids(dst, handshake, n));
    assert(quic_ids(dst, handshake, sizeof(handshake)) == 5);
    assert(!memcmp(dst, (uint8_t[]){2,1,10,11,20}, 5));
    assert(quic_ids(dst, (uint8_t[]){0x21,10,11,0,1}, 5) == 4);
    assert(!memcmp(dst, (uint8_t[]){2,0,10,11}, 4));
    assert(!quic_ids(dst, (uint8_t[13]){[8]=23, [9]=3, [10]=3}, 13));
    assert(!quic_ids(dst, (uint8_t[]){0x17,3,3,0,40}, 5));
}

static void test_split_status(void)
{
    const uint8_t response[] = "HTTP/1.1 503 Busy\r\nSECRET";
    uint8_t out[12];
    for (size_t split = 1; split < 12; split++) {
        unsigned state = 0;
        assert(status_fragment(&state, response, split, out) == 1);
        assert(status_fragment(&state, response + split, sizeof(response) - split, out) == 2);
        assert(!memcmp(out, response, 12) && !state);
    }
    unsigned state = 0;
    assert(!status_fragment(&state, response, 12, out));
    assert(status_fragment(&state, response, 9, out) == 1);
    assert(status_fragment(&state, response + 9, 1, out) == 1);
    assert(!status_fragment(&state, (const uint8_t *)"xx", 2, out) && !state);
}

static void test_cql_rows(void)
{
    uint8_t frames[6401] = {0x84, 0, 0, 1, 8, 0, 0, 0x18, 0x57, 0, 0, 0, 2};
    memcpy(frames + 13, "SECRET_row", 10);
    memcpy(frames + 6240, (uint8_t[]){0x84, 0, 0, 0, 8, 0, 0, 0, 152, 0, 0, 0, 2}, 13);
    uint8_t out[CAP];
    assert(compact_cql_rows(frames, sizeof(frames), out, CAP) == 26);
    assert(out[3] == 1 && out[8] == 4 && out[12] == 2 && out[16] == 0 && out[21] == 4);
    assert(!memmem(out, 26, "SECRET", 6));
    assert(!compact_cql_rows(frames, sizeof(frames) - 1, out, CAP));
    assert(!compact_cql_rows(frames, sizeof(frames), out, 25));
    frames[1] = 1;
    assert(!compact_cql_rows(frames, sizeof(frames), out, CAP));
}

static void test_h2_retry(void)
{
    uint8_t frame[] = {0,0,17,1,4,0,0,0,1,0x83};
    uint8_t buf[CAP] = {0};
    memcpy(buf, frame, 10);
    memcpy(buf + 10, "application/grpc", 16);
    assert(tonic_headers(buf, 26));
    assert(!tonic_headers(buf, 25));
    memcpy(buf + 26, "traceparent", 11);
    buf[2] = 28;
    assert(!tonic_headers(buf, 37));
    for (size_t split = 1; split < 95; split++) {
        struct h2_retry s = {.cookie = 1, .original = 26, .length = {0,0,86}};
        memset(s.field, 'X', 69);
        uint8_t full[CAP], retry[CAP];
        assert(h2_retry_data(&s, buf, 26, full) == 95);
        ssize_t used = h2_progress(&s, split);
        assert(used > 0 && used < 26);
        size_t n = h2_retry_data(&s, buf + used, 26 - used, retry);
        assert(n == 95 - split && !memcmp(retry, full + split, n));
        assert(h2_progress(&s, n) + used == 26 && !s.cookie);
    }
}

static void test_vectored_http1(void)
{
    const uint8_t req[] = "POST / HTTP/1.1\r\nHost: local\r\n\r\nbody";
    size_t prefix = sizeof(req) - 1 - 8;
    const uint8_t supplied[] = "GET / HTTP/1.1\r\nTraceParent: existing\r\n\r\n";
    assert(http1_insert_at(req, sizeof(req)-1) == prefix);
    assert(!http1_insert_at(req, prefix+3));
    assert(!http1_insert_at(supplied, sizeof(supplied)-1));
    uint8_t wire[CAP], retry[CAP];
    memcpy(wire, req, prefix);
    memset(wire + prefix, 'X', 69);
    for (size_t split = 1; split < prefix + 69; ++split) {
        struct h2_retry state = {0};
        ssize_t used = vectored_progress(&state, 42, wire, prefix, split);
        assert(used > 0 && (size_t)used < prefix);
        size_t n = h2_retry_data(&state, req + used, sizeof(req) - 1 - used, retry);
        assert(n == prefix + 69 - split && !memcmp(retry, wire + split, n));
        assert(h2_progress(&state, n) + used == (ssize_t)prefix && !state.cookie);
    }
}

#include <stdlib.h>
#include "lmdb_commit.h"

static void test_lmdb_commit(void)
{
    char dir[] = "/tmp/lmdb-test-XXXXXX", path[80];
    assert(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/data.mdb", dir);
    int fd = open(path, O_CREAT | O_WRONLY | O_DSYNC, 0600);
    assert(fd >= 0);
    assert(lmdb_meta_write(fd, 120, 32));
    assert(lmdb_meta_write(fd, 120, 4128));
    assert(!lmdb_meta_write(fd, 119, 32));
    assert(!lmdb_meta_write(fd, 120, 4096));
    close(fd);
    fd = open(path, O_WRONLY);
    assert(fd >= 0 && !lmdb_meta_write(fd, 120, 32));
    close(fd);
    assert(unlink(path) == 0 && rmdir(dir) == 0);
    assert(!lmdb_meta_write(-1, 120, 32));
}

int main(void)
{
    test_lmdb_commit();
    const uint8_t chat[] = "POST /v1/chat/completions?x=a HTTP/1.1\r\n";
    assert(chat_post(chat, sizeof(chat)-1));
    for (size_t i=0; i<29; ++i) assert(!chat_post(chat,i));
    const uint8_t unrelated[] = "POST /other?x=/chat/completions HTTP/1.1\r\n";
    assert(!chat_post(unrelated, sizeof(unrelated)-1));
    const uint8_t headers[] = "POST /v1/traces HTTP/1.1\r\nContent-Type: application/x-protobuf\r\n\r\n";
    for (size_t split=1; split < sizeof headers-1; ++split) {
        unsigned state = header_fragment(0, headers, split);
        assert(state && !header_fragment(state, headers+split, sizeof headers-1-split));
    }
    assert(!header_fragment(4, headers, 1));
    test_h2_retry();
    test_vectored_http1();
    test_cql_rows();
    test_split_status();
    test_quic_ids();
    test_peer_identity();
    int pfd[2];
    assert(pipe(pfd) == 0);
    out_fd = pfd[1];

    /* Enable enqueue before starting flusher so all 4 items across 2 lanes are merged in 1 pass. */
    assert(pthread_key_create(&tls_lane_key, tls_release_lane) == 0);
    tls_ring_owner = getpid();
    atomic_store_explicit(&tls_ring_active, 1, memory_order_release);

    /* Leave lane 0 allocated & empty (regression check: inactive lane must not replay). */
    struct tls_lane *lane = tls_claim_lane();
    assert(lane != NULL);
    test_short_bursts(lane);
    /* Simulate a full lane. No stale payload may be replayed. */
    uint8_t payload[CAP + 1];
    memset(payload, 0xab, sizeof(payload));
    const char *tid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const char *sid = "1111111111111111";
    assert(tls_enqueue_owned(sid, 'T', 1, NULL, payload, CAP, 0, NULL, NULL, 0));
    assert(lane->items[4] == 'W' && lane->items[5] == 0 && lane->items[7] == 4);
    assert(!memcmp(lane->items + 32, payload, CAP));
    assert(!memcmp(lane->items + 32 + CAP, sid, 16));
    assert(atomic_load(&lane->head) == 32 + CAP + 16);
    atomic_store(&lane->head, 0);
    for (unsigned i = 0; i < 256; i++)
        assert(tls_enqueue_owned(i == 1 ? "2222222222222222" : NULL,
                                 i > 1 ? 'W' : 'N', i, NULL, payload, sizeof(payload), 1, tid, sid, 1));
    const uint8_t *owned = lane->items + TLS_FRAME_MAX;
    assert(owned[4] == 'W' && owned[7] == 3);
    assert(!memcmp(owned + 64, sid, 16));
    assert(!memcmp(owned + 80, payload, CAP - 16));
    assert(!memcmp(owned + TLS_FRAME_MAX - 16, "2222222222222222", 16));
    assert(lane->items[4] == 'W' && lane->items[7] == 2);
    assert(atomic_load(&lane->head) == TLS_RING_BYTES - 1);
    assert(atomic_load(&tls_ring_dropped) == 0);
    uint16_t captured;
    uint32_t original;
    memcpy(&captured, lane->items + 28, 2);
    memcpy(&original, lane->items + 24, 4);
    assert(captured == CAP && original == CAP + 1);
    assert(!memcmp(lane->items + 80, payload, CAP));
    assert(tls_enqueue_owned(NULL, 'R', 1, NULL, (const uint8_t *)"x", 1, 0, NULL, NULL, 0) == 1);
    assert(atomic_load(&tls_ring_dropped) == 1);
    assert(atomic_load(&lane->head) == TLS_RING_BYTES - 1);
    /* Release one frame. A wrapped write must leave frame 2 intact. */
    atomic_store(&lane->tail, TLS_FRAME_MAX);
    assert(tls_enqueue_owned(NULL, 'W', 257, NULL, payload, CAP, 1, tid, sid, 1));
    assert(atomic_load(&lane->head) == TLS_FRAME_MAX - 1);
    assert(tls_frame_ts(0, TLS_FRAME_MAX) == 1);
    assert(tls_frame_ts(0, TLS_RING_BYTES - 1) == 257);
    atomic_store(&lane->tail, TLS_FRAME_MAX - 1);
    assert(setenv("RUST_AGENT_RING_STATS", "1", 1) == 0);

    assert(pthread_barrier_init(&both_claimed, NULL, 2) == 0);
    struct worker_arg a1 = {1000, 3000, "msg1", "msg3"};
    struct worker_arg a2 = {2000, 4000, "msg2", "msg4"};
    pthread_t t1, t2;
    assert(pthread_create(&t1, NULL, worker_fn, &a1) == 0);
    assert(pthread_create(&t2, NULL, worker_fn, &a2) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);

    /* Now run the flusher to k-way merge all lanes and drain to the pipe. */
    assert(pthread_create(&tls_writer_thread, NULL, tls_flush_loop, NULL) == 0);
    struct timespec nap = {.tv_sec = 0, .tv_nsec = 20000000L};
    nanosleep(&nap, NULL);
    tls_finish_rings();
    atomic_store(&tls_ring_active, 0);
    close(pfd[1]);
    (void)tls_start_rings;

    uint8_t buf[4096];
    size_t total = 0;
    ssize_t n;
    while ((n = read(pfd[0], buf + total, sizeof(buf) - total)) > 0)
        total += (size_t)n;
    close(pfd[0]);

    /* Parse all TLS1 frames and verify strict monotonic ts order and exact count == 4. */
    const char prefix[] = "RING_DROPPED 1\n";
    size_t pos = sizeof(prefix) - 1;
    assert(total >= pos && memcmp(buf, prefix, pos) == 0);
    uint64_t seen_ts[8] = {0};
    int count = 0;
    while (pos + 32 <= total) {
        assert(buf[pos] == 0x1e && buf[pos + 1] == 'T' && buf[pos + 2] == 'L' && buf[pos + 3] == '1');
        uint8_t has_ctx = buf[pos + 5];
        uint64_t ts = 0;
        uint16_t cap_len = 0;
        memcpy(&ts, buf + pos + 8, 8);
        memcpy(&cap_len, buf + pos + 28, 2);
        size_t flen = 32 + (has_ctx ? 48 : 0) + cap_len;
        assert(pos + flen <= total);
        assert(buf[pos + 4] == (has_ctx ? 'R' : 'W'));
        assert(buf[pos + 7] == (ts == 1000));
        assert(cap_len == 4 && has_ctx == (ts <= 2000));
        if (has_ctx) {
            assert(!memcmp(buf + pos + 32, tid, 32));
            assert(!memcmp(buf + pos + 64, sid, 16));
        }
        assert(!memcmp(buf + pos + flen - 4, "msg", 3));
        assert(buf[pos + flen - 1] == '0' + ts / 1000);
        assert(count < 8);
        seen_ts[count++] = ts;
        pos += flen;
    }
    assert(pos == total);
    assert(count == 4);
    for (int i = 1; i < count; i++)
        assert(seen_ts[i - 1] <= seen_ts[i]);
    assert(seen_ts[0] == 1000 && seen_ts[3] == 4000);

    printf("tls_rings unit tests: ok\n");
    return 0;
}
