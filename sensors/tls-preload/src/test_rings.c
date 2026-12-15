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
    assert(tls_claim_lane() != NULL);
    pthread_barrier_wait(&both_claimed);
    assert(tls_enqueue_binary('R', a->ts1, (const void *)0x100000004ULL,
                              (const uint8_t *)a->msg1, strlen(a->msg1), 1, tid, sid, 1) == 1);
    assert(tls_enqueue_binary('W', a->ts2, (const void *)0x100000004ULL,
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

int main(void)
{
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
    /* Simulate a full lane. No stale payload may be replayed. */
    atomic_store(&lane->head, TLS_RING_CAP);
    assert(tls_enqueue_binary('R', 1, NULL, (const uint8_t *)"x", 1, 0, NULL, NULL, 0) == 1);
    assert(atomic_load(&tls_ring_dropped) == 1);
    atomic_store(&lane->head, 0);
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
