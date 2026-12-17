#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>

#define CAP 4096
static int broker_w3c = 1, out_fd = -1, enable_kafka = 1, enable_rabbitmq = 1, enable_nats = 1;
static int kafka_fds[16], amqp_fds[16];
static uint64_t nats_cookies[16], cookie = 100;
static struct agent_tls_ctx {
    int active;
    uint8_t flags;
    char trace_id[33], span_id[17];
} tls_ctx;
static size_t limit, sent, emitted;
static const void *other, *unknown;
static uint8_t wire[CAP];
static int is_tcp_socket(int fd) { return fd == 5; }
static uint64_t peer_socket_cookie(int fd) {
    assert(fd == 5);
    return cookie;
}
static void fast_rand_hex(char *s, int n) {
    memset(s, '2', 2 * n);
    s[2 * n] = 0;
}
static void maybe_emit_plain(char dir, int fd, const uint8_t *p, size_t n) {
    assert(dir == 'W' && fd == 5 && n == sent && !memcmp(p, wire, n));
    assert(tls_ctx.active && tls_ctx.trace_id[0] == '1');
    emitted++;
}
static ssize_t mock_send(int op, int fd, const uint8_t *p, size_t n, int flags, void *addr, int len) {
    assert(op == SYS_sendto && fd == 5 && flags == 0 && !addr && !len);
    if (!limit) {
        errno = EAGAIN;
        return -1;
    }
    if (n > limit)
        n = limit;
    assert(sent + n <= CAP);
    memcpy(wire + sent, p, n);
    sent += n;
    return n;
}
static void emit_event(char dir,const uint8_t *p,size_t n,const void *key) {
    assert(dir=='W' && p && n==16 && key && tls_ctx.active);
}
#define syscall mock_send
#include "broker_send.h"
#include "ssl_retry.h"
#undef syscall
int rust_agent_message_owner(const void *p, size_t n, char *tid, char *sid, uint8_t *flags,
                             unsigned shift) {
    (void)p;
    (void)n;
    (void)shift;
    if (p == unknown) return 0;
    memset(tid, p == other ? '3' : '1', 32);
    memset(sid, 'a', 16);
    *flags = 1;
    return 1;
}

static const char tp[] = "00-11111111111111111111111111111111-2222222222222222-01";
static void check_frame(const uint8_t *p, size_t n, char protocol) {
    struct publication m = {0};
    for (size_t i = 0; i < n; i++)
        assert(!bw_parse(p, i, &m));
    assert(bw_parse(p, n, &m) && m.protocol == protocol);
    uint8_t frame[CAP];
    size_t len = bw_build(p, n, &m, tp, frame);
    assert(len > n && len <= CAP && memmem(frame, len, tp, 55));
    assert(memmem(frame, len, p + m.body, m.size));
    assert(!bw_parse(frame, len, &m)); // already carries a header
    if (protocol == 'K') {
        size_t batch = m.header + (m.flexible ? 2 : 4);
        assert(bw_get(frame) == len - 4);
        assert(bw_get(frame + batch + 17) ==
               bw_crc(frame + batch + 21, len - batch - 21 - (m.flexible ? 3 : 0)));
    }
}

static void check_batch(const uint8_t *p, size_t n, char protocol) {
    uint8_t batch[CAP];
    struct publication m = {0};
    assert(bw_parse(p, n, &m));
    for (size_t i = 0; i < 9; i++) memcpy(batch + i*n, p, n);
    other = batch + n + m.body;
    struct iovec vec[] = {{batch, n}, {batch+n, n}};
    struct broker_tx *tx = broker_prepare(protocol, batch, 2*n, vec, 2);
    assert(tx && tx->frames == 2 && tx->ends[1] == tx->len);
    assert(tx->owners[0].trace_id[0] == '1' && tx->owners[1].trace_id[0] == '3');
    assert(memmem(tx->data, tx->ends[0], tp, 55));
    assert(memmem(tx->data + tx->ends[0], tx->len - tx->ends[0], "00-33333333", 11));
    free(tx);
    unknown = other;
    assert(!broker_prepare(protocol, batch, 2*n, NULL, 0));
    other = unknown = NULL;
    assert(!broker_prepare(protocol, batch, 9*n, NULL, 0));
    for (size_t i = n+1; i < 2*n; i++)
        assert(!broker_prepare(protocol, batch, i, NULL, 0));
}

static const void *retry_at;
static size_t retry_len;
static int partial_write(void *ssl, const void *p, int n) {
    assert(ssl == wire && n > 0);
    if (!limit) {
        retry_at = p;
        retry_len = (size_t)n;
        return -1;
    }
    if (retry_at) {
        assert(retry_at == p && retry_len == (size_t)n);
        retry_at = NULL;
    }
    size_t take = (size_t)n > limit ? limit : (size_t)n;
    memcpy(wire + sent, p, take);
    sent += take;
    limit -= take;
    return (int)take;
}
static int partial_write_ex(void *ssl, const void *p, size_t n, size_t *written) {
    int r = partial_write(ssl, p, (int)n);
    if (r <= 0) return 0;
    *written = (size_t)r;
    return 1;
}
static void check_ssl_retry(uint8_t *frame, size_t len, size_t original) {
    for (int ex = 0; ex <= 1; ex++) {
        struct ssl_retry tx = {frame, 0, len, original};
        sent = 0;
        for (size_t i = 0; i <= len; i++) {
            limit = i ? 1 : 0;
            int r = ssl_flush(wire, &tx, partial_write, ex ? partial_write_ex : NULL);
            assert(r == (i == len ? 1 : ex ? 0 : -1));
            assert(tx.sent == i && sent == i && tx.original == original);
            assert(!memcmp(wire, frame, i));
        }
    }
}

int main(void) {
    const uint8_t pub[] = "PUB orders 18\r\nSECRET_01234567890\r\n";
    size_t n = sizeof(pub) - 1;
    check_frame(pub, n, 'N');
    check_batch(pub,n,'N');
    nats_cookies[5] = cookie;
    struct publication m = {0};
    uint8_t expected[CAP];
    assert(bw_parse(pub, n, &m));
    size_t len = bw_build(pub, n, &m, tp, expected);
    check_ssl_retry(expected, len, n);
    for (size_t i = 1; i < len; i++) {
        limit = i;
        sent = emitted = 0;
        assert(broker_send(5, pub, n, 0, NULL, 0) == (ssize_t)n - 1 && !emitted);
        limit = 0;
        assert(broker_send(5, pub + n - 1, 1, 0, NULL, 0) == -1 && errno == EAGAIN && !emitted);
        limit = CAP;
        assert(broker_send(5, pub + n - 1, 1, 0, NULL, 0) == 1);
        assert(sent == len && emitted == 1 && !tls_ctx.active && !memcmp(wire, expected, len));
    }
    limit = 1;
    sent = emitted = 0;
    assert(broker_send(5, pub, n, 0, NULL, 0) == (ssize_t)n - 1);
    cookie++;
    assert(broker_send(5, pub, n, 0, NULL, 0) == -2 && !emitted);
    broker_clear(5);
    uint8_t amqp[65] = {1, 0, 1, 0, 0, 0, 9, 0, 60, 0, 40};
    amqp[16] = 206;
    amqp[17] = 2;
    amqp[19] = 1;
    amqp[23] = 14;
    amqp[25] = 60;
    amqp[35] = 18;
    amqp[38] = 206;
    amqp[39] = 3;
    amqp[41] = 1;
    amqp[45] = 18;
    memcpy(amqp + 46, pub + n - 20, 18);
    amqp[64] = 206;
    check_frame(amqp, sizeof amqp, 'A');
    check_batch(amqp,sizeof amqp,'A');
    assert(bw_crc((const uint8_t *)"123456789", 9) == 0xe3069283);
    for (int flex = 0; flex <= 1; flex++) {
        uint8_t req[256] = {0};
        req[7] = flex ? 10 : 7;
        size_t i = 22;
        if (flex) {
            req[i++] = 2;
            req[i++] = 2;
            req[i++] = 'a';
            req[i++] = 2;
        } else {
            req[14] = req[15] = 255;
            req[i + 3] = 1;
            req[i + 5] = 1;
            req[i + 6] = 'a';
            req[i + 10] = 1;
            i += 11;
        }
        i += 4;
        if (flex)
            req[i++] = 87;
        else {
            bw_put(req + i, 86);
            i += 4;
        }
        uint8_t *b = req + i;
        b[11] = 74;
        b[16] = 2;
        b[60] = 1;
        b[61] = 48;
        b[65] = 1;
        b[66] = 36;
        memcpy(b + 67, pub + n - 20, 18);
        bw_put(b + 17, bw_crc(b + 21, 65));
        size_t total = i + 86 + (flex ? 3 : 0);
        bw_put(req, total - 4);
        check_frame(req, total, 'K');
        check_batch(req,total,'K');
        b[17] ^= 1;
        assert(!bw_parse(req, total, &m));
        memcpy(b+86, b+61, 25);
        b[89]=2;
        b[60]=2;
        b[11]=99;
        b[26]=1;
        if (flex) req[i-1]=112; else bw_put(req+i-4,111);
        total+=25;
        bw_put(req,total-4);
        bw_put(b+17,bw_crc(b+21,90));
        other=b+92;
        struct broker_tx *tx=broker_prepare('K',req,total,NULL,0);
        assert(tx && tx->bindings==2 && tx->frames==1);
        assert(tx->parents[0].trace_id[0]=='1' && tx->parents[1].trace_id[0]=='3');
        const uint8_t *batch=tx->data+i+flex;
        assert(bw_get(batch+57)==2 && bw_get(batch+8)==237);
        assert(bw_get(batch+17)==bw_crc(batch+21,228));
        assert(bw_get(tx->data)==tx->len-4);
        assert(!broker_prepare('K',tx->data,tx->len,NULL,0));
        free(tx);
        unknown=other;
        assert(!broker_prepare('K',req,total,NULL,0));
        unknown=other=NULL;
        for (size_t z=0;z<total;z++) assert(!broker_prepare('K',req,z,NULL,0));
    }
}
