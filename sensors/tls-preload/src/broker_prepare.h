#pragma once
#include "broker_wire.h"

extern int rust_agent_message_owner(const void *, size_t, char *, char *, uint8_t *, unsigned)
    __attribute__((weak));
struct broker_tx {
    uint64_t cookie;
    struct agent_tls_ctx owners[8];
    size_t ends[8], frames;
    struct agent_tls_ctx parents[8];
    char ids[8][17];
    size_t bindings;
    size_t sent, len;
    uint8_t last, data[CAP];
};
/* Identify the end without searching inside the binary message body. The
 * complete frame still has to pass bw_parse before any bytes are changed. */
static size_t broker_frame(char proto, const uint8_t *p, size_t n) {
    if (n < 9) return 0;
    if (proto == 'K') return 4ULL + bw_get(p);
    if (proto == 'A') {
        size_t h = 8ULL + bw_get(p + 3);
        return h + 30 <= n ? h + 30 + bw_get(p + h + 15) : 0;
    }
    const uint8_t *space = memchr(p + 4, ' ', n - 4);
    if (!space) return 0;
    size_t i = space - p + 1, len = 0;
    while (i < n && p[i] >= '0' && p[i] <= '9') {
        len = len * 10 + p[i++] - '0';
        if (len > CAP) return 0;
    }
    return i + 4 + len;
}

static const void *broker_body(const uint8_t *p, size_t offset, size_t n,
                               const struct iovec *iov, size_t count) {
    if (!iov) return p + offset;
    for (size_t j = 0; j < count; j++) {
        if (offset < iov[j].iov_len)
            return n <= iov[j].iov_len - offset ? (const uint8_t *)iov[j].iov_base + offset : NULL;
        offset -= iov[j].iov_len;
    }
    return NULL;
}
#include "kafka_batch.h"

/* Atomic at the write boundary. A missing owner or unsupported frame leaves
 * every publication untouched. Never infer ownership from batch order. */
static struct broker_tx *broker_prepare(char proto, const uint8_t *p, size_t n,
                                        const struct iovec *iov, size_t count) {
    if (!n || n > CAP || !broker_w3c) return NULL;
    struct broker_tx *tx = NULL;
    for (size_t pos = 0; pos < n;) {
        struct publication m = {0};
        size_t len = broker_frame(proto, p + pos, n - pos);
        if (!len || len > n - pos || !bw_parse(p + pos, len, &m) || m.protocol != proto)
            goto fail;
        if (m.codec || m.records > 1) {
            if (pos || len != n) goto fail;
#ifdef BROKER_CODEC
            if (m.codec) return prepare_compressed(p,n,&m);
#else
            if (m.codec) goto fail;
#endif
            return prepare_kafka_batch(p, n, &m, iov, count);
        }
        const void *body = broker_body(p, pos + m.body, m.size, iov, count);
        if (!body) goto fail;
        struct agent_tls_ctx owner = {.active = 1};
        /* librdkafka compacts a four-byte length reservation in place. */
        unsigned shift = proto == 'K' && m.flexible ? 4 - (m.batch - m.header) : 0;
        if (!rust_agent_message_owner(body, m.size, owner.trace_id, owner.span_id, &owner.flags, shift))
            goto fail;
        if (!tx) {
            tx = calloc(1, sizeof(*tx));
            if (!tx) return NULL;
            tx->last = p[n - 1];
        }
        if (tx->frames == 8 || tx->len + len + 128 > CAP) goto fail;
        char sid[17], tp[56];
        fast_rand_hex(sid, 8);
        snprintf(tp, sizeof(tp), "00-%.32s-%.16s-%02x", owner.trace_id, sid, owner.flags & 1);
        tx->len += bw_build(p + pos, len, &m, tp, tx->data + tx->len);
        tx->owners[tx->frames] = owner;
        tx->ends[tx->frames++] = tx->len;
        pos += len;
    }
    return tx;
fail:
    free(tx);
    return NULL;
}
