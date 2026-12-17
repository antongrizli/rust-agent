#pragma once
/* Only rewrite a complete, uncompressed, single-partition RecordBatch.
 * Keep record deltas and keys verbatim. Each value needs its own owner. */
static struct broker_tx *prepare_kafka_batch(const uint8_t *p, size_t n,
        const struct publication *m, const struct iovec *iov, size_t count) {
    if (n + 70 * m->records + 1 > CAP) return NULL;
    struct broker_tx *tx = calloc(1, sizeof(*tx));
    if (!tx) return NULL;
    size_t end = n - (m->flexible ? 3 : 0), i = m->batch + 61;
    unsigned shift = m->flexible ? 4 - (m->batch - m->header) : 0;
    uint8_t *b = tx->data + m->batch;
    memcpy(tx->data, p, i);
    size_t at = 61;
    for (unsigned j = 0; j < m->records; j++) {
        int len = bw_var(p, end, &i);
        if (len <= 0 || len % 2 || i + len / 2 > end) goto fail;
        size_t start = i, stop = i + len / 2;
        if (p[i++] || bw_var(p, stop, &i) < 0 || bw_var(p, stop, &i) != (int)(2*j)) goto fail;
        int key = bw_var(p, stop, &i);
        if (key < 0 || (key != 1 && key % 2)) goto fail;
        i += key / 2;
        int size = bw_var(p, stop, &i);
        if (size <= 0 || size % 2 || i + size / 2 + 1 != stop || p[stop-1]) goto fail;
        const void *body = broker_body(p, i, size/2, iov, count);
        struct agent_tls_ctx *owner = &tx->parents[j];
        owner->active = 1;
        if (!body || !rust_agent_message_owner(body, size/2, owner->trace_id,
                owner->span_id, &owner->flags, shift)) goto fail;
        fast_rand_hex(tx->ids[j], 8);
        at += bw_encode(b + at, len + 136);
        memcpy(b + at, p + start, stop - start - 1);
        at += stop - start - 1;
        b[at++] = 2;
        b[at++] = 22;
        memcpy(b + at, "traceparent", 11);
        at += 11;
        b[at++] = 110;
        snprintf((char *)b + at, 56, "00-%.32s-%.16s-%02x",
                 owner->trace_id, tx->ids[j], owner->flags & 1);
        at += 55;
        i = stop;
    }
    if (i != end) goto fail;
    bw_put(b + 8, at - 12);
    bw_put(b + 17, bw_crc(b + 21, at - 21));
    if (m->flexible) {
        // Two records plus the batch header always use a two-byte compact length
        // after expansion, even if the original needed only one.
        if (m->batch == m->header + 1) memmove(b + 1, b, at);
        bw_encode(tx->data + m->header, at + 1);
        tx->len = m->header + 2 + at + 3;
        memset(tx->data + tx->len - 3, 0, 3);
    } else {
        bw_put(tx->data + m->header, at);
        tx->len = m->batch + at;
    }
    bw_put(tx->data, tx->len - 4);
    tx->bindings = m->records;
    tx->last = p[n-1];
    tx->frames = 1;
    tx->ends[0] = tx->len;
    return tx;
fail:
    free(tx);
    return NULL;
}

/* Send the original parent for each wire ID on the local event pipe only. */
static void broker_bindings(const struct broker_tx *tx) {
    struct agent_tls_ctx prev = tls_ctx;
    for (size_t j = 0; j < tx->bindings; j++) {
        tls_ctx = tx->parents[j];
        emit_event('W', (const uint8_t *)tx->ids[j], 16, (void *)0x4b46000000000001ULL);
    }
    tls_ctx = prev;
}

#ifdef BROKER_CODEC
extern int rust_agent_kafka_ready(void) __attribute__((weak));
extern void rust_agent_kafka_reset(void) __attribute__((weak));
extern int rust_agent_kafka_owner(const void *,size_t,char *,char *,uint8_t *) __attribute__((weak));
typedef int (*owner_lookup)(void *,size_t,const uint8_t *,size_t,uint8_t *);
extern size_t broker_recompress(uint8_t,const uint8_t *,size_t,size_t,uint8_t *,size_t,void *,owner_lookup);

static int compressed_lookup(void *ctx,size_t j,const uint8_t *body,size_t n,uint8_t *out) {
    struct broker_tx *tx=ctx;
    struct agent_tls_ctx *owner=&tx->parents[j];
    if (!rust_agent_kafka_owner(body,n,owner->trace_id,owner->span_id,&owner->flags)) return 0;
    owner->active=1;
    fast_rand_hex(tx->ids[j],8);
    char tp[56];
    snprintf(tp,sizeof tp,"00-%.32s-%.16s-%02x",owner->trace_id,tx->ids[j],owner->flags & 1);
    memcpy(out,tp,55);
    return 1;
}
static struct broker_tx *prepare_compressed(const uint8_t *p,size_t n,const struct publication *m) {
    if (!rust_agent_kafka_owner || !rust_agent_kafka_ready || !rust_agent_kafka_reset ||
        !rust_agent_kafka_ready()) return NULL;
    struct broker_tx *tx=calloc(1,sizeof *tx);
    if (!tx) return NULL;
    uint8_t encoded[CAP];
    size_t tail=m->flexible ? 3 : 0;
    size_t size=broker_recompress(m->codec,p+m->batch+61,n-m->batch-61-tail,
        m->records,encoded,CAP,tx,compressed_lookup);
    rust_agent_kafka_reset();
    size_t total=61+size;
    if (!size || m->header+4+total+tail>CAP) { free(tx); return NULL; }
    memcpy(tx->data,p,m->header);
    size_t start=m->header+(m->flexible ? bw_encode(tx->data+m->header,total+1) : 4);
    if (!m->flexible) bw_put(tx->data+m->header,total);
    uint8_t *b=tx->data+start;
    memcpy(b,p+m->batch,61);
    memcpy(b+61,encoded,size);
    bw_put(b+8,total-12);
    bw_put(b+17,bw_crc(b+21,total-21));
    tx->len=start+total+tail;
    bw_put(tx->data,tx->len-4);
    tx->bindings=m->records;
    tx->last=p[n-1];
    tx->frames=1;
    tx->ends[0]=tx->len;
    return tx;
}
#endif
