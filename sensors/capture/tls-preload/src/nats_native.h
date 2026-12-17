/* Complete PUB/HPUB commands only. Keep the original payload addresses for
 * ownership lookup even when the writer accepts multiple IoSlices. */
struct native_pub {
    size_t subject, header, body, len, end;
    struct agent_tls_ctx owner;
};
static int nats_number(const uint8_t *p, size_t n, size_t *i, size_t *v) {
    size_t start = *i;
    *v = 0;
    while (*i < n && p[*i] >= '0' && p[*i] <= '9') {
        *v = *v * 10 + p[(*i)++] - '0';
        if (*v > CAP)
            return 0;
    }
    return *i > start;
}
static int native_pub_parse(const uint8_t *p, size_t n, struct native_pub *m) {
    if (n < 9 || n > CAP)
        return 0;
    size_t h = p[0] == 'H', i = 4 + h, hdr = 0, total;
    if (memcmp(p + h, "PUB ", 4))
        return 0;
    while (i < n && p[i] > 32 && p[i] < 127)
        i++;
    if (i == 4 + h || i >= n || p[i] != ' ')
        return 0;
    m->subject = i - 4 - h;
    i++;
    if (h && (!nats_number(p, n, &i, &hdr) || i >= n || p[i++] != ' ' || hdr < 12))
        return 0;
    if (!nats_number(p, n, &i, &total) || hdr > total || i + total + 4 > n ||
        memcmp(p + i, "\r\n", 2) || memcmp(p + i + 2 + total, "\r\n", 2))
        return 0;
    m->header = i + 2;
    m->body = i + 2 + hdr;
    m->len = total - hdr;
    m->end = i + 4 + total;
    if (h) {
        if (memcmp(p + i + 2, "NATS/1.0\r\n", 10) || memcmp(p + m->body - 4, "\r\n\r\n", 4))
            return 0;
        for (size_t j = i + 12; j + 12 <= m->body; j++)
            if (!strncasecmp((const char *)p + j, "traceparent:", 12))
                return 0;
    }
    return 1;
}
static size_t native_nats(const uint8_t *p, size_t n, const struct iovec *iov, size_t count,
                          uint8_t *out) {
    struct native_pub pubs[8] = {0};
    size_t pos = 0, num = 0, used = 0;
    while (pos < n) {
        if (num == 8)
            return 0;
        struct native_pub *m = &pubs[num++];
        if (!native_pub_parse(p + pos, n - pos, m))
            return 0;
        const void *body = broker_body(p, pos + m->body, m->len, iov, count);
        if (!body || !rust_agent_message_owner(body, m->len, m->owner.trace_id, m->owner.span_id,
                                               &m->owner.flags, 0))
            return 0;
        m->owner.active = 1;
        pos += m->end;
    }
    if (n + num * 96 > CAP)
        return 0;
    for (size_t j = 0; j < num; j++) {
        struct native_pub *m = &pubs[j];
        char tp[56];
        struct agent_tls_ctx saved = tls_ctx;
        tls_ctx = m->owner;
        int ok = rust_agent_broker_parent_v1('N', tp, sizeof tp);
        tls_ctx = saved;
        if (!ok)
            return 0;
        size_t old = m->body - m->header, prefix = old ? old - 2 : 10;
        size_t hdr = prefix + sizeof("traceparent: \r\n\r\n") - 1 + 55;
        int len = snprintf((char *)out + used, CAP - used, "HPUB %.*s %zu %zu\r\n", (int)m->subject,
                           p + 4 + (old != 0), hdr, hdr + m->len);
        if (len < 0 || used + len + hdr + m->len + 2 > CAP)
            return 0;
        used += len;
        memcpy(out + used, old ? p + m->header : (const uint8_t *)"NATS/1.0\r\n", prefix);
        used += prefix;
        used += snprintf((char *)out + used, CAP - used, "traceparent: %s\r\n\r\n", tp);
        memcpy(out + used, p + m->body, m->len + 2);
        used += m->len + 2;
        p += m->end;
    }
    return used;
}

/* rustls 0.23.49 AArch64 and x86-64 PlaintextSink, Result<usize, io::Error>. */
struct sink_result {
    size_t error, value;
};
typedef struct sink_result (*sink_fn)(void *, const void *, size_t);
static sink_fn sink_write, sink_vectored;
/* PlaintextSink is synchronous. Keep the same encoded bytes and span IDs
 * across short writes. A stalled sink after accepting a prefix cannot be
 * retried with the original PUB: that would duplicate bytes on the wire.
 * The supported 64-bit Rust ABI encodes io::Error::from_raw_os_error(EIO)
 * as the OS code in the high word and tag 2 in the low word. */
static struct sink_result write_publications(void *conn, const uint8_t *wire, size_t size,
                                             size_t logical) {
    size_t off = 0;
    while (off < size) {
        struct sink_result r = sink_write(conn, wire + off, size - off);
        if (r.error || (!off && !r.value))
            return r;
        if (!r.value || r.value > size - off)
            return (struct sink_result){1, ((size_t)EIO << 32) | 2};
        off += r.value;
    }
    return (struct sink_result){0, logical};
}

static struct sink_result agent_sink(void *conn, const void *data, size_t len, int vectored) {
    sink_fn original = vectored ? sink_vectored : sink_write;
    const struct iovec *iov = vectored ? data : NULL;
    uint8_t flat[CAP], expanded[CAP];
    const uint8_t *p = data;
    size_t n = len;
    if (iov) {
        if (len > 16)
            goto skip;
        n = 0;
        for (size_t i = 0; i < len; i++) {
            if (iov[i].iov_len > CAP - n)
                goto skip;
            if (!iov[i].iov_len)
                continue;
            memcpy(flat + n, iov[i].iov_base, iov[i].iov_len);
            n += iov[i].iov_len;
        }
        p = flat;
    }
    if (n < 9 || n > CAP || (*p != 'P' && *p != 'H'))
        goto skip;
    /* Require established traffic and enough free sendable_tls capacity
     * for the whole expanded command. Never translate a partial header. */
    if (!named_nats) {
        size_t state[6];
        memcpy(state, conn, sizeof state);
        if (!((uint8_t *)conn)[814] || (state[0] && (state[5] || state[1] < CAP)))
            goto skip;
    }
    size_t written = native_nats(p, n, iov, len, expanded);
    if (written) {
        struct sink_result result = write_publications(conn, expanded, written, n);
        if (named_nats && !result.error && result.value == n)
            emit_event('W', expanded, written, conn);
        return result;
    }
    if (named_nats && n >= 5 && !memcmp(p, "HPUB ", 5)) {
        struct sink_result result = original(conn, data, len);
        if (!result.error && result.value == n)
            emit_event('W', p, n, conn);
        return result;
    }
skip:
    return original(conn, data, len);
}
static struct sink_result agent_write(void *c, const void *p, size_t n) {
    return agent_sink(c, p, n, 0);
}
static struct sink_result agent_writev(void *c, const void *p, size_t n) {
    return agent_sink(c, p, n, 1);
}

#if defined(__aarch64__)
static void install_nats_profile(const uint32_t *code, size_t words, uint8_t *slot) {
    /* Also fingerprint CommonState::buffer_plaintext and sendable_tls
     * so the readiness and capacity offsets are specific to this layout. */
    if (!MATCH(0x394cbaa8, 0x34000268, 0xa941268a, 0xf9400288, 0xf100011f, 0xcb0a0129) ||
        !MATCH(0xf940000b, 0xcb09014c, 0xf100011f, 0x9a8c0133, 0xb400114b, 0xf940168d, 0xf940068b,
               0xb400036d, 0xa941ba8c, 0xf9400a8f))
        return;
    void *single = MATCH(0xd10243ff, 0xa9087bfd, 0x910203fd, 0x394de009, 0xaa0003e8, 0x7103fd3f,
                         0x540000a0, 0x910103e0, 0x910de101, 0, 0x1400000e, 0xa9048be1, 0x910003e0,
                         0x910103e2, 0xaa0803e1, 0xf90023ff, 0, 0x394003e8, 0x7103fd1f, 0x540001a0);
    if (!single)
        return;
    void *vector = MATCH(0xd10383ff, 0xa90a7bfd, 0xf9005bf7, 0xa90c57f6, 0xa90d4ff4, 0x910283fd,
                         0x394de008, 0xaa0003f5, 0x7103fd1f, 0x540001e0, 0xd10103a0, 0x910de2a1, 0,
                         0xd10103a1, 0x528002a0, 0);
    if (!vector)
        return;
    sink_write = install_trampoline(single, agent_write, slot);
    if (sink_write)
        sink_vectored = install_trampoline(vector, agent_writev, slot + 64);
}
#endif
