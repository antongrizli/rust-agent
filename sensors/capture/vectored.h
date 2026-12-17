#pragma once
/* Shared by libc interposition and the freestanding static sensor. */
/* Return the offset before the header terminator. Never edit a truncated
 * request, a body, or a request carrying its own propagation field. */
static inline size_t http1_insert_at(const uint8_t *src, size_t len)
{
    for (size_t i = 0; i + 4 <= len; ++i) {
        if (src[i] == '\r' && src[i+1] == '\n' && src[i+2] == '\r' && src[i+3] == '\n')
            return i;
        if (src[i] != '\n' || i + 13 > len)
            continue;
        size_t k = 0;
        while (k < 12 && (src[i+1+k] | 32) == "traceparent:"[k])
            ++k;
        if (k == 12)
            return 0;
    }
    return 0;
}

/* Retain only the changed length and generated HPACK field after a short
 * write. Report the last original byte only when the field is complete.
 * This makes retries work even when the caller switches from writev to send. */
struct h2_retry {
    uint64_t cookie;
    size_t original, sent;
    uint8_t length[3], field[69];
};

static inline size_t h2_retry_data(const struct h2_retry *s, const uint8_t *src, size_t len, uint8_t *dst)
{
    size_t left = s->sent < s->original ? s->original - s->sent : 0;
    size_t take = len < left ? len : left;
    if (take) {
        VEC_COPY(dst, src, take);
        for (size_t i = 0; i < take && s->sent + i < 3; i++)
            dst[i] = s->length[s->sent + i];
    }
    if (take < left)
        return take;
    size_t offset = s->sent > s->original ? s->sent - s->original : 0;
    VEC_COPY(dst + take, s->field + offset, sizeof(s->field) - offset);
    return take + sizeof(s->field) - offset;
}

static inline int64_t h2_progress(struct h2_retry *s, int64_t written)
{
    if (written <= 0)
        return written;
    size_t before = s->sent < s->original ? s->sent : s->original - 1;
    s->sent += (size_t)written;
    if (s->sent == s->original + sizeof(s->field)) {
        s->cookie = 0;
        return (int64_t)(s->original - before);
    }
    size_t after = s->sent < s->original ? s->sent : s->original - 1;
    if (before == after) {
        return VEC_AGAIN();
    }
    return (int64_t)(after - before);
}

/* Both the HPACK field and "\r\ntraceparent:" plus 55 bytes fit exactly.
 * For HTTP/1 the prefix ends before CRLF CRLF. On retry the original
 * suffix (delimiter and body) is still owned by the caller. */
static inline int64_t vectored_progress(struct h2_retry *s, uint64_t cookie,
                                        const uint8_t *wire, size_t prefix, int64_t n)
{
    if (n <= 0)
        return n;
    if ((size_t)n >= prefix + sizeof(s->field))
        return n - (int64_t)sizeof(s->field);
    s->cookie = cookie;
    s->original = prefix;
    s->sent = 0;
    VEC_COPY(s->length, wire, 3);
    VEC_COPY(s->field, wire + prefix, sizeof(s->field));
    return h2_progress(s, n);
}

#undef VEC_COPY
#undef VEC_AGAIN
