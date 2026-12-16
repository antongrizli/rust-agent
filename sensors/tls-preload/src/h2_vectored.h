#pragma once
#include <errno.h>
#include <stdint.h>
#include <string.h>

/* The first tonic POST HEADERS is a complete, unpadded frame. Subsequent
 * requests can reference dynamic HPACK entries, so do not edit those here. */
static inline int tonic_headers(const uint8_t *p, size_t n)
{
    static const uint8_t grpc[] = {0x1d,0x75,0xd0,0x62,0x0d,0x26,0x3d,0x4c,0x4d,0x65,0x64};
    static const uint8_t parent[] = {0x4d,0x83,0x21,0x6b,0x1d,0x85,0xa9,0x3f};
    if (n < 11 || n > CAP - 69 || p[0] || 9u + p[1]*256u + p[2] != n ||
        memcmp(p + 3, "\1\4\0\0\0\1\203", 7))
        return 0;
    return (memmem(p, n, grpc, sizeof grpc) || memmem(p, n, "application/grpc", 16)) &&
           !memmem(p, n, parent, sizeof parent) && !memmem(p, n, "traceparent", 11);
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
        memcpy(dst, src, take);
        for (size_t i = 0; i < take && s->sent + i < 3; i++)
            dst[i] = s->length[s->sent + i];
    }
    if (take < left)
        return take;
    size_t offset = s->sent > s->original ? s->sent - s->original : 0;
    memcpy(dst + take, s->field + offset, sizeof(s->field) - offset);
    return take + sizeof(s->field) - offset;
}

static inline ssize_t h2_progress(struct h2_retry *s, ssize_t written)
{
    if (written <= 0)
        return written;
    size_t before = s->sent < s->original ? s->sent : s->original - 1;
    s->sent += (size_t)written;
    if (s->sent == s->original + sizeof(s->field)) {
        s->cookie = 0;
        return (ssize_t)(s->original - before);
    }
    size_t after = s->sent < s->original ? s->sent : s->original - 1;
    if (before == after) {
        errno = EAGAIN;
        return -1;
    }
    return (ssize_t)(after - before);
}
