#pragma once
#include "responses.h"
/* Match the same TLS 1.3 record at the socket and the AES-GCM boundary.
 * Only the first ciphertext block and the record length cross the pipe.
 * No keys, record bodies or user pointers are retained. */
struct tls_record {
    uint8_t header[5], block[18];
    unsigned used, remaining;
};

static inline int tls_feed(struct tls_record *s, char dir, uint64_t socket_id,
                           const uint8_t *p, size_t n) {
    while (n) {
        if (s->used < 5) {
            if (!s->used && (*p < 20 || *p > 23))
                return 0;
            size_t take = 5 - s->used;
            if (take > n) take = n;
            s_memcpy(s->header + s->used, p, take);
            p += take;
            n -= take;
            s->used += take;
            if (s->used < 5) return 1;
            s->remaining = ((unsigned)s->header[3] << 8) | s->header[4];
            if (s->header[1] != 3 || s->header[2] > 3 || !s->remaining || s->remaining > 18432) {
                s->used = s->remaining = 0;
                return 0;
            }
        }
        size_t take = n < s->remaining ? n : s->remaining;
        if (s->header[0] == 23 && s->used < 21) {
            size_t copy = 21 - s->used;
            if (copy > take) copy = take;
            s_memcpy(s->block + s->used - 5, p, copy);
            s->used += copy;
            if (s->used == 21) {
                s_memcpy(s->block + 16, s->header + 3, 2);
                /* A short update ends before the authentication tag. */
                unsigned len = ((unsigned)s->header[3] << 8) | s->header[4];
                if (len > 16 && len < 32)
                    s_memset(s->block + len - 16, 0, 32 - len);
                responses_wire(dir, socket_id, s->block);
                emit_event(dir, s->block, 18,
                    (const void *)(uintptr_t)(0x544c570000000000ULL | (socket_id & 0xffffffffffULL)));
            }
        }
        p += take;
        n -= take;
        s->remaining -= take;
        if (!s->remaining) s->used = 0;
    }
    return 1;
}
