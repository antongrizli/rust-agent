#pragma once
#include <stdint.h>
#include <string.h>

/* Retain a RESULT Rows header and kind only. The decoder uses the stream ID
 * to finish the query and never needs the row contents. Reject incomplete
 * batches so a continuation cannot be mistaken for a new frame. */
static inline size_t compact_cql_rows(const uint8_t *p, size_t n, uint8_t *out, size_t cap)
{
    size_t written = 0;
    while (n) {
        if (n < 9 || (p[0] != 0x84 && p[0] != 0x85))
            return 0;
        size_t body = (size_t)p[5] << 24 | (size_t)p[6] << 16 | (size_t)p[7] << 8 | p[8];
        if (body > n - 9)
            return 0;
        int rows = p[1] == 0 && p[4] == 8 && body >= 4 &&
                   !memcmp(p + 9, "\0\0\0\2", 4);
        size_t keep = rows ? 13 : 9 + body;
        if (keep > cap - written)
            return 0;
        memcpy(out + written, p, keep);
        if (rows)
            memcpy(out + written + 5, "\0\0\0\4", 4);
        written += keep;
        p += 9 + body;
        n -= 9 + body;
    }
    return written;
}
