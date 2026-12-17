#pragma once
#include <stdint.h>
#include <string.h>

/* Retain only the length, version digit and up to two status digits.
 * 0 = pass through, 1 = incomplete, 2 = reconstructed status in out. */
static inline int status_fragment(unsigned *state, const uint8_t *buf, size_t len, uint8_t out[12])
{
    unsigned saved = *state;
    if (!saved && (!len || len >= 12 || buf[0] != 'H'))
        return 0;
    *state = 0;
    size_t n = saved & 15;
    memcpy(out, "HTTP/1.0 000", 12);
    if (saved) {
        out[7] = (saved >> 4) & 255;
        out[9] = (saved >> 12) & 255;
        out[10] = (saved >> 20) & 255;
    }
    size_t take = len < 12 - n ? len : 12 - n;
    memcpy(out + n, buf, take);
    n += take;
    if (memcmp(out, "HTTP/1.", n < 7 ? n : 7))
        return 0;
    if ((n >= 8 && out[7] != '0' && out[7] != '1') || (n >= 9 && out[8] != ' '))
        return 0;
    for (size_t i = 9; i < n; ++i)
        if (out[i] < '0' || out[i] > '9')
            return 0;
    if (n == 12)
        return 2;
    *state = (unsigned)n | (out[7] << 4) | (out[9] << 12) | (out[10] << 20);
    return 1;
}

/* Per direction, retain only the byte budget and CRLFCRLF prefix length.
 * Zero means no continuation. Never follow a request into its body. */
static inline unsigned header_fragment(unsigned state, const uint8_t *buf, size_t len)
{
    unsigned matched = state & 3u;
    unsigned budget = state ? state >> 2 : 16384u;
    for (size_t i = 0; i < len && budget; ++i, --budget) {
        if (buf[i] == (uint8_t)"\r\n\r\n"[matched]) {
            if (++matched == 4) return 0;
        } else {
            matched = buf[i] == '\r';
        }
    }
    return budget ? (budget << 2) | matched : 0;
}
