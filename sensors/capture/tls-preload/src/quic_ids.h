#ifndef RUST_AGENT_QUIC_IDS_H
#define RUST_AGENT_QUIC_IDS_H
#include <stdint.h>
#include <string.h>

/* Ring supplies the unprotected QUIC header as AEAD associated data.
 * Output: destination length, source length, destination ID, source ID.
 * No packet number or cryptographic state is carried into the event. */
static size_t quic_ids(uint8_t dst[42], const uint8_t *ad, size_t n)
{
    if (!ad || n < 3 || n > 64)
        return 0;
    size_t pn = 1u + (ad[0] & 3u);
    size_t d, s = 0;
    const uint8_t *dcid;
    if (ad[0] & 0x80) {
        /* QUIC v1 Handshake, including the greased fixed bit. */
        if (n < 10 || (ad[0] & 0xbc) != 0xa0 || memcmp(ad + 1, "\0\0\0\1", 4))
            return 0;
        d = ad[5];
        if (!d || d > 20 || 7 + d >= n)
            return 0;
        s = ad[6 + d];
        if (!s || s > 20 || 7 + d + s >= n)
            return 0;
        size_t length_bytes = 1u << (ad[7 + d + s] >> 6);
        if (7 + d + s + length_bytes + pn != n)
            return 0;
        dcid = ad + 6;
        memcpy(dst + 2 + d, dcid + d + 1, s);
    } else {
        /* Exclude TLS records. Short headers end directly after the packet number. */
        if (n == 13 && ad[8] >= 20 && ad[8] <= 24 && ad[9] == 3 && ad[10] == 3)
            return 0; // TLS 1.2 sequence number, content type, version and length
        if ((ad[0] & 0x18) || n <= 1 + pn || n > 1 + pn + 20)
            return 0;
        d = n - 1 - pn;
        dcid = ad + 1;
    }
    dst[0] = (uint8_t)d;
    dst[1] = (uint8_t)s;
    memcpy(dst + 2, dcid, d);
    return 2 + d + s;
}
#endif
