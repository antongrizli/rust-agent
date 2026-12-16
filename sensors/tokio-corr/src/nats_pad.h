#pragma once
#include <stddef.h>
#include <string.h>

/* Fixed-size reservation for static rustls. The header alone is enough
 * for the last AEAD block, but ownership requires a complete body copy. */
struct nats_pad { size_t value, body, size; };
static int nats_padding(const unsigned char *p, size_t n, struct nats_pad *m) {
    static const char header[] = "NATS/1.0\r\nX-Agent-Pad: "
        "0000000000000000000000000000000000000000000000000000000\r\n\r\n";
    if (n < sizeof(header) || memcmp(p, "HPUB ", 5)) return 0;
    size_t i = 5, h = 0, total = 0;
    while (i < n && p[i] > 32 && p[i] < 127) i++;
    if (i == 5 || i >= n || p[i++] != ' ') return 0;
    while (i < n && p[i] >= '0' && p[i] <= '9') {
        h = h * 10 + p[i++] - '0';
        if (h >= sizeof(header)) return 0;
    }
    if (h != sizeof(header)-1 || i >= n || p[i++] != ' ') return 0;
    while (i < n && p[i] >= '0' && p[i] <= '9') {
        total = total * 10 + p[i++] - '0';
        if (total > 4096) return 0;
    }
    if (total < h + 16 || i+2+h > n || memcmp(p+i,"\r\n",2) || memcmp(p+i+2,header,h)) return 0;
    *m = (struct nats_pad){i+2+10, i+2+h, total-h};
    return 1;
}
