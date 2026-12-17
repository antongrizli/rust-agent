#pragma once
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Only transform complete, headerless, single-message writes. All offsets
 * refer to the unmodified input. Unsupported encodings pass through. */
struct publication {
    size_t body, size, header, batch, record;
    int flexible;
    unsigned records, codec;
    char protocol;
};
static uint32_t bw_get(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static void bw_put(uint8_t *p, uint32_t x) {
    p[0] = x >> 24;
    p[1] = x >> 16;
    p[2] = x >> 8;
    p[3] = x;
}
static uint32_t bw_crc(const uint8_t *p, size_t n) {
    uint32_t crc = ~0u;
    while (n--) {
        crc ^= *p++;
        for (int i = 0; i < 8; i++)
            crc = (crc >> 1) ^ ((crc & 1) ? 0x82f63b78u : 0);
    }
    return ~crc;
}
static int bw_var(const uint8_t *p, size_t n, size_t *at) {
    if (*at >= n)
        return -1;
    unsigned a = p[(*at)++];
    if (a < 128)
        return (int)a;
    if (*at >= n || p[*at] >= 128 || p[*at] == 0)
        return -1;
    return (a & 127u) + 128u * p[(*at)++];
}
static size_t bw_encode(uint8_t *p, unsigned x) {
    if (x < 128) {
        p[0] = x;
        return 1;
    }
    p[0] = x | 128;
    p[1] = x >> 7;
    return 2;
}

static int bw_parse(const uint8_t *p, size_t n, struct publication *m) {
    if (n < 9 || n > CAP - 128)
        return 0;
    if (!memcmp(p, "PUB ", 4)) {
        size_t i = 4;
        while (i < n && p[i] > 32 && p[i] < 127)
            i++;
        if (i == 4 || i >= n || p[i] != ' ')
            return 0;
        m->header = i++;
        unsigned len = 0;
        while (i < n && p[i] >= '0' && p[i] <= '9') {
            len = len * 10 + p[i++] - '0';
            if (len > CAP)
                return 0;
        }
        if (!len || i + 4 + len != n || memcmp(p + i, "\r\n", 2) || memcmp(p + n - 2, "\r\n", 2))
            return 0;
        m->body = i + 2;
        m->size = len;
        m->protocol = 'N';
        return 1;
    }
    if (n >= 48 && p[0] == 1 && bw_get(p + 7) == 0x003c0028) {
        size_t h = 8ULL + bw_get(p + 3);
        if (h < 17 || h + 30 > n || p[h - 1] != 206 || p[h] != 2 || memcmp(p + 1, p + h + 1, 2) ||
            bw_get(p + h + 3) != 14 || bw_get(p + h + 7) != 0x003c0000 || bw_get(p + h + 11) ||
            p[h + 19] || p[h + 20] || p[h + 21] != 206 || p[h + 22] != 3 ||
            memcmp(p + 1, p + h + 23, 2) || p[n - 1] != 206)
            return 0;
        size_t len = bw_get(p + h + 15);
        if (!len || len != n - h - 30 || bw_get(p + h + 25) != len)
            return 0;
        m->body = h + 29;
        m->size = len;
        m->header = h;
        m->protocol = 'A';
        return 1;
    }
    if (n < 100 || bw_get(p) != n - 4 || p[4] || p[5] || p[6] || p[7] < 3 || p[7] > 11)
        return 0;
    size_t i = 14 + p[12] * 256u + p[13];
    int flex = p[7] >= 9;
    if (i + 16 >= n)
        return 0;
    if (flex) {
        if (p[i] || p[i + 1])
            return 0; // tags, null transaction id
    } else if (p[i] != 255 || p[i + 1] != 255)
        return 0;
    i += 8;
    if (flex) {
        if (p[i++] != 2 || p[i] < 2 || p[i] > 127)
            return 0;
        i += p[i];
        if (i >= n || p[i++] != 2)
            return 0;
    } else {
        if (bw_get(p + i) != 1)
            return 0;
        i += 6 + p[i + 4] * 256u + p[i + 5];
        if (i + 4 > n || bw_get(p + i) != 1)
            return 0;
        i += 4;
    }
    i += 4;
    if (i + 4 > n)
        return 0;
    m->header = i;
    size_t len;
    if (flex) {
        int v = bw_var(p, n, &i);
        if (v < 2 || memcmp(p + n - 3, "\0\0\0", 3))
            return 0;
        len = v - 1;
    } else {
        len = bw_get(p + i);
        i += 4;
    }
    if (len < 68 || len != n - i - (flex ? 3 : 0))
        return 0;
    m->batch = i;
    const uint8_t *b = p + i;
    if (bw_get(b + 8) != len - 12 || b[16] != 2 || b[21] || b[22] > 4 || !bw_get(b + 57) || bw_get(b + 57) > 8 ||
        bw_get(b + 17) != bw_crc(b + 21, len - 21))
        return 0;
    m->records = bw_get(b + 57);
    m->codec = b[22];
    if (m->codec || m->records > 1) {
        m->protocol = 'K';
        m->flexible = flex;
        return 1; // Validate each record in prepare_kafka_batch.
    }
    size_t end = i + len;
    i += 61;
    int r = bw_var(p, end, &i);
    if (r < 0 || r % 2 || (size_t)r / 2 != end - i || i + 5 > end)
        return 0;
    m->record = i;
    if (p[i++] || p[i++] || p[i++])
        return 0; // attributes and deltas
    int key = bw_var(p, end, &i);
    if (key < 0 || (key != 1 && key % 2))
        return 0;
    i += key / 2;
    int value = bw_var(p, end, &i);
    if (value <= 0 || value % 2 || i + value / 2 + 1 != end || p[end - 1])
        return 0;
    m->body = i;
    m->size = value / 2;
    m->flexible = flex;
    m->protocol = 'K';
    return 1;
}

static size_t bw_build(const uint8_t *p, size_t n, const struct publication *m, const char *tp,
                       uint8_t out[CAP]) {
    size_t h = m->header;
    if (m->protocol == 'N') {
        char hdr[96];
        int len = snprintf(hdr, sizeof hdr, "NATS/1.0\r\ntraceparent: %s\r\n\r\n", tp);
        out[0] = 'H';
        memcpy(out + 1, p, h);
        size_t at = h + 1;
        at += snprintf((char *)out + at, CAP - at, " %d %zu\r\n%s", len, len + m->size, hdr);
        memcpy(out + at, p + m->body, m->size + 2);
        return at + m->size + 2;
    }
    if (m->protocol == 'A') {
        memcpy(out, p, h + 21);
        bw_put(out + h + 3, 90);
        out[h + 19] = 0x20;
        uint8_t *f = out + h + 21;
        bw_put(f, 72);
        f[4] = 11;
        memcpy(f + 5, "traceparent", 11);
        f[16] = 'S';
        bw_put(f + 17, 55);
        memcpy(f + 21, tp, 55);
        memcpy(f + 76, p + h + 21, n - h - 21);
        return n + 76;
    }
    size_t end = m->body + m->size + 1, rec = end - m->record + 68;
    size_t batch = 61 + (rec < 64 ? 1 : 2) + rec;
    memcpy(out, p, h);
    if (m->flexible)
        h += bw_encode(out + h, batch + 1);
    else {
        bw_put(out + h, batch);
        h += 4;
    }
    uint8_t *b = out + h;
    memcpy(b, p + m->batch, 61);
    bw_put(b + 8, batch - 12);
    size_t at = 61 + bw_encode(b + 61, rec * 2);
    memcpy(b + at, p + m->record, end - m->record - 1);
    at += end - m->record - 1;
    b[at++] = 2;
    b[at++] = 22;
    memcpy(b + at, "traceparent", 11);
    at += 11;
    b[at++] = 110;
    memcpy(b + at, tp, 55);
    bw_put(b + 17, bw_crc(b + 21, batch - 21));
    memcpy(b + batch, p + end, n - end);
    size_t size = h + batch + n - end;
    bw_put(out, size - 4);
    return size;
}
