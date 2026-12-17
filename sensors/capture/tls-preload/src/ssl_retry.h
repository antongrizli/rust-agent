#pragma once
#include <stddef.h>
#include <stdint.h>

typedef int (*ssl_write_fn)(void *, const void *, int);
typedef int (*ssl_write_ex_fn)(void *, const void *, size_t, size_t *);

struct ssl_retry {
    uint8_t *bytes;
    size_t sent, len, original;
};

/* A positive partial result consumes only the prefix. On WANT_READ or
 * WANT_WRITE leave the remaining pointer and length unchanged for retry. */
static int ssl_flush(void *ssl, struct ssl_retry *tx, ssl_write_fn write_fn,
                     ssl_write_ex_fn write_ex_fn) {
    while (tx->sent < tx->len) {
        const uint8_t *p = tx->bytes + tx->sent;
        size_t remain = tx->len - tx->sent, used = 0;
        if (write_ex_fn) {
            int r = write_ex_fn(ssl, p, remain, &used);
            if (r != 1) return r;
            if (!used || used > remain) return 0;
        } else {
            int r = write_fn(ssl, p, (int)remain);
            if (r <= 0) return r;
            used = (size_t)r;
        }
        tx->sent += used;
    }
    return 1;
}
