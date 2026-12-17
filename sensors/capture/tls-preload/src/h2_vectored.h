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

#define VEC_COPY memcpy
#define VEC_AGAIN() (errno = EAGAIN, -1)
#include "../../vectored.h"
