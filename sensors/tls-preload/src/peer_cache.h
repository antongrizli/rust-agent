#ifndef RUST_AGENT_PEER_CACHE_H
#define RUST_AGENT_PEER_CACHE_H

#include <stdint.h>
#include <stdatomic.h>
#include <sys/socket.h>

/* A numeric fd can be reused without calling our close hook (e.g. dup2).
 * Cache only a kernel socket identity for which TCP and PEER were verified. */
static _Atomic uint64_t peer_cookies[4096];

static inline uint64_t peer_socket_cookie(int fd)
{
#ifdef SO_COOKIE
    uint64_t cookie;
    socklen_t len = sizeof(cookie);
    if (getsockopt(fd, SOL_SOCKET, SO_COOKIE, &cookie, &len) == 0 && len == sizeof(cookie))
        return cookie;
#else
    (void)fd;
#endif
    return 0;
}

static inline int peer_cache_hit(int fd, uint64_t cookie)
{
    return cookie != 0 && atomic_load_explicit(&peer_cookies[fd], memory_order_relaxed) == cookie;
}

static inline void peer_cache_store(int fd, uint64_t cookie)
{
    atomic_store_explicit(&peer_cookies[fd], cookie, memory_order_relaxed);
}

#endif
