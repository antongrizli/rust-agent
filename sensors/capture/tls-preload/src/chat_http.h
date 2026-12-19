#pragma once
#include <string.h>

/* Match only a complete HTTP request target, never a body substring. */
static int chat_post(const unsigned char *buf, size_t len)
{
    if (len < 6 || memcmp(buf, "POST /", 6)) return 0;
    const unsigned char *path = buf + 5;
    const unsigned char *end = memchr(path, ' ', len - 5);
    if (!end) return 0;
    const unsigned char *query = memchr(path, '?', end - path);
    if (query) end = query;
    static const char suffix[] = "/chat/completions";
    size_t n = sizeof(suffix) - 1;
    return (size_t)(end - path) >= n && !memcmp(end - n, suffix, n);
}
