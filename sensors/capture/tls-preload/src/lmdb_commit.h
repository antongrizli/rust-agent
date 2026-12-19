#pragma once
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* LMDB v1, 64-bit default environment. mdb_env_write_meta writes from
 * mm_mapsize through mm_txnid on a separate write-only synchronous fd.
 * Never dereference application buffers or reopen a database (POSIX locks). */
static int lmdb_meta_write(int fd, size_t count, off_t offset)
{
    if (count != 120 || (offset != 32 && offset != 4128 &&
                         offset != 8224 && offset != 16416 && offset != 65568))
        return 0;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) != O_WRONLY || !(flags & O_DSYNC))
        return 0;
    char link[48], path[4096];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, sizeof(path));
    static const char suffix[] = "/data.mdb";
    return n >= (ssize_t)(sizeof(suffix) - 1) && n < (ssize_t)sizeof(path) &&
           !memcmp(path + n - (sizeof(suffix) - 1), suffix, sizeof(suffix) - 1);
}
