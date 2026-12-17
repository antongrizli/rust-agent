// One dependency-free bootstrap for glibc and musl. The loader must see the
// selected interposers before resolving application symbols. dlopen after
// relocation cannot supply the same hooks.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SUPERVISOR "/opt/rust-agent/rust-agent-run"

// musl does not pass argc/argv to ELF constructors. Read the original bytes,
// including empty arguments, without a shell or UTF-8 conversion.
__attribute__((constructor))
static void start_agent(void) {
    int saved = errno;
    char target[PATH_MAX];
    ssize_t len = readlink("/proc/self/exe", target, sizeof(target));
    char *buf = NULL;
    char **args = NULL;
    int fd = -1;
    if (len <= 0 || (size_t)len == sizeof(target)) goto failed;
    target[len] = 0;
    if (!strcmp(target, SUPERVISOR)) return;
    if (access(target, X_OK) || access(SUPERVISOR, X_OK)) goto failed;

    fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0) goto failed;
    size_t used = 0, cap = 4096;
    for (;;) {
        char *next = realloc(buf, cap);
        if (!next) goto failed;
        buf = next;
        ssize_t n;
        do { n = read(fd, buf + used, cap - used); } while (n < 0 && errno == EINTR);
        if (n < 0) goto failed;
        if (!n) break;
        used += n;
        if (used == cap) cap *= 2;
    }
    if (!used || buf[used - 1]) goto failed;
    size_t count = 0;
    for (size_t i = 0; i < used; i++) count += buf[i] == 0;
    args = calloc(count + 4, sizeof(*args));
    if (!args) goto failed;
    args[0] = SUPERVISOR;
    args[1] = "--preload-app";
    args[2] = target;
    size_t index = 3;
    for (size_t i = 0; i < used; i += strlen(buf + i) + 1)
        args[index++] = buf + i;

    // The packaged supervisor is static. It removes this bootstrap and sets
    // LD_PRELOAD to the selected native sensors before starting the app.
    execv(SUPERVISOR, args);
failed:
    if (fd >= 0) close(fd);
    free(args);
    free(buf);
    static const char message[] = "rust-agent: preload startup failed, running without instrumentation\n";
    (void)write(2, message, sizeof(message) - 1);
    errno = saved;
}
