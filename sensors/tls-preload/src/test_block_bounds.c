/* Exercise only synthetic buffers, with the first byte past the block inaccessible. */
#include "tls_preload.c"
#include <assert.h>

#if defined(__aarch64__)
static uint64_t fake_block(const uint8_t *in, uint64_t bits, uint8_t *out,
                           uint64_t *xi, uint8_t *iv, const void *key, const void *table)
{
    (void)xi; (void)iv; (void)key; (void)table;
    memcpy(out, in, bits / 8);
    return 17;
}

int main(void)
{
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    uint8_t *mem = mmap(NULL, 4 * page, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(mem != MAP_FAILED);
    assert(!mprotect(mem + page, page, PROT_NONE));
    assert(!mprotect(mem + 3 * page, page, PROT_NONE));
    int fds[2];
    assert(pipe(fds) == 0);
    out_fd = fds[1];
    enable_binary_events = inject_w3c = 0;
    orig_enc = orig_dec = fake_block;
    for (size_t n = 0; n <= 64; n += 16) {
        uint8_t *in = mem + page - n, *out = mem + 3 * page - n;
        memset(in, 'z', n);
        assert(hook_enc(in, n * 8, out, NULL, NULL, NULL, NULL) == 17);
        assert(hook_dec(in, n * 8, out, NULL, NULL, NULL, NULL) == 17);
    }
    out_fd = -1;
    close(fds[1]);
    FILE *records = fdopen(fds[0], "r");
    assert(records);
    char line[256];
    for (unsigned i = 0; i < 8; ++i) {
        assert(fgets(line, sizeof(line), records));
        assert(line[0] == (i % 2 ? 'R' : 'W'));
        const char *data = strrchr(line, ' ');
        assert(data && strspn(data + 1, "z") == 16 * (1 + i / 2));
    }
    assert(!fgets(line, sizeof(line), records));
    fclose(records);
    munmap(mem, 4 * page);
    puts("ARM64 block bounds: ok");
    return 0;
}
#else
int main(void) { return 0; }
#endif
