/* Linux AArch64 release profiles. Only accept unique instruction sequences
 * in the main executable. Zero denotes a relocatable BL instruction. */
static void *unique_code(const uint32_t *p, size_t count, const uint32_t *pattern, size_t len) {
    const uint32_t *found = NULL;
    for (size_t i = 0; i + len <= count; i++) {
        if (p[i] != pattern[0])
            continue;
        size_t j = 1;
        for (; j < len; j++)
            if (pattern[j] ? p[i + j] != pattern[j] : p[i + j] >> 26 != 37)
                break;
        if (j != len)
            continue;
        if (found)
            return NULL;
        found = p + i;
    }
    return (void *)found;
}
#define MATCH(...)                                                                                 \
    unique_code(code, words, (uint32_t[]){__VA_ARGS__}, sizeof((uint32_t[]){__VA_ARGS__}) / 4)

/* librdkafka 2.16.0 fixed-arity message constructor, before wire size accounting.
 * An existing list stays owned by the caller on constructor failure. */
typedef void *(*msg_constructor)(void *, int, int, void *, size_t, const void *, size_t, void *,
                                 int *, int *, void *, int64_t, int64_t);
static msg_constructor original_msg;
static void *(*headers_new)(size_t);
static void (*headers_destroy)(void *);
static int (*header_add)(void *, const char *, ssize_t, const void *, ssize_t);
static int (*header_last)(void *, const char *, const void **, size_t *);
static int (*header_remove)(void *, const char *);

static void *agent_msg(void *topic, int part, int flags, void *payload, size_t len, const void *key,
                       size_t klen, void *opaque, int *err, int *eno, void *headers, int64_t ts,
                       int64_t now) {
    char tp[56];
    const void *value;
    size_t size;
    void *list = headers;
    int added = 0;
    if ((!headers || header_last(headers, "traceparent", &value, &size)) &&
        rust_agent_broker_parent_v1('K', tp, sizeof tp)) {
        if (!list)
            list = headers_new(1);
        if (list && !header_add(list, "traceparent", 11, tp, 55))
            added = 1;
        else if (!headers && list) {
            headers_destroy(list);
            list = NULL;
        }
    }
    void *result =
        original_msg(topic, part, flags, payload, len, key, klen, opaque, err, eno, list, ts, now);
    if (!result && added) {
        if (headers)
            header_remove(headers, "traceparent");
        else
            headers_destroy(list);
    }
    return result;
}

static void install_kafka_profile(const uint32_t *code, size_t words, uint8_t *slot) {
    void *ctor = MATCH(0xa9b77bfd, 0xf100007f, 0x910003fd, 0xa90153f3, 0xaa0303f4, 0xa9025bf5,
                       0x9a9f1096, 0xaa0503f5, 0xa90363f7, 0xaa0003f8, 0xa9046bf9, 0x2a0103f9,
                       0xaa0703fa, 0xa90573fb, 0x910092c1, 0x2a0203fb);
    if (!ctor)
        return;
    headers_new = MATCH(0xa9be7bfd, 0x910003fd, 0xa90153f3, 0xaa0003f4, 0xd2800600, 0, 0xb4000160,
                        0xaa0003f3, 0x2a1403e1);
    if (!headers_new || (uint32_t *)(void *)headers_new < code + 11)
        return;
    headers_destroy = unique_code((uint32_t *)(void *)headers_new - 11, 8,
                                  (uint32_t[]){0xa9be7bfd, 0x910003fd, 0xf9000bf3, 0xaa0003f3, 0,
                                               0xaa1303e0, 0xf9400bf3, 0xa8c27bfd},
                                  8);
    header_add = MATCH(0xa9ba7bfd, 0x910003fd, 0xa90153f3, 0xaa0003f4, 0xaa0403f3, 0xa9025bf5,
                       0xa90363f7, 0xa9046bf9, 0xaa0103fa, 0xaa0303f9, 0xf9002bfb, 0xb100045f);
    header_last = MATCH(0xa9bb7bfd, 0x910003fd, 0xa9025bf5, 0xaa0003f5, 0xaa0103e0, 0xa90153f3,
                        0xa90363f7, 0xaa0103f7, 0xaa0303f8, 0xf90023f9, 0xaa0203f9, 0, 0xb94006b4);
    header_remove = MATCH(0xa9bc7bfd, 0x910003fd, 0xa90153f3, 0xb9400414, 0x71000694, 0x540004c4,
                          0xa9025bf5, 0xaa0003f5, 0xaa0103f6, 0xf9001bf7);
    if (headers_new && headers_destroy && header_add && header_last && header_remove)
        original_msg = install_trampoline(ctor, agent_msg, slot);
}
#include "nats_native.h"
static int native_brokers(struct dl_phdr_info *info, size_t size, void *unused) {
    (void)size;
    (void)unused;
    if (info->dlpi_name && *info->dlpi_name)
        return 0;
    const ElfW(Phdr) *text = NULL;
    for (size_t i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *h = info->dlpi_phdr + i;
        if (h->p_type != PT_LOAD || !(h->p_flags & PF_X))
            continue;
        if (text || !(h->p_flags & PF_R) || h->p_vaddr % 4)
            return 1;
        text = h;
    }
    if (!text)
        return 1;
    const uint32_t *code = (void *)(info->dlpi_addr + text->p_vaddr);
    size_t words = text->p_filesz / 4;
    uint8_t *slot =
        mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (slot == MAP_FAILED)
        return 1;
    if (enable_kafka)
        install_kafka_profile(code, words, slot);
    if (enable_nats && enable_rustls)
        install_nats_profile(code, words, slot + 64);
    if (original_msg || sink_write)
        mprotect(slot, 4096, PROT_READ | PROT_EXEC);
    else
        munmap(slot, 4096);
    return 1;
}
#undef MATCH
