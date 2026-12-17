/* x86-64 SysV. Match only instruction spans without relocations. The
 * trampoline lengths end at instruction boundaries before the first branch.
 * librdkafka and rustls are independent and must each match completely. */
/* Ignore only the relative displacement of a known jump. Keep the
 * opcode, both surrounding instruction runs and uniqueness checks. */
static uint8_t *x86_branch(const uint8_t *p, size_t n, const uint8_t *pattern, size_t len,
                           size_t pos, size_t width) {
    if (!pos || pos > len || width > len - pos || len > n)
        return NULL;
    const uint8_t *found = NULL;
    while (n >= len) {
        const uint8_t *q = memmem(p, n - len + pos, pattern, pos);
        if (!q)
            break;
        size_t tail = pos + width;
        if (!memcmp(q + tail, pattern + tail, len - tail)) {
            if (found)
                return NULL;
            found = q;
        }
        n -= (size_t)(q - p) + 1;
        p = q + 1;
    }
    return (uint8_t *)found;
}
#define XBRANCH(pos, width, seq)                                                                   \
    x86_branch((const uint8_t *)code, words * 4, (const uint8_t *)(seq), sizeof(seq) - 1, pos,     \
               width)
#define XCODE(seq)                                                                                 \
    find_unique_x86((uint8_t *)code, words * 4, (const uint8_t *)(seq), sizeof(seq) - 1)
static void install_kafka_profile(const uint32_t *code, size_t words, uint8_t *slot) {
    uint8_t *ctor = XCODE("\x41\x57\x41\x56\x49\x89\xce\x41\x55\x41\x54\x49\x89\xfc\x55\x53\x4c\x89"
                          "\xcb\x48\x83\xec\x38\x89\x74\x24\x18\x48\x8b\x6c\x24\x70\x48\x85\xc9");
    if (!ctor)
        return;
    uint8_t *partition =
        XBRANCH(25, 4,
                "\x41\x56\x41\x55\x41\x89\xd5\x41\x54\x49\x89\xf4\x55\x53\x48\x89\xfb\x48\x83\xec"
                "\x10\x85\xd2\x0f\x85\x33\x01\x00\x00\x8b\x87\x0c\x01\x00\x00\x83\xf8\x02");
    header_add =
        (void *)XCODE("\x41\x57\x41\x56\x41\x55\x41\x54\x55\x48\x89\xcd\x53\x4c\x89\xc3\x48\x83\xec"
                      "\x18\x48\x89\x3c\x24\x48\x89\x74\x24\x08\x48\x83\xfa\xff");
    header_last = (void *)XCODE("\x41\x57\x49\x89\xd7\x41\x56\x41\x55\x49\x89\xf5\x41\x54\x55\x48"
                                "\x89\xfd\x48\x89\xf7\x53\x48\x83\xec\x18\x48\x89\x4c\x24\x08\xe8");
    header_remove = (void *)XBRANCH(15, 1,
                                    "\x41\x56\x41\x55\x41\x54\x55\x53\x8b\x6f\x04\x83\xed\x01\x78"
                                    "\x61\x49\x89\xfc\x49\x89\xf5\x45\x31\xf6\xeb\x2f");
    /* Skip the rel32 call to malloc. Check both neighbouring entry points. */
    uint8_t *after =
        XCODE("\x48\x85\xc0\x74\x26\x48\x89\xc3\x89\xee\x48\x8d\x15\xac\xff\xff\xff\x48\x89");
    if (!partition || !header_add || !header_last || !header_remove || !after ||
        after < (const uint8_t *)code + 51 ||
        memcmp(after - 19, "\x55\x48\x89\xfd\xbf\x30\x00\x00\x00\x53\x48\x83\xec\x08\xe8", 15) ||
        memcmp(after - 51, "\x53\x48\x89\xfb\xe8", 5) ||
        memcmp(after - 42, "\x48\x89\xdf\x5b\xe9", 5))
        return;
    headers_new = (void *)(after - 19);
    headers_destroy = (void *)(after - 51);
    original_partition = install_x86_trampoline(partition, 0, 14, agent_partition, slot + 64);
    if (original_partition)
        original_msg = install_x86_trampoline(ctor, 0, 14, agent_msg, slot);
}
static void install_nats_profile(const uint32_t *code, size_t words, uint8_t *slot) {
    uint8_t *single =
        XBRANCH(19, 1,
                "\x53\x48\x81\xec\x80\x00\x00\x00\x48\x89\xf8\x80\xbf\x78\x03\x00\x00\xff\x74\x1e"
                "\x48\x05\x78\x03\x00\x00\x48\x89\xe3\x48\x89\xdf\x48\x89\xc6");
    if (!single)
        return;
    uint8_t *vector = XBRANCH(28, 1,
                              "\x55\x41\x57\x41\x56\x41\x55\x41\x54\x53\x48\x81\xec\xa8\x00\x00\x00"
                              "\x49\x89\xff\x80\xbf\x78\x03\x00\x00\xff\x74\x42\x49\x81\xc7\x78\x03"
                              "\x00\x00\x48\x8d\x5c\x24\x60\x48\x89\xdf\x4c\x89\xfe");
    if (!vector ||
        !XBRANCH(8, 1,
                 "\x80\xbe\x2e\x03\x00\x00\x01\x75\x2d\x49\x8b\x46\x10\x49\x8b\x4e\x18\x48\x29\xc1"
                 "\x49\x83\x3e\x00\x48\x0f\x44\xc8\x48\x85\xc9") ||
        !XBRANCH(
            47, 4,
            "\x55\x41\x57\x41\x56\x41\x55\x41\x54\x53\x48\x83\xec\x68\x49\x89\xfe\x48\x8b\x3e\x4c"
            "\x8b\x46\x10\x4c\x8b\x4e\x18\x4c\x89\xcb\x4c\x29\xc3\x48\x85\xff\x49\x0f\x44\xd8\x41"
            "\x83\x3e\x01\x0f\x85\xfe\x01\x00\x00\x4d\x8b\x56\x08\x49\x8b\x56\x28\x48\x85\xd2"))
        return;
    uint8_t *receive = XCODE("\x41\x57\x41\x56\x41\x55\x41\x54\x53\xc6\x87\x26\x03\x00\x00\x20"
                             "\x4c\x8b\x3e\x48\x8b\x5e\x08\x4c\x8b\x76\x10\x49\x83\xff\xff");
    if (!receive)
        return;
    sink_write = install_x86_trampoline(single, 0, 18, agent_write, slot);
    if (sink_write)
        original_plaintext = install_x86_trampoline(receive, 0, 16, agent_plaintext, slot + 128);
    if (original_plaintext)
        sink_vectored = install_x86_trampoline(vector, 0, 17, agent_writev, slot + 64);
}
#undef XCODE
#undef XBRANCH
