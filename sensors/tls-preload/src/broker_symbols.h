/* Only the symbol resolver identifies functions. These checks ensure that
 * moving the initial instructions into our existing trampoline is safe:
 * reject branches, PC-relative addressing and unknown instructions. */
static size_t movable_prefix(const uint8_t *p) {
#if defined(__aarch64__)
    if ((uintptr_t)p % 4)
        return 0;
    for (size_t i = 0; i < 16; i += 4) {
        uint32_t op;
        memcpy(&op, p + i, 4);
        if ((op & 0x3a000000) == 0x28000000 || /* pair load/store */
            (op & 0x3b000000) == 0x39000000 || /* immediate load/store */
            (op & 0x1f000000) == 0x11000000 || /* add/sub immediate */
            (op & 0x1f000000) == 0x0a000000)
            continue; /* logical register */
        return 0;
    }
    return 16;
#elif defined(__x86_64__)
    size_t i = 0;
    while (i < 14) {
        if ((p[i] & 0xf0) == 0x40)
            ++i; /* REX */
        if ((p[i] & 0xf8) == 0x50)
            ++i; /* push register */
        else if (p[i] == 0x89 && (p[i + 1] & 0xc0) == 0xc0)
            i += 2; /* mov reg,reg */
        else if (p[i] == 0xc6 && (p[i + 1] & 0xf8) == 0x80 && (p[i + 1] & 7) != 4)
            i += 7; /* movb imm8,disp32(reg) */
        else
            return 0;
    }
    return i;
#endif
}

static void *broker_entry(struct dl_phdr_info *info, const char *env, const char *name) {
    uint64_t va = parse_hook_vaddr(env, name);
    if (!va || va > UINT64_MAX - 31 || !resolve_exec_vaddr(info, va + 31))
        return NULL;
    return resolve_exec_vaddr(info, va);
}

static void *attach_entry(uint8_t *fn, void *handler, uint8_t *slot) {
    if (!fn)
        return NULL;
    size_t n = movable_prefix(fn);
    if (!n)
        return NULL;
#if defined(__aarch64__)
    return install_trampoline(fn, handler, slot);
#elif defined(__x86_64__)
    return install_x86_trampoline(fn, 0, n, handler, slot);
#endif
}

static void kafka_symbols(struct dl_phdr_info *info, const char *env, uint8_t *slot) {
    uint8_t *ctor = broker_entry(info, env, "bk_new");
    uint8_t *partition = broker_entry(info, env, "bk_partition");
    if (!ctor || !partition || !movable_prefix(ctor))
        return;
    headers_new = broker_entry(info, env, "bk_headers");
    headers_destroy = broker_entry(info, env, "bk_destroy");
    header_last = broker_entry(info, env, "bk_last");
    header_add = broker_entry(info, env, "bk_add");
    header_remove = broker_entry(info, env, "bk_remove");
    if (!headers_new || !headers_destroy || !header_last || !header_add || !header_remove)
        return;
    original_partition = attach_entry(partition, agent_partition, slot + 64);
    if (original_partition)
        original_msg = attach_entry(ctor, agent_msg, slot);
}

/* Locate the client PlaintextSink by the three named methods in its
 * read-only vtable. No offsets into ConnectionCommon, no Rust code patch
 * for writes. Require a single match inside GNU_RELRO. */
static void nats_symbols(struct dl_phdr_info *info, const char *env, uint8_t *slot) {
    void *single = broker_entry(info, env, "bn_write");
    void *vector = broker_entry(info, env, "bn_vector");
    void *flush = broker_entry(info, env, "bn_flush");
    void *receive = broker_entry(info, env, "bn_read");
    if (!single || !vector || !flush || !receive)
        return;
    uintptr_t *table = NULL;
    size_t page = sysconf(_SC_PAGESIZE);
    for (size_t i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = info->dlpi_phdr + i;
        if (ph->p_type != PT_GNU_RELRO)
            continue;
        uintptr_t start = info->dlpi_addr + ph->p_vaddr;
        uintptr_t end = (start + ph->p_memsz) & ~(page - 1);
        for (uintptr_t pos = start; pos + 3 * sizeof(uintptr_t) <= end; pos += sizeof(uintptr_t)) {
            uintptr_t *v = (uintptr_t *)pos;
            if (v[0] != (uintptr_t)single || v[1] != (uintptr_t)vector || v[2] != (uintptr_t)flush)
                continue;
            if (table)
                return;
            table = v;
        }
    }
    if (!table)
        return;
    uintptr_t lo = (uintptr_t)table & ~(page - 1);
    size_t len = (((uintptr_t)(table + 2) + page - 1) & ~(page - 1)) - lo;
    if (mprotect((void *)lo, len, PROT_READ | PROT_WRITE))
        return;
    original_plaintext = attach_entry(receive, agent_plaintext, slot);
    if (original_plaintext) {
        sink_write = single;
        sink_vectored = vector;
        named_nats = 1;
        table[0] = (uintptr_t)agent_write;
        table[1] = (uintptr_t)agent_writev;
    }
    mprotect((void *)lo, len, PROT_READ);
}
