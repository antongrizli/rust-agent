/* Static Rust System allocator and Hyper 1.13 response channels.
 * Store IDs, never a borrowed SDK pointer. Only read the calling process. */
struct native_owner {
    uintptr_t channel;
    uint8_t ids[26];
};
static struct native_owner owners[1024];

static int read_self(uintptr_t addr, void *dst, size_t n) {
#if defined(__aarch64__)
    enum { get_pid = 172, read_vm = 270 };
#else
    enum { get_pid = 39, read_vm = 310 };
#endif
    uintptr_t local[] = {(uintptr_t)dst, n}, remote[] = {addr, n};
    if (addr < 4096 || addr > UINTPTR_MAX - n || addr % 8) return 0;
    return raw_syscall6_untrapped(read_vm, sc0(get_pid), (int64_t)local, 1,
                                  (int64_t)remote, 1, 0) == (int64_t)n;
}

static int current_ids(uint8_t ids[26]) {
    uintptr_t cell[8];
    uintptr_t tls = (uintptr_t)__builtin_thread_pointer() + g_cfg->otel_tp;
    if (!read_self(tls, cell, sizeof cell) || (uint8_t)cell[7] != 1 ||
        (intptr_t)cell[0] < 0 || !cell[4] || cell[4] % 16 || cell[4] > UINTPTR_MAX-106 ||
        !read_self(cell[4]+80, ids, 26) || ids[24] || ids[25] > 3) return 0;
    uint8_t tid = 0, sid = 0;
    for (int i=0; i<16; i++) tid |= ids[i];
    for (int i=16; i<24; i++) sid |= ids[i];
    return tid && sid;
}

static struct native_owner *owner_slot(uintptr_t ptr) {
    return &owners[((ptr >> 4) ^ (ptr >> 14)) & 1023];
}

static void *native_alloc(size_t size, size_t align) {
    void *(*alloc)(size_t,size_t) = (void *)(g_load_bias + g_cfg->otel_alloc);
    void *p = alloc(size,align);
    if (p && size == 280) {
        struct native_owner entry = {.channel = (uintptr_t)p};
        if (current_ids(entry.ids)) {
            tk_lock();
            *owner_slot(entry.channel) = entry;
            tk_unlock();
        }
    }
    return p;
}

static void native_dealloc(void *ptr, size_t size, size_t align) {
    void (*release)(void *,size_t,size_t) = (void *)(g_load_bias + g_cfg->otel_dealloc);
    if (size == 280) {
        tk_lock();
        struct native_owner *e = owner_slot((uintptr_t)ptr);
        if (e->channel == (uintptr_t)ptr) e->channel = 0;
        tk_unlock();
    }
    release(ptr,size,align);
}

static int live_sender(uintptr_t ptr, uintptr_t driver) {
    uintptr_t refs[2], sender[5];
    uintptr_t lo = g_load_bias + g_cfg->relro_vaddr;
    return ptr <= UINTPTR_MAX-280 && read_self(ptr,refs,sizeof refs) &&
           refs[0] == 2 && refs[1] == 1 && read_self(ptr+240,sender,sizeof sender) &&
           sender[0] >= lo && sender[0]-lo < g_cfg->relro_memsz && sender[1] == driver &&
           (sender[4] == 8 || sender[4] == 9);
}

static int pool_ids(uintptr_t driver, uint8_t ids[26]) {
    uintptr_t header[9], meta[3], boxed[128], match = 0;
    uintptr_t lo = g_load_bias + g_cfg->relro_vaddr;
    if (!driver || !read_self(driver,header,sizeof header) ||
        header[8] < lo || header[8]-lo >= g_cfg->relro_memsz ||
        !read_self(header[8],meta,sizeof meta) || meta[2] != 8 ||
        !meta[1] || meta[1] % 8 || meta[1] > sizeof boxed ||
        !read_self(header[7],boxed,meta[1])) return 0;
    for (size_t i=0; i<meta[1]/8; i++) {
        uintptr_t ptr = boxed[i];
        if (!ptr || ptr == match || ptr % 8) continue;
        tk_lock();
        struct native_owner entry = *owner_slot(ptr);
        tk_unlock();
        if (entry.channel != ptr || !live_sender(ptr,driver)) continue;
        if (match) return 0;
        match = ptr;
        s_memcpy(ids,entry.ids,26);
    }
    if (!match || !live_sender(match,driver)) return 0;
    tk_lock();
    struct native_owner entry = *owner_slot(match);
    tk_unlock();
    return entry.channel == match && !s_memcmp(entry.ids,ids,26);
}

static int native_write(struct tid_ctx_state *c) {
    uint8_t ids[26];
    if (!current_ids(ids) && !pool_ids(c->cur_task,ids)) return 0;
    const char hex[] = "0123456789abcdef";
    for (int i=0; i<24; i++) {
        char *dst = i<16 ? c->trace_id+2*i : c->span_id+2*(i-16);
        uint8_t b = ids[i<16 ? 15-i : 39-i];
        dst[0] = hex[b>>4];
        dst[1] = hex[b&15];
    }
    c->flags = ids[25]&1;
    return 1;
}
