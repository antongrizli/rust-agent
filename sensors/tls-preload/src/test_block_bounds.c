/* Exercise synthetic buffers with guard pages and all ARM64 AES-GCM remainder paths. */
/* One slot forces every thread to collide; a short lease makes stealing testable. */
#define GCM_SLOTS 1
#define GCM_STALE_OPS 8
#include "tls_preload.c"
#include <assert.h>
#include <pthread.h>

#if defined(__aarch64__)
static void put_be64(uint8_t *dst, uint64_t v)
{
    for (int i = 7; i >= 0; --i) {
        dst[i] = (uint8_t)(v & 0xffu);
        v >>= 8;
    }
}

static uint64_t fake_block(const uint8_t *in, uint64_t bits, uint8_t *out,
                           uint64_t *xi, uint8_t *iv, const void *key, const void *table)
{
    (void)key; (void)table;
    size_t n = (size_t)(bits / 8);
    memcpy(out, in, n);
    if (iv) {
        uint32_t ctr = ((uint32_t)iv[12] << 24) | ((uint32_t)iv[13] << 16)
                     | ((uint32_t)iv[14] << 8)  | (uint32_t)iv[15];
        ctr += (uint32_t)(n / 16);
        iv[12] = (uint8_t)(ctr >> 24);
        iv[13] = (uint8_t)(ctr >> 16);
        iv[14] = (uint8_t)(ctr >> 8);
        iv[15] = (uint8_t)ctr;
    }
    if (xi) {
        uint8_t *xb = (uint8_t *)xi;
        for (int i = 0; i < 16; ++i)
            xb[i] ^= (uint8_t)(0x30 + i);
    }
    return 17;
}

static uint8_t fake_ctr_keystream_byte = 0xa5;
static uint8_t fake_ctr_plain_out[16];
static int fake_ctr_use_plain_out = 0;

static void fake_ctr32(const uint8_t *in, uint8_t *out, size_t blocks,
                       const void *key, const uint8_t *iv)
{
    (void)key; (void)iv;
    for (size_t b = 0; b < blocks; ++b) {
        if (fake_ctr_use_plain_out) {
            memcpy(out + b * 16, fake_ctr_plain_out, 16);
        } else {
            for (int i = 0; i < 16; ++i)
                out[b * 16 + i] = (uint8_t)(in[b * 16 + i] ^ fake_ctr_keystream_byte);
        }
    }
}

static void fake_gmult(uint64_t *xi, const void *htable)
{
    (void)htable;
    uint8_t *xb = (uint8_t *)xi;
    for (int i = 0; i < 16; ++i)
        xb[i] = (uint8_t)(xb[i] ^ 0x5c ^ (uint8_t)i);
}

static void xor_len_block(uint64_t *xi, uint64_t aad_bytes, uint64_t io_bytes)
{
    uint8_t blk[16];
    put_be64(blk, aad_bytes * 8);
    put_be64(blk + 8, io_bytes * 8);
    uint8_t *xb = (uint8_t *)xi;
    for (int i = 0; i < 16; ++i)
        xb[i] ^= blk[i];
}

/* Move Xi to a fresh address, as ring does when passing gcm::Context by value. */
static uint64_t *move_xi(uint64_t *xi)
{
    static uint64_t slots[8][2];
    static unsigned next;
    uint64_t *to = slots[next++ % 8];
    memcpy(to, xi, 16);
    return to;
}

static void read_one_record(FILE *records, char expected_dir, const char *expected_payload, size_t expected_len)
{
    char line[CAP * 4 + 256];
    assert(fgets(line, sizeof(line), records));
    assert(line[0] == expected_dir);
    const char *data = strrchr(line, ' ');
    assert(data);
    data++;
    size_t got = strlen(data);
    while (got > 0 && (data[got - 1] == '\n' || data[got - 1] == '\r'))
        got--;
    assert(got == expected_len);
    assert(memcmp(data, expected_payload, expected_len) == 0);
}

struct contention {
    int loops;
    const void *foreign_table;
};

static void *contending_writer(void *arg) {
    const struct contention *c = arg;
    static int b_key, b_ht;
    for (int i = 0; i < c->loops; ++i) {
        uint8_t in[32], out[32];
        uint64_t xi_store[2] = { 31, 32 };
        uint8_t iv[16] = { 9,9,9,9,9,9,9,9,9,9,9,9, 0,0,0,2 };
        memset(in, 'S', 32);
        hook_enc(in, 32 * 8, out, xi_store, iv, &b_key, &b_ht);
        /* Same htable as A would be a bug; B's own pre_finish uses its own table. */
        uint64_t *xi = move_xi(xi_store);
        xor_len_block(xi, 13, 32);
        hook_gmult(xi, &b_ht);
        /* A foreign call that happens to use A's htable must be ignored. */
        uint64_t stray[2] = { 0, 0 };
        hook_gmult(stray, c->foreign_table);
    }
    return NULL;
}

static void test_broker_parent(void) {
    int fds[2];
    assert(pipe(fds) == 0);
    out_fd = fds[1];
    enable_binary_events = 0;
    char nats[56], kafka[56];
    const char tid[] = "11111111111111111111111111111111";
    const char parent[] = "2222222222222222";
    rust_agent_set_context(tid, parent, 0);
    broker_w3c = 0;
    assert(!rust_agent_broker_parent_v1('N', nats, sizeof nats));
    broker_w3c = 1;
    assert(!rust_agent_broker_parent_v1('N', nats, 55));
    assert(!rust_agent_broker_parent_v1('X', nats, sizeof nats));
    enable_nats = 0;
    assert(!rust_agent_broker_parent_v1('N', nats, sizeof nats));
    enable_nats = 1;
    assert(rust_agent_broker_parent_v1('N', nats, sizeof nats));
    assert(rust_agent_broker_parent_v1('K', kafka, sizeof kafka));
    assert(!memcmp(nats + 3, tid, 32) && !memcmp(kafka + 3, tid, 32));
    assert(!strcmp(nats + 52, "-00") && !strcmp(kafka + 52, "-00"));
    assert(memcmp(nats + 36, kafka + 36, 16));
    assert(!strcmp(tls_ctx.span_id, parent));
    rust_agent_clear_context();
    assert(!rust_agent_broker_parent_v1('K', kafka, sizeof kafka));
    broker_w3c = 0;
    out_fd = -1;
    close(fds[1]);
    FILE *records = fdopen(fds[0], "r");
    assert(records);
    read_one_record(records, 'W', nats + 36, 16);
    read_one_record(records, 'W', kafka + 36, 16);
    assert(fgetc(records) == EOF);
    fclose(records);
}

static int fake_count;
static int fake_last(void *list, const char *key, const void **value, size_t *len) {
    assert(list == &fake_count && !strcmp(key, "traceparent"));
    return !fake_count;
}
static int fake_add(void *list, const char *key, ssize_t n, const void *value, ssize_t len) {
    assert(list == &fake_count && n == 11 && !strcmp(key, "traceparent"));
    assert(len == 55 && !memcmp(value, "00-", 3));
    fake_count++;
    return 0;
}
static int fake_remove(void *list, const char *key) {
    assert(list == &fake_count && !strcmp(key, "traceparent"));
    fake_count--;
    return 0;
}
static void *fake_msg(void *topic, int part, int flags, void *payload, size_t len,
                      const void *key, size_t klen, void *opaque, int *err, int *eno,
                      void *list, int64_t ts, int64_t now) {
    assert(list == &fake_count && fake_count == 1);
    return topic;
}
static void test_native_brokers(void) {
    uint32_t words[] = {42, 0x94000001, 42, 0x94000002}, pat[] = {42, 0};
    assert(!unique_code(words, 1, pat, 2));
    assert(unique_code(words, 2, pat, 2) == words);
    assert(!unique_code(words, 4, pat, 2));
    words[1] = 0x14000001;
    assert(!unique_code(words, 2, pat, 2));

    struct native_pub m = {0};
    const uint8_t cmd[] = "HPUB jobs 23 25\r\nNATS/1.0\r\nTest: abc\r\n\r\nhi\r\n";
    for (size_t n=0; n<sizeof cmd-1; n++) assert(!native_pub_parse(cmd,n,&m));
    assert(native_pub_parse(cmd,sizeof cmd-1,&m));
    assert(m.len==2 && !memcmp(cmd+m.body,"hi",2));
    const uint8_t plain[] = "PUB jobs 2\r\nhi\r\n";
    assert(native_pub_parse(plain,sizeof plain-1,&m) && m.len==2);
    const uint8_t existing[] = "HPUB jobs 28 30\r\nNATS/1.0\r\nTraceParent: x\r\n\r\nhi\r\n";
    assert(!native_pub_parse(existing,sizeof existing-1,&m));

    FILE *events = tmpfile();
    assert(events);
    out_fd = fileno(events);
    broker_w3c = 1;
    rust_agent_set_context("11111111111111111111111111111111", "2222222222222222", 1);
    original_msg = fake_msg;
    header_last = fake_last;
    header_add = fake_add;
    header_remove = fake_remove;
    for (int attempt=0; attempt<3; attempt++) {
        void *topic = attempt ? &fake_count : NULL;
        assert(agent_msg(topic,0,0,NULL,0,NULL,0,NULL,NULL,NULL,&fake_count,0,0)==topic);
        assert(fake_count == !!attempt);
    }
    rust_agent_clear_context();
    broker_w3c = 0;
    out_fd = -1;
    fclose(events);
}

int main(void)
{
    test_broker_parent();
    test_native_brokers();
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    uint8_t *mem = mmap(NULL, 6 * page, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(mem != MAP_FAILED);
    assert(!mprotect(mem + page, page, PROT_NONE));
    assert(!mprotect(mem + 3 * page, page, PROT_NONE));
    assert(!mprotect(mem + 5 * page, page, PROT_NONE));

    /* 1. Fallback whole-block guard-page test when ctr32/gmult are not installed. */
    {
        int fds[2];
        assert(pipe(fds) == 0);
        out_fd = fds[1];
        enable_binary_events = inject_w3c = 0;
        orig_enc = orig_dec = fake_block;
        orig_ctr32 = NULL;
        orig_gmult = NULL;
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
        char expected[64];
        memset(expected, 'z', sizeof(expected));
        for (unsigned i = 0; i < 8; ++i)
            read_one_record(records, i % 2 ? 'R' : 'W', expected, 16 * (1 + i / 2));
        char extra[32];
        assert(!fgets(extra, sizeof(extra), records));
        fclose(records);
    }

    /* 2. Full state-machine tests with ctr32 + gmult installed and guard pages on all buffers. */
    {
        int fds[2];
        assert(pipe(fds) == 0);
        out_fd = fds[1];
        enable_binary_events = inject_w3c = 0;
        orig_enc = orig_dec = fake_block;
        orig_ctr32 = fake_ctr32;
        orig_gmult = fake_gmult;

        int key_w = 1, key_r = 2, key_other = 3;
        int ht_w = 4, ht_r = 5, ht_other = 6;

        /* 2a. 'W' with rem == 0 (whole=32) */
        {
            uint8_t *in = mem + page - 32, *out = mem + 3 * page - 32;
            memset(in, 'A', 32);
            uint64_t xi_store[2] = { 1, 2 }; uint64_t *xi = xi_store;
            uint8_t iv[16] = { 1,2,3,4,5,6,7,8,9,10,11,12, 0,0,0,2 };
            assert(hook_enc(in, 32 * 8, out, xi, iv, &key_w, &ht_w) == 17);
            /* Unrelated gmult/ctr32 calls must not disturb pending state. */
            uint8_t tmp[32] = { 0 };
            hook_ctr32(tmp, tmp, 2, &key_w, iv);
            hook_ctr32(tmp, tmp, 1, &key_other, iv);
            xi = move_xi(xi); hook_gmult(xi, &ht_other);
            /* pre_finish gmult */
            xi = move_xi(xi);
            xor_len_block(xi, 13, 32);
            hook_gmult(xi, &ht_w);
        }

        /* 2b. 'W' with rem = 1..15 (whole=32, total=33..47) */
        for (size_t rem = 1; rem <= 15; ++rem) {
            uint8_t *in = mem + page - 32, *out = mem + 3 * page - 32;
            uint8_t *rem_in = mem + 5 * page - 16; /* exact 16B before guard page */
            uint8_t rem_out[16];
            memset(in, 'B', 32);
            memset(rem_in, 0, 16);
            memset(rem_in, 'c', rem);
            uint64_t xi_store[2] = { 3, 4 }; uint64_t *xi = xi_store;
            uint8_t iv[16] = { 9,8,7,6,5,4,3,2,1,0,1,2, 0,0,0,2 };
            fake_ctr_use_plain_out = 0;
            assert(hook_enc(in, 32 * 8, out, xi, iv, &key_w, &ht_w) == 17);
            hook_ctr32(rem_in, rem_out, 1, &key_w, iv);
            /* remainder gmult #1 */
            xi = move_xi(xi); hook_gmult(xi, &ht_w);
            /* pre_finish gmult #2 */
            xi = move_xi(xi);
            xor_len_block(xi, 13, 32 + rem);
            hook_gmult(xi, &ht_w);
        }

        /* 2c. 'R' with rem == 0 (whole=32): gmult(pre_finish) then ctr32(tag_iv) */
        {
            uint8_t *in = mem + page - 32, *out = mem + 3 * page - 32;
            memset(in, 'D', 32);
            uint64_t xi_store[2] = { 5, 6 }; uint64_t *xi = xi_store;
            uint8_t iv[16] = { 1,1,1,1,2,2,2,2,3,3,3,3, 0,0,0,2 };
            uint8_t tag_iv[16] = { 1,1,1,1,2,2,2,2,3,3,3,3, 0,0,0,1 };
            uint8_t tag_in[16] = { 0 }, tag_out[16] = { 0 };
            assert(hook_dec(in, 32 * 8, out, xi, iv, &key_r, &ht_r) == 17);
            xi = move_xi(xi);
            xor_len_block(xi, 13, 32);
            hook_gmult(xi, &ht_r);
            hook_ctr32(tag_in, tag_out, 1, &key_r, tag_iv);
        }

        /* 2d. 'R' with rem = 1..15 (whole=32, total=33..47): gmult #1 -> ctr32(next_ctr) -> gmult #2 */
        for (size_t rem = 1; rem <= 15; ++rem) {
            uint8_t *in = mem + page - 32, *out = mem + 3 * page - 32;
            uint8_t *rem_out = mem + 5 * page - 16; /* exact 16B before guard page */
            uint8_t rem_in[16] = { 0 };
            memset(in, 'E', 32);
            /* Simulate open_finish output: rem plaintext bytes 'f' + non-zero 0xA5 keystream tail! */
            memset(fake_ctr_plain_out, 0xa5, 16);
            memset(fake_ctr_plain_out, 'f', rem);
            fake_ctr_use_plain_out = 1;
            uint64_t xi_store[2] = { 7, 8 }; uint64_t *xi = xi_store;
            uint8_t iv[16] = { 4,4,4,4,5,5,5,5,6,6,6,6, 0,0,0,2 };
            assert(hook_dec(in, 32 * 8, out, xi, iv, &key_r, &ht_r) == 17);
            /* open_finish remainder gmult #1 (before ctr32) */
            xi = move_xi(xi); hook_gmult(xi, &ht_r);
            /* open_finish ctr32(next_ctr) */
            hook_ctr32(rem_in, rem_out, 1, &key_r, iv);
            /* pre_finish gmult #2 */
            xi = move_xi(xi);
            xor_len_block(xi, 13, 32 + rem);
            hook_gmult(xi, &ht_r);
        }

        /* 2e. Review Focus: corrupted exact_len in pre_finish -> fail safe to whole_len */
        {
            uint8_t *in = mem + page - 32, *out = mem + 3 * page - 32;
            uint8_t rem_in[16] = { 0 }, rem_out[16];
            memset(in, 'G', 32);
            memset(rem_in, 'x', 5);
            uint64_t xi_store[2] = { 9, 10 }; uint64_t *xi = xi_store;
            uint8_t iv[16] = { 7,7,7,7,7,7,7,7,7,7,7,7, 0,0,0,2 };
            fake_ctr_use_plain_out = 0;
            assert(hook_enc(in, 32 * 8, out, xi, iv, &key_w, &ht_w) == 17);
            hook_ctr32(rem_in, rem_out, 1, &key_w, iv);
            xi = move_xi(xi); hook_gmult(xi, &ht_w);
            /* Corrupt low bit (not a multiple of 8 bits) */
            ((uint8_t *)xi)[15] ^= 0x01;
            xi = move_xi(xi); hook_gmult(xi, &ht_w);
        }

        /* 2f. Review Focus: unclosed previous op flushed defensively by next enc, plus whole_len == CAP */
        {
            uint8_t *in = mem + page - 32, *out = mem + 3 * page - 32;
            memset(in, 'H', 32);
            uint64_t xi_store[2] = { 11, 12 }; uint64_t *xi = xi_store;
            uint8_t iv[16] = { 8,8,8,8,8,8,8,8,8,8,8,8, 0,0,0,2 };
            assert(hook_enc(in, 32 * 8, out, xi, iv, &key_w, &ht_w) == 17);
            /* Next call arrives before pre_finish, with whole_len == CAP (> CAP - 16) */
            uint8_t big_in[CAP], big_out[CAP];
            memset(big_in, 'J', CAP);
            assert(hook_enc(big_in, (uint64_t)CAP * 8, big_out, xi, iv, &key_w, &ht_w) == 17);
        }

        out_fd = -1;
        close(fds[1]);
        FILE *records = fdopen(fds[0], "r");
        assert(records);

        char exp[CAP];
        memset(exp, 'A', 32);
        read_one_record(records, 'W', exp, 32);
        for (size_t rem = 1; rem <= 15; ++rem) {
            memset(exp, 'B', 32);
            memset(exp + 32, 'c', rem);
            read_one_record(records, 'W', exp, 32 + rem);
        }
        memset(exp, 'D', 32);
        read_one_record(records, 'R', exp, 32);
        for (size_t rem = 1; rem <= 15; ++rem) {
            memset(exp, 'E', 32);
            memset(exp + 32, 'f', rem);
            read_one_record(records, 'R', exp, 32 + rem);
        }
        memset(exp, 'G', 32);
        read_one_record(records, 'W', exp, 32);
        memset(exp, 'H', 32);
        read_one_record(records, 'W', exp, 32);
        memset(exp, 'J', CAP);
        read_one_record(records, 'W', exp, CAP);

        char extra[32];
        assert(!fgets(extra, sizeof(extra), records));
        fclose(records);
    }

    /* 3. Several threads collide on the single slot (focus: cross-thread race and stuck slots). */
    {
        int fds[2];
        assert(pipe(fds) == 0);
        out_fd = fds[1];
        enable_binary_events = inject_w3c = 0;
        orig_enc = orig_dec = fake_block;
        orig_ctr32 = fake_ctr32;
        orig_gmult = fake_gmult;
        fake_ctr_use_plain_out = 0;

        /* 3a. Thread A holds the slot. B must not touch A's buffer: it falls back to its own
         *     whole blocks, and its stray finish calls must not finalise A's operation. */
        static uint8_t a_in[32], a_out[32];
        static uint64_t a_xi_store[2] = { 21, 22 };
        static uint8_t a_iv[16] = { 1,2,3,4,5,6,7,8,9,10,11,12, 0,0,0,2 };
        static int a_key, a_ht;
        memset(a_in, 'A', 32);
        assert(hook_enc(a_in, 32 * 8, a_out, a_xi_store, a_iv, &a_key, &a_ht) == 17);

        struct contention ctx = { 1, &a_ht };
        pthread_t th;
        assert(pthread_create(&th, NULL, contending_writer, &ctx) == 0);
        assert(pthread_join(th, NULL) == 0);
        uint64_t *axi = move_xi(a_xi_store);
        xor_len_block(axi, 13, 32);
        hook_gmult(axi, &a_ht);
        assert(gcm_fallbacks == 1 && gcm_discards == 0);

        /* 3b. A is stuck (never finishes). After GCM_STALE_OPS contended attempts B takes the
         *     slot over and A's stale data is discarded, never attributed to B. */
        memset(a_in, 'Z', 32);
        a_xi_store[0] = 23; a_xi_store[1] = 24;
        assert(hook_enc(a_in, 32 * 8, a_out, a_xi_store, a_iv, &a_key, &a_ht) == 17);
        ctx.loops = 20;
        assert(pthread_create(&th, NULL, contending_writer, &ctx) == 0);
        assert(pthread_join(th, NULL) == 0);
        assert(gcm_discards == 1);
        axi = move_xi(a_xi_store);
        xor_len_block(axi, 13, 32);
        hook_gmult(axi, &a_ht); /* no longer owner: pass-through, emits nothing */

        out_fd = -1;
        close(fds[1]);
        FILE *records = fdopen(fds[0], "r");
        assert(records);
        char exp3[CAP];
        memset(exp3, 'S', 32);
        read_one_record(records, 'W', exp3, 32);   /* 3a: B fell back, 'S' only */
        memset(exp3, 'A', 32);
        read_one_record(records, 'W', exp3, 32);   /* 3a: A finished under its own context */
        memset(exp3, 'S', 32);
        for (int i = 0; i < ctx.loops; ++i)
            read_one_record(records, 'W', exp3, 32);
        assert(fgetc(records) == EOF && feof(records));
        fclose(records);
    }

    /* A paused writer still has exclusive access, regardless of contention. */
    struct arm64_gcm_pending *writing = gcm_claim(gcm_self());
    assert(writing);
    for (unsigned i = 0; i < GCM_STALE_OPS + 2; ++i)
        assert(gcm_claim(42) == NULL);
    gcm_suspend(writing);
    assert(!gcm_resume(writing, 42));
    assert(gcm_resume(writing, gcm_self()));
    for (unsigned i = 0; i < GCM_STALE_OPS + 2; ++i)
        assert(gcm_claim(42) == NULL);
    gcm_release(writing);
    assert(!gcm_resume(writing, gcm_self()));
    assert(gcm_claim(42) == writing);
    gcm_release(writing);

    munmap(mem, 6 * page);
    puts("ARM64 block bounds: ok");
    return 0;
}
#else
int main(void) { return 0; }
#endif
