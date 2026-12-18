#include "tls_preload.c"
#include <assert.h>

#if defined(__x86_64__)
static void fake_plaintext(void *state, struct rustls_payload *payload) {
    assert(payload->data == state);
}
static size_t fake_prefix(const uint8_t *in, uint8_t *out, size_t len, const void *key,
                          uint8_t *iv, uint64_t *xi, const void *table) {
    return 96;
}
static void test_complete_delivery(void) {
    uint8_t msg[] = "HMSG jobs.run 1 82 85\r\nNATS/1.0\r\n"
                    "traceparent: 00-11111111111111111111111111111111-2222222222222222-01\r\n\r\nabc\r\n";
    FILE *events = tmpfile();
    assert(events);
    out_fd = fileno(events);
    enable_binary_events = 0;
    original_plaintext = fake_plaintext;
    orig_x86_dec = fake_prefix;
    assert(hook_x86_dec(msg, msg, sizeof msg - 1, msg, NULL, NULL, NULL) == 96);
    assert(lseek(out_fd, 0, SEEK_CUR) == 0);
    struct rustls_payload p = {SIZE_MAX, msg, sizeof msg - 1};
    agent_plaintext(msg, &p);
    rewind(events);
    char line[512];
    assert(fgets(line, sizeof line, events) && strstr(line, "2222222222222222-01"));
    assert(fgetc(events) == EOF);
    fclose(events);
    out_fd = -1;
}
#endif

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
static void *fake_msg(void *topic, int part, int flags, void *payload, size_t len, const void *key,
                      size_t klen, void *opaque, int *err, int *eno, void *list, int64_t ts,
                      int64_t now) {
    assert(list == &fake_count && fake_count == 1);
    return topic;
}
static int fake_partition(void *topic, void *msg, int lock) { return lock ? -1 : 0; }
static size_t accepted, stall_at;
static struct sink_result fake_sink(void *c, const void *data, size_t len) {
    assert(data == (uint8_t *)c + accepted);
    size_t n = accepted == stall_at ? 0 : len > 3 ? 3 : len;
    accepted += n;
    return (struct sink_result){0, n};
}
static void test_native_brokers(void) {
    uint8_t wire[17] = {0};
    sink_write = fake_sink;
    assert(!write_publications(wire, wire, sizeof wire, 8).value);
    stall_at = 3;
    assert(write_publications(wire, wire, sizeof wire, 8).error && accepted == 3);
    stall_at = SIZE_MAX;
    accepted = 0;
    struct sink_result r = write_publications(wire, wire, sizeof wire, 8);
    assert(!r.error && r.value == 8 && accepted == sizeof wire);
#if defined(__aarch64__)
    assert(arm_instruction(0x540004c4, 0x540003c4));
    assert(!arm_instruction(0x540004c4, 0x540003c5));
    uint32_t prefix[] = {0xa9bb7bfd, 0x910003fd, 0xa90153f3, 0xaa0003f3};
    assert(movable_prefix((const uint8_t *)prefix) == 16);
    prefix[2] = 0x94000001;
    assert(!movable_prefix((const uint8_t *)prefix));
    uint32_t words[] = {42, 0x94000001, 42, 0x94000002}, pat[] = {42, 0};
    assert(!unique_code(words, 1, pat, 2));
    assert(unique_code(words, 2, pat, 2) == words);
    assert(!unique_code(words, 4, pat, 2));
    words[1] = 0x14000001;
    assert(!unique_code(words, 2, pat, 2));

#elif defined(__x86_64__)
    uint8_t prefix[32];
    memset(prefix, 0x53, sizeof prefix);
    assert(movable_prefix(prefix) == 14);
    prefix[13] = 0xe8;
    assert(!movable_prefix(prefix));
    uint8_t code[] = {1, 2, 3, 1, 2, 3};
    uint8_t branch[] = {1, 9, 3};
    assert(!x86_branch(code, 6, branch, 3, 1, 1));
    assert(x86_branch(code, 5, branch, 3, 1, 1) == code);
    assert(!x86_branch(code, 2, branch, 3, 1, 1));
    branch[2] = 4;
    assert(!x86_branch(code, 5, branch, 3, 1, 1));
    assert(!find_unique_x86(code, 6, code, 3));
    assert(find_unique_x86(code, 5, code, 3) == code);
#endif
    struct native_pub m = {0};
    const uint8_t cmd[] = "HPUB jobs 23 25\r\nNATS/1.0\r\nTest: abc\r\n\r\nhi\r\n";
    for (size_t n = 0; n < sizeof cmd - 1; n++)
        assert(!native_pub_parse(cmd, n, &m));
    assert(native_pub_parse(cmd, sizeof cmd - 1, &m));
    assert(m.len == 2 && !memcmp(cmd + m.body, "hi", 2));
    const uint8_t plain[] = "PUB jobs 2\r\nhi\r\n";
    assert(native_pub_parse(plain, sizeof plain - 1, &m) && m.len == 2);
    const uint8_t existing[] = "HPUB jobs 28 30\r\nNATS/1.0\r\nTraceParent: x\r\n\r\nhi\r\n";
    assert(!native_pub_parse(existing, sizeof existing - 1, &m));

    FILE *events = tmpfile();
    assert(events);
    out_fd = fileno(events);
    enable_kafka = 1;
    broker_w3c = 1;
    rust_agent_set_context("11111111111111111111111111111111", "2222222222222222", 1);
    original_msg = fake_msg;
    header_last = fake_last;
    header_add = fake_add;
    header_remove = fake_remove;
    original_partition = fake_partition;
    for (int attempt = 0; attempt < 4; attempt++) {
        void *topic = attempt ? &fake_count : NULL;
        assert(agent_msg(topic, 0, 0, NULL, 0, NULL, 0, NULL, NULL, NULL, &fake_count, 0, 0) ==
               topic);
        assert(fake_count == !!attempt);
        if (attempt == 1) {
            assert(agent_partition(NULL, topic, 1) && !fake_count);
        } else if (attempt == 2) {
            assert(!agent_partition(NULL, topic, 0) && fake_count == 1);
        } else if (attempt == 3) {
            assert(agent_partition(NULL, topic, 1) && fake_count == 1);
        }
    }
    rust_agent_clear_context();
    broker_w3c = 0;
    out_fd = -1;
    fclose(events);
}

static void test_portable_delivery(void) {
    uint8_t msg[] = "HMSG jobs.run 1 82 85\r\nNATS/1.0\r\n"
                    "traceparent: 00-11111111111111111111111111111111-2222222222222222-01\r\n\r\nabc\r\n";
    for (size_t i=0;i<sizeof msg-1;i++) assert(!delivery_size(msg,i));
    assert(delivery_size(msg,sizeof msg-1)==sizeof msg-1);
    msg[5]=' ';
    assert(!delivery_size(msg,sizeof msg-1));
    msg[5]='j';
    int32_t offsets[]={-8,0,16,0};
    struct unwind_table t={100,offsets,2};
    assert(unwind_start(t,92) && unwind_start(t,116));
    assert(!unwind_start(t,93) && !unwind_start((struct unwind_table){0},92));
}

#ifdef BROKER_CODEC
int rust_agent_kafka_ready(void) { return 1; }

static void test_fragment_fallback(void) {
    uint8_t bytes[128]={0};
    bw_put(bytes,sizeof bytes-4);
    bytes[7]=10;
    bytes[127]=42;
    struct ssl_data state={.protocol='K'};
    assert(!kafka_fragment(&state,bytes,13));
    assert(kafka_fragment(&state,bytes,85));
    assert(!state.tx.bytes && ssl_complete(NULL,&state)==85);
    assert(kafka_fragment(&state,bytes+85,40));
    assert(!state.tx.bytes && ssl_complete(NULL,&state)==40);
    assert(kafka_fragment(&state,bytes+125,3));
    assert(!state.pending && !state.parts && state.tx.original==3);
    assert(state.tx.len==sizeof bytes && !memcmp(state.tx.bytes,bytes,sizeof bytes));
    free(state.tx.bytes);
}
#endif

static void test_owned_lock_context(void) {
    FILE *events = tmpfile();
    assert(events);
    out_fd = fileno(events);
    enable_binary_events = 0;
    const char *tid = "1234567890abcdef1234567890abcdef";
    const char *sid = "0123456789abcdef";
    rust_agent_set_context("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb", 0);
    struct agent_tls_ctx before = tls_ctx;
    const char lock[] = "LOCK 15000000 0x1";
    rust_agent_emit_owned_runtime_event(lock, sizeof lock - 1, tid, sid, 1);
    assert(!memcmp(&before, &tls_ctx, sizeof before));
    rust_agent_clear_context();
    rust_agent_emit_owned_runtime_event(lock, sizeof lock - 1, tid, sid, 0);
    assert(!tls_ctx.active);
    rewind(events);
    char line[512];
    assert(fgets(line, sizeof line, events) && strstr(line, "1234567890abcdef1234567890abcdef-0123456789abcdef-01"));
    assert(fgets(line, sizeof line, events) && strstr(line, "1234567890abcdef1234567890abcdef-0123456789abcdef-00"));
    assert(fgetc(events) == EOF);
    out_fd = -1;
    fclose(events);
}

static void test_request_lifetime(void) {
    FILE *events = tmpfile();
    assert(events);
    out_fd = fileno(events);
    capture_plain_http = 1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 3);
    const uint8_t req[] = "GET / HTTP/1.1\r\nHost: local\r\n\r\n";
    const uint8_t done[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    maybe_emit_plain('R', fd, req, sizeof req - 1);
    uint64_t first = rust_agent_blocking_ticket(0);
    assert(first && rust_agent_blocking_ticket(first));
    maybe_emit_plain('W', fd, done, sizeof done - 1);
    assert(!rust_agent_blocking_ticket(first));
    maybe_emit_plain('R', fd, req, sizeof req - 1);
    uint64_t next = rust_agent_blocking_ticket(0);
    assert(next && next != first && !rust_agent_blocking_ticket(first));
    close(fd);
    assert(!rust_agent_blocking_ticket(next));
    out_fd = -1;
    fclose(events);
}

#if defined(__x86_64__)
static void test_vaes_trampoline(void) {
    if (!__builtin_cpu_supports("avx2"))
        return;

    static const uint8_t kernel[] = {
        0x41,0x54,0x4c,0x8b,0x64,0x24,0x10,0xc4,0xe2,0x7d,0x5a,0x05,48,0,0,0,
        0xc5,0xfa,0x7f,0x06,      // vmovdqu xmm0, (rsi)
        0x41,0xc6,0x04,0x24,0x5a, // movb 0x5a, (r12)
        0x41,0x5c,0xc5,0xf8,0x77,0xc3,
    };
    uint8_t *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *trampoline = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(page != MAP_FAILED && trampoline != MAP_FAILED);
    memcpy(page, kernel, sizeof kernel);
    memset(page + 64, 0x37, 16);

    assert(!install_x86_vaes(page + 16, hook_x86_vaes_dec, trampoline));
    orig_x86_vaes_dec = install_x86_vaes(page, hook_x86_vaes_dec, trampoline);
    assert(orig_x86_vaes_dec);
    uint8_t output[16] = {0}, xi = 0;
    ((x86_vaes_fn)page)(NULL, output, sizeof output, NULL, NULL, NULL, &xi);
    assert(memcmp(output, page + 64, sizeof output) == 0 && xi == 0x5a);
    orig_x86_vaes_dec = NULL;
    munmap(trampoline, 4096);
    munmap(page, 4096);
}
#endif

int main(void) {
    test_request_lifetime();
    test_owned_lock_context();
#ifdef BROKER_CODEC
    test_fragment_fallback();
#endif
    test_portable_delivery();
#if defined(__x86_64__)
    test_vaes_trampoline();
    test_complete_delivery();
#endif
    test_native_brokers();
    return 0;
}
