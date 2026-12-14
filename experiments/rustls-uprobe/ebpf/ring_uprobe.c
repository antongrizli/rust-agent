// ring-uprobe <bpf.o> <pid> <binary> <enc_hex_off> <dec_hex_off>
#include <bpf/libbpf.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

struct event {
    uint64_t ts, key;
    uint32_t tid, len, cap;
    uint8_t dir, pad[3];
    uint8_t buf[4096];
};

static volatile sig_atomic_t stop;
static void on_signal(int s) { (void)s; stop = 1; }

static int on_event(void *ctx, void *data, size_t size)
{
    const struct event *e = data;
    (void)ctx;
    if (size < sizeof(*e) || e->cap == 0)
        return 0;
    printf("%c %llu %u 0x%llx %u ", e->dir, (unsigned long long)e->ts, e->tid,
           (unsigned long long)e->key, e->len);
    for (uint32_t i = 0; i < e->cap; i++) {
        uint8_t c = e->buf[i];
        if (c == '\\')
            fputs("\\\\", stdout);
        else if (c >= 0x20 && c < 0x7f)
            putchar(c);
        else
            printf("\\x%02x", c);
    }
    putchar('\n');
    fflush(stdout);
    return 0;
}

static struct bpf_link *attach(struct bpf_object *o, const char *name, int ret, int pid, const char *bin, size_t off)
{
    struct bpf_program *p = bpf_object__find_program_by_name(o, name);
    if (!p)
        return NULL;
    return bpf_program__attach_uprobe(p, ret, pid, bin, off);
}

int main(int argc, char **argv)
{
    if (argc != 7) {
        fprintf(stderr, "usage: ring-uprobe <bpf.o> <pid> <binary> <enc_hex_off> <dec_hex_off> <gmult_hex_off>\n");
        return 2;
    }
    int pid = atoi(argv[2]);
    size_t enc = strtoul(argv[4], NULL, 16), dec = strtoul(argv[5], NULL, 16), gmult = strtoul(argv[6], NULL, 16);
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (!obj || bpf_object__load(obj)) {
        fprintf(stderr, "ring-uprobe: cannot load %s\n", argv[1]);
        return 1;
    }
    struct bpf_link *l1 = attach(obj, "ring_enc", 0, pid, argv[3], enc);
    struct bpf_link *l2 = attach(obj, "ring_dec", 0, pid, argv[3], dec);
    struct bpf_link *l3 = attach(obj, "ring_dec_ret", 1, pid, argv[3], dec);
    struct bpf_link *l4 = attach(obj, "ring_gmult", 0, pid, argv[3], gmult);
    if (libbpf_get_error(l1) || libbpf_get_error(l2) || libbpf_get_error(l3) || libbpf_get_error(l4) ||
        !l1 || !l2 || !l3 || !l4) {
        fprintf(stderr, "ring-uprobe: attach failed\n");
        return 1;
    }
    struct bpf_map *m = bpf_object__find_map_by_name(obj, "events");
    struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(m), on_event, NULL, NULL);
    if (!rb)
        return 1;
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    puts("READY");
    fflush(stdout);
    while (!stop)
        ring_buffer__poll(rb, 50);
    ring_buffer__consume(rb);
    return 0;
}
