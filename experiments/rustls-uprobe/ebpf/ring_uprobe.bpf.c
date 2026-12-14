// Plaintext at the ring AES-GCM kernels. Arguments follow the AArch64 PCS:
// enc(in=x0, in_bits=x1, out=x2, ..., key=x5); dec has the same layout.
#include <linux/bpf.h>
#include <asm/ptrace.h>
#include <bpf/bpf_helpers.h>

#define CAP 4096
#define ARG(c, i) (((struct user_pt_regs *)(c))->regs[i])

struct event {
    __u64 ts;
    __u64 key;
    __u32 tid;
    __u32 len;
    __u32 cap;
    __u8 dir;
    __u8 pad[3];
    __u8 buf[CAP];
};

struct saved {
    __u64 out;
    __u64 key;
    __u64 len_ptr;
    __u32 len;
    __u32 ready;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, struct saved);
} dec_args SEC(".maps");

static __always_inline int emit(char dir, __u64 ptr, __u32 len, __u64 key)
{
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    __u32 cap = len;
    if (cap >= CAP)
        cap = CAP;
    else
        cap &= (CAP - 1);
    e->ts = bpf_ktime_get_ns();
    e->key = key;
    e->tid = (__u32)bpf_get_current_pid_tgid();
    e->len = len;
    e->cap = cap;
    e->dir = dir;
    if (bpf_probe_read_user(e->buf, cap, (void *)ptr) < 0)
        e->cap = 0;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("uprobe")
int ring_enc(struct pt_regs *ctx)
{
    __u32 len = (__u32)(ARG(ctx, 1) >> 3);
    /* Include up to 15 trailing bytes from the same contiguous Rust slice. */
    return emit('W', ARG(ctx, 0), len + 15, ARG(ctx, 5));
}

SEC("uprobe")
int ring_dec(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct saved s = { .out = ARG(ctx, 2), .key = ARG(ctx, 5), .len = (__u32)(ARG(ctx, 1) >> 3), .ready = 0 };
    bpf_map_update_elem(&dec_args, &id, &s, BPF_ANY);
    return 0;
}

SEC("uretprobe")
int ring_dec_ret(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct saved *s = bpf_map_lookup_elem(&dec_args, &id);
    if (!s)
        return 0;
    s->ready = 1;
    return 0;
}

SEC("uprobe")
int ring_gmult(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct saved *s = bpf_map_lookup_elem(&dec_args, &id);
    if (!s || s->ready == 0)
        return 0;
    struct saved v = *s;
    if (s->ready == 1) {
        s->ready = 2;
    } else {
        bpf_map_delete_elem(&dec_args, &id);
    }
    return emit('R', v.out, v.len + 15, v.key);
}

/* OpenSSL / native-tls (libssl.so.3): SSL_write, SSL_write_ex, SSL_read, SSL_read_ex */
SEC("uprobe")
int ssl_write(struct pt_regs *ctx)
{
    __u32 len = (__u32)ARG(ctx, 2);
    if (len == 0)
        return 0;
    return emit('W', ARG(ctx, 1), len, ARG(ctx, 0));
}

SEC("uprobe")
int ssl_read(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct saved s = { .out = ARG(ctx, 1), .key = ARG(ctx, 0), .len_ptr = 0, .len = 0, .ready = 1 };
    bpf_map_update_elem(&dec_args, &id, &s, BPF_ANY);
    return 0;
}

SEC("uretprobe")
int ssl_read_ret(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct saved *s = bpf_map_lookup_elem(&dec_args, &id);
    if (!s)
        return 0;
    struct saved v = *s;
    bpf_map_delete_elem(&dec_args, &id);
    __s64 ret = (__s64)ARG(ctx, 0);
    if (ret <= 0)
        return 0;
    return emit('R', v.out, (__u32)ret, v.key);
}

SEC("uprobe")
int ssl_read_ex(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct saved s = { .out = ARG(ctx, 1), .key = ARG(ctx, 0), .len_ptr = ARG(ctx, 3), .len = 0, .ready = 1 };
    bpf_map_update_elem(&dec_args, &id, &s, BPF_ANY);
    return 0;
}

SEC("uretprobe")
int ssl_read_ex_ret(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct saved *s = bpf_map_lookup_elem(&dec_args, &id);
    if (!s)
        return 0;
    struct saved v = *s;
    bpf_map_delete_elem(&dec_args, &id);
    if (ARG(ctx, 0) != 1 || v.len_ptr == 0)
        return 0;
    __u64 readbytes = 0;
    if (bpf_probe_read_user(&readbytes, sizeof(readbytes), (void *)v.len_ptr) < 0 || readbytes == 0)
        return 0;
    return emit('R', v.out, (__u32)readbytes, v.key);
}

char LICENSE[] SEC("license") = "GPL";
