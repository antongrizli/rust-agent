#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "syscalls.h"

static struct static_sensor_cfg cfg, *g_cfg = &cfg;
static uintptr_t g_load_bias;
struct tid_ctx_state {
    uintptr_t cur_task;
    char trace_id[33], span_id[17];
    uint8_t flags;
};
static void tk_lock(void) {}
static void tk_unlock(void) {}
static int truncated;
int64_t raw_syscall6_untrapped(int64_t nr, int64_t a, int64_t b, int64_t c,
                               int64_t d, int64_t e, int64_t f) {
    (void)nr; (void)a; (void)c; (void)e; (void)f;
    if (!b) return 1;
    uintptr_t *local = (uintptr_t *)b, *remote = (uintptr_t *)d;
    size_t n = local[1] - truncated;
    memcpy((void *)local[0], (void *)remote[0], n);
    return n;
}
#include "native_otel.h"

static uintptr_t channel[35], cell[8];
static uint8_t arc[112] __attribute__((aligned(16)));
static void *allocate(size_t size, size_t align) {
    assert(size == 280 && align == 8);
    return channel;
}
static void release(void *p, size_t size, size_t align) {
    assert(p == channel && size == 280 && align == 8);
}
int main(void) {
    uintptr_t driver[9] = {0}, meta[] = {0, 8, 8}, box = (uintptr_t)channel;
    cfg.otel_tp = (uintptr_t)cell - (uintptr_t)__builtin_thread_pointer();
    cfg.otel_alloc = (uintptr_t)allocate;
    cfg.otel_dealloc = (uintptr_t)release;
    cfg.relro_vaddr = (uintptr_t)meta;
    cfg.relro_memsz = sizeof meta;
    driver[7] = (uintptr_t)&box;
    driver[8] = cfg.relro_vaddr;
    channel[0] = 2;
    channel[1] = 1;
    channel[30] = cfg.relro_vaddr;
    channel[31] = (uintptr_t)driver;
    channel[34] = 9;
    cell[4] = (uintptr_t)arc;
    cell[7] = 1;
    struct tid_ctx_state ctx = {.cur_task = (uintptr_t)driver};
    assert(!native_write(&ctx));
    arc[80] = 1; arc[96] = 2; arc[105] = 1;
    truncated = 1;
    assert(!native_write(&ctx));
    truncated = 0;
    arc[104] = 1;
    assert(!native_write(&ctx));
    arc[104] = 0;
    assert(native_alloc(280,8) == channel);
    cell[7] = 0;
    assert(native_write(&ctx));
    assert(!strcmp(ctx.trace_id,"00000000000000000000000000000001"));
    assert(!strcmp(ctx.span_id,"0000000000000002") && ctx.flags == 1);
    channel[34] = 10;
    assert(!native_write(&ctx));
    channel[34] = 9;
    native_dealloc(channel,280,8);
    assert(!native_write(&ctx));
}
