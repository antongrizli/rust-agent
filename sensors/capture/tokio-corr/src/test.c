/* Unit tests for libtokio_corr.so C ABI, nested poll restore, lazy registration, and one-shot Waker. */
#define _GNU_SOURCE
#define TOKIO_CORR_UNIT_TEST
#include <assert.h>
#include "tokio_corr.c"
#include "sqlite_dispatch.h"

/* Stub libtls_preload.so C ABI symbols in the same process for unit testing. */
static uint64_t active_ticket = 17;
uint64_t rust_agent_blocking_ticket(uint64_t check) {
  return !check || check == active_ticket ? active_ticket : 0;
}
static int stub_active;
static uint8_t stub_flags;
static char stub_tid[33];
static char stub_sid[17];

__attribute__((visibility("default"))) void
rust_agent_set_context(const char *t, const char *s, uint8_t f) {
  memcpy(stub_tid, t, 32);
  stub_tid[32] = '\0';
  memcpy(stub_sid, s, 16);
  stub_sid[16] = '\0';
  stub_flags = f;
  stub_active = 1;
}
__attribute__((visibility("default"))) void rust_agent_clear_context(void) {
  stub_active = 0;
}
__attribute__((visibility("default"))) int
rust_agent_get_context(char *t, char *s, uint8_t *f) {
  if (!stub_active)
    return 0;
  if (t) memcpy(t, stub_tid, 33);
  if (s) memcpy(s, stub_sid, 17);
  if (f) *f = stub_flags;
  return 1;
}

static int stub_rt_events;
static char stub_last_rt[128];

__attribute__((visibility("default"))) void
rust_agent_emit_runtime_event(const char *buf, size_t len) {
  stub_rt_events++;
  size_t n = len < sizeof(stub_last_rt) - 1 ? len : sizeof(stub_last_rt) - 1;
  memcpy(stub_last_rt, buf, n);
  stub_last_rt[n] = '\0';
}

static struct task_ctx captured_owner;
void rust_agent_emit_owned_runtime_event(const char *buf, size_t len,
                                         const char *tid, const char *sid, uint8_t flags) {
  memcpy(captured_owner.trace_id, tid, 33);
  memcpy(captured_owner.span_id, sid, 17);
  captured_owner.flags = flags;
  rust_agent_emit_runtime_event(buf, len);
}

static word fake_vtable[10];
static word fake_task_a[4];
static word fake_task_b[4];
static int inner_poll_saw_ctx;

static void slow_poll(word *task) {
  (void)task;
  usleep(200);
}

static void inner_poll(word *task) {
  (void)task;
  /* During nested poll of unlinked task B, tls_ctx must be cleared (no leak from A!). */
  inner_poll_saw_ctx = stub_active;
}

static void outer_poll(word *task) {
  (void)task;
  assert(rust_agent_bind_task_context("11111111111111111111111111111111",
                                      "aaaaaaaaaaaaaaaa", 1) == 1);
  rust_agent_set_context("11111111111111111111111111111111",
                         "aaaaaaaaaaaaaaaa", 1);
  /* Nested poll of a separate task B must not see A's context, and after returning A's context is restored. */
  observed_poll(fake_task_b);
  assert(inner_poll_saw_ctx == 0);
  assert(stub_active == 1);
  assert(strcmp(stub_sid, "aaaaaaaaaaaaaaaa") == 0);
}

static void second_poll(word *task) {
  (void)task;
  /* On a later poll of task A, observed_poll must automatically restore A's context into tls_ctx! */
  assert(stub_active == 1);
  assert(strcmp(stub_tid, "11111111111111111111111111111111") == 0);
  assert(strcmp(stub_sid, "aaaaaaaaaaaaaaaa") == 0);
}

static void driver_poll(word *task) {
  (void)task;
  /* Driver task has no own ctx, only one-shot dispatched hint from Waker. */
  assert(stub_active == 0);
  char t[33], s[17];
  uint8_t f = 0;
  assert(rust_agent_resolve_outgoing_context(t, s, &f) == 1);
  assert(strcmp(t, "11111111111111111111111111111111") == 0);
  assert(strcmp(s, "aaaaaaaaaaaaaaaa") == 0);
  assert(f == 1);
  /* Second call in same poll must NOT reuse the consumed one-shot hint! */
  assert(rust_agent_resolve_outgoing_context(t, s, &f) == 0);
}

static void *thread_child_b(void *arg) {
  int *ok = (int *)arg;
  char t[33], s[17];
  uint8_t f = 0;
  if (stub_active == 1 &&
      rust_agent_resolve_outgoing_context(t, s, &f) == 1 &&
      strcmp(t, "22222222222222222222222222222222") == 0 &&
      strcmp(s, "bbbbbbbbbbbbbbbb") == 0 && f == 1) {
    *ok = 1;
  }
  return NULL;
}

static void *thread_child_a(void *arg) {
  int *ok = (int *)arg;
  struct task_ctx inh = {.valid = 0};
  assert(capture_active_ctx(&inh) == 1);
  struct thread_tramp_arg *tb = malloc(sizeof(*tb));
  tb->start_routine = thread_child_b;
  tb->arg = ok;
  tb->inherited = inh;
  thread_trampoline(tb);
  return NULL;
}

/* Freeing an older allocation must not erase a colliding spawn hint.
 * The barrier permits either ordering of free and publication. */
static pthread_barrier_t hint_barrier;
static const word first_key = 0x1000;

static void *free_hint_worker(void *unused) {
  (void)unused;
  for (unsigned i = 0; i < 1000; i++) {
    pthread_barrier_wait(&hint_barrier);
    ensure_alloc();
    clear_spawn_hint(first_key);
    pthread_barrier_wait(&hint_barrier);
  }
  return NULL;
}

static void test_hint_collision(void) {
  word second = first_key + 16;
  while (hint_idx(first_key) != hint_idx(second))
    second += 16;
  struct task_ctx a = {.valid = 1, .flags = 1};
  struct task_ctx b = {.valid = 1, .flags = 2};
  struct task_ctx out = {0};
  pthread_t worker;
  assert(pthread_barrier_init(&hint_barrier, NULL, 2) == 0);
  assert(pthread_create(&worker, NULL, free_hint_worker, NULL) == 0);
  for (unsigned i = 0; i < 1000; i++) {
    record_spawn_hint(first_key, &a);
    pthread_barrier_wait(&hint_barrier);
    ensure_alloc();
    record_spawn_hint(second, &b);
    pthread_barrier_wait(&hint_barrier);
    assert(real_align != NULL);
    assert(!take_spawn_hint(first_key, &out));
    assert(take_spawn_hint(second, &out) && out.flags == b.flags);
    assert(!take_spawn_hint(second, &out));
  }
  assert(pthread_join(worker, NULL) == 0);
  assert(pthread_barrier_destroy(&hint_barrier) == 0);
}

static void test_background_task(void) {
  word p = 128;
  struct frame saved = current;
  current = poll_frame(p, &saved);
  assert(rust_agent_background_task(11) == 11);
  finish_poll(p, &saved);
  assert(!rust_agent_background_task(12));
  current = poll_frame(p, &saved);
  assert(rust_agent_background_task(13) == 11);
  current.ctx.valid = 1;
  assert(!rust_agent_background_task(14));
  drop_task(p);
  current = poll_frame(p, &saved);
  assert(rust_agent_background_task(15) == 15);
  drop_task(p);
  current = saved;
}

static void test_task_bucket_hole(void) {
  word a = 128, b = 256;
  while (slot(a) != slot(b))
    b += 128;
  struct task_ctx ctx = {.valid = 1};
  put_task(a, &ctx);
  put_task(b, &ctx);
  drop_task(a);
  assert(slot(b)->key == b);
  drop_task(b);
}

static void test_pool_parent(void) {
  word table[10] = {[7] = 80, [8] = 32, [9] = 40};
  word meta[3] = {0, 2 * sizeof(word), sizeof(word)};
  word fields[2] = {0};
  word driver[10] = {[2] = (word)table, [7] = (word)fields, [8] = (word)meta};
  _Alignas(128) word receiver[4] = {0};
  struct task_ctx creator = {.valid = 1, .flags = 1};
  struct task_ctx request = {.valid = 1, .flags = 0};
  memset(creator.trace_id, 'a', 32);
  memset(request.trace_id, 'b', 32);
  char tid[33], sid[17];
  uint8_t flags;
  hooks[0].table = table;
  hooks[0].dealloc_idx = 2;
  hook_count = 1;
  put_task((word)driver, &creator);
  put_task((word)receiver, &request);
  current = poll_frame((word)driver, driver);
  assert(rust_agent_http1_parent(tid, sid, &flags, 1) == -1);
  relro_start = (word)meta;
  relro_end = (word)(meta + 3);
  pool_profile = 1;
  /* A missing waiter must never fall back to the creator of the pool. */
  assert(rust_agent_http1_parent(tid, sid, &flags, 1) == 0);
  assert(!current.ctx.valid && !slot((word)driver)->ctx.valid);
  finish_poll((word)driver, driver);
  current = (struct frame){.task = (word)receiver, .ctx = request};
  record_wake((word)driver, 0);
  assert(!slot((word)driver)->source.valid);
  record_wake((word)driver, 1);
  current = poll_frame((word)driver, driver);
  assert(!rust_agent_resolve_outgoing_context(tid, sid, &flags));
  assert(rust_agent_http1_parent(tid, sid, &flags, 0) == 1);
  assert(rust_agent_http1_parent(tid, sid, &flags, 1) == 1);
  assert(!strcmp(tid, request.trace_id) && flags == 0);
  assert(rust_agent_http1_parent(tid, sid, &flags, 1) == 0);

  struct pool_oneshot channel = {2, 1, (word)meta, (word)driver, (word)meta, (word)receiver, 9};
  struct pool_oneshot other = channel;
  fields[0] = fields[1] = (word)&channel;
  errno = EAGAIN;
  assert(rust_agent_http1_parent(tid, sid, &flags, 1) == 1);
  assert(errno == EAGAIN && !strcmp(tid, request.trace_id));
  fields[1] = (word)&other;
  assert(!response_waiter(&request));
  fields[1] = 0;
  channel.state = 8;
  assert(!response_waiter(&request));
  channel.state = 9;
  drop_task((word)receiver);
  assert(!response_waiter(&request));
  // Native IDs are little-endian Rust integers. A failed read must not
  // replace an existing context, even when only the span ID is zero.
  uint8_t ids[26] = {[0] = 1, [15] = 0xfe, [16] = 2, [25] = 1};
  struct task_ctx native = {0};
  assert(decode_native_ids(ids, &native));
  assert(!strcmp(native.trace_id, "fe000000000000000000000000000001"));
  assert(!strcmp(native.span_id, "0000000000000002") && native.flags == 1);
  ids[16] = 0;
  assert(!decode_native_ids(ids, &native));
  ids[16] = 3;
  ids[24] = 1;
  assert(!decode_native_ids(ids, &native));
  ids[24] = ids[25] = 0;
  struct task_ctx unsampled = {0};
  assert(decode_native_ids(ids, &unsampled) && !unsampled.flags);

  word arc[35] = {2, 1};
  memcpy(arc + 30, &channel.tx_vtable, 5 * sizeof(word));
  fields[0] = (word)arc;
  record_spawn_hint((word)arc, &native);
  assert(response_waiter(&request) && !strcmp(request.span_id, native.span_id));
  fields[1] = (word)&other;
  assert(!response_waiter(&request));
  fields[1] = 0;
  arc[34] = 8;
  assert(response_waiter(&request) && !strcmp(request.span_id, native.span_id));
  arc[34] = 1;
  assert(!response_waiter(&request));
  arc[34] = 9;
  clear_spawn_hint((word)arc);
  assert(!response_waiter(&request));
  record_spawn_hint((word)arc, &unsampled);
  assert(response_waiter(&request) && !request.flags);
  clear_spawn_hint((word)arc);
  drop_task((word)driver);
  current = (struct frame){0};
  layout.vtable = layout.size = 0;
  relro_start = relro_end = pool_profile = hook_count = 0;
  hooks[0] = (typeof(*hooks)){0};
}

static void test_sqlite_dispatch(void) {
  struct task_ctx a = {.valid = 1, .flags = 1, .trace_id = "a", .span_id = "1"};
  struct task_ctx b = {.valid = 1, .trace_id = "b", .span_id = "2"};
  struct task_ctx got = {0};
  assert(sqlite_wait_begin(8));
  assert(sqlite_wait_begin(16));
  sqlite_deliver(16, &b);
  sqlite_deliver(8, &a);
  assert(sqlite_wait_end(8, &got) && got.trace_id[0] == 'a' && got.flags == 1);
  assert(!sqlite_wait_end(8, &got));
  assert(sqlite_wait_end(16, &got) && got.trace_id[0] == 'b');
  assert(sqlite_wait_begin(8));
  assert(!sqlite_wait_end(8, &got));
}

int main(void) {
  word slots[] = {7, 11, 12, 11};
  assert(!redirect_alloc_pair(slots, slots + 4, 11, 12, 21, 22));
  assert(!redirect_alloc_pair(slots, slots + 2, 11, 12, 21, 22));
  assert(slots[1] == 11 && slots[2] == 12);
  assert(redirect_alloc_pair(slots, slots + 3, 11, 12, 21, 22));
  assert(slots[0] == 7 && slots[1] == 21 && slots[2] == 22 && slots[3] == 11);
  test_sqlite_dispatch();
#if defined(__aarch64__)
  /* Direct local-task poll variants, including a frame-address instruction
   * between the discriminant branches. Reject truncated and near matches. */
  uint32_t local[][32] = {
    {0xd10383ff,0xa90b7bfd,0xa90c57f6,0xa90d4ff4,0x9102c3fd,0xaa0003f3,
     0x94248201,0x12001c08,0x7100051f,0x5400054c,0xd10103b5,0x35000628},
    {0xa9bd7bfd,0xa90157fc,0xa9024ff4,0x910003fd,0xd10e43ff,0xaa0003f3,
     0x94247dd9,0x12001c08,0x7100051f,0x5400034c,0x35000448},
    {0xa9bd7bfd,0xa90157fc,0xa9024ff4,0x910003fd,0xd11743ff,0xf94003ff,
     0xaa0003f3,0x942480e2,0x12001c08,0x7100051f,0x5400034c,0x35000448},
    {0xa9bd7bfd,0xa90157fc,0xa9024ff4,0x910003fd,0xd14007ff,0xf94003ff,
     0xd114c3ff,0xf94003ff,0xaa0003f3,0x94247fe2,0x12001c08,0x7100051f,0x5400034c,0x35000468}
  };
  for (size_t n=0; n<sizeof local/sizeof local[0]; n++) {
    word pc=(word)local[n];
    assert(poll_shape(pc,pc,pc+128)==SHAPE_OUTLINED);
    assert(poll_shape(pc,pc,pc+124)==SHAPE_UNKNOWN);
    local[n][n ? 2 : 10] ^= 1;
    assert(poll_shape(pc,pc,pc+128)==SHAPE_UNKNOWN);
  }
  uint32_t compact[32] = {0xd10283ff, 0xa9087bfd, 0xa9094ff4, 0x910203fd, 0xaa0003f3,
                          0x94100541, 0x12001c08, 0x7100051f, 0x5400034c, 0x35000428};
  word entry = (word)compact;
  assert(poll_shape(entry,entry,entry+sizeof compact)==SHAPE_OUTLINED);
  compact[2]^=1;
  assert(poll_shape(entry,entry,entry+sizeof compact)==SHAPE_UNKNOWN);
  uint32_t fat[36] = {[30]=0xf240069f,0x54fffea0,0xf100fe9f,0x54001989};
  entry=(word)fat;
  assert(poll_shape(entry,entry,entry+sizeof fat)==SHAPE_INLINED);
  assert(poll_shape(entry,entry,entry+128)==SHAPE_UNKNOWN);
  uint32_t optimized[36] = {0xd102c3ff, 0xa9087bfd, 0xa90957f6, 0xa90a4ff4,
                            0x910203fd, 0xaa0003f3, 0x940fe978, 0x12001c08,
                            0x7100051f, 0x540006ac, 0x35000828};
  word opt = (word)optimized;
  assert(poll_shape(opt, opt, opt + sizeof optimized) == SHAPE_OUTLINED);
  assert(poll_shape(opt, opt, opt + 39) == SHAPE_UNKNOWN);
  optimized[5] ^= 1;
  assert(poll_shape(opt, opt, opt + sizeof optimized) == SHAPE_UNKNOWN);
  /* Direct poll entry from the stripped SQLx/SeaORM runtime matrix. */
  uint32_t direct[36] = {0xa9bd7bfd, 0xf9000bfc, 0xa9024ff4, 0x910003fd,
                         0xd11083ff, 0xf94003ff, 0xaa0003f3, 0x9402f1f9,
                         0x12001c08, 0x7100051f, 0x5400034c, 0x35000448};
  word pc = (word)direct;
  assert(poll_shape(pc, pc, pc + sizeof direct) == SHAPE_OUTLINED);
  assert(poll_shape(pc, pc, pc + 40) == SHAPE_UNKNOWN);
  direct[10] ^= 1;
  assert(poll_shape(pc, pc, pc + sizeof direct) == SHAPE_UNKNOWN);
  direct[10] ^= 1;
  direct[0] = 0;
  assert(poll_shape(pc, pc, pc + sizeof direct) == SHAPE_UNKNOWN);
#elif defined(__x86_64__)
  // Tokio 1.54.1 BlockingTask in Vaultwarden 1.37.5 keeps the task in R13.
  uint8_t blocking[96] = {
      [17] = 0x49,0x89,0xfd,0x48,0x8b,0x07,
      [35] = 0x48,0x83,0xe1,0xf8,0x48,0xff,0xc1,0x89,0xc2,0xc0,0xea,0x05,
             0x80,0xe2,0x01,0xf0,0x49,0x0f,0xb1,0x4d,0x00,
  };
  word task_poll = (word)blocking;
  assert(poll_shape(task_poll, task_poll, task_poll + sizeof blocking) == SHAPE_INLINED);
  assert(poll_shape(task_poll, task_poll, task_poll + 55) == SHAPE_UNKNOWN);
  blocking[54] ^= 1;
  assert(poll_shape(task_poll, task_poll, task_poll + sizeof blocking) == SHAPE_UNKNOWN);
  uint8_t direct[96] = {0x55,0x41,0x57,0x41,0x56,0x41,0x54,0x53,0x48,0x81,0xec,0x80,0,0,0,
                        0x48,0x89,0xfb,0xff,0x15,1,2,3,4,0x0f,0xb6,0xc0,0x48,0x8d,0x0d,
                        5,6,7,8,0x48,0x63,0x04,0x81,0x48,0x01,0xc8,0xff,0xe0};
  word start = (word)direct;
  assert(poll_shape(start,start,start+sizeof direct)==SHAPE_OUTLINED);
  assert(poll_shape(start,start,start+40)==SHAPE_UNKNOWN);
  direct[17]^=1;
  assert(poll_shape(start,start,start+sizeof direct)==SHAPE_UNKNOWN);
  uint8_t compact[96] = {0x41,0x57,0x41,0x56,0x53,0x48,0x81,0xec,0x50,6,0,0};
  direct[17]^=1;
  memcpy(compact+12,direct+15,28);
  start=(word)compact;
  assert(poll_shape(start,start,start+sizeof compact)==SHAPE_OUTLINED);
  compact[8]^=1;
  assert(poll_shape(start,start,start+sizeof compact)==SHAPE_UNKNOWN);
  uint8_t large[112] = {0xe9, 0, 0, 0, 0};
  uint8_t dispatch[] = {0x0f,0xb6,0xc0,0x48,0x8d,0x0d,1,2,3,4,
                        0x48,0x63,0x04,0x81,0x48,0x01,0xc8,0xff,0xe0};
  memcpy(large+56,dispatch,sizeof dispatch);
  word pc=(word)large;
  assert(poll_shape(pc,pc,pc+sizeof large)==SHAPE_OUTLINED);
  assert(poll_shape(pc,pc,pc+74)==SHAPE_UNKNOWN);
  large[74]^=1;
  assert(poll_shape(pc,pc,pc+sizeof large)==SHAPE_UNKNOWN);
  /* The stripped Axum login task has four stack probes before dispatch. */
  uint8_t axum[105] = {0xe9,0,0,0,0};
  memcpy(axum+5+81, dispatch, sizeof dispatch);
  pc = (word)axum;
  assert(poll_shape(pc,pc,pc+sizeof axum-1)==SHAPE_UNKNOWN);
  assert(poll_shape(pc,pc,pc+sizeof axum)==SHAPE_OUTLINED);
  axum[104]^=1;
  assert(poll_shape(pc,pc,pc+sizeof axum)==SHAPE_UNKNOWN);
#endif
  test_background_task();
  test_task_bucket_hole();
  test_pool_parent();
  test_hint_collision();
  active_mask = 3;
  fake_task_a[2] = (word)fake_vtable;
  fake_task_b[2] = (word)fake_vtable;

  /* 1. Lazy registration + nested poll save/restore */
  hooks[0].table = fake_vtable;
  hooks[0].poll = outer_poll;
  hook_count = 1;
  /* Temporarily point task B to a second vtable so outer_poll -> inner_poll works */
  word vtable_b[10] = {0};
  fake_task_b[2] = (word)vtable_b;
  hooks[1].table = vtable_b;
  hooks[1].poll = inner_poll;
  hook_count = 2;

  observed_poll(fake_task_a);
  assert(stub_active == 0); /* Cleared after exiting outer_poll */

  /* 2. Subsequent poll of task A restores context automatically */
  hooks[0].poll = second_poll;
  observed_poll(fake_task_a);
  assert(stub_active == 0);

  /* 3. Waker one-shot dispatch + conflict clearing */
  word driver_task[4] = {0, 0, (word)vtable_b, 0};
  struct task_ctx empty = {.valid = 0};
  put_task((word)driver_task, &empty);
  /* Simulate wake from task A */
  current.task = (word)fake_task_a;
  current.ctx.valid = 1;
  current.ctx.flags = 1;
  memcpy(current.ctx.trace_id, "11111111111111111111111111111111", 33);
  memcpy(current.ctx.span_id, "aaaaaaaaaaaaaaaa", 17);
  record_wake((word)driver_task, 0);
  current.task = 0;
  current.ctx.valid = 0;

  hooks[1].poll = driver_poll;
  observed_poll(driver_task);

  /* 4. Conflicting double wake before poll must resolve to 0 (no false links) */
  current.task = (word)fake_task_a;
  current.ctx.valid = 1;
  record_wake((word)driver_task, 0);
  record_wake((word)driver_task, 0);
  current.task = 0;
  current.ctx.valid = 0;
  struct frame f = poll_frame((word)driver_task, &f);
  assert(f.dispatched.valid == 2); /* conflict */
  finish_poll((word)driver_task, &f);

  /* 5. Task dealloc cleanup (reused heap address must NOT inherit dead task's ctx) */
  drop_task((word)fake_task_a);
  struct frame reused = poll_frame((word)fake_task_a, &reused);
  assert(reused.ctx.valid == 0);
  finish_poll((word)fake_task_a, &reused);

  /* 6. spawn_blocking hints: inherit on first poll, zero false links after free(p) */
  word blocking_task[4] = {0, 0, (word)vtable_b, 0};
  struct task_ctx parent = {.valid = 1, .flags = 1};
  memcpy(parent.trace_id, "22222222222222222222222222222222", 33);
  memcpy(parent.span_id, "bbbbbbbbbbbbbbbb", 17);
  record_spawn_hint((word)blocking_task, &parent);
  struct frame bf = poll_frame((word)blocking_task, &bf);
  assert(bf.ctx.valid == 1);
  assert(strcmp(bf.ctx.trace_id, "22222222222222222222222222222222") == 0);
  assert(strcmp(bf.ctx.span_id, "bbbbbbbbbbbbbbbb") == 0);
  finish_poll((word)blocking_task, &bf);
  drop_task((word)blocking_task);

  /* If a non-task malloc() is freed before address reuse, clear_spawn_hint prevents any false link. */
  word freed_addr[4] = {0, 0, (word)vtable_b, 0};
  record_spawn_hint((word)freed_addr, &parent);
  clear_spawn_hint((word)freed_addr);
  struct frame nf = poll_frame((word)freed_addr, &nf);
  assert(nf.ctx.valid == 0);
  finish_poll((word)freed_addr, &nf);
  drop_task((word)freed_addr);

  /* 7. Profile marker & negative waker check */
  const char good[] = "tokio-1.43.0/src/runtime/task/harness.rs";
  const char bad[] = "smol-2.0.2/src/lib.rs";
  assert(has_tokio_markers(good, sizeof(good)) == 1);
  assert(has_tokio_markers(bad, sizeof(bad)) == 0);
  word empty_relro[8] = {0};
  assert(find_waker((word)empty_relro, (word)(empty_relro + 8), 0x1000, 0x2000) == NULL);
  (void)wrapped_val;
  (void)wrapped_ref;

  /* 8. Rayon work-stealing job context propagation on non-Tokio worker thread */
  word rayon_job[4] = {0};
  record_spawn_hint((word)rayon_job, &parent);
  current.task = 0;
  current.ctx.valid = 0;
  assert(rust_agent_rayon_enter_job(rayon_job) == 1);
  assert(stub_active == 1);
  assert(strcmp(stub_tid, "22222222222222222222222222222222") == 0);
  assert(strcmp(stub_sid, "bbbbbbbbbbbbbbbb") == 0);
  {
    char rt[33], rs[17];
    uint8_t rf = 0;
    assert(rust_agent_resolve_outgoing_context(rt, rs, &rf) == 1);
    assert(strcmp(rt, "22222222222222222222222222222222") == 0);
    assert(strcmp(rs, "bbbbbbbbbbbbbbbb") == 0);
    assert(rf == 1);
  }
  rust_agent_rayon_exit_job();
  assert(stub_active == 0);
  assert(rust_agent_resolve_outgoing_context(NULL, NULL, NULL) == 0);

  /* 9. OS thread propagation (pthread_create trampoline: Tokio -> thread A -> thread B) */
  {
    int nested_ok = 0;
    struct thread_tramp_arg *ta = malloc(sizeof(*ta));
    ta->start_routine = thread_child_a;
    ta->arg = &nested_ok;
    ta->inherited = parent;
    thread_trampoline(ta);
    assert(nested_ok == 1);
    assert(stub_active == 0);
    assert(thread_ctx.valid == 0);
    assert(__atomic_load_n(&metric_os_threads_active, __ATOMIC_RELAXED) == 0);
  }

  /* 10. Cross-thread & multi-hop channel wake propagation (OS thread -> oneshot/mpsc -> Tokio task) */
  {
    word rx_task[4] = {0, 0, (word)vtable_b, 0};
    struct task_ctx empty_rx = {.valid = 0};
    put_task((word)rx_task, &empty_rx);
    current.task = 0;
    current.ctx.valid = 0;
    thread_ctx = parent;
    record_wake((word)rx_task, 0);
    thread_ctx.valid = 0;
    struct frame rf = poll_frame((word)rx_task, &rf);
    assert(rf.dispatched.valid == 1);
    assert(strcmp(rf.dispatched.trace_id, "22222222222222222222222222222222") == 0);
    assert(strcmp(rf.dispatched.span_id, "bbbbbbbbbbbbbbbb") == 0);
    finish_poll((word)rx_task, &rf);
    drop_task((word)rx_task);
  }

  /* 11. Tokio long-poll anomaly detector & runtime metrics */
  {
    long_poll_threshold_ns = 1; /* 1ns threshold so any poll triggers */
    int before_ev = stub_rt_events;
    hooks[0].poll = second_poll;
    /* Re-bind task A with ctx first */
    put_task((word)fake_task_a, &parent);
    hooks[0].poll = slow_poll;
    assert(named_offset("bt_poll0=11,bt_worker0=22", "bt_worker", 0x22));
    assert(!named_offset("bt_poll0=11,bt_worker0=22", "bt_worker", 0x11));
    hooks[0].worker_loop = 1;
    observed_poll(fake_task_a);
    assert(stub_rt_events == before_ev);
    hooks[0].worker_loop = 0;
    put_task((word)fake_task_a, &parent);
    observed_poll(fake_task_a);
    assert(stub_rt_events > before_ev);
    assert(strncmp(stub_last_rt, "TPOL ", 5) == 0);
    uint64_t m[7] = {0};
    rust_agent_get_runtime_metrics(m);
    assert(m[0] >= 1); /* polls_total */
    assert(m[1] >= 1); /* long_polls_total */
    long_poll_threshold_ns = 50ULL * 1000ULL * 1000ULL;
  }

  /* 12. Lock contention detector (slow-path mutex wait >= threshold) */
  {
    int before_ev = stub_rt_events;
    int dummy_mutex = 0;
    condvar_pc = 100;
    condvar_end = 150;
    assert(!is_condvar_frame(100) && is_condvar_frame(101));
    assert(is_condvar_frame(150) && !is_condvar_frame(151));
    condvar_pc = condvar_end = 0;
    thread_park_return = 200;
    assert(!is_condvar_frame(199) && is_condvar_frame(200) && !is_condvar_frame(201));
    thread_park_return = 0;
    channel_park_return = 300;
    assert(!is_condvar_frame(299) && is_condvar_frame(300) && !is_condvar_frame(301));
    channel_park_return = 0;
    inline_parks[0]=400;
    inline_parks[1]=500;
    inline_park_count=2;
    assert(is_condvar_frame(400) && !is_condvar_frame(450) && is_condvar_frame(500));
    inline_park_count=0;
    struct task_ctx owner = {.valid = 1, .native = 1, .flags = 1,
                             .trace_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                             .span_id = "bbbbbbbbbbbbbbbb"};
    uint32_t state = 0;
    assert(possible_mutex(FUTEX_WAIT_BITSET, (word)&state));
    state = 3;
    errno = 0;
    assert(!possible_mutex(FUTEX_WAIT_BITSET, (word)&state) || errno);
    assert(possible_mutex(FUTEX_WAIT_BITSET, 0));
    assert(lock_wait(FUTEX_WAIT, 1) && lock_wait(FUTEX_WAIT_BITSET, 2));
    assert(!lock_wait(FUTEX_WAIT_BITSET, UINT32_MAX));
    assert(!lock_wait(FUTEX_WAIT_BITSET, 1));
    rust_agent_set_context(owner.trace_id, owner.span_id, 1);
    struct task_ctx saved = {0};
    capture_lock_owner(&saved);
    rust_agent_clear_context();
    assert(saved.valid && !strcmp(saved.span_id, owner.span_id));
    record_lock_contention(&dummy_mutex, 1, &owner);
    assert(stub_rt_events == before_ev);
    record_lock_contention(&dummy_mutex, 15000000, &saved);
    assert(!strcmp(captured_owner.trace_id, owner.trace_id));
    assert(!strcmp(captured_owner.span_id, owner.span_id) && captured_owner.flags == 1);
    assert(stub_rt_events == before_ev + 1);
    assert(strncmp(stub_last_rt, "LOCK 15000000 ", 14) == 0);
    uint64_t m[7] = {0};
    rust_agent_get_runtime_metrics(m);
    assert(m[6] >= 1); /* mutex_contentions_total */
    char json_buf[384];
    int jn = format_runtime_metrics_json(json_buf, sizeof(json_buf));
    assert(jn > 0);
    assert(strstr(json_buf, "\"polls_total\":") != NULL);
    assert(strstr(json_buf, "\"long_polls_total\":") != NULL);
    assert(strstr(json_buf, "\"contentions_total\":") != NULL);
  }

  /* 13. Blocking fsync on async executor & large allocation anomaly */
  {
    int before_ev = stub_rt_events;
    record_blocking_fsync(17, 8ULL * 1000ULL * 1000ULL);
    assert(stub_rt_events == before_ev + 1);
    assert(strncmp(stub_last_rt, "FSYN 8000000 17", 15) == 0);
    record_large_alloc(32ULL * 1024ULL * 1024ULL);
    assert(stub_rt_events == before_ev + 2);
    assert(strncmp(stub_last_rt, "ALOC 33554432", 13) == 0);
  }

  struct delivery d = {.ticket = 17, .ctx = {.valid = 1, .span_id = "1234567890abcdef"}};
  struct task_ctx result;
  for (int mode = 0; mode < 5; ++mode) {
    active_ticket = 17;
    wait_begin(88);
    if (mode == 1) wait_begin(88);
    deliver(mode == 2 ? 89 : 88, d);
    wait_end(88, mode == 3 ? -1 : 0);
    if (mode == 1) wait_end(88, 0);
    if (mode == 4) active_ticket++;
    assert(take_worker(&result) == (mode == 0));
    if (!mode) assert(!strcmp(result.span_id, d.ctx.span_id));
    assert(!take_worker(&result));
  }
  printf("tokio_corr unit tests: ok\n");
  return 0;
}
