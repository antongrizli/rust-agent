// Exercise rejection paths without depending on network scheduling.
#include "probe.c"
#include <assert.h>

#ifdef THREAD_RINGS
static void *emit_one(void *unused) {
  (void)unused;
  enqueue(1, 2, "/abc", 4, 0);
  return NULL;
}
static void check_rings(void) {
  owner = getpid();
  assert(!pthread_key_create(&lane_key, release_lane));
  // A worker exiting gives the next worker the slot, but no permission
  // to overwrite data still owned by the consumer.
  lanes[0].head = lanes[0].tail = UINT_MAX;
  for (unsigned i = 0; i < LANES + 1; i++) {
    pthread_t t;
    assert(!pthread_create(&t, NULL, emit_one, NULL));
    assert(!pthread_join(t, NULL));
    assert(!lanes[0].claimed);
  }
  assert(lanes[0].head == LANES && !dropped);
  assert(!memcmp(lanes[0].items[CAPACITY - 1].path, "/abc", 4));
  for (unsigned i = LANES + 1; i < CAPACITY; i++)
    enqueue(1, 2, "/x", 2, 0);
  enqueue(1, 2, "/b", 2, 0);
  assert(dropped == 1);
  assert(!memcmp(lanes[0].items[CAPACITY - 1].path, "/abc", 4));
  lanes[0].tail++;
  enqueue(1, 2, "/b", 2, 0);
  assert(dropped == 1 && lanes[0].items[CAPACITY - 1].len == 2);
  char encoded[256];
  size_t len = encode(encoded, &lanes[0].items[CAPACITY - 1]);
#ifdef BINARY_EVENTS
  assert(len == 48 && !memcmp(encoded + 40, "/bserver", 8));
#else
  assert(len > 0 && encoded[len - 1] == '\n');
#endif
  enqueue(1, 2, "/b", 96, 0);
  assert(dropped == 2);
  release_lane(local_lane);
  pthread_key_delete(lane_key);
  owner = 0;
}
#endif
int main(void) {
  uint32_t code[34] = {0x14000001, 0x94000000, 0x12001c08, 0x7100051f};
  word lo = (word)code, hi = lo + sizeof code;
  assert(arm_shape(lo, lo, hi) == OUTLINED);
  assert(!arm_shape(lo + 1, lo, hi));
  assert(!arm_shape(lo, lo, hi - 8));
  code[0] = 0x17ffffff;
  assert(!arm_shape(lo, lo, hi));
  code[0] = 0xf240069f;
  code[1] = 0x54000000;
  code[2] = 0xf100fe9f;
  assert(arm_shape(lo, lo, hi) == INLINED);
  code[2] ^= 32;
  assert(!arm_shape(lo, lo, hi));
  uint8_t x86[104] = {0xe9, 0,    0,    0,    0,    0x48, 0x83, 0xe1,
                      0xf8, 0x48, 0xff, 0xc1, 0xf0, 0x48, 0x0f, 0xb1};
  lo = (word)x86;
  hi = lo + sizeof x86;
  assert(x86_shape(lo, lo, hi) == OUTLINED);
  assert(x86_shape(lo + 5, lo, hi) == INLINED);
  x86[12] = 0;
  assert(!x86_shape(lo, lo, hi));
  x86[4] = 0x7f;
  assert(!x86_shape(lo, lo, hi));
  assert(!active && !response_waiter());
#ifdef WAKE_PROBE
  word fake[12] = {0};
  text_lo = (word)fake;
  text_hi = text_lo + sizeof fake;
  assert(!dispatch_site(text_lo));
  assert(!dispatch_site(text_hi - 8));
  assert(!find_waker(text_lo, text_hi, text_lo, text_hi));
  word target = 0;
  word key = (word)&target;
  current = (struct frame){.task = 128, .root = 42};
  put(key, 9);
  record_wake(key);
  struct frame f = poll_frame(key, NULL);
  assert(f.root == 9 && f.dispatched == 42);
  assert(!poll_frame(key, NULL).dispatched);
  record_wake(key);
  record_wake(key);
  assert(poll_frame(key, NULL).dispatched == UINTPTR_MAX);
  record_wake(key);
  put(key, 17);
  assert(!poll_frame(key, NULL).dispatched);
  for (target = 1; target <= 32; target <<= 1) {
    record_wake(key);
    assert(poll_frame(key, NULL).dispatched == ((target & 0x23) ? 0 : 42));
  }
  target = 4;
  poll_frame(key, &key);
  record_wake(key);
  assert(!poll_frame(key, &target).dispatched);
  finish_poll(key, &key);
  record_wake(key);
  assert(!poll_frame(key, &target).dispatched);
  finish_poll(key, &target);
  record_wake(key);
  assert(poll_frame(key, NULL).dispatched == 42);
  current = (struct frame){0};
#endif
#ifdef THREAD_RINGS
  check_rings();
#elif !defined(SYNC_OUTPUT)
  // Deterministic overflow: no writer is running in this test executable.
  owner = getpid();
  head = EVENT_CAP - 1;
  char path[] = "/a/1";
  enqueue(1, 2, path, 4, 0);
  path[3] = '2';
  enqueue(1, 2, path, 4, 0);
  assert(!strcmp(queue[EVENT_CAP - 1].path, "/a/1"));
  assert(!strcmp(queue[0].path, "/a/2"));
  enqueue(1, 2, path, sizeof queue[0].path, 0);
  assert(pending == 2 && dropped == 1);
  pending = EVENT_CAP;
  enqueue(1, 2, path, 4, 0);
  assert(pending == EVENT_CAP && dropped == 2);
  assert(!strcmp(queue[EVENT_CAP - 1].path, "/a/1"));
  owner = 0;
#endif
  active = &profiles[OUTLINED];
  relro_start = 4096;
  relro_end = 8192;
  struct oneshot c = {2, 1, 4096, 128, 4096, 256, 9};
  assert(valid(&c, 128));
  assert(!valid(&c, 384));
  // Simulate a pooled driver switching waiters, cancellation and reuse.
  word vt[10] = {[7] = 80}, driver[9] = {0}, boxed[70] = {0};
  word meta[3] = {0, sizeof boxed, sizeof(word)};
  relro_start = (word)meta;
  relro_end = relro_start + sizeof meta;
  c.tx_vtable = c.rx_vtable = relro_start;
  driver[8] = (word)meta;
  driver[2] = (word)vt;
  driver[7] = (word)boxed;
#ifdef INDEX_ARC
  // Synthetic channels are stack objects. Register them like real heap Arcs.
  remember((word)&c);
  assert(possible((word)&c));
  void *heap = malloc(sizeof(struct oneshot) + 8);
  assert(heap && possible((word)heap));
  free(heap);
#endif
  boxed[69] = (word)&c;
  hooks[0].table = vt;
  count = 1;
  current.task = (word)driver;
  c.tx_task = current.task;
  put(256, 42);
  put(384, 99);
  assert(response_waiter() == 42);
  boxed[12] = (word)&c;
  assert(response_waiter() == 42);
  struct oneshot other = c;
#ifdef INDEX_ARC
  remember((word)&other);
#endif
  boxed[13] = (word)&other;
  assert(!response_waiter() && !strcmp(reason, "ambiguous"));
  boxed[13] = 0;
  boxed[0] = 4096; // Unmapped candidate before a valid one.
  assert(response_waiter() == 42);
  boxed[69] = 0;
  assert(response_waiter() == 42);
  layout.vtable = 0; // Simulate a different immutable vtable.
  meta[1] = 2048;
  assert(!response_waiter());
  meta[1] = sizeof boxed;
  c.state = 8;
  assert(!scan_waiter() && layout.vtable == driver[8]); // Warm metadata cache.
  assert(!response_waiter() && !strcmp(reason, "pending"));
  unsigned two_scans = reads;
  reads = 0;
  assert(!scan_waiter() && two_scans == 2 * reads);
  c.state = 9 | 4;
  assert(response_waiter() == 0);
  c.state = 9;
  c.rx_task = 384;
  assert(response_waiter() == 99);
  boxed[12] = 8;
  assert(response_waiter() == 0);
  relro_start = 4096;
  relro_end = 8192;
  c.tx_vtable = c.rx_vtable = 4096;
  c.tx_task = 128;
  c.rx_task = 256;
  for (word state = 0; state < 32; state++) {
    c.state = state;
    assert(valid(&c, 128) == (state == 9));
  }
  c.state = 9;
  c.rx_vtable = 4104;
  assert(!valid(&c, 128));
  c.rx_vtable = 4096;
  c.rx_task = 128;
  assert(!valid(&c, 128));
  word ignored;
  assert(!snapshot(8, &ignored, sizeof ignored));
  put(128, 22);
  put(128, 0);
  assert(!lookup(128));
  return 0;
}
