// Optional laboratory build for glibc with the standard Rust system allocator.
// Only Arc::new allocations through malloc are covered. Never enable this
// variant alongside another allocator or a malloc interposer.
#ifndef __GLIBC__
#error INDEX_ARC requires glibc
#endif
extern void *__libc_malloc(size_t);
static uint64_t seen[65536];

static size_t index_of(word p) {
  return ((p >> 4) * 11400714819323198485ull) >> 42;
}

static void remember(word p) {
  size_t i = index_of(p);
  uint64_t bit = 1ull << (i % 64);
  // No clearing on free: stale entries and hash collisions just cause
  // extra reads. Never infer ownership or a trace id from a bit.
  if (!(__atomic_load_n(&seen[i / 64], __ATOMIC_RELAXED) & bit))
    __atomic_fetch_or(&seen[i / 64], bit, __ATOMIC_RELAXED);
}

void *malloc(size_t size) {
  void *p = __libc_malloc(size);
  if (p && size >= sizeof(struct oneshot) && size % sizeof(word) == 0)
    remember((word)p);
  return p;
}

static int possible(word p) {
  size_t i = index_of(p);
  return (__atomic_load_n(&seen[i / 64], __ATOMIC_RELAXED) >> (i % 64)) & 1;
}
