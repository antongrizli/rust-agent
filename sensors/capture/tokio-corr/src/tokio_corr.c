/*
 * libtokio_corr.so — Zero-code Tokio async task correlation sensor (Approach C).
 *
 * Patches validated Tokio Vtable::poll (Stage 1) and optional Hyper RawWakerVTable
 * (Stage 2) in PT_GNU_RELRO, then pushes active W3C trace context into
 * libtls_preload.so via its C ABI (rust_agent_set_context / rust_agent_clear_context).
 *
 * Fail-safe: if Tokio markers or poll instruction signatures do not match,
 * zero pages are modified and active_mask stays 0.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#ifdef __GLIBC__
#include <execinfo.h>
#endif
#include <link.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "profile.h"

struct task_ctx {
  uint8_t valid; /* 0 = empty, 1 = valid, 2 = conflict */
  uint8_t flags;
  uint8_t native;
  char trace_id[33];
  char span_id[17];
};

typedef void (*poll_fn)(word *);
#define MAX_HOOKS 1024
static struct {
  word *table;
  poll_fn poll;
  poll_fn dealloc;
  uint8_t dealloc_idx;
  uint8_t worker_loop;
} hooks[MAX_HOOKS];
static unsigned hook_count;
static int active_mask; /* 0 = off, 1 = Vtable, 3 = Vtable + Hyper Waker */

static word relro_start, relro_end;
static int pool_profile;
static __thread struct frame {
  int driver;
  word task;
  struct task_ctx ctx;
  struct task_ctx dispatched;
} current;

static pthread_mutex_t stripes[256] = {[0 ... 255] = PTHREAD_MUTEX_INITIALIZER};
static pthread_mutex_t *stripe(word p) {
  return &stripes[((p >> 7) * 11400714819323198485ull) >> 56];
}

static struct entry {
  word key;
  struct task_ctx ctx;
  struct task_ctx source;
  int notified;
  int driver;
  uint64_t background_id;
  const void *poll_owner;
} tasks[16384][4];

/* Separate direct-mapped hint table for malloc-allocated Tokio tasks (e.g. spawn_blocking).
 * Cleared on free(p) and consumed on first poll_frame(p) -> zero false links, zero tasks[] pollution. */
#define SPAWN_HINT_BITS 12
#define SPAWN_HINT_SIZE (1u << SPAWN_HINT_BITS)
static pthread_mutex_t hint_stripes[64] = {[0 ... 63] = PTHREAD_MUTEX_INITIALIZER};
static struct {
  _Atomic word key;
  struct task_ctx ctx;
} spawn_hints[SPAWN_HINT_SIZE];

static inline uint32_t hint_idx(word p) {
  return (uint32_t)(((p >> 4) * 11400714819323198485ull) >> (64 - SPAWN_HINT_BITS));
}

static __thread struct task_ctx rayon_ctx;
static __thread struct task_ctx thread_ctx;
__attribute__((unused)) static _Atomic uint64_t metric_os_threads_created;
__attribute__((unused)) static _Atomic uint64_t metric_os_threads_active;
__attribute__((unused)) static _Atomic uint64_t metric_tokio_polls_total;
__attribute__((unused)) static _Atomic uint64_t metric_tokio_long_polls_total;
__attribute__((unused)) static _Atomic uint64_t metric_tokio_tasks_created;
__attribute__((unused)) static _Atomic uint64_t metric_tokio_tasks_dropped;
__attribute__((unused)) static _Atomic uint64_t metric_mutex_contentions_total;

/* Default 50ms threshold for blocking-on-async detection (RUST_AGENT_LONG_POLL_MS=0 disables). */
static uint64_t long_poll_threshold_ns = 50ULL * 1000ULL * 1000ULL;
/* Default 10ms threshold for OS mutex contention detection (RUST_AGENT_LOCK_WAIT_MS=0 disables). */
static uint64_t lock_wait_threshold_ns = 10ULL * 1000ULL * 1000ULL;
/* Default 5ms threshold for blocking fsync/fdatasync inside Tokio poll (RUST_AGENT_FSYNC_MS=0 disables). */
static uint64_t fsync_threshold_ns = 5ULL * 1000ULL * 1000ULL;
/* Default 16 MiB threshold for large single-allocation anomaly spans (RUST_AGENT_LARGE_ALLOC_MB=0 disables). */
static size_t large_alloc_threshold_bytes = 16ULL * 1024ULL * 1024ULL;

static inline uint64_t tc_now_mono_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

__attribute__((unused)) static void record_spawn_hint(word p, const struct task_ctx *ctx) {
  uint32_t idx = hint_idx(p);
  pthread_mutex_lock(&hint_stripes[idx & 63]);
  spawn_hints[idx].ctx = *ctx;
  __atomic_store_n(&spawn_hints[idx].key, p, __ATOMIC_RELEASE);
  pthread_mutex_unlock(&hint_stripes[idx & 63]);
}

static int take_spawn_hint(word p, struct task_ctx *out) {
  uint32_t idx = hint_idx(p);
  if (__atomic_load_n(&spawn_hints[idx].key, __ATOMIC_ACQUIRE) != p)
    return 0;
  int hit = 0;
  pthread_mutex_lock(&hint_stripes[idx & 63]);
  if (__atomic_load_n(&spawn_hints[idx].key, __ATOMIC_RELAXED) == p) {
    *out = spawn_hints[idx].ctx;
    __atomic_store_n(&spawn_hints[idx].key, 0, __ATOMIC_RELEASE);
    hit = 1;
  }
  pthread_mutex_unlock(&hint_stripes[idx & 63]);
  return hit;
}

__attribute__((unused)) static void clear_spawn_hint(word p) {
  uint32_t idx = hint_idx(p);
  if (__atomic_load_n(&spawn_hints[idx].key, __ATOMIC_RELAXED) != p)
    return;
  /* free never reads ctx. Only invalidate the matching key, even if a
   * colliding allocation published its own context after the fast check. */
  __atomic_compare_exchange_n(&spawn_hints[idx].key, &p, 0, 0,
                              __ATOMIC_RELAXED, __ATOMIC_RELAXED);
}

static struct entry *slot(word p) {
  struct entry *bucket = tasks[((p >> 7) * 11400714819323198485ull) >> 50];
  /* A deletion can leave a hole before a live task in the same bucket. */
  struct entry *empty = NULL;
  for (int i = 0; i < 4; i++) {
    if (bucket[i].key == p)
      return &bucket[i];
    if (!empty && !bucket[i].key)
      empty = &bucket[i];
  }
  return empty ? empty : bucket;
}

__attribute__((unused)) static void put_task(word p, const struct task_ctx *ctx) {
  pthread_mutex_lock(stripe(p));
  struct entry *e = slot(p);
  *e = (struct entry){.key = p, .ctx = *ctx};
  pthread_mutex_unlock(stripe(p));
}

/* Lazy C ABI bridge to libtls_preload.so (independent of .init_array order). */
typedef void (*set_ctx_fn)(const char *, const char *, uint8_t);
typedef void (*clear_ctx_fn)(void);
typedef int (*get_ctx_fn)(char *, char *, uint8_t *);
typedef void (*emit_rt_fn)(const char *, size_t);

static set_ctx_fn tls_set_ctx;
static clear_ctx_fn tls_clear_ctx;
static get_ctx_fn tls_get_ctx;
static emit_rt_fn tls_emit_rt;
typedef void (*emit_owned_fn)(const char *, size_t, const char *, const char *, uint8_t);
static emit_owned_fn tls_emit_owned;
static pthread_once_t bridge_once = PTHREAD_ONCE_INIT;

static void resolve_bridge(void) {
  tls_set_ctx = (set_ctx_fn)dlsym(RTLD_DEFAULT, "rust_agent_set_context");
  tls_clear_ctx = (clear_ctx_fn)dlsym(RTLD_DEFAULT, "rust_agent_clear_context");
  tls_get_ctx = (get_ctx_fn)dlsym(RTLD_DEFAULT, "rust_agent_get_context");
  tls_emit_owned = (emit_owned_fn)dlsym(RTLD_DEFAULT, "rust_agent_emit_owned_runtime_event");
  tls_emit_rt = (emit_rt_fn)dlsym(RTLD_DEFAULT, "rust_agent_emit_runtime_event");
}

static inline void emit_runtime_event(const char *buf, size_t len) {
  pthread_once(&bridge_once, resolve_bridge);
  if (tls_emit_rt)
    tls_emit_rt(buf, len);
}

static void record_lock_contention(void *mutex, uint64_t dur_ns, const struct task_ctx *owner) {
  __atomic_fetch_add(&metric_mutex_contentions_total, 1, __ATOMIC_RELAXED);
  if (lock_wait_threshold_ns && dur_ns >= lock_wait_threshold_ns) {
    char rec[96];
    int n = snprintf(rec, sizeof(rec), "LOCK %llu %p",
                     (unsigned long long)dur_ns, mutex);
    if (n <= 0 || (size_t)n >= sizeof(rec))
      return;
    pthread_once(&bridge_once, resolve_bridge);
    if (owner->valid && tls_emit_owned)
      tls_emit_owned(rec, (size_t)n, owner->trace_id, owner->span_id, owner->flags);
    else
      emit_runtime_event(rec, (size_t)n);
  }
}

static void record_blocking_fsync(int fd, uint64_t dur_ns) {
  if (fsync_threshold_ns && dur_ns >= fsync_threshold_ns) {
    char rec[96];
    int n = snprintf(rec, sizeof(rec), "FSYN %llu %d",
                     (unsigned long long)dur_ns, fd);
    if (n > 0)
      emit_runtime_event(rec, (size_t)n < sizeof(rec) ? (size_t)n : sizeof(rec) - 1);
  }
}

__attribute__((unused)) static void record_large_alloc(size_t size) {
  if (large_alloc_threshold_bytes && size >= large_alloc_threshold_bytes) {
    char rec[64];
    int n = snprintf(rec, sizeof(rec), "ALOC %zu", size);
    if (n > 0)
      emit_runtime_event(rec, (size_t)n < sizeof(rec) ? (size_t)n : sizeof(rec) - 1);
  }
}

static inline void apply_tls_ctx(const struct task_ctx *c) {
  pthread_once(&bridge_once, resolve_bridge);
  if (c && c->valid == 1) {
    if (tls_set_ctx)
      tls_set_ctx(c->trace_id, c->span_id, c->flags);
  } else {
    if (tls_clear_ctx)
      tls_clear_ctx();
  }
}

static int capture_active_ctx(struct task_ctx *out) {
  if (current.task && current.ctx.valid == 1) {
    *out = current.ctx;
    return 1;
  }
  if (rayon_ctx.valid == 1) {
    *out = rayon_ctx;
    return 1;
  }
  if (thread_ctx.valid == 1) {
    *out = thread_ctx;
    return 1;
  }
  pthread_once(&bridge_once, resolve_bridge);
  if (tls_get_ctx) {
    struct task_ctx c = {.valid = 0};
    if (tls_get_ctx(c.trace_id, c.span_id, &c.flags)) {
      c.valid = 1;
      *out = c;
      return 1;
    }
  }
  return 0;
}

struct thread_tramp_arg {
  void *(*start_routine)(void *);
  void *arg;
  struct task_ctx inherited;
};

static void *thread_trampoline(void *raw) {
  struct thread_tramp_arg *ta = (struct thread_tramp_arg *)raw;
  void *(*fn)(void *) = ta->start_routine;
  void *arg = ta->arg;
  struct task_ctx inh = ta->inherited;
  free(ta);

  __atomic_fetch_add(&metric_os_threads_active, 1, __ATOMIC_RELAXED);
  struct task_ctx prev = thread_ctx;
  if (inh.valid == 1) {
    thread_ctx = inh;
    apply_tls_ctx(&thread_ctx);
  }
  void *ret = fn(arg);
  thread_ctx = prev;
  apply_tls_ctx(prev.valid == 1 ? &prev : NULL);
  __atomic_fetch_sub(&metric_os_threads_active, 1, __ATOMIC_RELAXED);
  return ret;
}

#include "native_otel.h"
#include "waker.h"

static struct frame poll_frame(word p, const void *owner_token) {
  pthread_mutex_lock(stripe(p));
  struct entry *e = slot(p);
  struct frame result = {.task = p};
  if (e->key == p) {
    e->poll_owner = owner_token;
    result.driver = e->driver;
    result.ctx = e->ctx;
    result.dispatched = e->source;
    e->source.valid = 0;
    e->notified = 0;
  } else {
    /* First poll of a task allocated via malloc (e.g. spawn_blocking) or non-glibc allocator. */
    __atomic_fetch_add(&metric_tokio_tasks_created, 1, __ATOMIC_RELAXED);
    struct task_ctx hinted = {.valid = 0};
    if (take_spawn_hint(p, &hinted)) {
      *e = (struct entry){.key = p, .ctx = hinted, .poll_owner = owner_token};
      result.ctx = hinted;
    } else {
      *e = (struct entry){.key = p, .poll_owner = owner_token};
    }
  }
  pthread_mutex_unlock(stripe(p));
  return result;
}

static void finish_poll(word p, const void *owner_token) {
  pthread_mutex_lock(stripe(p));
  struct entry *e = slot(p);
  if (e->key == p && e->poll_owner == owner_token)
    e->poll_owner = NULL;
  pthread_mutex_unlock(stripe(p));
}

static void drop_task(word p) {
  pthread_mutex_lock(stripe(p));
  struct entry *e = slot(p);
  if (e->key == p) {
    *e = (struct entry){0};
    __atomic_fetch_add(&metric_tokio_tasks_dropped, 1, __ATOMIC_RELAXED);
  }
  pthread_mutex_unlock(stripe(p));
}

/* The sender and driver share the exact same live Arc. free() clears
 * ownership before the address can be reused. No thread or wake matching. */
static int native_owner(word ptr, struct task_ctx *out) {
  uint32_t i = hint_idx(ptr);
  if (!ptr || __atomic_load_n(&spawn_hints[i].key, __ATOMIC_ACQUIRE) != ptr)
    return 0;
  pthread_mutex_lock(&hint_stripes[i & 63]);
  int hit = __atomic_load_n(&spawn_hints[i].key, __ATOMIC_RELAXED) == ptr &&
            spawn_hints[i].ctx.native && spawn_hints[i].ctx.valid == 1;
  if (hit)
    *out = spawn_hints[i].ctx;
  pthread_mutex_unlock(&hint_stripes[i & 63]);
  return hit;
}

#include "http1_pool.h"

/* A payload can be copied more than once. Do not consume a Tokio task
 * hint and do not block inside a libc copy. */
int rust_agent_peek_owner(const void *p, char *tid, char *sid, uint8_t *flags) {
  uint32_t i = hint_idx((word)p);
  if (!p || __atomic_load_n(&spawn_hints[i].key, __ATOMIC_ACQUIRE) != (word)p ||
      pthread_mutex_trylock(&hint_stripes[i & 63]))
    return 0;
  struct task_ctx ctx = spawn_hints[i].ctx;
  int hit = __atomic_load_n(&spawn_hints[i].key, __ATOMIC_RELAXED) == (word)p;
  pthread_mutex_unlock(&hint_stripes[i & 63]);
  if (!hit || ctx.valid != 1) return 0;
  memmove(tid, ctx.trace_id, 33);
  memmove(sid, ctx.span_id, 17);
  *flags = ctx.flags;
  return 1;
}

int rust_agent_buffer_owner(const void *p, char *tid, char *sid, uint8_t *flags) {
  struct task_ctx ctx;
  if (!take_spawn_hint((word)p, &ctx) || ctx.valid != 1)
    return 0;
  memcpy(tid, ctx.trace_id, 33);
  memcpy(sid, ctx.span_id, 17);
  *flags = ctx.flags;
  return 1;
}

/* -1: conventional TLS, 0: unresolved driver, 1: per-request context, 2: active SDK write. */
__attribute__((visibility("default"))) int
rust_agent_http1_parent(char *tid, char *sid, uint8_t *flags, int consume) {
  struct task_ctx native = {0};
  if (tid && sid && flags && native_context(&native)) {
    memcpy(tid, native.trace_id, 33);
    memcpy(sid, native.span_id, 17);
    *flags = native.flags;
    return consume ? 2 : 1;
  }
  if (!pool_profile || !current.task || !tid || !sid || !flags)
    return -1;
  struct task_ctx picked = current.dispatched;
  if (!current.driver) {
    const word *task = (const word *)current.task;
    unsigned i = 0;
    while (i < hook_count && (word)hooks[i].table != task[2])
      ++i;
    /* Only the supported boxed future layout has a data/vtable pair at
     * words 7 and 8. Never inspect those words on a legacy task. */
    if (i == hook_count || hooks[i].dealloc_idx != 2 || hooks[i].table[7] != 80 ||
        hooks[i].table[8] != 32 || hooks[i].table[9] != 40 ||
        task[8] < relro_start || task[8] >= relro_end)
      return -1;
    /* The driver outlives its creator. Do not retain the spawn context
     * across requests or treat the first sender as the pool owner. */
    pthread_mutex_lock(stripe(current.task));
    struct entry *e = slot(current.task);
    if (e->key == current.task) {
      e->driver = 1;
      e->ctx.valid = 0;
    }
    pthread_mutex_unlock(stripe(current.task));
    current.driver = 1;
    current.ctx.valid = 0;
    apply_tls_ctx(NULL);
  }
  current.dispatched.valid = 0;
  if (picked.valid != 1) {
    int saved = errno;
    int found = response_waiter(&picked);
    errno = saved;
    if (!found)
      return 0;
  }
  /* Header injection peeks. Only emission consumes the parent. */
  if (!consume)
    current.dispatched = picked;
  memcpy(tid, picked.trace_id, 33);
  memcpy(sid, picked.span_id, 17);
  *flags = picked.flags;
  return 1;
}

/* sensor-probe supplies ELF virtual addresses. Only
 * accept poll methods referenced by an independently validated task table. */
static int named_offset(const char *env, const char *prefix, word offset) {
  size_t len = strlen(prefix);
  while (env && *env) {
    if (!strncmp(env, prefix, len)) {
      const char *eq=env+len;
      while (*eq>='0' && *eq<='9') ++eq;
      if (*eq=='=' && strtoull(eq+1,NULL,16)==offset) return 1;
    }
    const char *sep=strchr(env,',');
    env=sep ? sep+1 : NULL;
  }
  return 0;
}

static typeof(*hooks) *find_hook(word *task) {
  word *v = (word *)task[2];
  for (unsigned i = 0; i < hook_count; i++) {
    if (hooks[i].table == v)
      return &hooks[i];
  }
  /* Legacy Tokio 1.x may store vtable at a different Header word offset (e.g. task[1..6]). */
  for (unsigned off = 1; off <= 6; off++) {
    if (off == 2)
      continue;
    word *cand = (word *)task[off];
    for (unsigned i = 0; i < hook_count; i++) {
      if (hooks[i].table == cand)
        return &hooks[i];
    }
  }
  return NULL;
}

__attribute__((unused)) static void observed_dealloc(word *task) {
  typeof(*hooks) *hook = find_hook(task);
  poll_fn target = hook ? hook->dealloc : NULL;
  drop_task((word)task);
  if (!target)
    __builtin_trap();
  target(task);
}

static void observed_poll(word *task) {
  struct frame saved = current;
  struct task_ctx prev_tls = {.valid = 0};
  pthread_once(&bridge_once, resolve_bridge);
  if (tls_get_ctx &&
      tls_get_ctx(prev_tls.trace_id, prev_tls.span_id, &prev_tls.flags))
    prev_tls.valid = 1;

  typeof(*hooks) *hook = find_hook(task);
  poll_fn target = hook ? hook->poll : NULL;
  if (!target)
    __builtin_trap();

  current = poll_frame((word)task, &saved);
  apply_tls_ctx(&current.ctx);

  __atomic_fetch_add(&metric_tokio_polls_total, 1, __ATOMIC_RELAXED);
  /* The scheduler's outer blocking poll includes idle waits and nested
   * tasks. Preserve its context boundary but time only actual task polls. */
  int timed = long_poll_threshold_ns && !hook->worker_loop;
  uint64_t poll_t0 = timed ? tc_now_mono_ns() : 0;
  target(task);
  if (timed) {
    uint64_t dur = tc_now_mono_ns() - poll_t0;
    if (dur >= long_poll_threshold_ns) {
      __atomic_fetch_add(&metric_tokio_long_polls_total, 1, __ATOMIC_RELAXED);
      char rec[96];
      int n = snprintf(rec, sizeof(rec), "TPOL %llu %p",
                       (unsigned long long)dur, (void *)task);
      if (n > 0)
        emit_runtime_event(rec, (size_t)n < sizeof(rec) ? (size_t)n : sizeof(rec) - 1);
    }
  }
  finish_poll(current.task, &saved);
  current = saved;
  apply_tls_ctx(&prev_tls);
}

/* musl cannot interpose a partial allocator globally. Only redirect a
 * unique malloc/free pair in the main executable's validated RELRO range.
 * Both slots must be present so a reused address never keeps its owner. */
#if !defined(__GLIBC__) || defined(TOKIO_CORR_UNIT_TEST)
static int redirect_alloc_pair(word *start, word *end, word alloc, word release,
                               word observer, word cleanup) {
  word *a = NULL, *f = NULL;
  if (!alloc || !release || alloc == release) return 0;
  for (word *slot = start; slot < end; ++slot) {
    if (*slot == alloc) {
      if (a) return 0;
      a = slot;
    } else if (*slot == release) {
      if (f) return 0;
      f = slot;
    }
  }
  if (!a || !f) return 0;
  *a = observer;
  *f = cleanup;
  return 1;
}
#endif
#if !defined(__GLIBC__) && defined(HAS_NATIVE_OTEL_TLS) && !defined(TOKIO_CORR_UNIT_TEST)
static void *observe_native_alloc(size_t size) {
  void *p = malloc(size);
  struct task_ctx native;
  if (p && size == 280 && native_context(&native))
    record_spawn_hint((word)p, &native);
  return p;
}
static void release_native_alloc(void *p) {
  if (p) clear_spawn_hint((word)p);
  free(p);
}
#endif

/* Inherit active task context across tokio::spawn (posix_memalign align=128) & spawn_blocking.
 * Note: musl supports wrapping posix_memalign via RTLD_NEXT, but does NOT support partial
 * malloc/free wrapping (exporting malloc sets musl's malloc_replaced flag and makes RTLD_NEXT NULL). */
static int (*real_align)(void **, size_t, size_t);
#ifdef __GLIBC__
static void *(*real_realloc)(void *, size_t);
static void *(*real_malloc)(size_t);
static void (*real_free)(void *);
#endif
static pthread_once_t alloc_once = PTHREAD_ONCE_INIT;

static int alloc_ready;

static void resolve_alloc(void) {
  real_align = dlsym(RTLD_NEXT, "posix_memalign");
#ifdef __GLIBC__
  real_realloc = dlsym(RTLD_NEXT, "realloc");
  real_malloc = dlsym(RTLD_NEXT, "malloc");
  real_free = dlsym(RTLD_NEXT, "free");
#endif
  __atomic_store_n(&alloc_ready, 1, __ATOMIC_RELEASE);
}

/* Publish all allocator entry points together, including failed lookups. */
static inline void ensure_alloc(void) {
  if (__builtin_expect(!__atomic_load_n(&alloc_ready, __ATOMIC_ACQUIRE), 0))
    pthread_once(&alloc_once, resolve_alloc);
}

int posix_memalign(void **out, size_t align, size_t size) {
  ensure_alloc();
  if (!real_align)
    return ENOMEM;
  int rc = real_align(out, align, size);
  if (!rc && active_mask) {
    if (align == 128) {
      struct task_ctx inherited = current.ctx;
      if (inherited.valid != 1)
        inherited.valid = 0;
      put_task((word)*out, &inherited);
    } else if (__builtin_expect(current.ctx.valid == 1 && size >= 16 && size <= 16384, 0)) {
      record_spawn_hint((word)*out, &current.ctx);
    }
  }
  return rc;
}

#if defined(__GLIBC__) && !defined(TOKIO_CORR_UNIT_TEST)
static int short_messages;
extern void rust_agent_forget_message(const void *) __attribute__((weak));
void *malloc(size_t size) {
  ensure_alloc();
  if (!real_malloc)
    return NULL;
  void *p = real_malloc(size);
  if (rust_agent_forget_message && (short_messages || size >= 16)) rust_agent_forget_message(p);
  /* Tokio 1.54.2 / Hyper 1.13.1, 16-byte Arc header + 264-byte
   * oneshot Inner<Result<Response<Incoming>, TrySendError<Request>>>.
   * Size is a prefilter only. Validate the live channel at the write. */
  struct task_ctx native;
  if (p && pool_profile && size == 280 && native_context(&native)) {
    record_spawn_hint((word)p, &native);
  } else if (__builtin_expect(p && active_mask && current.ctx.valid == 1 &&
                       (size >= 16 || (short_messages && size)) && size <= 16384, 0)) {
    record_spawn_hint((word)p, &current.ctx);
  } else if (__builtin_expect(p && large_alloc_threshold_bytes &&
                              size >= large_alloc_threshold_bytes, 0)) {
    record_large_alloc(size);
  }
  return p;
}

/* Serialized CQL requests may grow while still on the submitting task. */
void *realloc(void *ptr, size_t size) {
  ensure_alloc();
  if (!real_realloc) { errno = ENOMEM; return NULL; }
  struct task_ctx owner = {0};
  int had = ptr && active_mask && take_spawn_hint((word)ptr, &owner);
  void *p = real_realloc(ptr, size);
  if (rust_agent_forget_message && p != ptr) rust_agent_forget_message(p);
  if (!p && size && had)
    record_spawn_hint((word)ptr, &owner);
  if (p && active_mask && (size >= 16 || (short_messages && size)) && size <= 16384 &&
      (had || current.ctx.valid == 1))
    record_spawn_hint((word)p, had ? &owner : &current.ctx);
  return p;
}

void free(void *p) {
  if (!p)
    return;
  ensure_alloc();
  if (__builtin_expect(active_mask != 0, 1))
    clear_spawn_hint((word)p);
  if (real_free)
    real_free(p);
}
#endif /* __GLIBC__ && !TOKIO_CORR_UNIT_TEST */

static word condvar_pc, condvar_end, thread_park_return, channel_park_return;
static word inline_parks[64];
static size_t inline_park_count;
static int is_condvar_frame(word return_pc) {
  for (size_t i = 0; i < inline_park_count; ++i)
    if (inline_parks[i] == return_pc)
      return 1;
  return (condvar_pc && return_pc > condvar_pc && return_pc <= condvar_end) ||
         (thread_park_return && return_pc == thread_park_return) ||
         (channel_park_return && return_pc == channel_park_return);
}

#include "worker_dispatch.h"

#ifndef TOKIO_CORR_UNIT_TEST
#ifndef __GLIBC__
#include <unwind.h>
struct park_walk { unsigned frames; int found; };
static _Unwind_Reason_Code park_frame(struct _Unwind_Context *ctx, void *data) {
  struct park_walk *walk = data;
  walk->found = is_condvar_frame(_Unwind_GetIP(ctx));
  return walk->found || ++walk->frames >= 16 ? _URC_END_OF_STACK : _URC_NO_REASON;
}
#endif
static int scheduler_park(void) {
#ifdef __GLIBC__
  if (condvar_pc || thread_park_return || channel_park_return || inline_park_count) {
    void *stack[16];
    int n = backtrace(stack, 16);
    for (int i = 0; i < n; ++i)
      if (is_condvar_frame((word)stack[i]))
        return 1;
  }
#else
  if (condvar_pc || thread_park_return || channel_park_return || inline_park_count) {
    struct park_walk walk = {0};
    _Unwind_Backtrace(park_frame, &walk);
    return walk.found;
  }
#endif
  return 0;
}

typedef int (*pthread_create_fn)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
typedef int (*pthread_mutex_lock_fn)(pthread_mutex_t *);
typedef long (*syscall_fn)(long, ...);
static pthread_create_fn real_pthread_create;
static pthread_mutex_lock_fn real_pthread_mutex_lock;
static pthread_mutex_lock_fn real_pthread_mutex_trylock;
static syscall_fn real_syscall;
static pthread_once_t pthread_once_resolve = PTHREAD_ONCE_INIT;
static __thread int in_lock_hook;
static int worker_dispatch;

static void resolve_pthread(void) {
  real_pthread_create = (pthread_create_fn)dlsym(RTLD_NEXT, "pthread_create");
  real_pthread_mutex_lock = (pthread_mutex_lock_fn)dlsym(RTLD_NEXT, "pthread_mutex_lock");
  real_pthread_mutex_trylock = (pthread_mutex_lock_fn)dlsym(RTLD_NEXT, "pthread_mutex_trylock");
  real_syscall = (syscall_fn)dlsym(RTLD_NEXT, "syscall");
}

#include "sqlite_dispatch.h"

/* Intercepts contended futex waits used by modern Rust std::sync::Mutex (1.62+) and parking_lot.
 * Uncontended locks stay in userspace CAS and never invoke SYS_futex (0% fast-path overhead).
 * Filters timeout == NULL to ignore timed condvar/park sleeps and capture genuine lock waits. */
long syscall(long number, ...) {
  va_list ap;
  va_start(ap, number);
  long a1 = va_arg(ap, long);
  long a2 = va_arg(ap, long);
  long a3 = va_arg(ap, long);
  long a4 = va_arg(ap, long);
  long a5 = va_arg(ap, long);
  long a6 = va_arg(ap, long);
  va_end(ap);

  if (__builtin_expect(in_lock_hook, 0)) {
    if (!real_syscall)
      real_syscall = (syscall_fn)dlsym(RTLD_NEXT, "syscall");
    return real_syscall ? real_syscall(number, a1, a2, a3, a4, a5, a6) : -1;
  }
  in_lock_hook = 1;
  pthread_once(&pthread_once_resolve, resolve_pthread);
  if (!real_syscall) {
    in_lock_hook = 0;
    errno = ENOSYS;
    return -1;
  }
  if (active_mask && number == SYS_futex && a1) {
    if (a2 == (FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG) &&
        (uint32_t)a3 == UINT32_MAX && !a4 && !current.task) {
      char name[16] = {0};
      if (!pthread_getname_np(pthread_self(), name, sizeof(name)) &&
          !strcmp(name, "sqlx-sqlite-wor") && sqlite_wait_begin((word)a1)) {
        long rc = real_syscall(number, a1, a2, a3, a4, a5, a6);
        int saved = errno;
        struct task_ctx next = {0};
        /* A missed wake must invalidate the previous request too. */
        sqlite_wait_end((word)a1, &next);
        thread_ctx = next;
        apply_tls_ctx(&thread_ctx);
        in_lock_hook = 0;
        errno = saved;
        return rc;
      }
    } else if (a2 == (FUTEX_WAKE | FUTEX_PRIVATE_FLAG) && a3 == 1 &&
               __atomic_load_n(&sqlite_wait_count, __ATOMIC_ACQUIRE)) {
      struct task_ctx sender = {0};
      capture_active_ctx(&sender);
      sqlite_deliver((word)a1, &sender);
    }
  }
  if (worker_dispatch && number == SYS_futex && a1 && rust_agent_blocking_ticket) {
    if (a2 == (FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG) && !a4 &&
        (uint32_t)a3 != 2 && !current.task) {
      wait_begin((word)a1);
      long rc = real_syscall(number, a1, a2, a3, a4, a5, a6);
      int saved = errno;
      wait_end((word)a1, rc);
      in_lock_hook = 0;
      errno = saved;
      return rc;
    }
    if (a2 == (FUTEX_WAKE | FUTEX_PRIVATE_FLAG) && a3 == 1) {
      struct delivery d = {.ticket = rust_agent_blocking_ticket(0)};
      if (d.ticket && capture_active_ctx(&d.ctx)) {
        pthread_mutex_lock(&dispatch_mu);
        long rc = real_syscall(number, a1, a2, a3, a4, a5, a6);
        int saved = errno;
        if (rc == 1) deliver((word)a1, d);
        pthread_mutex_unlock(&dispatch_mu);
        in_lock_hook = 0;
        errno = saved;
        return rc;
      }
    }
  }
  int is_futex_lock_wait = 0;
  if (number == SYS_futex && lock_wait_threshold_ns && a4 == 0 /* timeout == NULL */) {
    int op = (int)(a2 & 0x7f);
    if (lock_wait(op, (uint32_t)a3))
      is_futex_lock_wait = 1;
  }
  if (!is_futex_lock_wait) {
    long rc = real_syscall(number, a1, a2, a3, a4, a5, a6);
    in_lock_hook = 0;
    return rc;
  }
  struct task_ctx owner = {0};
  capture_lock_owner(&owner);
  uint64_t t0 = tc_now_mono_ns();
  long rc = real_syscall(number, a1, a2, a3, a4, a5, a6);
  uint64_t dur = tc_now_mono_ns() - t0;
  int saved_errno = errno;
  if (rc == 0 && dur >= lock_wait_threshold_ns && !scheduler_park() &&
      possible_mutex((int)(a2 & 0x7f), (word)a1))
    record_lock_contention((void *)(uintptr_t)a1, dur, &owner);
  errno = saved_errno;
  in_lock_hook = 0;
  return rc;
}

int pthread_mutex_lock(pthread_mutex_t *mutex) {
  if (__builtin_expect(in_lock_hook, 0)) {
    if (!real_pthread_mutex_lock)
      real_pthread_mutex_lock = (pthread_mutex_lock_fn)dlsym(RTLD_NEXT, "pthread_mutex_lock");
    return real_pthread_mutex_lock ? real_pthread_mutex_lock(mutex) : 0;
  }
  in_lock_hook = 1;
  pthread_once(&pthread_once_resolve, resolve_pthread);
  if (!real_pthread_mutex_lock) {
    in_lock_hook = 0;
    return EINVAL;
  }
  if (!lock_wait_threshold_ns || !real_pthread_mutex_trylock) {
    int rc = real_pthread_mutex_lock(mutex);
    in_lock_hook = 0;
    return rc;
  }
  /* Fast path: uncontended mutex acquires immediately with zero clock syscalls. */
  if (__builtin_expect(real_pthread_mutex_trylock(mutex) == 0, 1)) {
    in_lock_hook = 0;
    return 0;
  }
  /* Slow path: contended mutex — measure wait time and emit LOCK anomaly if above threshold. */
  struct task_ctx owner = {0};
  capture_lock_owner(&owner);
  uint64_t t0 = tc_now_mono_ns();
  int rc = real_pthread_mutex_lock(mutex);
  uint64_t dur = tc_now_mono_ns() - t0;
  if (rc == 0)
    record_lock_contention((void *)mutex, dur, &owner);
  in_lock_hook = 0;
  return rc;
}

typedef int (*fsync_fn)(int);
static fsync_fn real_fsync;
static fsync_fn real_fdatasync;

int fsync(int fd) {
  if (!real_fsync)
    real_fsync = (fsync_fn)dlsym(RTLD_NEXT, "fsync");
  if (!real_fsync)
    return -1;
  if (__builtin_expect(!current.task || !fsync_threshold_ns, 1))
    return real_fsync(fd);
  uint64_t t0 = tc_now_mono_ns();
  int rc = real_fsync(fd);
  record_blocking_fsync(fd, tc_now_mono_ns() - t0);
  return rc;
}

int fdatasync(int fd) {
  if (!real_fdatasync)
    real_fdatasync = (fsync_fn)dlsym(RTLD_NEXT, "fdatasync");
  if (!real_fdatasync)
    return -1;
  if (__builtin_expect(!current.task || !fsync_threshold_ns, 1))
    return real_fdatasync(fd);
  uint64_t t0 = tc_now_mono_ns();
  int rc = real_fdatasync(fd);
  record_blocking_fsync(fd, tc_now_mono_ns() - t0);
  return rc;
}

#ifdef __GLIBC__
#include <threads.h>
/* glibc's C11 entrypoint bypasses the public pthread_create symbol. */
struct c11_start {
  thrd_start_t fn;
  void *arg;
  struct task_ctx ctx;
};

static int start_c11(void *data) {
  struct c11_start start = *(struct c11_start *)data;
  free(data);
  thread_ctx = start.ctx;
  apply_tls_ctx(&thread_ctx);
  int result = start.fn(start.arg);
  thread_ctx = (struct task_ctx){0};
  apply_tls_ctx(NULL);
  return result;
}

int thrd_create(thrd_t *thread, thrd_start_t fn, void *arg) {
  int (*create)(thrd_t *, thrd_start_t, void *) = dlsym(RTLD_NEXT, "thrd_create");
  if (!create) return thrd_error;
  struct task_ctx ctx = {0};
  if (!active_mask || !capture_active_ctx(&ctx))
    return create(thread, fn, arg);
  struct c11_start *start = malloc(sizeof(*start));
  if (!start) return create(thread, fn, arg);
  *start = (struct c11_start){fn, arg, ctx};
  int rc = create(thread, start_c11, start);
  if (rc != thrd_success) free(start);
  return rc;
}
#endif

int pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                   void *(*start_routine)(void *), void *arg) {
  pthread_once(&pthread_once_resolve, resolve_pthread);
  if (!real_pthread_create)
    return EAGAIN;
  __atomic_fetch_add(&metric_os_threads_created, 1, __ATOMIC_RELAXED);
  struct task_ctx inh = {.valid = 0};
  if (active_mask && capture_active_ctx(&inh)) {
#ifdef __GLIBC__
    ensure_alloc();
    struct thread_tramp_arg *ta = real_malloc
        ? (struct thread_tramp_arg *)real_malloc(sizeof(*ta))
        : NULL;
#else
    struct thread_tramp_arg *ta = (struct thread_tramp_arg *)malloc(sizeof(*ta));
#endif
    if (ta) {
      ta->start_routine = start_routine;
      ta->arg = arg;
      ta->inherited = inh;
      int rc = real_pthread_create(thread, attr, thread_trampoline, ta);
      if (rc != 0) {
#ifdef __GLIBC__
        if (real_free)
          real_free(ta);
#else
        free(ta);
#endif
      }
      return rc;
    }
  }
  return real_pthread_create(thread, attr, start_routine, arg);
}
#endif

/* ---------- Exported C ABI for libtls_preload.so ---------- */

__attribute__((visibility("default"))) int
rust_agent_tokio_corr_active(void) {
  return active_mask;
}

__attribute__((visibility("default"))) int
rust_agent_bind_task_context(const char *trace_id_hex, const char *span_id_hex,
                             uint8_t flags) {
  if (!active_mask || !current.task || !trace_id_hex || !span_id_hex)
    return 0;
  struct task_ctx c = {.valid = 1, .flags = flags & 0x01};
  memcpy(c.trace_id, trace_id_hex, 32);
  c.trace_id[32] = '\0';
  memcpy(c.span_id, span_id_hex, 16);
  c.span_id[16] = '\0';
  current.ctx = c;
  pthread_mutex_lock(stripe(current.task));
  struct entry *e = slot(current.task);
  if (e->key != current.task)
    *e = (struct entry){.key = current.task, .ctx = c};
  else
    e->ctx = c;
  pthread_mutex_unlock(stripe(current.task));
  return 1;
}

__attribute__((visibility("default"))) int
rust_agent_rayon_enter_job(void *job_ptr) {
  if (!active_mask || !job_ptr)
    return 0;
  struct task_ctx inherited = {.valid = 0};
  if (!take_spawn_hint((word)job_ptr, &inherited) || inherited.valid != 1)
    return 0;
  rayon_ctx = inherited;
  apply_tls_ctx(&rayon_ctx);
  return 1;
}

__attribute__((visibility("default"))) void
rust_agent_rayon_exit_job(void) {
  if (rayon_ctx.valid) {
    rayon_ctx.valid = 0;
    apply_tls_ctx(NULL);
  }
}

/* Only the actively polled task owns this local ID. Never propagate it as
 * W3C context or reuse it after deallocation, even at the same address. */
__attribute__((visibility("default"))) uint64_t
rust_agent_background_task(uint64_t candidate) {
  word p = current.task;
  if (!p || current.ctx.valid || current.driver)
    return 0;
  uint64_t id = 0;
  pthread_mutex_lock(stripe(p));
  struct entry *e = slot(p);
  if (e->key == p && e->poll_owner && !e->ctx.valid) {
    if (!e->background_id)
      e->background_id = candidate;
    id = e->background_id;
  }
  pthread_mutex_unlock(stripe(p));
  return id;
}

__attribute__((visibility("default"))) int
rust_agent_resolve_outgoing_context(char *trace_id_out, char *span_id_out,
                                    uint8_t *flags_out) {
  struct task_ctx ctx = {0};
  if (native_context(&ctx)) {
    if (trace_id_out) memcpy(trace_id_out, ctx.trace_id, 33);
    if (span_id_out) memcpy(span_id_out, ctx.span_id, 17);
    if (flags_out) *flags_out = ctx.flags;
    return 1;
  }
  /* Metadata writes (e.g. PEER) must not consume a pool dispatch. */
  if (!active_mask || current.driver)
    return 0;
  struct task_ctx picked = {.valid = 0};
  if (current.task && current.ctx.valid == 1) {
    picked = current.ctx;
  } else if (current.task && current.dispatched.valid == 1) {
    /* One-shot consumption for Hyper pool driver wake hint. */
    picked = current.dispatched;
    current.dispatched.valid = 0;
  } else if (rayon_ctx.valid == 1) {
    picked = rayon_ctx;
  } else if (thread_ctx.valid == 1) {
    picked = thread_ctx;
  } else {
    if (current.task)
      current.dispatched.valid = 0;
    return 0;
  }
  if (trace_id_out)
    memcpy(trace_id_out, picked.trace_id, 33);
  if (span_id_out)
    memcpy(span_id_out, picked.span_id, 17);
  if (flags_out)
    *flags_out = picked.flags;
  return 1;
}

__attribute__((visibility("default"))) void
rust_agent_get_runtime_metrics(uint64_t out[7]) {
  if (!out)
    return;
  out[0] = __atomic_load_n(&metric_tokio_polls_total, __ATOMIC_RELAXED);
  out[1] = __atomic_load_n(&metric_tokio_long_polls_total, __ATOMIC_RELAXED);
  out[2] = __atomic_load_n(&metric_tokio_tasks_created, __ATOMIC_RELAXED);
  out[3] = __atomic_load_n(&metric_tokio_tasks_dropped, __ATOMIC_RELAXED);
  out[4] = __atomic_load_n(&metric_os_threads_created, __ATOMIC_RELAXED);
  out[5] = __atomic_load_n(&metric_os_threads_active, __ATOMIC_RELAXED);
  out[6] = __atomic_load_n(&metric_mutex_contentions_total, __ATOMIC_RELAXED);
}

static int format_runtime_metrics_json(char *buf, size_t cap) {
  uint64_t m[7] = {0};
  rust_agent_get_runtime_metrics(m);
  return snprintf(
      buf, cap,
      "{\"tokio\":{\"polls_total\":%llu,\"long_polls_total\":%llu,"
      "\"tasks_created\":%llu,\"tasks_dropped\":%llu},"
      "\"os_threads\":{\"created\":%llu,\"active\":%llu},"
      "\"mutex\":{\"contentions_total\":%llu}}\n",
      (unsigned long long)m[0], (unsigned long long)m[1],
      (unsigned long long)m[2], (unsigned long long)m[3],
      (unsigned long long)m[4], (unsigned long long)m[5],
      (unsigned long long)m[6]);
}

#ifndef TOKIO_CORR_UNIT_TEST
/* ---------- ELF PT_GNU_RELRO 2-stage validator & patcher ---------- */

static unsigned pool_markers(const void *p, size_t n) {
  static const char *const paths[] = {
      "tokio-1.54.2/src/runtime/task/harness.rs",
      "tokio-1.54.2/src/sync/oneshot.rs",
      "hyper-1.13.1/src/client/dispatch.rs",
      "hyper-1.13.1/src/proto/h1/dispatch.rs",
      "tokio-1.54.1/src/runtime/task/harness.rs",
      "tokio-1.54.1/src/sync/oneshot.rs",
      "hyper-1.12.0/src/client/dispatch.rs",
      "hyper-1.12.0/src/proto/h1/conn.rs"};
  unsigned found = 0;
  for (unsigned i = 0; i < 8; ++i)
    if (memmem(p, n, paths[i], strlen(paths[i])))
      found |= 1u << i;
  return found;
}

#include "unwind_table.h"
static int scan(struct dl_phdr_info *info, size_t size, void *arg) {
  (void)size;
  (void)arg;
  /* First dl_iterate_phdr entry is always the main executable (dlpi_name is "" on glibc, argv[0] on musl). */
#if (!defined(__aarch64__) && !defined(__x86_64__)) || !defined(__linux__)
  return 1;
#endif
  const char *symbols=getenv("RUST_AGENT_HOOK_OFFSETS");
  const char *only=getenv("RUST_AGENT_BROKER_SYMBOLS_ONLY");
  int strict=only && !strcmp(only,"1");
  int by_name=strict || (symbols && strstr(symbols,"bt_poll0="));
  const char *mode=getenv("RUST_AGENT_BROKER_PORTABLE");
  int portable=mode && !strcmp(mode,"1");
#ifdef HAS_NATIVE_OTEL_TLS
  discover_native_tls(info, symbols);
#endif
  struct unwind_table table=unwind_table_for(info);
  int has_tokio = 0;
  unsigned profile_bits = 0;
  word start = 0, end = 0, lo = 0, hi = 0;
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const ElfW(Phdr) *ph = info->dlpi_phdr + i;
    word base = info->dlpi_addr + ph->p_vaddr;
    if (ph->p_type == PT_LOAD && (ph->p_flags & (PF_R | PF_W)) == PF_R) {
      profile_bits |= pool_markers((const void *)base, ph->p_filesz);
      if (has_tokio_markers((const void *)base, ph->p_filesz))
        has_tokio = 1;
    }
    if (ph->p_type == PT_LOAD && ph->p_flags == (PF_R | PF_X)) {
      lo = base;
      hi = base + ph->p_memsz;
    }
    if (ph->p_type == PT_GNU_RELRO) {
      start = base;
      end = base + ph->p_memsz;
    }
  }
  for (const char *p = symbols; p && (p = strstr(p, "inline_park")); ) {
    p += strlen("inline_park");
    while (*p >= '0' && *p <= '9')
      ++p;
    if (*p != '=')
      continue;
    word offset = strtoull(++p, NULL, 16);
    if (offset > lo - info->dlpi_addr && offset < hi - info->dlpi_addr &&
        inline_park_count < sizeof inline_parks / sizeof inline_parks[0])
      inline_parks[inline_park_count++] = info->dlpi_addr + offset;
  }
  const char *park_keys[] = {"thread_park_return=", "channel_park_return="};
  word *park_sites[] = {&thread_park_return, &channel_park_return};
  for (size_t j = 0; symbols && j < sizeof park_keys / sizeof park_keys[0]; j++) {
    const char *park = strstr(symbols, park_keys[j]);
    if (!park)
      continue;
    word ret = info->dlpi_addr + strtoull(park + strlen(park_keys[j]), NULL, 16);
    if (ret > lo && ret < hi)
      *park_sites[j] = ret;
  }
  const char *begin = symbols ? strstr(symbols, "condvar_pc=") : NULL;
  const char *limit = symbols ? strstr(symbols, "condvar_end=") : NULL;
  if (begin && limit) {
    word pc = info->dlpi_addr + strtoull(begin + strlen("condvar_pc="), NULL, 16);
    word stop = info->dlpi_addr + strtoull(limit + strlen("condvar_end="), NULL, 16);
    if (pc >= lo && pc < stop && stop <= hi) {
      condvar_pc = pc;
      condvar_end = stop;
    }
  }
  if (!has_tokio || !start || !lo || start % sizeof(word))
    return 1;

  /* Pass 1: modern Tokio 1.28+ Vtable (7 fn ptrs + trailer_offset + scheduler_offset + id_offset).
   * Note: BlockingTask uses a ZST BlockingSchedule so id_offset=32 while scheduler_offset!=32. */
  for (word *v = (word *)start; (word)(v + 10) <= end; v++) {
    if (v[7] < 32 || v[7] > 1048576 || v[7] % 8 || v[8] > 64 || v[9] > 64 ||
        (v[8] != 32 && v[9] != 32))
      continue;
    int n = 0;
    while (n < 7 && v[n] >= lo && v[n] < hi)
      n++;
    if (n != 7)
      continue;
    int candidate = portable ? unwind_start(table,v[0]) && unwind_start(table,v[2]) :
        by_name ? named_offset(symbols, "bt_poll", v[0]-info->dlpi_addr) : poll_shape(v[0], lo, hi)!=SHAPE_UNKNOWN;
    if (!candidate || hook_count == MAX_HOOKS) {
      hook_count = 0;
      return 1;
    }
    hooks[hook_count++] = (typeof(*hooks)){v, (poll_fn)v[0], (poll_fn)v[2], 2,
        named_offset(symbols, "bt_worker", v[0] - info->dlpi_addr)};
  }
  /* Pass 2 (fallback): legacy Tokio 1.x Vtable (6 fn ptrs, no offset fields yet), validated by symbol or poll_shape. */
  if (!portable && hook_count == 0) {
    for (word *v = (word *)start; (word)(v + 6) <= end; v++) {
      int n = 0;
      while (n < 6 && v[n] >= lo && v[n] < hi)
        n++;
      if (n != 6)
        continue;
      int candidate = by_name ? named_offset(symbols, "bt_poll", v[0]-info->dlpi_addr) : poll_shape(v[0], lo, hi)!=SHAPE_UNKNOWN;
      if (!candidate)
        continue;
      if (hook_count == MAX_HOOKS) {
        hook_count = 0;
        return 1;
      }
      hooks[hook_count++] = (typeof(*hooks)){v, (poll_fn)v[0], (poll_fn)v[1], 1,
          named_offset(symbols, "bt_worker", v[0] - info->dlpi_addr)};
      v += 5;
    }
  }
  if (hook_count == 0)
    return 1;

  word relro_lo = start, relro_hi = end;
  word page = (word)sysconf(_SC_PAGESIZE);
  start &= ~(page - 1);
  end &= ~(page - 1);
  if (end <= start || (word)hooks[hook_count - 1].table >= end) {
    hook_count = 0;
    return 1;
  }

  /* Stage 2 (optional): Tokio RawWakerVTable (covers tokio-postgres, Hyper pool, etc.). */
  word *waker = strict || portable ? NULL : find_waker(relro_lo, relro_hi, lo, hi);
  if (waker && (word)(waker + 4) > end)
    waker = NULL;

  if (mprotect((void *)start, end - start, PROT_READ | PROT_WRITE)) {
    hook_count = 0;
    return 1;
  }
  for (unsigned i = 0; i < hook_count; i++) {
    hooks[i].table[0] = (word)observed_poll;
    hooks[i].table[hooks[i].dealloc_idx] = (word)observed_dealloc;
  }
  relro_start = relro_lo;
  relro_end = relro_hi;
  pool_profile = profile_bits == 15 || profile_bits == 240;
#if !defined(__GLIBC__) && defined(HAS_NATIVE_OTEL_TLS) && !defined(TOKIO_CORR_UNIT_TEST)
  if (otel_tls && pool_profile)
    redirect_alloc_pair((word *)relro_lo, (word *)end, (word)malloc, (word)free,
                        (word)observe_native_alloc, (word)release_native_alloc);
#endif
  text_lo = lo;
  text_hi = hi;
  active_mask = 1;
  if (waker) {
    wake_val = (void (*)(word *))waker[1];
    wake_ref = (void (*)(word *))waker[2];
    waker[1] = (word)wrapped_val;
    waker[2] = (word)wrapped_ref;
    active_mask |= 2;
  }
  if (mprotect((void *)start, end - start, PROT_READ))
    _exit(125);
  return 1;
}

static unsigned long long runtime_metrics_interval_ms;

static void *runtime_metrics_loop(void *arg) {
  (void)arg;
  struct timespec ts = {
      .tv_sec = (time_t)(runtime_metrics_interval_ms / 1000ULL),
      .tv_nsec = (long)((runtime_metrics_interval_ms % 1000ULL) * 1000000ULL),
  };
  for (;;) {
    nanosleep(&ts, NULL);
    char line[384];
    int n = format_runtime_metrics_json(line, sizeof(line));
    if (n > 0) {
      ssize_t _ = write(STDERR_FILENO, line, (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1);
      (void)_;
    }
  }
  return NULL;
}

__attribute__((constructor)) static void tokio_corr_init(void) {
#if defined(__GLIBC__) && !defined(TOKIO_CORR_UNIT_TEST)
  const char *broker = getenv("RUST_AGENT_BROKER_W3C");
  short_messages = broker && !strcmp(broker, "1");
#endif
  const char *dispatch = getenv("RUST_AGENT_WORKER_DISPATCH");
  worker_dispatch = dispatch && !strcmp(dispatch, "1");
  const char *lp = getenv("RUST_AGENT_LONG_POLL_MS");
  if (lp && lp[0]) {
    unsigned long long ms = strtoull(lp, NULL, 10);
    long_poll_threshold_ns = ms * 1000000ULL;
  }
  const char *lw = getenv("RUST_AGENT_LOCK_WAIT_MS");
  if (lw && lw[0]) {
    unsigned long long ms = strtoull(lw, NULL, 10);
    lock_wait_threshold_ns = ms * 1000000ULL;
  }
  const char *fs = getenv("RUST_AGENT_FSYNC_MS");
  if (fs && fs[0]) {
    unsigned long long ms = strtoull(fs, NULL, 10);
    fsync_threshold_ns = ms * 1000000ULL;
  }
  const char *la = getenv("RUST_AGENT_LARGE_ALLOC_MB");
  if (la && la[0]) {
    unsigned long long mb = strtoull(la, NULL, 10);
    large_alloc_threshold_bytes = (size_t)(mb * 1024ULL * 1024ULL);
  }
  const char *disable = getenv("RUST_AGENT_DISABLE_TOKIO_CORR");
  if (disable && disable[0] == '1')
    return;
  dl_iterate_phdr(scan, NULL);
  const char *rm = getenv("RUST_AGENT_RUNTIME_METRICS_MS");
  if (rm && rm[0]) {
    unsigned long long ms = strtoull(rm, NULL, 10);
    if (ms >= 200) {
      runtime_metrics_interval_ms = ms;
      pthread_once(&pthread_once_resolve, resolve_pthread);
      if (real_pthread_create) {
        pthread_t th;
        if (real_pthread_create(&th, NULL, runtime_metrics_loop, NULL) == 0)
          pthread_detach(th);
      }
    }
  }
}
#endif
