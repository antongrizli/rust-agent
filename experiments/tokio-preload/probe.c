// Laboratory only. Linux glibc, Tokio 1.54.2, 64-bit, system allocator.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

typedef uintptr_t word;
#include "profile.h"
typedef void (*poll_fn)(word *);
static struct {
  word *table;
  poll_fn poll;
} hooks[256];
static unsigned count;
static __thread struct frame {
  word task, root;
#ifdef WAKE_PROBE
  word dispatched;
  const char *fallback;
#endif
} current;
// Each bucket maps to one stripe, including overflow replacement.
static pthread_mutex_t stripes[256] = {[0 ... 255] = PTHREAD_MUTEX_INITIALIZER};
static pthread_mutex_t *stripe(word p) {
  return &stripes[((p >> 7) * 11400714819323198485ull) >> 56];
}
static struct entry {
  word key, root;
#ifdef WAKE_PROBE
  word source;
  int notified;
  const void *poll_owner;
#endif
} tasks[16384][4];
static struct entry *slot(word p) {
  struct entry *bucket = tasks[((p >> 7) * 11400714819323198485ull) >> 50];
  for (int i = 0; i < 4; i++)
    if (bucket[i].key == p || !bucket[i].key)
      return &bucket[i];
  return bucket;
}
static void put(word p, word root) {
  pthread_mutex_lock(stripe(p));
  *slot(p) = (struct entry){.key = p, .root = root};
  pthread_mutex_unlock(stripe(p));
}
static word lookup(word p) {
  pthread_mutex_lock(stripe(p));
  struct entry e = *slot(p);
  pthread_mutex_unlock(stripe(p));
  return e.key == p ? e.root : 0;
}
#ifdef WAKE_PROBE
#include "waker.h"
#endif
static void observed_poll(word *task) {
  struct frame saved = current;
  word *v = (word *)task[2];
#ifdef WAKE_PROBE
  current = poll_frame((word)task, &saved);
#else
  current = (struct frame){(word)task, lookup((word)task)};
#endif
  for (unsigned i = 0; i < count; i++)
    if (hooks[i].table == v) {
      hooks[i].poll(task);
#ifdef WAKE_PROBE
      finish_poll(current.task, &saved);
#endif
      current = saved;
      return;
    }
  __builtin_trap();
}
static __typeof__(recv) *next_recv;
static __typeof__(send) *next_send;
static __typeof__(writev) *next_writev;
static int (*real_align)(void **, size_t, size_t);
static pthread_once_t once = PTHREAD_ONCE_INIT;
static void resolve(void) {
  next_recv = dlsym(RTLD_NEXT, "recv");
  next_send = dlsym(RTLD_NEXT, "send");
  next_writev = dlsym(RTLD_NEXT, "writev");
  real_align = dlsym(RTLD_NEXT, "posix_memalign");
}
int posix_memalign(void **out, size_t align, size_t size) {
  pthread_once(&once, resolve);
  if (!real_align)
    return ENOMEM;
  int rc = real_align(out, align, size);
  if (!rc && align == 128 && count)
    put((word)*out, current.root);
  return rc;
}
static word relro_start, relro_end;
// A failed read (including seccomp denial) means "unknown".
static __thread unsigned reads;
static int snapshot(word address, void *out, size_t size) {
  if (!address || address % sizeof(word) || address > UINTPTR_MAX - size)
    return 0;
  struct iovec local = {out, size}, remote = {(void *)address, size};
  ++reads;
  return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == (ssize_t)size;
}
struct oneshot {
  word strong, weak, tx_vtable, tx_task, rx_vtable, rx_task, state;
};
static int valid(const struct oneshot *c, word driver) {
  // Tokio oneshot: RX_TASK_SET | TX_TASK_SET, neither closed nor complete.
  return c->strong == 2 && c->weak == 1 && c->state == 9 &&
         c->tx_task == driver && c->rx_task && c->rx_task != driver &&
         !(c->rx_task % 128) && c->tx_vtable == c->rx_vtable &&
         c->tx_vtable >= relro_start && c->tx_vtable < relro_end;
}
static __thread const char *reason;
#ifndef BENCH_QUIET
#ifdef THREAD_RINGS
#include "rings.h"
#else
#include "events.h"
#endif
#endif
// Cache only a read-only dyn Future vtable size. Never cache a live Arc.
static __thread struct {
  word vtable, size;
} layout;
#ifdef INDEX_ARC
#include "allocation_index.h"
#endif
static word scan_waiter(void) {
  reason = "layout";
  // The fat pointer holds the driver data and its dyn Future vtable.
  word meta[3], boxed[128];
  if (!active || !current.task)
    return 0;
  // This is the live task passed to observed_poll. Read only the vtable
  // until the known trailer offset proves room for the future.
  const word *header = (const word *)current.task;
  unsigned i = 0;
  while (i < count && (word)hooks[i].table != header[2])
    ++i;
  if (i == count || hooks[i].table[7] != active->trailer ||
      header[8] < relro_start || header[8] >= relro_end ||
      relro_end - header[8] < sizeof meta)
    return 0;
  if (layout.vtable != header[8] || !layout.size) {
    if (!snapshot(header[8], meta, sizeof meta) || meta[2] != sizeof(word) ||
        !meta[1] || meta[1] > sizeof boxed || meta[1] % sizeof(word))
      return 0;
    layout.vtable = header[8];
    layout.size = meta[1];
  }
  if (!snapshot(header[7], boxed, layout.size))
    return 0;

  // Match a unique live oneshot on each write. No offset cache across requests.
  struct oneshot match = {0}, second;
  word callback = 0;
  int pending_rx = 0;
  reason = "missing";
  // Multiple fields may alias a single Arc. Distinct live channels remain
  // ambiguous, even if they happen to have the same waiting task.
  size_t n = 0;
  for (size_t j = 0; j < layout.size / sizeof(word); j++) {
    word ptr = boxed[j];
    // Supported profiles use untagged userspace addresses. A live heap
    // Arc cannot be stored inside the executable's read-only relocation area.
    if (ptr < 4096 || ptr % sizeof(word) || ptr >= (1ul << 56) ||
        (ptr >= relro_start && ptr < relro_end))
      continue;
#ifdef INDEX_ARC
    if (!possible(ptr))
      continue;
#endif
    size_t k = 0;
    while (k < n && boxed[k] != ptr)
      ++k;
    if (k == n)
      boxed[n++] = ptr;
  }
#ifndef BATCH
#define BATCH 32
#endif
  struct oneshot candidates[BATCH];
  struct iovec remote[BATCH];
  for (size_t base = 0; base < n;) {
    size_t len = n - base < BATCH ? n - base : BATCH;
    for (size_t j = 0; j < len; j++)
      remote[j] = (struct iovec){(void *)boxed[base + j], sizeof match};
    struct iovec local = {candidates, len * sizeof match};
    ++reads;
    ssize_t bytes = process_vm_readv(getpid(), &local, 1, remote, len, 0);
    if (bytes < 0 && errno != EFAULT) {
      reason = "read-error";
      return 0;
    }
    // An unreadable word stops the vector read. Resume past that word;
    // never interpret a partial structure as a valid channel.
    size_t complete = bytes > 0 ? (size_t)bytes / sizeof match : 0;
    for (size_t j = 0; j < complete; j++) {
      struct oneshot candidate = candidates[j];
      word ptr = boxed[base + j];
      if (!valid(&candidate, current.task)) {
        if (candidate.tx_task == current.task &&
            candidate.tx_vtable >= relro_start &&
            candidate.tx_vtable < relro_end) {
          pending_rx |= candidate.state == 8 && candidate.strong == 2 &&
                        candidate.weak == 1;
          reason = candidate.state == 8  ? "pending"
                   : candidate.state & 4 ? "closed"
                                         : "invalid";
        }
        continue;
      }
      if (callback) {
        reason = "ambiguous";
        return 0;
      }
      callback = ptr;
      match = candidate;
    }
    base += complete + (complete < len);
  }
  if (pending_rx) {
    reason = "pending";
    return 0;
  }
  if (!callback)
    return 0;
  reason = "unstable";
  word parent = lookup(match.rx_task);
  if (!snapshot(callback, &second, sizeof second) ||
      memcmp(&match, &second, sizeof match))
    return 0;
  reason = parent ? "ok" : "no-root";
  return parent;
}
static inline word response_waiter(void) {
  reads = 0;
  word parent = scan_waiter();
  // After dispatch, Tokio may still be registering the receiver. Recheck
  // all candidates once, without sleeping or trusting an earlier pointer.
  if (!parent && !strcmp(reason, "pending"))
    return scan_waiter();
  return parent;
}
// Experimental Tokio raw::Vtable signature, restricted to lab binaries.
static int scan(struct dl_phdr_info *info, size_t size, void *arg) {
  (void)size;
  (void)arg;
  if (info->dlpi_name[0])
    return 0;
#if (!defined(__aarch64__) && !defined(__x86_64__)) || !defined(__linux__)
  return 1;
#endif
  unsigned found = 0;
  enum shape shape = UNKNOWN;
  word start = 0, end = 0, lo = 0, hi = 0;
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const ElfW(Phdr) *ph = info->dlpi_phdr + i;
    word base = info->dlpi_addr + ph->p_vaddr;
    if (ph->p_type == PT_LOAD && (ph->p_flags & (PF_R | PF_W)) == PF_R)
      found |= markers((void *)base, ph->p_filesz);
    if (ph->p_type == PT_LOAD && ph->p_flags == (PF_R | PF_X)) {
      lo = base;
      hi = base + ph->p_memsz;
    }
    if (ph->p_type == PT_GNU_RELRO) {
      start = base;
      end = base + ph->p_memsz;
    }
  }
  if ((found != 15 && found != 240) || !start || !lo || start % sizeof(word))
    return 1;
  for (word *v = (word *)start; (word)(v + 10) <= end; v++) {
    if (v[7] < 48 || v[7] > 1048576 || v[7] % 8 || v[8] != 32 || v[9] != 40)
      continue;
    int n = 0;
    while (n < 7 && v[n] >= lo && v[n] < hi)
      n++;
    if (n != 7)
      continue;
    enum shape candidate = poll_shape(v[0], lo, hi);
    if (!candidate || (shape && shape != candidate) || count == 256) {
      fprintf(stderr, "rejected poll %u shape %d candidate %d\n", count, shape,
              candidate);
      count = 0;
      return 1;
    }
    shape = candidate;
    hooks[count++] = (typeof(*hooks)){v, (poll_fn)v[0]};
  }
  unsigned drivers = 0;
  for (unsigned i = 0; i < count; i++)
    drivers += hooks[i].table[7] == profiles[shape].trailer;
  if (count < 4 || !drivers) {
    count = 0;
    return 1;
  }
  relro_start = start;
  relro_end = end;
  word page = sysconf(_SC_PAGESIZE);
  start &= ~(page - 1);
  end &= ~(page - 1);
#ifdef WAKE_PROBE
  text_lo = lo;
  text_hi = hi;
  word *waker = find_waker(relro_start, relro_end, lo, hi);
  if (!waker || (word)(waker + 4) > end) {
    count = 0;
    return 1;
  }
#endif
  if (end <= start || (word)hooks[count - 1].table >= end ||
      mprotect((void *)start, end - start, PROT_READ | PROT_WRITE)) {
    count = 0;
    return 1;
  }
#ifdef WAKE_PROBE
  wake_val = (void (*)(word *))waker[1];
  waker[1] = (word)wrapped_val;
#endif
  active = &profiles[shape];
  for (unsigned i = 0; i < count; i++)
    hooks[i].table[0] = (word)observed_poll;
  if (mprotect((void *)start, end - start, PROT_READ))
    _exit(125);
  fprintf(stderr, "tables %u %s/%s\n", count,
          found == 15 ? "tokio-1.54.2/hyper-1.13.1"
                      : "tokio-1.54.1/hyper-1.12.0",
          active->name);
  return 1;
}
__attribute__((constructor)) static void init(void) {
  dl_iterate_phdr(scan, NULL);
#if !defined(SYNC_OUTPUT) && !defined(BENCH_QUIET)
  if (active)
    start_events();
#endif
}
// Resolve before the peer can react. Emit only bytes the kernel accepted.
static word outgoing(const void *buf, size_t len) {
  if (!active || !current.task || len < 6 || memcmp(buf, "GET ", 4))
    return 0;
  int saved = errno;
#ifdef WAKE_PROBE
  word parent = current.dispatched;
  current.dispatched = 0;
  reads = 0;
  if (parent && parent != UINTPTR_MAX)
    reason = "ok";
  else {
    parent = response_waiter();
#ifdef WAKE_STATS
    if (parent)
      reason = current.fallback ? current.fallback : "no-dispatch";
#endif
  }
#else
  word parent = response_waiter();
#endif
  errno = saved;
  return parent;
}
static void observe(int rx, int fd, const void *buf, size_t len, word parent) {
  if (!current.task || len < 6 || memcmp(buf, "GET ", 4))
    return;
  const char *path = (const char *)buf + 4;
  const char *end = memchr(path, ' ', len - 4);
  if (!end)
    return;
  static word seq;
  if (rx) {
    current.root = __atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED);
    put(current.task, current.root);
  }

#ifdef BENCH_QUIET
  // Isolate writer cost without letting the optimizer remove correlation.
  static __thread volatile word sink;
  sink = parent;
  (void)sink;
#elif !defined(SYNC_OUTPUT)
  enqueue(rx, fd, path, (size_t)(end - path), parent);
#else
  fprintf(stderr, "%s %.*s %lu %lu %d %lx %s %u\n", rx ? "in" : "out",
          (int)(end - path), path, current.root, parent, fd, current.task,
          rx ? "server" : reason, rx ? 0 : reads);
#endif
}
ssize_t recv(int fd, void *buf, size_t len, int flags) {
  pthread_once(&once, resolve);
  ssize_t r = next_recv
                  ? next_recv(fd, buf, len, flags)
                  : syscall(SYS_recvfrom, fd, buf, len, flags, NULL, NULL);
  int err = errno;
  if (active && r > 0)
    observe(1, fd, buf, r, 0);
  errno = err;
  return r;
}
ssize_t send(int fd, const void *buf, size_t len, int flags) {
  pthread_once(&once, resolve);
  word parent = outgoing(buf, len);
  ssize_t r = next_send ? next_send(fd, buf, len, flags)
                        : syscall(SYS_sendto, fd, buf, len, flags, NULL, 0);
  int err = errno;
  if (active && r > 0)
    observe(0, fd, buf, r, parent);
  errno = err;
  return r;
}

ssize_t writev(int fd, const struct iovec *iov, int n) {
  pthread_once(&once, resolve);
  word parent = active && current.task && n > 0
                    ? outgoing(iov[0].iov_base, iov[0].iov_len)
                    : 0;
  ssize_t r =
      next_writev ? next_writev(fd, iov, n) : syscall(SYS_writev, fd, iov, n);
  int err = errno;
  if (active && r > 0 && n > 0)
    observe(0, fd, iov[0].iov_base,
            (size_t)r < iov[0].iov_len ? (size_t)r : iov[0].iov_len, parent);
  errno = err;
  return r;
}
