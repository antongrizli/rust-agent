// Laboratory SPSC queues. The writer never dereferences producer-owned storage
// outside the ring. A release of head publishes a whole record, including path.
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#define LANES 32
#define CAPACITY 1024
struct record {
  word root, parent, task;
  const char *why;
  int fd;
  unsigned calls;
  uint8_t rx, len;
  char path[96];
};
struct lane {
  _Alignas(128) _Atomic unsigned head;
  _Atomic int claimed;
  _Alignas(128) _Atomic unsigned tail;
  _Alignas(128) struct record items[CAPACITY];
};
static struct lane lanes[LANES];
static __thread struct lane *local_lane;
static pthread_key_t lane_key;
static pthread_t writer;
static _Atomic unsigned long dropped;
static _Atomic int stopping;
static pid_t owner;
static int output_fd = 2;

static void release_lane(void *p) {
  struct lane *q = p;
  local_lane = NULL;
  atomic_store_explicit(&q->claimed, 0, memory_order_release);
}
static struct lane *claim_lane(void) {
  for (unsigned i = 0; i < LANES; i++) {
    struct lane *q = &lanes[i];
    int free_slot = 0;
    if (!atomic_compare_exchange_strong(&q->claimed, &free_slot, 1))
      continue;
    if (pthread_setspecific(lane_key, q)) {
      release_lane(q);
      return NULL;
    }
    return local_lane = q;
  }
  return NULL;
}
static void enqueue(int rx, int fd, const char *path, size_t len, word parent) {
  if (owner != getpid() || atomic_load(&stopping))
    return;
  struct lane *q = local_lane ? local_lane : claim_lane();
  if (!q || len >= sizeof q->items[0].path)
    goto drop;
  unsigned pos = atomic_load_explicit(&q->head, memory_order_relaxed);
  if (pos - atomic_load_explicit(&q->tail, memory_order_acquire) >= CAPACITY)
    goto drop;
  struct record *r = &q->items[pos % CAPACITY];
  r->root = current.root;
  r->parent = parent;
  r->task = current.task;
  r->why = rx ? "server" : reason;
  r->fd = fd;
  r->calls = rx ? 0 : reads;
  r->rx = rx;
  r->len = len;
  memcpy(r->path, path, len);
  atomic_store_explicit(&q->head, pos + 1, memory_order_release);
  return;
drop:
  atomic_fetch_add(&dropped, 1);
}

static size_t encode(char *dst, const struct record *r) {
#ifdef BINARY_EVENTS
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error TKE1 requires little endian
#endif
  // No pointers to strings, native padding or uninitialised path bytes.
  size_t why = strlen(r->why);
  if (why > 31)
    return 0;
  memcpy(dst, "TKE1", 4);
  dst[4] = r->rx;
  dst[5] = r->len;
  dst[6] = why;
  dst[7] = 0;
  memcpy(dst + 8, &r->root, 8);
  memcpy(dst + 16, &r->parent, 8);
  memcpy(dst + 24, &r->task, 8);
  memcpy(dst + 32, &r->fd, 4);
  memcpy(dst + 36, &r->calls, 4);
  memcpy(dst + 40, r->path, r->len);
  memcpy(dst + 40 + r->len, r->why, why);
  return 40 + r->len + why;
#else
  int n = snprintf(dst, 256, "%s %.*s %lu %lu %d %lx %s %u\n",
                   r->rx ? "in" : "out", (int)r->len, r->path, r->root,
                   r->parent, r->fd, r->task, r->why, r->calls);
  return n > 0 && n < 256 ? (size_t)n : 0;
#endif
}
static int write_batch(const char *buf, size_t len) {
  while (len) {
    ssize_t n = write(output_fd, buf, len);
    if (n < 0 && errno == EINTR)
      continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      if (atomic_load(&stopping))
        return 0;
      struct pollfd pfd = {.fd = output_fd, .events = POLLOUT};
      int rc = poll(&pfd, 1, 20);
      if (rc < 0 && errno != EINTR)
        return 0;
      if (rc > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)))
        return 0;
      continue;
    }
    if (n <= 0)
      return 0;
    buf += n;
    len -= n;
  }
  return 1;
}
static void *flush_events(void *unused) {
  (void)unused;
  sigset_t blocked;
  sigemptyset(&blocked);
  sigaddset(&blocked, SIGPIPE);
  pthread_sigmask(SIG_BLOCK, &blocked, NULL);
  char batch[32768];
  for (;;) {
    int done = atomic_load(&stopping);
    unsigned total = 0;
    size_t used = 0;
    for (unsigned i = 0; i < LANES; i++) {
      struct lane *q = &lanes[i];
      unsigned tail = atomic_load_explicit(&q->tail, memory_order_relaxed);
      unsigned n = atomic_load_explicit(&q->head, memory_order_acquire) - tail;
      if (n > 128)
        n = 128;
      for (unsigned j = 0; j < n; j++) {
        if (sizeof batch - used < 256) {
          if (!write_batch(batch, used))
            goto failed;
          used = 0;
        }
        size_t bytes = encode(batch + used, &q->items[(tail + j) % CAPACITY]);
        if (!bytes)
          atomic_fetch_add(&dropped, 1);
        used += bytes;
      }
      if (n)
        atomic_store_explicit(&q->tail, tail + n, memory_order_release);
      total += n;
    }
    if (used && !write_batch(batch, used))
      goto failed;
    if (done && !total)
      return NULL;
    if (!done && total < 128)
      nanosleep(&(struct timespec){.tv_nsec = 500000}, NULL);
  }
failed:
  atomic_store(&stopping, 1);
  fprintf(stderr, "event writer failed\n");
  return NULL;
}
static void finish_events(void) {
  if (owner != getpid())
    return;
  atomic_store(&stopping, 1);
  pthread_join(writer, NULL);
  unsigned long lost = atomic_load(&dropped);
  if (lost)
    fprintf(stderr, "dropped %lu\n", lost);
}
static void start_events(void) {
#ifdef BINARY_EVENTS
  const char *s = getenv("TOKIO_LAB_FD");
  char *end;
  if (!s)
    return;
  long fd = strtol(s, &end, 10);
  if (*end || fd < 3 || fd > INT_MAX)
    return;
  output_fd = (int)fd;
  int fl = fcntl(output_fd, F_GETFL);
  if (fl >= 0)
    (void)fcntl(output_fd, F_SETFL, fl | O_NONBLOCK);
#endif
  if (pthread_key_create(&lane_key, release_lane))
    return;
  if (!pthread_create(&writer, NULL, flush_events, NULL)) {
    owner = getpid();
    atexit(finish_events);
  }
}
