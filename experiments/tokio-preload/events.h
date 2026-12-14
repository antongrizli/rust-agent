// Laboratory output. Keep formatting and file I/O off executor threads.
// One bounded queue, one writer, no heap allocations on the producer path.
#ifndef SYNC_OUTPUT
#include <stdlib.h>
#define EVENT_CAP 8192
struct event {
  word root, parent, task;
  const char *why;
  int rx, fd;
  unsigned calls;
  char path[96];
};
static struct event queue[EVENT_CAP];
static unsigned head, pending;
static unsigned long dropped;
static int stopping;
static pid_t owner;
static pthread_t writer;
static pthread_mutex_t queue_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t available = PTHREAD_COND_INITIALIZER;

static void *flush_events(void *unused) {
  (void)unused;
  struct event batch[128];
  char output[32768];
  for (;;) {
    pthread_mutex_lock(&queue_lock);
    while (!pending && !stopping)
      pthread_cond_wait(&available, &queue_lock);
    // Coalesce bursts. After the first event wait at most one millisecond.
    if (!stopping && pending && pending < 128) {
      struct timespec deadline;
      clock_gettime(CLOCK_REALTIME, &deadline);
      deadline.tv_nsec += 1000000;
      if (deadline.tv_nsec >= 1000000000) {
        deadline.tv_nsec -= 1000000000;
        deadline.tv_sec++;
      }
      while (!stopping && pending < 128 &&
             pthread_cond_timedwait(&available, &queue_lock, &deadline) == 0) {
      }
    }
    if (!pending) {
      pthread_mutex_unlock(&queue_lock);
      return NULL;
    }
    unsigned n = pending < 128 ? pending : 128;
    if (n > EVENT_CAP - head)
      n = EVENT_CAP - head;
    memcpy(batch, queue + head, n * sizeof(*batch));
    head = (head + n) % EVENT_CAP;
    pending -= n;
    pthread_mutex_unlock(&queue_lock);
    size_t used = 0;
    for (unsigned i = 0; i < n; ++i) {
      struct event *e = batch + i;
      int len = snprintf(output + used, sizeof output - used,
                         "%s %s %lu %lu %d %lx %s %u\n", e->rx ? "in" : "out",
                         e->path, e->root, e->parent, e->fd, e->task, e->why,
                         e->calls);
      if (len < 0 || (size_t)len >= sizeof output - used)
        break;
      used += len;
    }
    fwrite(output, 1, used, stderr);
  }
}
static void finish_events(void) {
  if (owner != getpid())
    return;
  pthread_mutex_lock(&queue_lock);
  stopping = 1;
  pthread_cond_signal(&available);
  pthread_mutex_unlock(&queue_lock);
  pthread_join(writer, NULL);
  pthread_mutex_lock(&queue_lock);
  unsigned long lost = dropped;
  pthread_mutex_unlock(&queue_lock);
  if (lost)
    fprintf(stderr, "dropped %lu\n", lost);
}
static void start_events(void) {
  if (!pthread_create(&writer, NULL, flush_events, NULL)) {
    owner = getpid();
    atexit(finish_events);
  }
}
static void enqueue(int rx, int fd, const char *path, size_t len, word parent) {
  if (owner != getpid())
    return;
  pthread_mutex_lock(&queue_lock);
  if (stopping || pending == EVENT_CAP || len >= sizeof queue[0].path) {
    ++dropped;
  } else {
    struct event *e = queue + (head + pending) % EVENT_CAP;
    e->rx = rx;
    e->fd = fd;
    e->root = current.root;
    e->parent = parent;
    e->task = current.task;
    e->why = rx ? "server" : reason;
    e->calls = rx ? 0 : reads;
    memcpy(e->path, path, len);
    e->path[len] = 0;
    ++pending;
    if (pending == 1 || pending == 128)
      pthread_cond_signal(&available);
  }
  pthread_mutex_unlock(&queue_lock);
}
#endif
