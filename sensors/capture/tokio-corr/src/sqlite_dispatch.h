#pragma once

/* SQLx 0.8 has one parked OS thread per SQLite connection. Transfer
 * context only to that exact registered waiter, never by arrival order.
 * Hold no lock across the actual wait/wake or the context bridge. */
#define SQLITE_WAITERS 256
static struct {
  word key;
  struct task_ctx ctx;
  int delivered;
} sqlite_waiters[SQLITE_WAITERS];
static pthread_mutex_t sqlite_wait_mu = PTHREAD_MUTEX_INITIALIZER;
static unsigned sqlite_wait_count;

static int sqlite_wait_begin(word key) {
  int registered = 0;
  pthread_mutex_lock(&sqlite_wait_mu);
  for (unsigned i = 0; i < SQLITE_WAITERS; i++) {
    if (sqlite_waiters[i].key)
      continue;
    sqlite_waiters[i].key = key;
    sqlite_waiters[i].delivered = 0;
    __atomic_fetch_add(&sqlite_wait_count, 1, __ATOMIC_RELEASE);
    registered = 1;
    break;
  }
  pthread_mutex_unlock(&sqlite_wait_mu);
  return registered;
}

static void sqlite_deliver(word key, const struct task_ctx *ctx) {
  pthread_mutex_lock(&sqlite_wait_mu);
  for (unsigned i = 0; i < SQLITE_WAITERS; i++) {
    if (sqlite_waiters[i].key != key)
      continue;
    if (!sqlite_waiters[i].delivered) {
      sqlite_waiters[i].ctx = *ctx;
      sqlite_waiters[i].delivered = 1;
    }
    break;
  }
  pthread_mutex_unlock(&sqlite_wait_mu);
}

static int sqlite_wait_end(word key, struct task_ctx *ctx) {
  int delivered = 0;
  pthread_mutex_lock(&sqlite_wait_mu);
  for (unsigned i = 0; i < SQLITE_WAITERS; i++) {
    if (sqlite_waiters[i].key != key)
      continue;
    delivered = sqlite_waiters[i].delivered;
    if (delivered)
      *ctx = sqlite_waiters[i].ctx;
    sqlite_waiters[i].key = 0;
    __atomic_fetch_sub(&sqlite_wait_count, 1, __ATOMIC_RELEASE);
    break;
  }
  pthread_mutex_unlock(&sqlite_wait_mu);
  return delivered;
}
