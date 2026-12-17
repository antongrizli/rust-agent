/* HTTP/1 response ownership for the supported Tokio/Hyper profiles.
 * Based on experiments/tokio-preload/probe.c. On a missing or conflicting
 * dispatch, verify a unique, stable oneshot receiver in this process only.
 * A denied or incomplete read never authorizes an inherited parent. */
#ifndef RUST_AGENT_HTTP1_POOL_H
#define RUST_AGENT_HTTP1_POOL_H

static int snapshot(word address, void *out, size_t size) {
  if (!address || address % sizeof(word) || address > UINTPTR_MAX - size)
    return 0;
  struct iovec local = {out, size}, remote = {(void *)address, size};
  return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == (ssize_t)size;
}
struct pool_oneshot {
  word strong, weak, tx_vtable, tx_task, rx_vtable, rx_task, state;
};
// Native ownership comes from the allocation itself. The sender can
// write before the receiver first polls, or while it registers its waker.
static int native_sender(const struct pool_oneshot *c) {
  return c->strong == 2 && c->weak == 1 && (c->state == 8 || c->state == 9) &&
         c->tx_task == current.task && c->tx_vtable >= relro_start &&
         c->tx_vtable < relro_end;
}
static int valid_waiter(const struct pool_oneshot *c, word driver) {
  // Tokio oneshot: RX_TASK_SET | TX_TASK_SET, neither closed nor complete.
  return c->strong == 2 && c->weak == 1 && c->state == 9 &&
         c->tx_task == driver && c->rx_task && c->rx_task != driver &&
         !(c->rx_task % 128) && c->tx_vtable == c->rx_vtable &&
         c->tx_vtable >= relro_start && c->tx_vtable < relro_end;
}
// Cache only a read-only dyn Future vtable size. Never cache a live Arc.
static __thread struct {
  word vtable, size;
} layout;
static int scan_waiter(struct task_ctx *out) {
  word meta[3], boxed[128];
  const word *header = (const word *)current.task;
  if (header[8] < relro_start || header[8] >= relro_end ||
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
  struct pool_oneshot match = {0}, second;
  word callback = 0;
  struct task_ctx native = {0};
  int pending_rx = 0;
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
    size_t k = 0;
    while (k < n && boxed[k] != ptr)
      ++k;
    if (k == n)
      boxed[n++] = ptr;
  }
  enum { BATCH = 32 };
  struct pool_oneshot candidates[BATCH];
  struct iovec remote[BATCH];
  for (size_t base = 0; base < n;) {
    size_t len = n - base < BATCH ? n - base : BATCH;
    for (size_t j = 0; j < len; j++)
      remote[j] = (struct iovec){(void *)boxed[base + j], sizeof match};
    struct iovec local = {candidates, len * sizeof match};
    ssize_t bytes = process_vm_readv(getpid(), &local, 1, remote, len, 0);
    if (bytes < 0 && errno != EFAULT) {
      return 0;
    }
    // An unreadable word stops the vector read. Resume past that word;
    // never interpret a partial structure as a valid channel.
    size_t complete = bytes > 0 ? (size_t)bytes / sizeof match : 0;
    for (size_t j = 0; j < complete; j++) {
      struct pool_oneshot candidate = candidates[j];
      word ptr = boxed[base + j];
      struct task_ctx owner = {0};
      if (candidate.strong == 2 && candidate.weak == 1 && native_owner(ptr, &owner)) {
        // This Hyper layout stores a 224-byte result before the wakers.
        // Validate the same sender, receiver and state as the regular layout.
        if (!snapshot(ptr + 240, &candidate.tx_vtable, 5 * sizeof(word)))
          return 0;
      }
      if (owner.valid ? !native_sender(&candidate) : !valid_waiter(&candidate, current.task)) {
        if (candidate.tx_task == current.task &&
            candidate.tx_vtable >= relro_start &&
            candidate.tx_vtable < relro_end) {
          pending_rx |= candidate.state == 8 && candidate.strong == 2 &&
                        candidate.weak == 1;
        }
        continue;
      }
      if (callback) {
        return 0;
      }
      callback = ptr;
      native = owner;
      match = candidate;
    }
    base += complete + (complete < len);
  }
  if (pending_rx)
    return -1;
  if (!callback)
    return 0;
  if (native.valid) {
    if (!snapshot(callback, &second, 2 * sizeof(word)) ||
        !snapshot(callback + 240, &second.tx_vtable, 5 * sizeof(word)) ||
        !native_sender(&second) || match.tx_vtable != second.tx_vtable ||
        !native_owner(callback, out) ||
        memcmp(&native, out, sizeof native))
      return 0;
    return 1;
  }
  pthread_mutex_lock(stripe(match.rx_task));
  struct entry *e = slot(match.rx_task);
  int found = e->key == match.rx_task && e->ctx.valid == 1;
  if (found)
    *out = e->ctx;
  pthread_mutex_unlock(stripe(match.rx_task));
  return found && snapshot(callback, &second, sizeof second) &&
         !memcmp(&match, &second, sizeof match);
}

static int response_waiter(struct task_ctx *out) {
  int rc = scan_waiter(out);
  if (rc < 0)
    rc = scan_waiter(out);
  return rc > 0;
}

#endif
