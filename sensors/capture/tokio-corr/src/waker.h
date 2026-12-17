/* Optional Hyper / Tokio RawWakerVTable detector and one-shot wake propagation. */
#ifndef RUST_AGENT_TOKIO_WAKER_H
#define RUST_AGENT_TOKIO_WAKER_H

static int clone_returns_table(word pc, word table, word lo, word hi,
                               word start, word end) {
  if (pc < lo || pc >= hi || hi - pc < 56)
    return 0;
  word ref;
  int indirect;
#if defined(__aarch64__)
  uint32_t c[14];
  memcpy(c, (void *)pc, sizeof c);
  if (pc % 4 || c[3] != 0xaa0003f3 || c[4] != 0x52800800 ||
      c[5] != 0xaa1303e1 || c[6] >> 26 != 0x25 || c[7] != 0xb7f800e0 ||
      (c[8] & 0x9f00001f) != 0x90000000 || c[10] != 0xaa1303e1 ||
      c[13] != 0xd65f03c0)
    return 0;
  int64_t pages = ((c[8] >> 29) & 3) | (((c[8] >> 5) & 0x7ffff) << 2);
  if (pages >= 0x100000)
    pages -= 0x200000;
  indirect = (c[9] & 0xffc003ff) == 0xf9400000;
  if (!indirect && (c[9] & 0xffc003ff) != 0x91000000)
    return 0;
  ref = ((pc + 32) & ~4095ul) + (word)(pages * 4096) +
        ((c[9] >> 10) & 4095) * (indirect ? 8 : 1);
#elif defined(__x86_64__)
  const uint8_t *c = (const void *)pc;
  const uint8_t prefix[] = {0xb8, 64, 0,    0,    0,    0xf0, 0x48, 0x0f,
                            0xc1, 7,  0x48, 0x85, 0xc0, 0x78, 11,   0x48};
  if (memcmp(c, prefix, sizeof prefix) || c[17] != 5 ||
      memcmp(c + 22, "\x48\x89\xfa\xc3", 4))
    return 0;
  int32_t delta;
  memcpy(&delta, c + 18, 4);
  indirect = c[16] == 0x8b;
  if (!indirect && c[16] != 0x8d)
    return 0;
  ref = pc + 22 + (word)(int64_t)delta;
#else
  (void)table;
  (void)start;
  (void)end;
  return 0;
#endif
  if (indirect) {
    if (ref < start || ref >= end || end - ref < sizeof(word) ||
        ref % sizeof(word))
      return 0;
    memcpy(&ref, (void *)ref, sizeof ref);
  }
  return ref == table;
}

static word *find_waker(word start, word end, word lo, word hi) {
  word *found = NULL;
  for (word *v = (word *)start; (word)(v + 4) <= end; v++) {
    if (v[1] < lo || v[1] >= hi || v[2] < lo || v[2] >= hi || v[3] < lo ||
        v[3] >= hi)
      continue;
    if (!clone_returns_table(v[0], (word)v, lo, hi, start, end))
      continue;
    if (found)
      return NULL;
    found = v;
  }
  return found;
}

static void (*wake_val)(word *);
static void (*wake_ref)(word *);

static inline int wake_source_ctx(word target, struct task_ctx *out) {
  if (current.task && current.task == target)
    return 0;
  if (current.task && current.ctx.valid == 1) {
    *out = current.ctx;
    return 1;
  }
  if (current.task && current.dispatched.valid == 1) {
    *out = current.dispatched;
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
  return 0;
}

static void record_wake(word p, int dispatch) {
  struct task_ctx src = {.valid = 0};
  if (!wake_source_ctx(p, &src))
    return;
  pthread_mutex_lock(stripe(p));
  struct entry *e = slot(p);
  /* Only propagate wake hint to a context-less driver/receiver task (Hyper pool, mpsc/oneshot). */
  if (e->key == p && e->ctx.valid == 0 && (!e->driver || dispatch)) {
    word state = __atomic_load_n((word *)p, __ATOMIC_ACQUIRE);
    word excluded = state & 0x23;
    if (excluded || e->poll_owner) {
      e->source.valid = 0;
      e->notified = -(int)(excluded ? excluded : 1);
      pthread_mutex_unlock(stripe(p));
      return;
    }
    if (e->notified) {
      /* Conflict: multiple wakes before poll; clear to guarantee 0 wrong links. */
      e->source.valid = 2;
    } else {
      e->source = src;
    }
    e->notified = 1;
  }
  pthread_mutex_unlock(stripe(p));
}

static word text_lo, text_hi;
// Tokio mpsc: enqueue into the list (+128), then notify rx_waker (+256).
// Under fat LTO AtomicWaker::wake is inlined, with state at +272.
static int dispatch_site(word pc) {
  if (pc < text_lo || pc - text_lo < 64 || pc >= text_hi)
    return 0;
#if defined(__aarch64__)
  uint32_t c[12];
  memcpy(c, (void *)(pc - sizeof c), sizeof c);
  if (pc % 4)
    return 0;
  if ((c[7] & ~0x3e0u) == 0x91020000 && c[9] >> 26 == 0x25 &&
      (c[10] & ~0x3e0u) == 0x91040000 && (c[7] & 0x3e0) == (c[10] & 0x3e0) &&
      c[11] >> 26 == 0x25)
    return 1;
  return (c[4] & 0xffff8000) == 0xa9500000 && (c[5] & ~0x3e0u) == 0x91044001 &&
         (c[6] & ~0x3e0u) == 0xf900801f && c[7] >> 26 == 0x25 &&
         (c[9] & ~0x3ffu) == 0xf9400400 && (c[11] & ~0x3e0u) == 0xd63f0000;
#elif defined(__x86_64__)
  const uint8_t *p = (void *)pc;
  if (p[-6] == 0xff && p[-5] == 0x15 && p[-15] == 0x81 &&
      !memcmp(p - 13, "\x00\x01\0\0", 4) && memmem(p - 40, 20, "\x80\0\0\0", 4))
    return 1;
  return p[-3] == 0xff && p[-1] == 8 && memmem(p - 55, 40, "\x08\x01\0\0", 4) &&
         memmem(p - 24, 20, "\x10\x01\0\0", 4);
#else
  return 0;
#endif
}
static void wrapped_val(word *p) {
  record_wake((word)p, pool_profile && dispatch_site((word)__builtin_return_address(0)));
  wake_val(p);
}

static void wrapped_ref(word *p) {
  record_wake((word)p, 0);
  wake_ref(p);
}

#endif
