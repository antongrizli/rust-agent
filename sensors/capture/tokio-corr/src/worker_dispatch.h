/* Private futex handoff from a blocking server to one parked thread.
 * Never hold the table lock over a blocking syscall. The waker serializes
 * WAKE and publication so the receiver cannot race ahead of the result. */
extern uint64_t rust_agent_blocking_ticket(uint64_t) __attribute__((weak));
struct delivery {
  uint64_t ticket;
  struct task_ctx ctx;
};
static __thread struct delivery pending_worker;
static pthread_mutex_t dispatch_mu = PTHREAD_MUTEX_INITIALIZER;
struct wait_slot {
  word key;
  unsigned waiting;
  struct delivery message;
};
static struct wait_slot parked[1024];

static struct wait_slot *slot_for(word key) {
  return &parked[((key >> 2) ^ (key >> 12)) % 1024];
}

static void wait_begin(word key) {
  pending_worker.ticket = 0;
  pthread_mutex_lock(&dispatch_mu);
  struct wait_slot *s = slot_for(key);
  /* Multiple waiters or a hash collision invalidate the entire cohort. */
  s->key = ++s->waiting == 1 ? key : 0;
  s->message.ticket = 0;
  pthread_mutex_unlock(&dispatch_mu);
}

static void deliver(word key, struct delivery msg) {
  struct wait_slot *s = slot_for(key);
  if (s->key == key && s->waiting == 1)
    s->message = msg;
}

static void wait_end(word key, long rc) {
  pthread_mutex_lock(&dispatch_mu);
  struct wait_slot *s = slot_for(key);
  if (!rc && s->key == key)
    pending_worker = s->message;
  --s->waiting;
  pthread_mutex_unlock(&dispatch_mu);
}

static int take_worker(struct task_ctx *out) {
  uint64_t ticket = pending_worker.ticket;
  pending_worker.ticket = 0;
  if (!ticket || !rust_agent_blocking_ticket || !rust_agent_blocking_ticket(ticket))
    return 0;
  *out = pending_worker.ctx;
  return 1;
}

__attribute__((visibility("default")))
int rust_agent_take_worker_context(char *tid, char *sid, uint8_t *flags) {
  struct task_ctx ctx;
  if (!take_worker(&ctx))
    return 0;
  memcpy(tid, ctx.trace_id, sizeof(ctx.trace_id));
  memcpy(sid, ctx.span_id, sizeof(ctx.span_id));
  *flags = ctx.flags;
  return 1;
}

static void capture_lock_owner(struct task_ctx *out) {
  if (!native_context(out) && !capture_active_ctx(out))
    take_worker(out);
}

/* std mutex CONTENDED = 2. parking_lot's raw FUTEX_WAIT uses 1.
 * Thread::park (-1) and condition variable sequence numbers also sleep. */
static int lock_wait(int op, uint32_t value) {
  return (op == FUTEX_WAIT && (value == 1 || value == 2)) ||
         (op == FUTEX_WAIT_BITSET && value == 2);
}

/* A sequence counter may also reach 2. After notification it can exceed
 * CONTENDED, which a std mutex never does. Avoid dereferencing a futex that
 * another thread may have unmapped. Keep the candidate if reading is denied. */
static int possible_mutex(int op, word addr) {
  if (op != FUTEX_WAIT_BITSET)
    return 1;
  uint32_t state;
  struct iovec local = {&state, sizeof state}, remote = {(void *)addr, sizeof state};
  return syscall(SYS_process_vm_readv, getpid(), &local, 1, &remote, 1, 0) != sizeof state ||
         state <= 2;
}
