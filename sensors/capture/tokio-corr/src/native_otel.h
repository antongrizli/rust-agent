/* Read-only Linux glibc/musl ARM64 and x86_64 profiles for opentelemetry 0.33.1. The SDK
 * owns the ContextStack and restores it on every enter/exit. Never retain
 * a Rust pointer across a wake, call into the SDK, or create a synthetic ID. */
static int decode_native_ids(const uint8_t ids[26], struct task_ctx *out) {
  /* Reject remote contexts. They are not local recording spans. */
  if (ids[24] != 0 || ids[25] > 3)
    return 0;
  struct task_ctx ctx = {.valid = 1, .flags = ids[25] & 1, .native = 1};
  static const char digits[] = "0123456789abcdef";
  for (int j = 0; j < 2; j++) {
    int size = j ? 8 : 16;
    char *dst = j ? ctx.span_id : ctx.trace_id;
    int nonzero = 0;
    for (int i = 0; i < size; i++) {
      uint8_t b = ids[(j ? 16 : 0) + size - 1 - i];
      nonzero |= b;
      dst[2*i] = digits[b >> 4];
      dst[2*i+1] = digits[b & 15];
    }
    if (!nonzero)
      return 0;
  }
  *out = ctx;
  return 1;
}

#if (defined(__aarch64__) || defined(__x86_64__)) && defined(__linux__)
#define HAS_NATIVE_OTEL_TLS 1
/* Keep the displacement in uintptr_t. On x86_64 the main TLS block is
 * below the thread pointer, so addition wraps back to the cell address. */
static word otel_tls;
#endif
static int native_context(struct task_ctx *out) {
#if defined(HAS_NATIVE_OTEL_TLS)
  if (!otel_tls)
    return 0;
  /* Lazy Storage<RefCell<ContextStack>>: initialized tag at 56, borrow
   * flag at 0, current Context's Option<Arc<SynchronizedSpan>> at 32. */
  const word *cell = (const word *)((word)__builtin_thread_pointer() + otel_tls);
  if (*(const uint8_t *)(cell + 7) != 1 || (intptr_t)cell[0] < 0 ||
      !cell[4] || cell[4] % 16 || cell[4] > UINTPTR_MAX - 106)
    return 0;
  /* Arc header (16) + SynchronizedSpan.context (32) + trace_id (32).
   * A failed or short self-read means no context, never a partial ID. */
  uint8_t ids[26];
  struct iovec local = {ids, sizeof ids}, remote = {(void *)(cell[4]+80), sizeof ids};
  int saved = errno;
  ssize_t n = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
  errno = saved;
  return n == sizeof ids && decode_native_ids(ids, out);
#else
  (void)out;
  (void)decode_native_ids;
  return 0;
#endif
}

#if defined(HAS_NATIVE_OTEL_TLS) && !defined(TOKIO_CORR_UNIT_TEST)
static void discover_native_tls(struct dl_phdr_info *info, const char *symbols) {
  const char *p = symbols ? strstr(symbols, "otel_tls=") : NULL;
  if (!p || !info->dlpi_tls_data)
    return;
  word tls = strtoull(p + strlen("otel_tls="), NULL, 16);
  if (!tls || tls % 8)
    return;
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const ElfW(Phdr) *ph = info->dlpi_phdr + i;
    if (ph->p_type == PT_TLS && ph->p_memsz >= 64 && tls <= ph->p_memsz - 64)
      otel_tls = (word)info->dlpi_tls_data - (word)__builtin_thread_pointer() + tls;
  }
}
#endif
