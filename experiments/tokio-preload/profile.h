// Laboratory signatures for Linux AArch64 and x86-64. Only inspect the main
// executable.
enum shape { UNKNOWN, OUTLINED, INLINED };
struct profile {
  const char *name;
  size_t trailer;
};
static const struct profile profiles[] = {
    [OUTLINED] = {"outlined", 80},
    [INLINED] = {"inlined", 80},
};
static const struct profile *active;

static unsigned markers(const void *p, size_t n) {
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

static inline enum shape arm_shape(word pc, word lo, word hi) {
  if (pc % 4 || pc < lo || pc >= hi || hi - pc < 4)
    return UNKNOWN;
  uint32_t first;
  memcpy(&first, (void *)pc, 4);
  // AArch64 B imm26 (signed, in units of four bytes).
  int thunk = (first >> 26) == 5;
  if (thunk) {
    int64_t delta = (int64_t)(first & 0x3ffffff) * 4;
    if (delta >= (1 << 27))
      delta -= 1 << 28;
    pc += delta;
  }
  uint32_t code[32];
  if (pc < lo || pc >= hi || hi - pc < sizeof code)
    return UNKNOWN;
  memcpy(code, (void *)pc, sizeof code);
  for (unsigned i = 0; i + 3 < 32; ++i) {
    // Call state transition, truncate result and compare discriminant.
    if (thunk && code[i] >> 26 == 0x25 && code[i + 1] == 0x12001c08 &&
        code[i + 2] == 0x7100051f)
      return OUTLINED;
    // Inlined transition checks RUNNING/COMPLETE and refcount.
    if (!thunk && (code[i] & ~0x3e0u) == 0xf240041f &&
        (code[i + 1] & 0xff00001f) == 0x54000000 &&
        (code[i + 2] & ~0x3e0u) == 0xf100fc1f &&
        (code[i] & 0x3e0u) == (code[i + 2] & 0x3e0u))
      return INLINED;
  }
  return UNKNOWN;
}

// x86-64 uses a rel32 jump in ordinary release builds. The target may
// inline the state transition even when raw::poll itself is a thunk.
static inline enum shape x86_shape(word pc, word lo, word hi) {
  if (pc < lo || pc >= hi || hi - pc < 5)
    return UNKNOWN;
  int thunk = *(uint8_t *)pc == 0xe9;
  if (thunk) {
    int32_t delta;
    memcpy(&delta, (void *)(pc + 1), sizeof delta);
    pc += 5 + (int64_t)delta;
  }
  if (pc < lo || pc >= hi || hi - pc < 96)
    return UNKNOWN;
  const uint8_t *code = (void *)pc;
  const uint8_t dispatch[] = {0x48, 0x63, 0x04, 0x81, 0x48,
                              0x01, 0xc8, 0xff, 0xe0};
  const uint8_t state[] = {0x48, 0x83, 0xe1, 0xf8, 0x48, 0xff, 0xc1};
  const uint8_t discriminator[] = {0x0f, 0xb6, 0xc0, 0x48, 0x8d, 0x0d};
  const uint8_t cas[] = {0xf0, 0x48, 0x0f, 0xb1};
  if (thunk && memmem(code, 64, dispatch, sizeof dispatch) &&
      memmem(code, 48, discriminator, sizeof discriminator))
    return OUTLINED;
  if (memmem(code, 96, state, sizeof state) &&
      memmem(code, 96, cas, sizeof cas))
    return thunk ? OUTLINED : INLINED;
  return UNKNOWN;
}
#if defined(__x86_64__)
#define poll_shape x86_shape
#else
#define poll_shape arm_shape
#endif
