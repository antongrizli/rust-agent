/* Fail-safe Tokio Vtable & poll instruction signatures for Linux AArch64 and x86-64. */
#ifndef RUST_AGENT_TOKIO_PROFILE_H
#define RUST_AGENT_TOKIO_PROFILE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef uintptr_t word;

enum tokio_shape { SHAPE_UNKNOWN = 0, SHAPE_OUTLINED = 1, SHAPE_INLINED = 2 };

static int has_tokio_markers(const void *p, size_t n) {
  static const char marker[] = "/src/runtime/task/harness.rs";
  return memmem(p, n, marker, sizeof(marker) - 1) != NULL;
}

#if defined(__aarch64__)
static inline enum tokio_shape poll_shape(word pc, word lo, word hi) {
  if (pc % 4 || pc < lo || pc >= hi || hi - pc < 4)
    return SHAPE_UNKNOWN;
  uint32_t first;
  memcpy(&first, (void *)pc, 4);
  /* AArch64 B imm26 (signed, in units of 4 bytes). */
  int thunk = (first >> 26) == 5;
  if (thunk) {
    int64_t delta = (int64_t)(first & 0x3ffffff) * 4;
    if (delta >= (1 << 27))
      delta -= 1 << 28;
    pc += (word)delta;
  }
  uint32_t code[32];
  if (pc < lo || pc >= hi || hi - pc < sizeof code)
    return SHAPE_UNKNOWN;
  memcpy(code, (void *)pc, sizeof code);
  /* Large futures can enter the outlined poll directly, without a B
   * thunk. Require the observed stack probe, saved task register and
   * both discriminant branches. Only branch displacements may vary. */
  static const uint32_t direct[] = {0xa9bd7bfd, 0xf9000bfc, 0xa9024ff4,
                                    0x910003fd, 0xd11083ff, 0xf94003ff,
                                    0xaa0003f3};
  if (!thunk && !memcmp(code, direct, sizeof direct) &&
      code[7] >> 26 == 0x25 && code[8] == 0x12001c08 &&
      code[9] == 0x7100051f && (code[10] & 0xff00001f) == 0x5400000c &&
      (code[11] & 0xff00001f) == 0x35000008)
    return SHAPE_OUTLINED;
  for (unsigned i = 0; i + 3 < 32; ++i) {
    /* Call state transition, truncate result and compare discriminant. */
    if (thunk && code[i] >> 26 == 0x25 && code[i + 1] == 0x12001c08 &&
        code[i + 2] == 0x7100051f)
      return SHAPE_OUTLINED;
    /* Inlined transition checks RUNNING/COMPLETE and refcount (direct or via B thunk). */
    if ((code[i] & ~0x3e0u) == 0xf240041f &&
        (code[i + 1] & 0xff00001f) == 0x54000000 &&
        (code[i + 2] & ~0x3e0u) == 0xf100fc1f &&
        (code[i] & 0x3e0u) == (code[i + 2] & 0x3e0u))
      return SHAPE_INLINED;
  }
  return SHAPE_UNKNOWN;
}
#elif defined(__x86_64__)
static inline enum tokio_shape poll_shape(word pc, word lo, word hi) {
  if (pc < lo || pc >= hi || hi - pc < 5)
    return SHAPE_UNKNOWN;
  int thunk = *(const uint8_t *)pc == 0xe9;
  if (thunk) {
    int32_t delta;
    memcpy(&delta, (const void *)(pc + 1), sizeof delta);
    pc += 5 + (int64_t)delta;
  }
  if (pc < lo || pc >= hi || hi - pc < 96)
    return SHAPE_UNKNOWN;
  const uint8_t *code = (const void *)pc;
  const uint8_t dispatch[] = {0x48, 0x63, 0x04, 0x81, 0x48,
                              0x01, 0xc8, 0xff, 0xe0};
  const uint8_t state[] = {0x48, 0x83, 0xe1, 0xf8, 0x48, 0xff, 0xc1};
  const uint8_t discriminator[] = {0x0f, 0xb6, 0xc0, 0x48, 0x8d, 0x0d};
  const uint8_t cas[] = {0xf0, 0x48, 0x0f, 0xb1};
  /* Stack probes for large futures can push the switch beyond byte 64.
   * Require the dispatch immediately after the RIP-relative LEA. */
  if (thunk) {
    const uint8_t *d = memmem(code, 96 - 4 - sizeof dispatch, discriminator, sizeof discriminator);
    if (d && !memcmp(d + sizeof discriminator + 4, dispatch, sizeof dispatch))
      return SHAPE_OUTLINED;
  }
  if (memmem(code, 96, state, sizeof state) &&
      memmem(code, 96, cas, sizeof cas))
    return thunk ? SHAPE_OUTLINED : SHAPE_INLINED;
  return SHAPE_UNKNOWN;
}
#else
static inline enum tokio_shape poll_shape(word pc, word lo, word hi) {
  (void)pc;
  (void)lo;
  (void)hi;
  return SHAPE_UNKNOWN;
}
#endif

#endif
