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
  uint32_t code[36];
  if (pc < lo || pc >= hi || hi - pc < 32 * sizeof code[0])
    return SHAPE_UNKNOWN;
  /* Fat LTO may insert two extra stack probes. Keep the original
   * 32-word minimum for entries near the end of executable memory. */
  size_t words = (hi - pc < sizeof code ? hi - pc : sizeof code) / sizeof code[0];
  memcpy(code, (void *)pc, words * sizeof code[0]);
  /* Large futures can enter the outlined poll directly, without a B
   * thunk. Require the observed stack probe, saved task register and
   * both discriminant branches. Only branch displacements may vary. */
  static const uint32_t direct[] = {0xa9bd7bfd, 0xf9000bfc, 0xa9024ff4,
                                    0x910003fd, 0xd11083ff, 0xf94003ff,
                                    0xaa0003f3};
  /* Optimized direct Tokio poll entries use different fixed stack frames.
   * Keep the same task register, state transition and two branch checks. */
  static const uint32_t small[] = {0xd102c3ff, 0xa9087bfd, 0xa90957f6,
                                  0xa90a4ff4, 0x910203fd, 0xaa0003f3};
  static const uint32_t medium[] = {0xa9bd7bfd, 0xf9000bfc, 0xa9024ff4,
                                   0x910003fd, 0xd10fc3ff, 0xaa0003f3};
  static const uint32_t large[] = {0xa9bc7bfd, 0xf9000bfc, 0xa90257f6, 0xa9034ff4,
                                  0x910003fd, 0xd11a43ff, 0xf94003ff, 0xaa0003f3};
  /* Rust 1.99 omits some register saves. Check the matching frame
   * allocation and saved-register offsets before accepting a shorter entry. */
  static const uint32_t compact[] = {0xd10283ff, 0xa9087bfd, 0xa9094ff4, 0x910203fd, 0xaa0003f3};
  static const uint32_t compact_alt[] = {0xd10303ff, 0xa90a7bfd, 0xa90b4ff4, 0x910283fd, 0xaa0003f3};
  static const uint32_t probed[] = {0xa9bd7bfd, 0xa90157fc, 0xa9024ff4, 0x910003fd,
                                    0xd11943ff, 0xf94003ff, 0xaa0003f3};
  static const uint32_t short_frame[] = {0xa9bd7bfd, 0xf9000bfc, 0xa9024ff4,
                                         0x910003fd, 0xd10ac3ff, 0xaa0003f3};
  /* Actix local tasks have direct poll entries with larger futures.
   * Check both the saved registers and each stack probe. One variant
   * computes a frame address between the two discriminant branches. */
  static const uint32_t local[] = {0xd10383ff, 0xa90b7bfd, 0xa90c57f6,
                                   0xa90d4ff4, 0x9102c3fd, 0xaa0003f3};
  static const uint32_t local_frame[] = {0xa9bd7bfd, 0xa90157fc, 0xa9024ff4, 0x910003fd};
  static const uint32_t local_short[] = {0xd10e43ff, 0xaa0003f3};
  static const uint32_t local_probe[] = {0xd11743ff, 0xf94003ff, 0xaa0003f3};
  static const uint32_t local_double[] = {0xd14007ff, 0xf94003ff, 0xd114c3ff,
                                         0xf94003ff, 0xaa0003f3};
  int saved = !memcmp(code, local_frame, sizeof local_frame);
  int frame_addr = !memcmp(code, local, sizeof local);
  unsigned call = frame_addr ? 6 :
                  saved && !memcmp(code+4, local_short, sizeof local_short) ? 6 :
                  saved && !memcmp(code+4, local_probe, sizeof local_probe) ? 7 :
                  saved && !memcmp(code+4, local_double, sizeof local_double) ? 9 :
                  (!memcmp(code, compact, sizeof compact) ||
                   !memcmp(code, compact_alt, sizeof compact_alt)) ? 5 :
                  !memcmp(code, short_frame, sizeof short_frame) ? 6 :
                  (!memcmp(code, direct, sizeof direct) || !memcmp(code, probed, sizeof probed)) ? 7 :
                  !memcmp(code, large, sizeof large) ? 8 :
                  (!memcmp(code, small, sizeof small) || !memcmp(code, medium, sizeof medium)) ? 6 : 0;
  if (!thunk && call && code[call] >> 26 == 0x25 && code[call+1] == 0x12001c08 &&
      code[call+2] == 0x7100051f && (code[call+3] & 0xff00001f) == 0x5400000c &&
      (!frame_addr || code[call+4] == 0xd10103b5) &&
      (code[call+4+frame_addr] & 0xff00001f) == 0x35000008)
    return SHAPE_OUTLINED;
  for (unsigned i = 0; i + 3 < words; ++i) {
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
  /* Four stack probes in the Axum SQLx sample push the end of the
   * outlined switch to byte 100. Keep the direct-entry bound unchanged.
   * Require the dispatch immediately after the RIP-relative LEA. */
  size_t window = thunk && hi - pc >= 100 ? 100 : 96;
  const uint8_t *d = memmem(code, window - 4 - sizeof dispatch, discriminator, sizeof discriminator);
  if (d && !memcmp(d + sizeof discriminator + 4, dispatch, sizeof dispatch)) {
    if (thunk)
      return SHAPE_OUTLINED;
    /* Direct release entries save the task in RBX and call the state
     * transition via the GOT immediately before the jump table. */
    static const uint8_t small[] = {0x55,0x41,0x57,0x41,0x56,0x41,0x54,0x53,0x48,0x81,0xec,0x80,0,0,0};
    static const uint8_t medium[] = {0x55,0x41,0x57,0x41,0x56,0x53,0x48,0x81,0xec,0xf8,3,0,0};
    static const uint8_t large[] = {0x41,0x57,0x41,0x56,0x41,0x54,0x53,0x48,0x81,0xec,0x88,6,0,0};
    static const uint8_t compact[] = {0x41,0x57,0x41,0x56,0x53,0x48,0x81,0xec};
    uint32_t allocation;
    memcpy(&allocation, code + sizeof compact, sizeof allocation);
    int short_frame = !memcmp(code, compact, sizeof compact) &&
                      (allocation == 0x80 || allocation == 0x650 || allocation == 0x2b0);
    size_t frame = short_frame ? sizeof compact + sizeof allocation :
                   !memcmp(code, small, sizeof small) ? sizeof small :
                   !memcmp(code, medium, sizeof medium) ? sizeof medium :
                   !memcmp(code, large, sizeof large) ? sizeof large : 0;
    if (frame && d == code + frame + 9 &&
        !memcmp(code + frame, "\x48\x89\xfb\xff\x15", 5))
      return SHAPE_OUTLINED;
  }
  // BlockingTask can keep the task pointer in R13. Match the complete
  // running-state transition including the extended-register cmpxchg.
  const uint8_t blocking_transition[] = {
      0x48,0x83,0xe1,0xf8,0x48,0xff,0xc1,0x89,0xc2,0xc0,0xea,0x05,
      0x80,0xe2,0x01,0xf0,0x49,0x0f,0xb1,0x4d,0x00,
  };
  if (memmem(code, 96, blocking_transition, sizeof blocking_transition))
    return thunk ? SHAPE_OUTLINED : SHAPE_INLINED;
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
