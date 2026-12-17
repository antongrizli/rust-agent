/* ARM64 ring AES-GCM exact-remainder state machine, shared by tls-preload and static-sensor.
 *
 * Freestanding: no libc. The includer must define, before including this header:
 *   CAP                      event payload cap
 *   emit_event(dir, buf, len, key)
 *   GCM_COPY(dst, src, n)    memcpy equivalent
 *   GCM_CMP(a, b, n)         memcmp equivalent
 *
 * One operation is in flight per thread. A slot is owned by a thread (tpidr_el0), claimed
 * with a compare-and-swap before any buffer is touched, and released at emit or flush.
 * ring moves gcm::Context (and Xi) by value into *_finish, so calls are matched by htable
 * and by call order, not by the address of Xi.
 */
#pragma once
#if defined(__aarch64__)

#ifndef GCM_SLOTS
#define GCM_SLOTS 16
#endif
/* A suspended slot whose owner never finished can be reclaimed after
 * this many later claims or suspensions. The stale payload is discarded, never attributed. */
#ifndef GCM_STALE_OPS
#define GCM_STALE_OPS 1024
#endif

typedef void (*arm64_ctr32_fn)(const uint8_t *in, uint8_t *out, size_t blocks,
                               const void *key, const uint8_t *ivec);
typedef void (*arm64_gmult_fn)(uint64_t *xi, const void *htable);

struct arm64_gcm_pending {
    uint64_t state;      /* 0 free, 1 exclusively held, >= 2 suspended generation */
    uint64_t owner;      /* atomic thread key, meaningful only while suspended */
    char dir;
    int has_rem;
    int rem_gmult_done;
    const void *key;
    const void *htable;
    uint8_t next_ctr[16];
    uint8_t xi_prev[16];
    uint8_t rem[16];
    size_t whole_len;
    uint8_t buf[CAP];
};

static struct arm64_gcm_pending gcm_slots[GCM_SLOTS];
static uint64_t gcm_seq;
static uint64_t gcm_fallbacks;   /* whole-block-only events because the slot was busy */
static uint64_t gcm_discards;    /* stale operations taken over */

static inline uint64_t gcm_self(void)
{
    uint64_t t;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(t));
    return t;
}

static inline struct arm64_gcm_pending *gcm_slot(uint64_t t)
{
    return &gcm_slots[(((t >> 4) * 11400714819323198485ULL) >> 32) % GCM_SLOTS];
}

/* Only suspended operations may expire. Every access to the non-atomic
 * payload, including emission, requires exclusive state. A new generation
 * on every suspension prevents a delayed CAS from taking a reused slot. */
enum { GCM_FREE = 0, GCM_BUSY = 1 };

static inline uint64_t gcm_tick(void)
{
    uint64_t seq;
    do {
        seq = __atomic_add_fetch(&gcm_seq, 1, __ATOMIC_RELAXED);
    } while (seq <= GCM_BUSY);
    return seq;
}

static inline void gcm_suspend(struct arm64_gcm_pending *p)
{
    __atomic_store_n(&p->state, gcm_tick(), __ATOMIC_RELEASE);
}

static inline int gcm_resume(struct arm64_gcm_pending *p, uint64_t t)
{
    uint64_t state = __atomic_load_n(&p->state, __ATOMIC_ACQUIRE);
    return state > GCM_BUSY && __atomic_load_n(&p->owner, __ATOMIC_RELAXED) == t &&
        __atomic_compare_exchange_n(&p->state, &state, GCM_BUSY, 0,
                                    __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}

static inline void gcm_release(struct arm64_gcm_pending *p)
{
    __atomic_store_n(&p->state, GCM_FREE, __ATOMIC_RELEASE);
}

static inline void gcm_flush(struct arm64_gcm_pending *p)
{
    emit_event(p->dir, p->buf, p->whole_len, p->key);
    gcm_release(p);
}

static inline void gcm_flush_mine(uint64_t t)
{
    struct arm64_gcm_pending *p = gcm_slot(t);
    if (gcm_resume(p, t))
        gcm_flush(p);
}

static inline struct arm64_gcm_pending *gcm_claim(uint64_t t)
{
    struct arm64_gcm_pending *p = gcm_slot(t);
    uint64_t state = __atomic_load_n(&p->state, __ATOMIC_ACQUIRE);
    uint64_t age = gcm_tick() - state;
    if ((state == GCM_FREE || (state > GCM_BUSY && age > GCM_STALE_OPS)) &&
        __atomic_compare_exchange_n(&p->state, &state, GCM_BUSY, 0,
                                    __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        if (state != GCM_FREE)
            __atomic_fetch_add(&gcm_discards, 1, __ATOMIC_RELAXED);
        __atomic_store_n(&p->owner, t, __ATOMIC_RELAXED);
        return p;
    }
    __atomic_fetch_add(&gcm_fallbacks, 1, __ATOMIC_RELAXED);
    return NULL;
}

/* Copy while the caller's buffer is still valid (before in-place encryption). */
static inline void gcm_stage(struct arm64_gcm_pending *p, const uint8_t *src, size_t len)
{
    GCM_COPY(p->buf, src, len);
    p->whole_len = len;
}

static inline void gcm_arm(struct arm64_gcm_pending *p, char dir, const void *key,
                           const void *htable, const uint64_t *xi, const uint8_t *ivec)
{
    p->dir = dir;
    p->key = key;
    p->htable = htable;
    p->has_rem = 0;
    p->rem_gmult_done = 0;
    GCM_COPY(p->next_ctr, ivec, 16);
    GCM_COPY(p->xi_prev, xi, 16);
    gcm_suspend(p);
}

static inline uint64_t gcm_be64_xor(const uint8_t *a, const uint8_t *b)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i)
        v = (v << 8) | (uint64_t)(a[i] ^ b[i]);
    return v;
}

/* Append the remainder when the length block proves its exact size. Otherwise emit whole blocks. */
static inline void gcm_finish_emit(struct arm64_gcm_pending *p, const uint64_t *xi)
{
    size_t emit_len = p->whole_len;
    if (p->has_rem) {
        uint64_t diff = gcm_be64_xor((const uint8_t *)xi + 8, p->xi_prev + 8);
        uint64_t exact = diff >> 3;
        if ((diff & 7u) == 0 && exact > p->whole_len && exact - p->whole_len < 16) {
            size_t rem_len = (size_t)(exact - p->whole_len);
            GCM_COPY(p->buf + p->whole_len, p->rem, rem_len);
            emit_len = p->whole_len + rem_len;
        }
    }
    emit_event(p->dir, p->buf, emit_len, p->key);
    gcm_release(p);
}

static inline void gcm_ctr32(arm64_ctr32_fn orig, const uint8_t *in, uint8_t *out, size_t blocks,
                             const void *key, const uint8_t *ivec)
{
    uint64_t t = gcm_self();
    struct arm64_gcm_pending *p = gcm_slot(t);
    if (blocks != 1 || !ivec || !gcm_resume(p, t)) {
        orig(in, out, blocks, key, ivec);
        return;
    }
    if (key != p->key) {
        gcm_suspend(p);
        orig(in, out, blocks, key, ivec);
        return;
    }
    if (!p->has_rem && GCM_CMP(ivec, p->next_ctr, 16) == 0) {
        if (p->dir == 'W') {
            GCM_COPY(p->rem, in, 16);
            p->has_rem = 1;
            orig(in, out, blocks, key, ivec);
        } else {
            orig(in, out, blocks, key, ivec);
            GCM_COPY(p->rem, out, 16);
            p->has_rem = 1;
        }
        gcm_suspend(p);
        return;
    }
    /* tag_iv in finish(): same nonce, counter 1. Nothing was left over. */
    if (GCM_CMP(ivec, p->next_ctr, 12) == 0 &&
        ivec[12] == 0 && ivec[13] == 0 && ivec[14] == 0 && ivec[15] == 1)
        gcm_flush(p);
    else
        gcm_suspend(p);
    orig(in, out, blocks, key, ivec);
}

static inline void gcm_gmult(arm64_gmult_fn orig, uint64_t *xi, const void *htable)
{
    uint64_t t = gcm_self();
    struct arm64_gcm_pending *p = gcm_slot(t);
    if (!gcm_resume(p, t)) {
        orig(xi, htable);
        return;
    }
    if (htable != p->htable) {
        gcm_suspend(p);
        orig(xi, htable);
        return;
    }
    if (p->dir == 'W') {
        if (p->has_rem && !p->rem_gmult_done) {      /* seal_finish: remainder block */
            orig(xi, htable);
            GCM_COPY(p->xi_prev, xi, 16);
            p->rem_gmult_done = 1;
            gcm_suspend(p);
            return;
        }
        gcm_finish_emit(p, xi);                      /* pre_finish */
        orig(xi, htable);
        return;
    }
    if (!p->has_rem) {                               /* open_finish: remainder block, or pre_finish */
        orig(xi, htable);
        GCM_COPY(p->xi_prev, xi, 16);
        gcm_suspend(p);
        return;
    }
    gcm_finish_emit(p, xi);                          /* pre_finish */
    orig(xi, htable);
}

#endif /* __aarch64__ */
