#pragma once
/* Observe complete updates, including the final partial block, without
 * reading outside the caller's slice. The two directions share this ABI. */
typedef int (*update_fn)(void *, const void *, const uint8_t *, uint8_t *, size_t, void *);
static update_fn update_enc, update_dec;
static uintptr_t ws_writers[256];

static void update_tag(uint8_t tag[16], const uint8_t *cipher, size_t n) {
    size_t take = n < 16 ? n : 16;
    s_memcpy(tag, cipher, take);
    if (take < 16) s_memset(tag + take, 0, 16 - take);
}

static int capture_update_enc(void *ctx, const void *key, const uint8_t *src,
                              uint8_t *dst, size_t n, void *stream) {
    if (!n || n > 16385)
        return update_enc(ctx, key, src, dst, n, stream);
    /* TLS 1.3, unpadded application data. Copy before in-place seal.
     * Track the write object locally only for Responses upgrades. */
    uint8_t saved[16384], tag[16];
    int app = src[n-1] == 23 && n > 1;
    int request = app && is_http1_request(src, n-1);
    int api = request && responses_request(src, n-1);
    uintptr_t owner = (uintptr_t)key;
    uintptr_t *slot = &ws_writers[(owner >> 4) % 256];
    int frame = app && !request && owner && __atomic_load_n(slot, __ATOMIC_RELAXED) == owner;
    int upgrade = api && src[0] == 'G';
    size_t take = 0;
    if (frame) {
        take = n-1;
        s_memcpy(saved, src, take);
    } else if (app) {
        take = request_prefix(saved, src, n-1, api);
    }
    int ok = update_enc(ctx, key, src, dst, n, stream);
    if (ok && take) {
        update_tag(tag, dst, n);
        if (request) {
            __atomic_store_n(slot, upgrade ? owner : 0, __ATOMIC_RELAXED);
            mark_request(tag, api);
        }
        emit_parts('W', tag, saved, take);
    }
    return ok;
}

static int capture_update_dec(void *ctx, const void *key, const uint8_t *src,
                              uint8_t *dst, size_t n, void *stream) {
    if (n < 2 || n > 16385)
        return update_dec(ctx, key, src, dst, n, stream);
    uint8_t tag[16];
    update_tag(tag, src, n);
    int ok = update_dec(ctx, key, src, dst, n, stream);
    if (ok && dst[n-1] == 23) {
        if (response_block(tag)) {
            emit_response(tag, dst, n-1);
        } else {
            uint8_t prefix[768];
            size_t take = record_prefix(prefix, dst, n-1);
            emit_parts('R', tag, prefix, take);
        }
    }
    return ok;
}
