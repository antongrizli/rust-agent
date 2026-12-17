#pragma once
/* Only forward response records from sockets that sent a Responses request.
 * Tags are consumed once. Collisions lose coverage rather than assigning
 * state to another connection. No header values or user pointers in state. */
static uint64_t request_tags[256], reset_tags[256], response_tags[1024], response_sockets[1024];

static inline uint64_t record_tag(const uint8_t *p) {
    uint64_t tag;
    s_memcpy(&tag, p, 8);
    /* Mix the index to spread short records sharing the same prefix. */
    return tag ^ (tag >> 32) ^ (tag >> 16);
}
static inline int take_tag(uint64_t *slot, uint64_t tag) {
    return tag && __atomic_compare_exchange_n(slot, &tag, 0, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
}
static inline int responses_request(const uint8_t *p, size_t n) {
    if (n < 16 || (s_memcmp(p, "POST ", 5) && s_memcmp(p, "GET ", 4))) return 0;
    size_t i = p[0]=='G' ? 4 : 5;
    while (i<n && p[i]!=' ' && p[i]!='?' && p[i]!='#') i++;
    return i<n && i>=14 && !s_memcmp(p+i-10, "/responses", 10);
}
static inline void mark_request(const uint8_t *block, int api) {
    uint64_t tag = record_tag(block);
    uint64_t *table = api ? request_tags : reset_tags;
    __atomic_store_n(&table[tag%256], tag, __ATOMIC_RELAXED);
}
static inline void responses_wire(char dir, uint64_t cookie, const uint8_t *block) {
    uint64_t tag = record_tag(block);
    uint64_t *slot = &response_sockets[cookie%1024];
    if (dir=='W') {
        if (take_tag(&request_tags[tag%256],tag))
            __atomic_store_n(slot, cookie, __ATOMIC_RELAXED);
        else if (take_tag(&reset_tags[tag%256], tag))
            take_tag(slot, cookie);
    } else if (cookie && __atomic_load_n(slot,__ATOMIC_RELAXED)==cookie) {
        /* Several records can arrive in one read before any is decoded. */
        for (size_t i=0; i<4; i++) {
            uint64_t empty=0;
            if (__atomic_compare_exchange_n(&response_tags[(tag+i)%1024], &empty, tag,
                                            0, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                return;
        }
        __atomic_store_n(&response_tags[tag%1024],tag,__ATOMIC_RELAXED);
    }
}
static inline int response_block(const uint8_t *block) {
    uint64_t tag = record_tag(block);
    for (size_t i=0; i<4; i++)
        if (take_tag(&response_tags[(tag+i)%1024],tag)) return 1;
    return 0;
}
