#define _GNU_SOURCE
#include <pthread.h>
/* Opt-in glibc copy tracking for Scylla and shared broker producers.
 * No payload storage. Match the exact destination and frame, never FIFO. */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdatomic.h>
#include <time.h>
#include <stdlib.h>
#include "nats_pad.h"

extern int rust_agent_buffer_owner(const void *, char *, char *, uint8_t *) __attribute__((weak));
struct owner {
    const void *dst;
    uint64_t hash;
    time_t at;
    char tid[33], sid[17];
    uint8_t flags, pad;
};
static struct owner slots[4096];
static atomic_flag busy = ATOMIC_FLAG_INIT;
static _Thread_local int inside;
static int frame(const unsigned char *p, size_t n) {
    return n >= 13 && n <= 4096 && (p[0] == 4 || p[0] == 5) && !p[1] &&
           (p[4] == 7 || p[4] == 9 || p[4] == 10 || p[4] == 13) && !p[5] && !p[6] &&
           9u + p[7] * 256u + p[8] == n;
}
static uint64_t digest(const unsigned char *p, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    while (n--)
        h = (h ^ *p++) * 1099511628211ULL;
    return h;
}
static struct owner *slot(const void *p) {
    uintptr_t x = (uintptr_t)p;
    return slots + ((x ^ (x >> 12)) & 4095);
}
static time_t stamp(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}
extern int rust_agent_peek_owner(const void *, char *, char *, uint8_t *) __attribute__((weak));
static int broker_copy, cql_copy, portable;
extern void rust_agent_nats_delivery(const void *, size_t) __attribute__((weak));

/* librdkafka serializes records on its broker thread before compression.
 * Discard ambiguous matches and never retain the body. */
struct candidate { struct owner owner; size_t len; };
static _Thread_local struct candidate pending[16];
static _Thread_local unsigned used;
void rust_agent_kafka_reset(void) { used=0; }
int rust_agent_kafka_ready(void) { return used && used<=16; }
int rust_agent_kafka_owner(const void *p,size_t n,char *tid,char *sid,uint8_t *flags) {
    if (!rust_agent_kafka_ready()) return 0;
    uint64_t hash=digest(p,n);
    struct owner *match=NULL;
    time_t now=stamp();
    for (unsigned j=0;j<used;j++) {
        struct owner *o=&pending[j].owner;
        if (pending[j].len!=n || o->hash!=hash || now-o->at>5) continue;
        if (match || !o->dst) return 0;
        match=o;
    }
    if (!match) return 0;
    match->dst=NULL;
    memmove(tid,match->tid,33);
    memmove(sid,match->sid,17);
    *flags=match->flags;
    return 1;
}
static void capture_candidate(struct owner entry,size_t n) {
    char name[16];
    if (pthread_getname_np(pthread_self(),name,sizeof name) || strncmp(name,"rdk:broker",10)) return;
    if (used && entry.at-pending[0].owner.at>5) used=0;
    if (used<16) pending[used++]=(struct candidate){entry,n};
    else used=17;
}
static struct owner messages[8192];
static unsigned char stripes[256];
static int acquire_message(struct owner *s) {
    for (unsigned j=0; j<32; j++)
        if (!__atomic_test_and_set(&stripes[(s-messages)&255], __ATOMIC_ACQUIRE)) return 1;
    return 0;
}
static void release_message(struct owner *s) {
    __atomic_clear(&stripes[(s-messages)&255], __ATOMIC_RELEASE);
}
static struct owner *message_slot(const void *p) {
    uintptr_t x = (uintptr_t)p;
    return messages + ((x ^ (x >> 13)) & 8191);
}
__attribute__((constructor)) static void enable_copy(void) {
    const char *cql = getenv("RUST_AGENT_CQL_COPY");
    cql_copy = cql && !strcmp(cql, "1");
    const char *opt = getenv("RUST_AGENT_BROKER_W3C");
    const char *mode=getenv("RUST_AGENT_BROKER_PORTABLE");
    portable=mode && !strcmp(mode,"1");
    broker_copy = opt && !strcmp(opt, "1") && rust_agent_peek_owner;
}

/* An allocator can return the same address for successive payloads. */
void rust_agent_forget_message(const void *p) {
    if (!broker_copy || !p || !acquire_message(message_slot(p)))
        return;
    struct owner *s = message_slot(p);
    if (s->dst == p)
        s->dst = NULL;
    release_message(s);
}
int rust_agent_message_owner(const void *p, size_t n, char *tid, char *sid, uint8_t *flags,
                             unsigned shift) {
    if (!broker_copy || !n || n > 4096)
        return 0;
    const void *key = (const void *)((uintptr_t)p + shift);
    struct owner entry = {0};
    struct owner *s=message_slot(key);
    if (acquire_message(s)) {
        entry = *s;
        release_message(s);
    }
    if (entry.dst == key && stamp() - entry.at <= 5 && entry.hash == digest(p, n)) {
        memmove(tid, entry.tid, 33);
        memmove(sid, entry.sid, 17);
        *flags = entry.flags;
        return 1;
    }
    return !shift && rust_agent_peek_owner(p, tid, sid, flags);
}
static void remember_copy(void *dst, const void *src, size_t n) {
    struct owner entry = {0};
    if (rust_agent_message_owner(src, n, entry.tid, entry.sid, &entry.flags, 0)) {
        entry.dst = dst;
        entry.hash = digest(src, n);
        entry.at = stamp();
        if (portable) capture_candidate(entry,n);
    }
    struct owner *s=message_slot(dst);
    if (acquire_message(s)) {
        if (entry.dst || s->dst==dst) *s = entry;
        release_message(s);
    }
}
int rust_agent_take_pad(const void *p, char *tid, char *sid, uint8_t *flags) {
    struct owner *s=message_slot(p);
    if (!acquire_message(s)) return 0;
    struct owner entry=*s;
    if (entry.dst==p && entry.pad) s->dst=NULL;
    release_message(s);
    if (!entry.pad || entry.dst!=p || stamp()-entry.at>5 || entry.hash!=digest(p,68)) return 0;
    memmove(tid,entry.tid,33);
    memmove(sid,entry.sid,17);
    *flags=entry.flags;
    return 1;
}
void *memcpy(void *dst, const void *src, size_t n) {
    if (broker_copy && !inside && n && n <= 4096) {
        inside = 1;
        if (portable && rust_agent_nats_delivery && n>=90 && !memcmp(src,"HMSG ",5))
            rust_agent_nats_delivery(src,n);
        remember_copy(dst, src, n);
        const unsigned char *p=src;
        size_t pos=0;
        struct nats_pad pad;
        while (pos<n && nats_padding(p+pos,n-pos,&pad)) {
            size_t end=pos+pad.body+pad.size;
            if (end+2>n || memcmp(p+end,"\r\n",2)) break;
            struct owner o={0};
            const unsigned char *hdr=p+pos+pad.value;
            if (rust_agent_message_owner(p+pos+pad.body,pad.size,o.tid,o.sid,&o.flags,0) ||
                rust_agent_take_pad(hdr,o.tid,o.sid,&o.flags)) {
                o.dst=(unsigned char *)dst+pos+pad.value;
                o.pad=1;
                o.hash=digest(hdr,68);
                o.at=stamp();
            }
            struct owner *slot=message_slot((unsigned char *)dst+pos+pad.value);
            if (acquire_message(slot)) { *slot=o; release_message(slot); }
            pos=end+2;
        }
        inside = 0;
    }
    if (cql_copy && rust_agent_buffer_owner && !inside && frame(src, n)) {
        inside = 1;
        struct owner entry = {.dst = dst, .hash = digest(src, n), .at = stamp()};
        if (!rust_agent_buffer_owner(src, entry.tid, entry.sid, &entry.flags))
            entry.dst = NULL;
        if (!atomic_flag_test_and_set(&busy)) {
            *slot(dst) = entry;
            atomic_flag_clear(&busy);
        }
        inside = 0;
    }
    return memmove(dst, src, n);
}
int rust_agent_cql_owner(const void *p, size_t n, char *tid, char *sid, uint8_t *flags) {
    if (!frame(p, n) || atomic_flag_test_and_set(&busy))
        return 0;
    struct owner *s = slot(p), entry = *s;
    if (entry.dst == p)
        s->dst = NULL;
    atomic_flag_clear(&busy);
    if (entry.dst != p || stamp() - entry.at > 5 || entry.hash != digest(p, n))
        return 0;
    memmove(tid, entry.tid, 33);
    memmove(sid, entry.sid, 17);
    *flags = entry.flags;
    return 1;
}
