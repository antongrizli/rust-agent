#pragma once
#include "broker_prepare.h"

/* Store protocol and retry bytes on the SSL object, never on a worker thread.
 * OpenSSL requires an identical pointer and contents after WANT_WRITE. */
struct ssl_data {
    char protocol;
    struct broker_tx *pending;
    struct ssl_retry tx;
    uintptr_t key;
};
static int ssl_index = -1;
static void *(*get_extra)(const void *, int);
static int (*set_extra)(void *, int, void *);
static pthread_once_t ssl_once = PTHREAD_ONCE_INIT;
static void release_ssl(void *parent, void *ptr, void *ad, int idx, long arg, void *unused) {
    (void)parent; (void)ad; (void)idx; (void)arg; (void)unused;
    struct ssl_data *s = ptr;
    if (s && !s->pending) free(s->tx.bytes);
    if (s) free(s->pending);
    free(s);
}
static int duplicate_ssl(void *to, const void *from, void **data, int idx, long arg, void *unused) {
    (void)to; (void)from; (void)idx; (void)arg; (void)unused;
    *data = NULL;
    return 1;
}
static void init_ssl_data(void) {
    int (*index_fn)(int,long,void *,void *,typeof(duplicate_ssl) *,typeof(release_ssl) *) =
        dlsym(RTLD_NEXT, "CRYPTO_get_ex_new_index");
    get_extra = dlsym(RTLD_NEXT, "SSL_get_ex_data");
    set_extra = dlsym(RTLD_NEXT, "SSL_set_ex_data");
    if (index_fn && get_extra && set_extra)
        ssl_index = index_fn(0, 0, NULL, NULL, duplicate_ssl, release_ssl);
}
static int mqtt_connect(const uint8_t *p, size_t n) {
    if (n < 9 || p[0] != 16) return 0;
    size_t i = 1;
    while (i < 5 && (p[i] & 128)) i++;
    if (i >= 5 || n < i + 8 || memcmp(p + i + 1, "\0\4MQTT", 6)) return 0;
    return p[i+7] == 5 ? 'V' : p[i+7] == 4 ? 'M' : 0;
}
static struct ssl_data *new_ssl_data(void *ssl, char proto) {
    static uint64_t generation;
    struct ssl_data *s = calloc(1,sizeof(*s));
    if (!s || !set_extra(ssl,ssl_index,s)) { free(s); return NULL; }
    s->protocol = proto;
    if (proto == 'M' || proto == 'V' || proto == 'T') {
        uint64_t id = __atomic_add_fetch(&generation, 1, __ATOMIC_RELAXED);
        s->key = (id & 0x7fffffffffffULL) |
                 (proto == 'V' ? 0x4d35800000000000ULL : proto == 'M' ? 0x4d51800000000000ULL : 0x5444800000000000ULL);
    }
    return s;
}
static struct ssl_data *ssl_protocol(void *ssl, char dir, const uint8_t *p, size_t n) {
    pthread_once(&ssl_once, init_ssl_data);
    if (ssl_index < 0) return NULL;
    struct ssl_data *s = get_extra(ssl, ssl_index);
    if (s) return s;
    char proto = 0;
    if (dir == 'W') {
        if (enable_mqtt && mqtt_connect(p,n)) proto = mqtt_connect(p,n);
        else if (enable_tds && n >= 12 && p[0] == 16 && p[1] == 1 &&
                 (size_t)(p[2]*256+p[3]) == n && p[11] == 0 &&
                 (size_t)(p[8]+256*p[9]+65536*p[10]) == n-8) proto = 'T';
        else if (enable_rabbitmq && n >= 8 && !memcmp(p,"AMQP\0\0\x09\x01",8)) proto = 'A';
        else if (enable_kafka && n >= 14 && bw_get(p) == n-4 && !p[4] && p[5]==18) proto = 'K';
    } else if (enable_nats && n >= 6 && !memcmp(p,"INFO {",6) && memmem(p,n,"\"headers\":true",14)) proto = 'N';
    if (!proto) return NULL;
    return new_ssl_data(ssl,proto);
}
static void ssl_capture(void *ssl, char dir, const uint8_t *p, size_t n) {
    struct ssl_data *s = ssl_protocol(ssl,dir,p,n);
    if (!s || (s->protocol != 'V' && s->protocol != 'M' && s->protocol != 'T')) {
        emit_event(dir,p,n,ssl);
        return;
    }
    if (dir == 'W' && ((s->protocol != 'T' && mqtt_connect(p,n)) ||
                       (s->protocol == 'T' && n && p[0] == 16))) return;
    while (n) {
        size_t used = n > CAP ? CAP : n;
        emit_event(dir,p,used,(const void *)s->key);
        p += used;
        n -= used;
    }
}
static struct ssl_data *ssl_prepare(void *ssl, const uint8_t *p, size_t n) {
    if (!inject_w3c) return NULL;
    struct ssl_data *s = ssl_protocol(ssl, 'W', p, n);
    if (ssl_index < 0) return NULL;
    if (s && s->tx.bytes) return s;
    if (!s || s->protocol == 'H') {
        size_t len = 0;
        uint8_t *bytes = maybe_inject_traceparent(p, n, &len);
        if (!bytes) return NULL;
        if (!s) s = new_ssl_data(ssl, 'H');
        if (!s) { free(bytes); return NULL; }
        s->tx = (struct ssl_retry){bytes, 0, len, n};
    } else {
        if (!broker_w3c || s->protocol == 'V' || s->protocol == 'M' || s->protocol == 'T') return NULL;
        s->pending = broker_prepare(s->protocol, p, n, NULL, 0);
        if (!s->pending) return NULL;
        s->tx = (struct ssl_retry){s->pending->data, 0, s->pending->len, n};
    }
    return s;
}
static size_t ssl_complete(void *ssl, struct ssl_data *s) {
    struct broker_tx *tx = s->pending;
    struct ssl_retry done = s->tx;
    s->pending = NULL;
    s->tx = (struct ssl_retry){0};
    if (!tx) {
        emit_event('W', done.bytes, done.len, ssl);
        free(done.bytes);
        return done.original;
    }
    struct agent_tls_ctx prev = tls_ctx;
    broker_bindings(tx);
    for (size_t i = 0, start = 0; i < tx->frames; start = tx->ends[i++]) {
        tls_ctx = tx->owners[i];
        emit_event('W',tx->data + start, tx->ends[i] - start,ssl);
    }
    tls_ctx = prev;
    free(tx);
    return done.original;
}
