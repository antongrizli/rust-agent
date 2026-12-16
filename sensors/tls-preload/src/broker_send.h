#pragma once
#include "broker_prepare.h"
static struct broker_tx *broker_pending[4096];
static unsigned char broker_busy[4096];
static void broker_clear(int fd) {
    if (__atomic_test_and_set(&broker_busy[fd], __ATOMIC_ACQUIRE))
        return;
    free(broker_pending[fd]);
    broker_pending[fd] = NULL;
    __atomic_clear(&broker_busy[fd], __ATOMIC_RELEASE);
}

/* Retain a single logical byte until the entire expanded frame is written.
 * Only emit a complete publication after successful kernel acceptance. */
static ssize_t broker_send(int fd, const uint8_t *p, size_t n, int flags, const struct iovec *iov,
                           size_t count) {
    if (!broker_w3c || fd < 3 || fd >= 4096 || fd == out_fd || !n ||
        (!kafka_fds[fd] && !amqp_fds[fd] && !nats_cookies[fd]) ||
        (flags & ~(MSG_NOSIGNAL | MSG_DONTWAIT | MSG_MORE)))
        return -2;
    if (__atomic_test_and_set(&broker_busy[fd], __ATOMIC_ACQUIRE)) {
        errno = EAGAIN;
        return -1;
    }
    ssize_t result = -2;
    struct broker_tx *tx = broker_pending[fd];
    if (tx && tx->cookie != peer_socket_cookie(fd)) {
        free(tx);
        tx = broker_pending[fd] = NULL;
    }
    if (!tx) {
        char proto = kafka_fds[fd] && enable_kafka ? 'K' :
                     amqp_fds[fd] && enable_rabbitmq ? 'A' :
                     enable_nats && nats_cookies[fd] && nats_cookies[fd] == peer_socket_cookie(fd) ? 'N' : 0;
        if (!proto || !is_tcp_socket(fd))
            goto done;
        uint64_t cookie = peer_socket_cookie(fd);
        if (!cookie || !(tx = broker_prepare(proto, p, n, iov, count)))
            goto done;
        tx->cookie = cookie;
    } else {
        if (p[0] != tx->last) {
            errno = EAGAIN;
            result = -1;
            goto done;
        }
        n = 1;
    }
    ssize_t written = syscall(SYS_sendto, fd, tx->data + tx->sent, tx->len - tx->sent, flags, NULL, 0);
    if (written <= 0) {
        if (!tx->sent)
            free(tx);
        result = written;
        goto done;
    }
    tx->sent += written;
    if (tx->sent == tx->len) {
        struct agent_tls_ctx prev = tls_ctx;
    broker_bindings(tx);
        for (size_t i = 0, start = 0; i < tx->frames; start = tx->ends[i++]) {
            tls_ctx = tx->owners[i];
            maybe_emit_plain('W', fd, tx->data + start, tx->ends[i] - start);
        }
        tls_ctx = prev;
        broker_pending[fd] = NULL;
        free(tx);
        result = n;
    } else {
        broker_pending[fd] = tx;
        result = n - 1;
        if (!result) {
            errno = EAGAIN;
            result = -1;
        }
    }
done:
    __atomic_clear(&broker_busy[fd], __ATOMIC_RELEASE);
    return result;
}
