#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "syscalls.h"
static int count;
static void emit_event(char dir, const uint8_t *buf, size_t len, const void *key) {
    assert(dir == 'W' && (uintptr_t)key == 0x544c570000000007ULL);
    assert(len == 18 && buf[0] == 42 && buf[15] == 43 && buf[16] == 0 && buf[17] == 40);
    ++count;
}
#include "tls_record.h"
int main(void) {
    uint8_t req[16]={1}, res[16]={2};
    assert(responses_request((const uint8_t *)"GET /v1/responses?test", 22));
    assert(!responses_request((const uint8_t *)"GET /v1/responses", 17));
    assert(!responses_request((const uint8_t *)"GET /v1/models HTTP", 19));
    mark_request(req, 1);
    responses_wire('W', 1, req);
    responses_wire('R', 2, res);
    assert(!response_block(res));
    responses_wire('R', 1, res);
    uint8_t collision[16]={2,4};
    responses_wire('R', 1, collision);
    assert(response_block(res));
    assert(response_block(collision));
    assert(!response_block(res));
    mark_request(req, 0);
    responses_wire('W', 1, req);
    responses_wire('R', 1, res);
    assert(!response_block(res));
    uint8_t data[90] = {23,3,3,0,40,42};
    data[20] = 43;
    memcpy(data + 45, data, 45);
    for (size_t split=1; split<sizeof(data); ++split) {
        struct tls_record state = {0};
        count = 0;
        assert(tls_feed(&state, 'W', 7, data, split));
        assert(tls_feed(&state, 'W', 7, data+split, sizeof(data)-split));
        assert(count == 2);
    }
    struct tls_record state = {0};
    count = 0;
    assert(!tls_feed(&state, 'W', 7, (const uint8_t *)"GET /", 5));
    assert(tls_feed(&state, 'W', 7, data, 20));
    assert(count == 0);
}
