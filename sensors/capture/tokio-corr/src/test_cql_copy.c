#define _GNU_SOURCE
#include <assert.h>
#include <string.h>
#define memcpy simulated_copy
#include "cql_copy.c"
#undef memcpy

int rust_agent_buffer_owner(const void *src, char *tid, char *sid, uint8_t *flags) {
    unsigned lane = ((const unsigned char *)src)[3];
    if (!lane)
        return 0;
    memset(tid, '0' + lane, 32);
    memset(sid, '0' + lane, 16);
    *flags = 1;
    return 1;
}

static unsigned char payload[32];
static char current_trace;
int rust_agent_peek_owner(const void *p, char *tid, char *sid, uint8_t *flags) {
    if (p != payload)
        return 0;
    memset(tid, current_trace, 32);
    memset(sid, 'b', 16);
    *flags = 1;
    return 1;
}

static void test_message_copy(void) {
    unsigned char tmp[32], frame[36];
    char tid[33], sid[17];
    uint8_t flags;
    broker_copy = 1;
    for (current_trace = 'a'; current_trace <= 'b'; current_trace++) {
        simulated_copy(tmp, payload, sizeof payload);
        simulated_copy(frame + 3, tmp, sizeof tmp);
        memmove(frame, frame + 3, sizeof tmp);
        assert(rust_agent_message_owner(frame, 32, tid, sid, &flags, 3) && tid[0] == current_trace);
        assert(!rust_agent_message_owner(frame, 32, tid, sid, &flags, 0));
        frame[10] ^= 1;
        assert(!rust_agent_message_owner(frame, 32, tid, sid, &flags, 3));
        rust_agent_forget_message(tmp);
        assert(!rust_agent_message_owner(tmp, 32, tid, sid, &flags, 0));
    }
    for (size_t n=1; n<=16; n++) {
        simulated_copy(tmp, payload, n);
        assert(rust_agent_message_owner(tmp,n,tid,sid,&flags,0) && tid[0]==current_trace);
        assert(!rust_agent_message_owner(tmp,0,tid,sid,&flags,0));
    }
    simulated_copy(tmp, payload, 32);
    message_slot(tmp)->at -= 7;
    assert(!rust_agent_message_owner(tmp, 32, tid, sid, &flags, 0));
}

int main(void) {
    test_message_copy();
    unsigned char frame[]="HPUB orders 82 114\r\nNATS/1.0\r\nX-Agent-Pad: "
        "0000000000000000000000000000000000000000000000000000000\r\n\r\n"
        "01234567890123456789012345678901\r\n";
    struct nats_pad pad;
    size_t n=sizeof(frame)-1;
    assert(nats_padding(frame,n,&pad));
    assert(!nats_padding(frame,pad.body-1,&pad));
    unsigned char dst[sizeof frame];
    current_trace='d';
    simulated_copy(frame+pad.body,payload,32);
    simulated_copy(dst,frame,n);
    char trace[33],parent[17];
    uint8_t flags;
    assert(rust_agent_take_pad(dst+pad.value,trace,parent,&flags) && trace[0]=='d');
    assert(!rust_agent_take_pad(dst+pad.value,trace,parent,&flags));
    frame[pad.value]='Y';
    assert(!nats_padding(frame,n,&pad));
    cql_copy = 1;
    unsigned char src[13] = {4, 0, 0, 1, 7, 0, 0, 0, 4, 0, 0, 0, 0};
    unsigned char batch[26];
    char t[33], s[17];
    uint8_t f;
    simulated_copy(batch, src, 13);
    src[3] = 2;
    simulated_copy(batch + 13, src, 13);
    assert(rust_agent_cql_owner(batch + 13, 13, t, s, &f) && t[0] == '2' && f == 1);
    assert(rust_agent_cql_owner(batch, 13, t, s, &f) && s[0] == '1');
    assert(!rust_agent_cql_owner(batch, 13, t, s, &f));
    simulated_copy(batch, src, 12);
    assert(!rust_agent_cql_owner(batch, 12, t, s, &f));
    simulated_copy(batch, src, 13);
    batch[12] ^= 1;
    assert(!rust_agent_cql_owner(batch, 13, t, s, &f));
    simulated_copy(batch, src, 13);
    slot(batch)->at -= 6;
    assert(!rust_agent_cql_owner(batch, 13, t, s, &f));
    simulated_copy(batch, src, 13);
    src[3] = 0;
    simulated_copy(batch, src, 13);
    assert(!rust_agent_cql_owner(batch, 13, t, s, &f));

    struct owner o={.dst=batch,.at=stamp(),.hash=digest(src,13),.flags=1};
    pending[0]=(struct candidate){o,13};
    used=1;
    assert(!rust_agent_kafka_owner(src,12,t,s,&f));
    assert(rust_agent_kafka_owner(src,13,t,s,&f));
    assert(!rust_agent_kafka_owner(src,13,t,s,&f));
    pending[0]=pending[1]=(struct candidate){o,13};
    pending[1].owner.sid[0]='b';
    used=2;
    assert(!rust_agent_kafka_owner(src,13,t,s,&f));
    used=1;
    pending[0].owner.at-=6;
    assert(!rust_agent_kafka_owner(src,13,t,s,&f));
    rust_agent_kafka_reset();
    assert(!rust_agent_kafka_ready());
}
