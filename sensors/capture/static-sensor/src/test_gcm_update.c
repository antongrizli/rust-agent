#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "syscalls.h"
#include "responses.h"

static size_t observed;
static uint8_t saved[16384];
static void emit_parts(char dir, const uint8_t *tag, const uint8_t *src, size_t n) {
    (void)tag;
    assert(dir == 'W' && n <= sizeof(saved));
    memcpy(saved,src,n);
    observed = n;
}
static void emit_response(const uint8_t *tag, const uint8_t *src, size_t n) {
    (void)tag;
    assert(n <= sizeof(saved));
    memcpy(saved,src,n);
    observed = n;
}
static int is_http1_request(const uint8_t *src, size_t n) {
    return n >= 4 && !memcmp(src,"GET ",4);
}
static size_t record_prefix(uint8_t *d,const uint8_t *s,size_t n) {
    (void)d; (void)s; (void)n;
    assert(0);
    return 0;
}
static size_t request_prefix(uint8_t *d,const uint8_t *s,size_t n,int api) {
    assert(api && n >= 4);
    memcpy(d,s,4);
    return 4;
}
#include "gcm_update.h"

static int fake_update(void *ctx, const void *key, const uint8_t *src, uint8_t *dst,
                       size_t n, void *stream) {
    (void)key; (void)stream;
    if (ctx) return 0;
    for (size_t i=0; i<n; i++) dst[i] = src[i] ^ 0x55;
    return 1;
}

int main(void) {
    update_enc = update_dec = fake_update;
    size_t page = sysconf(_SC_PAGESIZE);
    size_t bytes = ((16385 + page - 1) / page)*page;
    uint8_t *area=mmap(NULL, bytes+page, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    assert(area!=MAP_FAILED && !mprotect(area+bytes,page,PROT_NONE));
    uint8_t request[]="GET /v1/responses HTTP/1.1\r\n\r\n\x17";
    size_t len=sizeof(request)-1;
    uint8_t tag[16];
    assert(capture_update_enc(NULL,area,request,request,len,NULL));
    update_tag(tag,request,len);
    responses_wire('W',7,tag);
    for (size_t n=2; n<=16385; n=n<48?n+1:n+16337) {
        uint8_t *buf=area+bytes-n;
        memset(buf,0x81,n-1);
        buf[n-1]=23;
        observed=0;
        assert(capture_update_enc(NULL,area,buf,buf,n,NULL));
        assert(observed==n-1 && saved[n-2]==0x81);
        update_tag(tag,buf,n);
        responses_wire('R',7,tag);
        observed=0;
        assert(capture_update_dec(NULL,area,buf,buf,n,NULL));
        assert(observed==n-1 && !memcmp(saved,buf,n-1));
        observed=0;
        assert(!capture_update_enc(area,area,buf,buf,n,NULL));
        assert(!capture_update_dec(area,area,buf,buf,n,NULL));
        assert(!observed);
    }
    assert(!munmap(area,bytes+page));
}
