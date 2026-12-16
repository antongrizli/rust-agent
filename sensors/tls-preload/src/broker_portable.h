#include "../../tokio-corr/src/unwind_table.h"

/* In tokio-rustls the writer's three-method table is followed by a
 * core::panic::Location for the adapter. Require the complete location
 * and distinct unwind entries, never merely three executable pointers. */
static int adapter_source(struct dl_phdr_info *info,uintptr_t addr,size_t len) {
    const char suffix[]="/src/common/mod.rs";
    if (len<sizeof suffix || len>4096) return 0;
    for (size_t i=0;i<info->dlpi_phnum;i++) {
        const ElfW(Phdr) *ph=info->dlpi_phdr+i;
        if (ph->p_type!=PT_LOAD || (ph->p_flags&(PF_R|PF_W))!=PF_R || ph->p_filesz<len) continue;
        uintptr_t start=info->dlpi_addr+ph->p_vaddr;
        if (addr<start || addr-start>ph->p_filesz-len) continue;
        const char *path=(const char *)addr;
        return memmem(path,len,"tokio-rustls",12) &&
            !memcmp(path+len-(sizeof suffix-1),suffix,sizeof suffix-1);
    }
    return 0;
}

static void portable_writer(struct dl_phdr_info *info) {
    struct unwind_table functions=unwind_table_for(info);
    if (!functions.count) return;
    uintptr_t *table=NULL;
    size_t page=sysconf(_SC_PAGESIZE);
    for (size_t i=0;i<info->dlpi_phnum;i++) {
        const ElfW(Phdr) *ph=info->dlpi_phdr+i;
        if (ph->p_type!=PT_GNU_RELRO || ph->p_vaddr%8) continue;
        uintptr_t start=info->dlpi_addr+ph->p_vaddr;
        uintptr_t end=(start+ph->p_memsz)&~(page-1);
        for (uintptr_t pos=start;pos+9*sizeof(uintptr_t)<=end;pos+=sizeof(uintptr_t)) {
            uintptr_t *v=(uintptr_t *)pos;
            if (v[2]!=sizeof(uintptr_t) || !v[1] || v[1]%v[2] ||
                !adapter_source(info,v[6],v[7]) || !v[8]) continue;
            if (!unwind_start(functions,v[0]) || !unwind_start(functions,v[3]) ||
                !unwind_start(functions,v[4]) || !unwind_start(functions,v[5]) ||
                v[3]==v[4] || v[3]==v[5] || v[4]==v[5]) continue;
            if (table) return;
            table=v+3;
        }
    }
    if (!table) return;
    uintptr_t lo=(uintptr_t)table&~(page-1);
    size_t len=(((uintptr_t)(table+2)+page-1)&~(page-1))-lo;
    if (mprotect((void *)lo,len,PROT_READ|PROT_WRITE)) return;
    sink_write=(sink_fn)table[0];
    sink_vectored=(sink_fn)table[1];
    named_nats=1;
    table[0]=(uintptr_t)agent_write;
    table[1]=(uintptr_t)agent_writev;
    mprotect((void *)lo,len,PROT_READ);
}

static size_t delivery_size(const uint8_t *p,size_t n) {
    if (n<90 || n>CAP || memcmp(p,"HMSG ",5)) return 0;
    size_t i=5,sid,hdr,total;
    while (i<n && p[i]>32 && p[i]<127) i++;
    if (i==5 || i>=n || p[i++]!=' ' || !nats_number(p,n,&i,&sid) ||
        i>=n || p[i++]!=' ' || !nats_number(p,n,&i,&hdr) ||
        i>=n || p[i++]!=' ' || !nats_number(p,n,&i,&total) ||
        hdr<12 || hdr>total || i+total+4>n || memcmp(p+i,"\r\nNATS/1.0\r\n",12) ||
        memcmp(p+i+2+hdr-4,"\r\n\r\n",4) || memcmp(p+i+2+total,"\r\n",2)) return 0;
    for (size_t j=i+12;j+12+55<=i+hdr;j++)
        if (!memcmp(p+j-2,"\r\n",2) && !strncasecmp((const char *)p+j,"traceparent:",12))
            return i+total+4;
    return 0;
}
void rust_agent_nats_delivery(const void *buf,size_t n) {
    if (!portable_brokers || !named_nats || !enable_nats) return;
    const uint8_t *p=buf;
    size_t len;
    while ((len=delivery_size(p,n))) {
        emit_event('R',p,len,buf);
        p+=len;
        n-=len;
    }
}
