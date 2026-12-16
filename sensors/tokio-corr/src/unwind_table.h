#pragma once
/* Linux ELF64 .eh_frame_hdr. Only the sorted binary-search table of
 * function boundaries is used. No instructions or symbol names are read. */
struct unwind_table {
    uintptr_t base;
    const int32_t *entries;
    size_t count;
};

static struct unwind_table unwind_table_for(const struct dl_phdr_info *info) {
    for (size_t i=0; i<info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph=info->dlpi_phdr+i;
        if (ph->p_type!=PT_GNU_EH_FRAME || ph->p_filesz<12 || ph->p_vaddr%4) continue;
        uintptr_t base=info->dlpi_addr+ph->p_vaddr;
        const uint8_t *p=(const uint8_t *)base;
        /* version 1, PC-relative sdata4, udata4 count, data-relative sdata4 */
        if (memcmp(p,"\x01\x1b\x03\x3b",4)) continue;
        uint32_t count;
        memcpy(&count,p+8,4);
        if (count && count<=(ph->p_filesz-12)/8)
            return (struct unwind_table){base,(const int32_t *)(p+12),count};
    }
    return (struct unwind_table){0};
}

static int unwind_start(struct unwind_table table,uintptr_t addr) {
    size_t lo=0,hi=table.count;
    while (lo<hi) {
        size_t mid=lo+(hi-lo)/2;
        uintptr_t pc=table.base+table.entries[2*mid];
        if (pc==addr) return 1;
        if (pc<addr) lo=mid+1;
        else hi=mid;
    }
    return 0;
}
