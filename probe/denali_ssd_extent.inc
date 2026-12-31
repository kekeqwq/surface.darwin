/* Cold reader only. Verify the same test file through partition Block I/O
 * as well as the filesystem. The printed interval is not a write permit. */
struct trial_fat {
    EFI_BLOCK_IO_PROTOCOL *part;
    UINT32 id, spc, reserved, stride, data, top, root;
    UINT8 *buf;
};

static int sector(struct trial_fat *f, UINT32 index) {
    if (index >= ESP_SECTORS || !esp_media(f->part) || f->part->Media->MediaId != f->id ||
        !f->part->ReadBlocks || f->part->Media->IoAlign > PAGE ||
        (f->part->Media->IoAlign & (f->part->Media->IoAlign-1))) return 0;
    volatile UINT8 *wipe=f->buf;
    for (unsigned k=0; k<512; ++k) wipe[k] = 0;
    last_status = f->part->ReadBlocks(f->part,f->id,index,512,f->buf);
    return last_status == EFI_SUCCESS && esp_media(f->part) && f->part->Media->MediaId == f->id;
}

static UINT32 fat_next(struct trial_fat *f, UINT32 cluster) {
    if (cluster < 2 || cluster > f->top) return 0;
    const UINT32 id = cluster/128;
    if (id >= f->stride || !sector(f,f->reserved+id)) return 0;
    UINT32 a = (UINT32)le(f->buf+4*(cluster%128),4);
    if (!sector(f,f->reserved+f->stride+id)) return 0;
    UINT32 b = (UINT32)le(f->buf+4*(cluster%128),4);
    return a == b ? a & 0x0fffffffU : 0;
}

static int locate_trial(struct trial_fat *f, UINT32 *where) {
    const UINT8 *b = f->buf;
    if (!sector(f,0) || le(b+510,2) != 0xaa55 || le(b+11,2) != 512 || b[16] != 2 ||
        le(b+17,4) || le(b+22,2) || le(b+32,4) != ESP_SECTORS || le(b+40,4)) return 0;
    f->spc = b[13];
    f->reserved = (UINT32)le(b+14,2);
    f->stride = (UINT32)le(b+36,4);
    f->root = (UINT32)le(b+44,4);
    if (!f->spc || f->spc > 64 || (f->spc & (f->spc-1)) || f->reserved < 8 ||
        !f->stride || f->stride >= ESP_SECTORS/2) return 0;
    f->data = f->reserved+2*f->stride;
    if (f->data >= ESP_SECTORS) return 0;
    f->top = ((UINT32)ESP_SECTORS-f->data)/f->spc + 1;
    if (f->top < 65526 || f->top >= f->stride*128) return 0;
    UINT32 root[16], c = f->root, n = 0, start = 0;
    int done = 0;
    for (; n<16 && !done;) {
        if (c < 2 || c > f->top) return 0;
        for (unsigned k=0; k<n; ++k) if (root[k] == c) return 0;
        root[n++] = c;
        for (unsigned i=0; i<f->spc && !done; ++i) {
            if (!sector(f,f->data+(c-2)*f->spc+i)) return 0;
            for (unsigned j=0; j<512; j+=32) {
                const UINT8 *e = b+j;
                if (!e[0]) { done=1; break; }
                if (e[0] == 0xe5 || e[11] == 15 || !same(e,(const UINT8 *)TRIAL_SHORT,11)) continue;
                if (start || (e[11] & ~0x20U) || le(e+28,4) != TEST_BYTES) return 0;
                start = (UINT32)((le(e+20,2)<<16) | le(e+26,2));
                if (start < 2 || start > f->top) return 0;
            }
        }
        c = fat_next(f,c);
        if (c >= 0x0ffffff8) done=1;
        else if (done || c < 2 || c > f->top) return 0;
    }
    if (!done || !start) return 0;
    const UINT32 count = (TEST_BYTES/512)/f->spc;
    for (unsigned i=0; i<count; ++i) {
        const UINT32 cl = start+i;
        for (unsigned j=0; j<n; ++j) if (cl == root[j]) return 0;
        UINT32 next = fat_next(f,cl);
        if (i+1 == count ? next < 0x0ffffff8 : next != cl+1) return 0;
    }
    *where = f->data+(start-2)*f->spc;
    if (*where > ESP_SECTORS-TEST_BYTES/512) return 0;
    for (unsigned k=0; k<TEST_BYTES/512; ++k) {
        if (!(k%8)) pattern(scratch,k/8);
        if (!sector(f,*where+k) || !same(b,scratch+512*(k%8),512)) return 0;
    }
    return 1;
}
