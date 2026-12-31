/* Inspect the checksummed ACPI IORT from the validated XSDT. Only PCI
 * segment 6 and requester 01:00.0 are relevant. Never touch an SMMU. */
#ifndef DENALI_SSD_IORT_H
#define DENALI_SSD_IORT_H
struct route05 {
    unsigned found, coherent, bits, maps, hits, destination;
};

static int read_iort05(struct gtdt_map map, const UINT8 *x, UINT32 length, struct route05 *r) {
    const UINT8 *t=NULL;
    UINT32 size=0;
    for (UINT32 pos=36;pos<length;pos+=8) {
        UINT64 pa=gtdt_u64(x+pos);
        const UINT8 *hdr=gtdt_span(map,pa,36,0);
        if (!hdr) return 0;
        if (gtdt_u32(hdr)!=0x54524f49) continue;
        size=gtdt_u32(hdr+4);
        if (t || size<48 || size>262144 || !gtdt_span(map,pa,size,0) || !gtdt_sum_ok(hdr,size))
            return 0;
        t=hdr;
    }
    if (!t) return 1;
    UINT32 n=gtdt_u32(t+36), start=gtdt_u32(t+40), pos=start;
    if (n>4096 || start<48 || start>size) return 0;
    UINT32 reference=0;
    for (UINT32 i=0;i<n;++i) {
        if (size-pos<16) return 0;
        const UINT8 *node=t+pos;
        unsigned span=node[1]+256U*node[2];
        if (span<16 || span>size-pos) return 0;
        pos+=span;
        if (node[0]!=2) continue;
        if (span<32) return 0;
        if (gtdt_u32(node+28)!=6) continue;
        if (r->found++) return 0;
        r->coherent=gtdt_u32(node+16)&1;
        r->bits=span>=33 ? node[32] : 0;
        r->maps=gtdt_u32(node+8);
        UINT32 at=gtdt_u32(node+12);
        if (!r->maps) continue;
        if (at<32 || at>span || r->maps>(span-at)/20) return 0;
        for (unsigned j=0;j<r->maps;++j) {
            const UINT8 *e=node+at+j*20;
            UINT32 low=gtdt_u32(e),last=gtdt_u32(e+4);
            if (gtdt_u32(e+16) || last>0xffffffffU-low) return 0;
            if (low>0x100 || low+last<0x100) continue;
            if (r->hits++) return 0;
            reference=gtdt_u32(e+12);
        }
    }
    if (!r->found) return 2;
    if (!r->hits) return 3;
    pos=start;
    for (UINT32 i=0;i<n;++i) {
        if (pos==reference) {
            r->destination=t[pos];
            return 4;
        }
        pos+=t[pos+1]+256U*t[pos+2];
    }
    return 0;
}
#endif
