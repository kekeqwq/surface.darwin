/* Parse the Identify Namespace response. NSZE is the logical address
 * range. NCAP limits allocations, and can be smaller for thin provisioning.
 * The metadata placement bit adds no bytes when MS is zero. Never send I/O
 * for a format with metadata or end-to-end protection enabled. */
#ifndef DENALI_SSD_GEOMETRY_H
#define DENALI_SSD_GEOMETRY_H
struct ns07 {
    UINT64 size, capacity;
    UINT32 features, nlbaf, flbas, dps, index, ms, ds;
};

static struct ns07 geometry07(const UINT8 *data) {
    struct ns07 ns={0};
    ns.size=le(data,8);
    ns.capacity=le(data+8,8);
    ns.features=data[24];
    ns.nlbaf=data[25];
    ns.flbas=data[26];
    ns.dps=data[29];
    ns.index=(ns.flbas&15U)|((ns.flbas&0x60U)>>1);
    const UINT8 *desc=data+128+4*ns.index; /* at most 63 */
    ns.ms=(UINT32)le(desc,2);
    ns.ds=desc[2];
    return ns;
}

static const char *valid07(const struct ns07 *ns) {
    if (ns->size!=LAST+1) return "NSZE";
    if (!ns->capacity || ns->capacity>ns->size) return "NCAP";
    if (ns->capacity!=ns->size && !(ns->features&1U)) return "NCAP / THIN";
    if (ns->nlbaf>=64 || ns->index>ns->nlbaf || (ns->flbas&0x80)) return "LBA FORMAT";
    if (ns->dps&7) return "PROTECTION INFO";
    if (ns->ms) return "METADATA";
    if (ns->ds!=9) return "SECTOR SIZE";
    return NULL;
}
#endif
