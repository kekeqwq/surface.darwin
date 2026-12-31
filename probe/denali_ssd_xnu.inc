/* SSD04. Included in the private ARM64 field driver's CPU0 start path.
 * The loader has rechecked the two PCI identities, MCFG and BAR this boot.
 * No PCI configuration stores, controller commands, queue changes or DMA.
 */
extern "C" {
unsigned denali_ssd_bits;
unsigned denali_ssd_detail;
}

static __attribute__((noinline)) void ssd_mark(unsigned step, unsigned bits, unsigned detail) {
    denali_ssd_bits = 0xd3000000U | (bits & 0xffffffU);
    denali_ssd_detail = detail;
    denali_startup_mark(step);
}

static __attribute__((noinline,noreturn)) void ssd_finish(unsigned step, unsigned bits, unsigned detail) {
    denali_ssd_bits = 0xd3000000U | (bits & 0xffffffU);
    denali_ssd_detail = detail;
    denali_match_stop(step);
}

struct DenaliPage {
    OSSharedPtr<IOMemoryDescriptor> memory;
    OSSharedPtr<IOMemoryMap> view;
    uintptr_t va;
};

/* The aperture is never an I/O buffer. Retain all mappings until the terminal
 * stop. Reject a failed CPU translation before doing the first device load. */
static __attribute__((noinline)) uintptr_t ssd_page(DenaliPage &p, uint64_t pa) {
    if (pa != 0x70000000ULL && pa != 0x70100000ULL && pa != 0x70300000ULL) return 0;
    p.memory = OSSharedPtr<IOMemoryDescriptor>(
        IOMemoryDescriptor::withPhysicalAddress(pa,4096,kIODirectionOut),OSNoRetain);
    if (!p.memory) return 0;
    p.view = OSSharedPtr<IOMemoryMap>(
        p.memory->map(kIOMapAnywhere | kIOMapReadOnly | kIOMapInhibitCache),OSNoRetain);
    if (!p.view) return 0;
    p.va = static_cast<uintptr_t>(p.view->getVirtualAddress());
    if (!p.va || (p.va & 4095)) return 0;
    uint64_t save,par,mask;
    __asm__ volatile("mrs %0, daif\n\tmsr daifset,#15\n\tisb\n\tmrs %1, par_el1\n\t"
                     "at s1e1r,%3\n\tisb\n\tmrs %2,par_el1\n\tmsr par_el1,%1\n\t"
                     "isb\n\tmsr daif,%0\n\tisb"
                     : "=&r"(mask),"=&r"(save),"=&r"(par) : "r"(p.va) : "memory");
    return (par & 0x0000fffffffff001ULL)==pa ? p.va : 0;
}

/* Non-prefetchable, device registers read by 32-bit loads only. */
static __attribute__((noinline)) unsigned ssd_load(uintptr_t base, unsigned offset) {
    if ((offset & 3U) || offset > 0xfcU) return 0xffffffffU;
    unsigned v;
    __asm__ volatile("dsb sy\n\tldr %w0, [%1]\n\tdsb sy" : "=r"(v) : "r"(base+offset) : "memory");
    return v;
}

/* Bound the linked list to conventional config space and reject cycles. */
static __attribute__((noinline)) unsigned ssd_cap(uintptr_t b,unsigned id,unsigned room) {
    if (!(ssd_load(b,4)&0x100000U)) return 0;
    unsigned cur=ssd_load(b,0x34)&255U;
    uint64_t seen=0;
    for (unsigned n=0;cur && n<48;++n) {
        if (cur<0x40 || cur>0xfc || (cur&3)) return 0;
        uint64_t bit=1ULL<<(cur>>2);
        if (seen&bit) return 0;
        seen |= bit;
        unsigned v=ssd_load(b,cur);
        if (v==0xffffffffU || !(v&255U)) return 0;
        if ((v&255U)==id) return cur+room<=0x100U ? cur : 0;
        cur=(v>>8)&255U;
    }
    return 0;
}

static __attribute__((noinline)) unsigned ssd_link(uintptr_t root) {
    unsigned port=ssd_cap(root,0x10,20);
    if (!port || ((ssd_load(root,port)>>20)&15)!=4) return 0;
    unsigned cap=ssd_load(root,port+12);
    unsigned status=ssd_load(root,port+16)>>16;
    unsigned speed=status&15U, width=(status>>4)&63U;
    if ((status&0x800U) || !speed || speed>4 || !width || width>4 ||
        ((cap&0x100000U) && !(status&0x2000U))) return 0;
    return status&0x3ffU;
}

extern "C" __attribute__((noreturn,noinline)) void denali_ssd_observe(void);
extern "C" void denali_ssd_observe(void) {
    DenaliPage r={},e={},m={};
    unsigned bits=0;
    ssd_mark(151,0,0);
    uintptr_t root=ssd_page(r,0x70000000);
    if (!root) ssd_finish(160,0,0);
    ssd_mark(152,0,0);
    unsigned v=ssd_load(root,0);
    if (v!=0x011117cbU) ssd_finish(161,0,v);
    if (ssd_load(root,8)>>8!=0x060400U || ((ssd_load(root,12)>>16)&127)!=1 ||
        (ssd_load(root,0x18)&0xffffffU)!=0x010100U) ssd_finish(162,0,ssd_load(root,0x18));
    bits=ssd_load(root,4)&7U;
    ssd_mark(153,bits,0);
    unsigned link=ssd_link(root);
    if (!link) ssd_finish(163,bits,0);
    bits |= link<<6;
    uintptr_t ep=ssd_page(e,0x70100000);
    if (!ep) ssd_finish(164,bits,0);
    ssd_mark(154,bits,0);
    if (ssd_link(root)!=link) ssd_finish(163,bits,1);
    v=ssd_load(ep,0);
    if (v!=0xa80b144dU) ssd_finish(165,bits,v);
    if ((ssd_load(ep,8)>>8)!=0x010802U || ((ssd_load(ep,12)>>16)&127))
        ssd_finish(166,bits,ssd_load(ep,8));
    unsigned pm=ssd_cap(ep,1,8);
    if (!pm) ssd_finish(167,bits,0);
    unsigned state=ssd_load(ep,pm+4)&3U;
    bits |= ((ssd_load(ep,4)&7U)<<3) | (state<<16);
    ssd_mark(155,bits,0);
    if (state || (bits&0x12U)!=0x12U) ssd_finish(168,bits,0);
    v=ssd_load(ep,0x10);
    if (v!=0x70300004U || ssd_load(ep,0x14)) ssd_finish(169,bits,v);
    v=ssd_load(root,0x20);
    if (((v&0xfff0U)<<16)>0x70300000U || (v&0xfff00000U)<0x70300000U ||
        (v&0x000f000fU)) ssd_finish(170,bits,v);
    ssd_mark(156,bits,v);
    uintptr_t bar=ssd_page(m,0x70300000);
    if (!bar) ssd_finish(171,bits,0);
    if (ssd_link(root)!=link || !(ssd_load(root,4)&2) || ssd_load(ep,0)!=0xa80b144dU ||
        !(ssd_load(ep,4)&2) || (ssd_load(ep,pm+4)&3) || ssd_load(ep,0x10)!=0x70300004U ||
        ssd_load(ep,0x14) || ssd_load(root,0x20)!=v) ssd_finish(172,bits,0);
    ssd_mark(157,bits,0);
    unsigned vs=ssd_load(bar,8);
    if ((vs>>16)<1 || (vs>>16)>2) ssd_finish(173,bits,vs);
    unsigned cap0=ssd_load(bar,0),cap1=ssd_load(bar,4);
    if (!cap0 || cap0==0xffffffffU || cap1==0xffffffffU || !(cap1&32U) || !(cap0&65535U))
        ssd_finish(174,bits,cap1);
    unsigned cc=ssd_load(bar,0x14),csts=ssd_load(bar,0x1c);
    if (cc==0xffffffffU || csts==0xffffffffU || ssd_load(bar,8)!=vs ||
        ssd_load(bar,0x14)!=cc || ssd_load(bar,0x1c)!=csts) ssd_finish(175,bits,csts);
    bits |= ((cc&1U)<<18) | ((csts&31U)<<19);
    ssd_mark(158,bits,cc);
    ssd_finish(159,bits,cc);
}
