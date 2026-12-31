/* SSD09, one CPU after ExitBootServices. No firmware calls, interrupt
 * handler, IOMMU access, PCI bus scan, imported command queues or user LBA.
 * Only the controller and NS1 previously measured on this Surface.
 * Dedicated wired image storage remains reserved even at a terminal fault.
 */
extern "C" {
__attribute__((used,aligned(4096),section("__DATA,__data")))
volatile uint32_t denali_ssd_arena[5][1024]={{0x394e5344U}};
}

namespace ssd09 {
constexpr unsigned last=2000409263U, esp=2048U, sectors=1820672U;
constexpr unsigned file=0x80080U, table_crc=0xaf746724U, seed=0x75b22f11U;
constexpr unsigned trial_seed=0x6d1c2ecbU;
constexpr unsigned cc_on=0x00460001U, hz=19200000U;
constexpr uint64_t va0=0xfffffff007004000ULL, pa0=0x880004000ULL;
static_assert(file>=esp && file+128<=esp+sectors && (file&7U)==0,"pinned ESP extent");
static_assert(sizeof(denali_ssd_arena)==5*4096,"private pages");
static uint8_t mirror[4096]; // CPU only
static inline void barrier() { __asm__ volatile("dsb sy" ::: "memory"); }
static inline uint64_t ticks() {
    uint64_t t;
    __asm__ volatile("isb\n\tmrs %0,cntvct_el0":"=r"(t)::"memory");
    return t;
}
static bool time_ok() {
    uint64_t rate;
    __asm__ volatile("mrs %0,cntfrq_el0":"=r"(rate));
    if (rate!=hz) return false;
    uint64_t t=ticks();
    for (unsigned i=0;i<4096;i++) if (ticks()>t) return true;
    return false;
}
static __attribute__((noinline)) bool writable(uintptr_t va,uint64_t pa) {
    uint64_t mask,save,par;
    __asm__ volatile("mrs %0,daif\n\tmsr daifset,#15\n\tisb\n\tmrs %1,par_el1\n\t"
                     "at s1e1w,%3\n\tisb\n\tmrs %2,par_el1\n\tmsr par_el1,%1\n\t"
                     "isb\n\tmsr daif,%0\n\tisb"
                     :"=&r"(mask),"=&r"(save),"=&r"(par):"r"(va):"memory");
    return (par & 0x0000fffffffff001ULL)==pa;
}
static __attribute__((noinline)) void put32(uintptr_t p,unsigned x) {
    __asm__ volatile("dsb sy\n\tstr %w0,[%1]\n\tdsb sy"::"r"(x),"r"(p):"memory");
}
/* Write only the 16-bit Command register. The upper Status half is W1C. */
static __attribute__((noinline)) void command(uintptr_t root,unsigned x) {
    __asm__ volatile("dsb sy\n\tstrh %w0,[%1]\n\tdsb sy"::"r"(x),"r"(root+4):"memory");
}
static volatile uint8_t *data() {
    return reinterpret_cast<volatile uint8_t *>(denali_ssd_arena[4]);
}
static uint64_t get(unsigned off,unsigned n) {
    uint64_t v=0;
    for (unsigned i=0;i<n;i++) v|=uint64_t(data()[off+i])<<(8*i);
    return v;
}
static void remember(unsigned n) {
    for (unsigned i=0;i<n;i++) mirror[i]=data()[i];
}
static bool matches(unsigned off,unsigned n) {
    for (unsigned i=off;i<off+n;i++) if (mirror[i]!=data()[i]) return false;
    return true;
}
static unsigned crc(unsigned state,unsigned n,bool header) {
    for (unsigned i=0;i<n;i++) {
        if (!header || i<16 || i>=20) state^=data()[i];
        for (unsigned k=0;k<8;k++) state=(state>>1)^(0xedb88320U & (0U-(state&1U)));
    }
    return state;
}
static __attribute__((noinline)) bool pattern(unsigned page,unsigned key,bool fill) {
    unsigned x=key^(0x9e3779b9U*(page+1));
    for (unsigned i=0;i<4096;i++) {
        x^=x<<13; x^=x>>17; x^=x<<5;
        if (fill) data()[i]=uint8_t(x);
        else if (data()[i]!=uint8_t(x)) return false;
    }
    return true;
}

struct Ring {
    unsigned tail,head,phase;
};

struct Host {
    uintptr_t root,ep,bar,db;
    uint64_t pa;
    unsigned saved,pcie,pm,cid,stage,reason,detail,result,completed,flags;
    bool changed,owned,active,outstanding;
    Ring q[2];

    void mark(unsigned next) {
        stage=next;
        ssd_mark(next,(flags<<16)|completed,detail);
    }
    bool fail(unsigned why,unsigned value) {
        if (!reason) {reason=why;detail=value;}
        return false;
    }
    bool device(unsigned cmd) const {
        return ssd_load(root,0)==0x011117cbU && (ssd_load(root,4)&65535U)==cmd &&
            ssd_link(root)==0x44 && ssd_load(ep,0)==0xa80b144dU &&
            (ssd_load(ep,4)&7)==6 && !(ssd_load(ep,pm+4)&3) &&
            ssd_load(ep,0x10)==0x70300004U && !ssd_load(ep,0x14) &&
            ssd_load(bar,0)==0x3c0301ffU && ssd_load(bar,4)==0x30U &&
            ssd_load(bar,8)==0x10400U;
    }
    bool idle() const {
        uint64_t start=ticks();
        do {
            if (!(ssd_load(ep,pcie+8)&(1U<<21))) return true;
        } while (ticks()-start<hz);
        return false;
    }
    bool wait_ready(unsigned want) const {
        uint64_t start=ticks();
        do {
            unsigned st=ssd_load(bar,0x1c);
            if (st==0xffffffffU || (want && (st&2))) return false;
            if ((st&1)==want) return true;
        } while (ticks()-start<30ULL*hz);
        return false;
    }
    bool valid_pages() const {
        const uintptr_t v=reinterpret_cast<uintptr_t>(denali_ssd_arena);
        if ((v&4095) || v<va0 || v-va0>0x8800000-sizeof(denali_ssd_arena) ||
            pa!=pa0+(v-va0) || pa+sizeof(denali_ssd_arena)>1ULL<<40) return false;
        for (unsigned i=0;i<5;i++) if (!writable(v+i*4096,pa+i*4096)) return false;
        return true;
    }
    bool addresses() const {
        return ssd_load(bar,0x24)==0x000f000f && ssd_load(bar,0x28)==uint32_t(pa) &&
            ssd_load(bar,0x2c)==pa>>32 && ssd_load(bar,0x30)==uint32_t(pa+4096) &&
            ssd_load(bar,0x34)==(pa+4096)>>32;
    }
    bool ready() const {
        return active && device(saved|4) && addresses() && ssd_load(bar,0x14)==cc_on &&
            ssd_load(bar,0x1c)==1;
    }
    __attribute__((noinline)) bool acquire() {
        mark(176);
        saved=ssd_load(root,4)&65535;
        pcie=ssd_cap(ep,0x10,12);
        pm=ssd_cap(ep,1,8);
        unsigned msi=ssd_cap(ep,5,4),msix=ssd_cap(ep,17,4);
        if (!pcie || !pm || (saved&7)!=3 || !device(saved) || !time_ok() ||
            (msi && (ssd_load(ep,msi)&0x10000)) || (msix && (ssd_load(ep,msix)&0x80000000U)))
            return fail(1,saved|(pcie<<16)|(pm<<24));
        if (!writable(root,0x70000000) || !writable(bar,0x70300000) || !db || !writable(db,0x70301000))
            return fail(2,db!=0);
        pa=pa0+(reinterpret_cast<uintptr_t>(denali_ssd_arena)-va0);
        if (!valid_pages() || denali_ssd_arena[0][0]!=0x394e5344U) return fail(3,uint32_t(pa));
        if (ssd_load(bar,0x14)!=cc_on || ssd_load(bar,0x1c)!=1 ||
            ssd_load(bar,0x24)!=0x10001 || !idle()) return fail(4,ssd_load(bar,0x24));
        for (unsigned page=0;page<5;page++)
            for (unsigned i=0;i<1024;i++) denali_ssd_arena[page][i]=0;
        barrier();
        q[0].phase=q[1].phase=1;
        mark(177);
        // Bridge bus mastering is still OFF. Never resume a firmware SQ.
        put32(bar+0x14,cc_on&~1U);
        if (!wait_ready(0) || !idle() || !device(saved) || (ssd_load(bar,0x14)&1))
            return fail(5,ssd_load(bar,0x1c));
        owned=true;
        put32(bar+0x24,0x000f000f);
        put32(bar+0x28,uint32_t(pa));
        put32(bar+0x2c,uint32_t(pa>>32));
        put32(bar+0x30,uint32_t(pa+4096));
        put32(bar+0x34,uint32_t((pa+4096)>>32));
        if (!addresses() || !device(saved) || !idle() || (ssd_load(bar,0x1c)&3))
            return fail(6,ssd_load(bar,0x24));
        mark(178);
        command(root,saved|4);
        changed=true;
        if (!device(saved|4) || !addresses()) return fail(7,ssd_load(root,4));
        mark(179);
        // Polling only. Mask legacy/MSI interrupts. No MSI-X or I/O IRQ.
        put32(bar+0xc,0xffffffffU);
        put32(bar+0x14,cc_on);
        active=true;
        if (!wait_ready(1) || !ready()) return fail(8,ssd_load(bar,0x1c));
        put32(bar+0xc,0xffffffffU);
        return true;
    }

    /* One outstanding command. Queue pairs use 16 entries. Every PRP is
     * a single page, aligned and entirely inside the reserved image pages. */
    __attribute__((noinline)) bool submit(unsigned pair,unsigned opcode,unsigned ns,unsigned page,
                                        unsigned d10,unsigned d11,unsigned d12) {
        if (pair>1 || page>4 || outstanding || !ready()) return fail(9,ssd_load(bar,0x1c));
        if (!pair) {
            if (!((opcode==6 && ns<=1 && page==4 && d10==1-ns && !d11) ||
                  (opcode==9 && !ns && !page && d10==7 && !d11) ||
                  (opcode==5 && !ns && page==3 && d10==0xf0001 && d11==1) ||
                  (opcode==1 && !ns && page==2 && d10==0xf0001 && d11==0x10001)) || d12)
                return fail(10,opcode);
        } else {
            if (ns!=1 || d11) return fail(11,ns);
            if (opcode==2) {
                const unsigned sectors_read=(d12&65535)+1;
                if (page!=4 || (d12&~0x4000ffffU) || sectors_read>8 || d10>last+1-sectors_read)
                    return fail(12,d10);
            } else if (opcode==1) {
                if (!(flags&1) || page!=4 || d10!=file || d12!=0x40000007U ||
                    !((stage==192 && flags==1 && pattern(0,trial_seed,false)) ||
                      (stage==194 && flags==7 && pattern(0,seed,false))) || !valid_pages())
                    return fail(13,d10);
            } else if (opcode!=0 || page || d10 || d12 || (stage!=192 && stage!=194) ||
                       !(flags&1)) return fail(14,opcode);
        }
        if (page==4 && (!pair || opcode==2))
            for (unsigned i=0;i<1024;i++) denali_ssd_arena[4][i]=0xa55a5aa5U;
        Ring &r=q[pair];
        volatile uint32_t *sq=denali_ssd_arena[2*pair]+16*r.tail;
        volatile uint32_t *cq=denali_ssd_arena[2*pair+1]+4*r.head;
        if (((cq[3]>>16)&1)==r.phase || ++cid>65535) return fail(15,cq[3]);
        for (unsigned i=0;i<16;i++) sq[i]=0;
        const uint64_t prp=page ? pa+4096*page : 0;
        sq[0]=opcode|(cid<<16);
        sq[1]=ns;
        sq[6]=uint32_t(prp);
        sq[7]=uint32_t(prp>>32);
        sq[10]=d10;
        sq[11]=d11;
        sq[12]=d12;
        barrier();
        if (sq[0]!=(opcode|(cid<<16)) || sq[1]!=ns || sq[6]!=uint32_t(prp) ||
            sq[7]!=uint32_t(prp>>32) || sq[8] || sq[9] || sq[10]!=d10 || sq[11]!=d11 ||
            sq[12]!=d12 || !ready()) return fail(16,cid);
        r.tail=(r.tail+1)&15;
        outstanding=true;
        put32(db+8*pair,r.tail);
        const uint64_t t=ticks();
        unsigned status;
        for (;;) {
            status=cq[3];
            if (((status>>16)&1)==r.phase) break;
            if (ticks()-t>=hz*5ULL || ssd_load(bar,0x1c)!=1)
                return fail(17,((ssd_load(bar,0x1c)&0xff)<<24)|(opcode<<16)|cid);
        }
        barrier();
        result=cq[0];
        if ((status&65535)!=cid || cq[2]!=((pair<<16)|r.tail) || cq[3]!=status)
            return fail(18,cq[2]);
        r.head=(r.head+1)&15;
        if (!r.head) r.phase^=1;
        put32(db+8*pair+4,r.head);
        outstanding=false;
        if (status&0xfffe0000U) return fail(19,status);
        ++completed;
        return true;
    }
    __attribute__((noinline)) bool identify() {
        mark(180);
        if (!submit(0,6,0,4,1,0,0)) return false;
        if (get(0,2)!=0x144d || data()[77]!=5 || get(512,2)!=0x4466 ||
            get(516,4)!=1 || data()[525]!=5) return fail(20,unsigned(get(512,4)));
        mark(181);
        if (!submit(0,6,1,4,0,0,0)) return false;
        // FLBAS bit 4 selects metadata placement. LBAF0 here has MS=0.
        if (get(0,8)!=last+1 || get(8,8)!=last+1 || data()[24]!=0x10 || data()[25]!=1 ||
            data()[26]!=0x10 || data()[29] || get(128,2) || data()[130]!=9 ||
            (data()[99]&1)) return fail(21,unsigned(get(24,4)));
        mark(182);
        if (!submit(0,9,0,0,7,0,0)) return false;
        if (result&0xffff0000U || (result&0xffffU)) return fail(22,result);
        mark(183);
        if (!submit(0,5,0,3,0xf0001,1,0)) return false;
        mark(184);
        return submit(0,1,0,2,0xf0001,0x10001,0);
    }
    bool read(unsigned lba,unsigned count,bool fua=false) {
        return count && count<=8 && submit(1,2,1,4,lba,0,(count-1)|(fua ? 1U<<30 : 0));
    }
    bool header(bool secondary) {
        return get(0,8)==0x5452415020494645ULL && get(8,4)==0x10000 && get(12,4)==92 &&
            get(16,4)==~crc(~0U,92,true) && !get(20,4) && get(24,8)==(secondary?last:1U) &&
            get(32,8)==(secondary?1U:last) && get(40,8)>=34 && get(40,8)<=esp &&
            get(48,8)>=2000408575U && get(48,8)<=last-33 && (get(56,8)||get(64,8)) &&
            get(72,8)==(secondary?last-32:2U) && get(80,4)==128 && get(84,4)==128 &&
            get(88,4)==table_crc;
    }
    __attribute__((noinline)) bool gpt() {
        mark(185);
        if (!read(0,1) || get(510,2)!=0xaa55 || data()[450]!=0xee ||
            get(454,4)!=1 || get(458,4)!=last) return fail(23,unsigned(get(458,4)));
        mark(186);
        if (!read(1,1) || !header(false)) return fail(24,unsigned(get(88,4)));
        remember(92);
        if (!read(last,1) || !header(true) || !matches(40,32) || !matches(80,12))
            return fail(25,unsigned(get(88,4)));
        mark(187);
        unsigned sum=~0U;
        for (unsigned i=0;i<4;i++) {
            if (!read(2+8*i,8)) return false;
            sum=crc(sum,4096,false);
            if (i==0 && (get(0,8)!=0x11d2f81fc12a7328ULL || get(8,8)!=0x3bc93ec9a0004bbaULL ||
                get(32,8)!=esp || get(40,8)!=esp+sectors-1 || get(160,8)!=esp+sectors ||
                get(168,8)!=2000408575U)) return fail(26,unsigned(get(32,4)));
            for (unsigned off=i?0:256;off<4096;off+=128)
                if (get(off,8)||get(off+8,8)) return fail(27,4096*i+off);
            remember(4096);
            if (!read(last-32+i*8,8) || !matches(0,4096)) return fail(28,i);
        }
        if (~sum!=table_crc) return fail(29,~sum);
        mark(188);
        return true;
    }

    bool fat_next(unsigned c,unsigned reserved,unsigned stride,unsigned &next) {
        const unsigned sector=esp+reserved+c/128;
        if (c/128>=stride || !read(sector,1)) return false;
        remember(512);
        if (!read(sector+stride,1) || !matches(0,512)) return false;
        next=unsigned(get(4*(c%128),4))&0x0fffffffU;
        return true;
    }
    __attribute__((noinline)) bool extent() {
        mark(189);
        if (!read(esp,1) || get(510,2)!=0xaa55 || get(11,2)!=512 || data()[16]!=2 ||
            get(17,4) || get(22,2) || get(32,4)!=sectors || get(40,4)) return fail(30,esp);
        const unsigned spc=data()[13],reserved=unsigned(get(14,2)),stride=unsigned(get(36,4));
        unsigned c=unsigned(get(44,4));
        if (!spc || spc>64 || (spc&(spc-1)) || reserved<8 || !stride || stride>=sectors/2)
            return fail(31,spc);
        const unsigned begin=reserved+2*stride;
        if (begin>=sectors) return fail(32,begin);
        const unsigned top=(sectors-begin)/spc+1;
        if (top<65526 || top>=stride*128) return fail(33,top);
        unsigned roots[16],n=0,start=0;
        bool end=false;
        while (n<16 && !end) {
            if (c<2 || c>top) return fail(34,c);
            for (unsigned k=0;k<n;k++) if (roots[k]==c) return fail(34,c);
            roots[n++]=c;
            for (unsigned i=0;i<spc && !end;i++) {
                if (!read(esp+begin+(c-2)*spc+i,1)) return false;
                for (unsigned j=0;j<512;j+=32) {
                    if (!data()[j]) {end=true;break;}
                    if (data()[j]==0xe5 || data()[j+11]==15) continue;
                    const char name[]="DNA4C75EBIN";
                    unsigned k=0;
                    while (k<11 && data()[j+k]==uint8_t(name[k])) ++k;
                    if (k<11) continue;
                    if (start || (data()[j+11]&~0x20U) || get(j+28,4)!=65536) return fail(35,j);
                    start=unsigned((get(j+20,2)<<16)|get(j+26,2));
                    if (start<2 || start>top) return fail(36,start);
                }
            }
            unsigned next=0;
            if (!fat_next(c,reserved,stride,next)) return fail(37,c);
            if (next>=0x0ffffff8U) end=true;
            else if (end || next<2 || next>top) return fail(38,next);
            c=next;
        }
        const unsigned count=128/spc;
        if (!end || !start || start>top+1-count || esp+begin+(start-2)*spc!=file)
            return fail(39,start);
        for (unsigned i=0;i<count;i++) {
            c=start+i;
            for (unsigned k=0;k<n;k++) if (roots[k]==c) return fail(40,c);
            unsigned next=0;
            if (!fat_next(c,reserved,stride,next) ||
                ((i+1==count) ? next<0x0ffffff8U : next!=c+1)) return fail(41,c);
        }
        return true;
    }
    bool original() {
        for (unsigned i=0;i<16;i++)
            if (!read(file+8*i,8,true) || !pattern(i,seed,false)) return fail(42,i);
        return true;
    }
    /* No metadata writes. The only legal write is one FUA page at the
     * first LBA of this exact existing file. Use a separate Flush for NS1.
     * The readback must match before the second, restorative write. */
    __attribute__((noinline)) bool exercise() {
        mark(190);
        if (!original() || !valid_pages() || !ready() || !idle()) return fail(43,completed);
        flags=1;
        mark(191);
        if (!read(file,8,true) || !pattern(0,seed,false)) return fail(44,file);
        mark(192);
        pattern(0,trial_seed,true);
        if (!submit(1,1,1,4,file,0,0x40000007U) || !submit(1,0,1,0,0,0,0)) return false;
        flags|=2;
        mark(193);
        if (!read(file,8,true) || !pattern(0,trial_seed,false)) return fail(45,file);
        flags|=4;
        mark(194);
        pattern(0,seed,true);
        if (!submit(1,1,1,4,file,0,0x40000007U) || !submit(1,0,1,0,0,0,0)) return false;
        flags|=8;
        mark(195);
        if (!original()) return false;
        flags|=16;
        return true;
    }
    __attribute__((noinline)) bool stop() {
        if (!owned) return !changed && !active;
        const bool healthy=active && !outstanding && ready();
        bool shut=false;
        if (healthy) {
            if (!reason) mark(196);
            put32(bar+0x14,cc_on|(1U<<14));
            uint64_t t=ticks();
            do {
                const unsigned st=ssd_load(bar,0x1c);
                if (st&2) break;
                if ((st&12)==8) {shut=true;break;}
            } while (ticks()-t<30ULL*hz);
        }
        if (!reason) mark(197);
        if (!device(changed ? saved|4 : saved)) return false;
        if (active) put32(bar+0x14,0);
        if (!wait_ready(0) || !idle()) return false;
        if (changed) command(root,saved);
        barrier();
        return device(saved) && !(ssd_load(bar,0x14)&1) && idle() && shut;
    }
};
} // namespace ssd09

extern "C" __attribute__((noreturn,noinline)) void denali_ssd_native(
    uintptr_t root,uintptr_t ep,uintptr_t bar,uintptr_t doorbell);
extern "C" void denali_ssd_native(uintptr_t root,uintptr_t ep,uintptr_t bar,uintptr_t doorbell) {
    ssd09::Host h={};
    h.root=root; h.ep=ep; h.bar=bar; h.db=doorbell;
    const bool pass=h.acquire() && h.identify() && h.gpt() && h.extent() && h.exercise();
    const unsigned last_stage=h.stage;
    const bool stopped=h.stop();
    if (!pass || !stopped || h.flags!=31)
        ssd_finish(199,last_stage|((h.reason?h.reason:46)<<8)|(h.flags<<16)|
            (unsigned(h.outstanding)<<21)|(unsigned(!stopped)<<22),h.detail);
    ssd_finish(198,(h.flags<<16)|h.completed,ssd09::table_crc);
}
