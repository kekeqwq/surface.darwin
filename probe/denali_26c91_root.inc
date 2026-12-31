/* Append to the Denali queue after removing the temporary ESP test.
 * RootLayout supplies absolute LBAs, in 4096 byte units, on LUN 0.
 * Lifetime: single boot CPU, permanent mappings and wired queue pages.
 * Never supply the device with an address derived from an I/O caller.
 */
namespace ssd09 {
static Host nv_host;
static IOLock *nv_gate;
static bool nv_online;

static bool range(uint8_t lun,uint64_t block,uint32_t n,bool write) {
    if (lun || !n || block>=end4k || n>end4k-block) return false;
    // Data may not straddle either boundary. The source-storage driver
    // additionally checks the exact live store at hostStoreOpen().
    if (block>=store4k && block<limit4k && n<=limit4k-block)
        return !write || can_write;
    return !write && block>=first4k && block<rootEnd4k && n<=rootEnd4k-block;
}
static IOReturn done(bool success) {
    if (!success) {
        nv_online=false;
        ssd_mark(248,nv_host.reason|(nv_host.stage<<8),nv_host.detail);
        d91panel::draw(248,nv_host.detail,nv_host.reason|(nv_host.stage<<8));
    }
    IOLockUnlock(nv_gate);
    return success ? kIOReturnSuccess : kIOReturnIOError;
}
static bool enter() {
    if (!nv_gate) return false;
    IOLockLock(nv_gate);
    if (nv_online && !nv_host.reason) return true;
    IOLockUnlock(nv_gate);
    return false;
}
} // namespace ssd09

extern "C" __attribute__((noinline)) void denali_ssd_native(
    uintptr_t root,uintptr_t ep,uintptr_t bar,uintptr_t doorbell);
extern "C" void denali_ssd_native(uintptr_t root,uintptr_t ep,uintptr_t bar,uintptr_t doorbell) {
    using namespace ssd09;
    Host &h=nv_host;
    if (nv_gate || nv_online || !(nv_gate=IOLockAlloc())) ssd_finish(199,47U<<8,0);
    h.root=root; h.ep=ep; h.bar=bar; h.db=doorbell;
    if (!h.acquire() || !h.identify() || !h.gpt() || !h.windows()) {
        const unsigned step=h.stage;
        const bool stopped=h.stop();
        ssd_finish(199,step|(h.reason<<8)|(unsigned(h.outstanding)<<21)|
                   (unsigned(!stopped)<<22),h.detail);
    }
    unsigned mode=0;
    can_write=store4k<limit4k && PE_parse_boot_argn("data-persist",&mode,sizeof(mode)) && mode==2;
    h.flags=1;
    nv_online=true;
}

extern "C" {
void d91_note(unsigned step,unsigned detail);
void d91_note(unsigned step,unsigned detail) {
    const unsigned io=__atomic_load_n(&ssd09::nv_host.completed,__ATOMIC_RELAXED);
    ssd_mark(step,(unsigned(armcpu_timer_interrupts!=0)<<23)|(io&0x7fffffU),detail);
    d91panel::draw(step,detail,io);
}
bool sp11NvmeRootStart(const char **why);
bool sp11NvmeRootRange(uint64_t *first,uint64_t *last,const char **why);
IOReturn sp11NvmeRootRead4k(uint8_t lun,uint64_t lba,uint32_t n,void *dst);
IOReturn sp11NvmeRootWrite4k(uint8_t lun,uint64_t lba,uint32_t n,const void *src,bool fua);
IOReturn sp11NvmeRootSyncCache(void);
unsigned sp11NvmeRootGptCheck(void);

bool sp11NvmeRootStart(const char **why) {
    using namespace ssd09;
    bool ok=enter();
    if (ok) ok=done(nv_host.ready())==kIOReturnSuccess;
    if (why) *why=ok ? "" : "Denali NVMe offline";
    return ok;
}
bool sp11NvmeRootRange(uint64_t *first,uint64_t *last,const char **why) {
    if (!first || !last || !sp11NvmeRootStart(why)) return false;
    *first=ssd09::first4k;
    *last=ssd09::end4k-1;
    return true;
}
IOReturn sp11NvmeRootRead4k(uint8_t lun,uint64_t lba,uint32_t n,void *dst) {
    using namespace ssd09;
    if (!dst || !range(lun,lba,n,false)) return kIOReturnBadArgument;
    if (!enter()) return kIOReturnNotReady;
    uint8_t *out=static_cast<uint8_t *>(dst);
    for (uint32_t i=0;i<n;i++,out+=4096) {
        if (!nv_host.read(unsigned(lba+i)*8,8)) return done(false);
        barrier();
        memcpy(out,const_cast<const uint32_t *>(denali_ssd_arena[4]),4096);
    }
    return done(true);
}
IOReturn sp11NvmeRootWrite4k(uint8_t lun,uint64_t lba,uint32_t n,const void *src,bool fua) {
    using namespace ssd09;
    if (!src || !range(lun,lba,n,true)) return kIOReturnNotWritable;
    if (!enter()) return kIOReturnNotReady;
    const uint8_t *in=static_cast<const uint8_t *>(src);
    for (uint32_t i=0;i<n;i++,in+=4096) {
        memcpy(const_cast<uint32_t *>(denali_ssd_arena[4]),in,4096);
        barrier();
        if (!nv_host.submit(1,1,1,4,unsigned(lba+i)*8,0,fua ? 0x40000007U : 7U))
            return done(false);
    }
    return done(true);
}
IOReturn sp11NvmeRootSyncCache(void) {
    using namespace ssd09;
    if (!enter()) return kIOReturnNotReady;
    return done(!can_write || nv_host.submit(1,0,1,0,0,0,0));
}
unsigned sp11NvmeRootGptCheck(void) {
    using namespace ssd09;
    if (!enter()) return 1;
    return done(nv_host.gpt())==kIOReturnSuccess ? 0 : 1;
}
} // extern "C"
