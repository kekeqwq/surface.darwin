/* Recovery uses the signed BaseSystem in RAM. The separate internal disk is
 * exposed read-only, even if a client ignores its write-protection property.
 * The command encoder above accepts only the NVMe Read I/O opcode.
 */
namespace ssd09 {
static Host recovery_controller;
static IOLock *recovery_gate;
static bool recovery_ready;
}

extern "C" __attribute__((noinline)) void denali_ssd_native(
    uintptr_t root,uintptr_t ep,uintptr_t bar,uintptr_t doorbell);
extern "C" void denali_ssd_native(uintptr_t root,uintptr_t ep,uintptr_t bar,uintptr_t doorbell) {
    using namespace ssd09;
    Host &h=recovery_controller;
    if (recovery_gate || recovery_ready || !(recovery_gate=IOLockAlloc()))
        ssd_finish(199,47U<<8,0);
    h.root=root; h.ep=ep; h.bar=bar; h.db=doorbell;
    if (!h.acquire() || !h.identify() || !h.gpt() || !h.extent() || !h.original() ||
        !h.valid_pages() || !h.ready() || !h.idle()) {
        const unsigned step=h.stage;
        const bool stopped=h.stop();
        ssd_finish(199,step|(h.reason<<8)|(unsigned(h.outstanding)<<21)|
                   (unsigned(!stopped)<<22),h.detail);
    }
    recovery_ready=true;
    ssd_mark(200,h.completed,table_crc);
}

extern "C" {
void d91_note(unsigned step,unsigned detail);
void d91_note(unsigned step,unsigned detail) {
    const unsigned io=__atomic_load_n(&ssd09::recovery_controller.completed,__ATOMIC_RELAXED);
    ssd_mark(step,(unsigned(armcpu_timer_interrupts!=0)<<23)|(io&0x7fffffU),detail);
    d91panel::draw(step,detail,io);
}
bool denali_recovery_online(void);
bool denali_recovery_online(void) {
    return __atomic_load_n(&ssd09::recovery_ready,__ATOMIC_ACQUIRE);
}
IOReturn denali_recovery_read(uint64_t lba,unsigned sectors,void *out);
IOReturn denali_recovery_read(uint64_t lba,unsigned sectors,void *out) {
    using namespace ssd09;
    if (!out || sectors==0 || sectors>8 || lba>last || sectors>last+1-lba)
        return kIOReturnBadArgument;
    if (!recovery_gate || !denali_recovery_online()) return kIOReturnNotReady;
    IOLockLock(recovery_gate);
    Host &h=recovery_controller;
    IOReturn answer=kIOReturnNotReady;
    if (denali_recovery_online()) {
        if (h.read(unsigned(lba),sectors)) {
            barrier();
            memcpy(out,const_cast<const uint32_t *>(denali_ssd_arena[4]),sectors*512);
            answer=kIOReturnSuccess;
        } else {
            __atomic_store_n(&recovery_ready,false,__ATOMIC_RELEASE);
            d91_note(248,h.detail);
            answer=kIOReturnIOError;
        }
    }
    IOLockUnlock(recovery_gate);
    return answer;
}
}
