/* Single, immutable QEMU test volume. The storage family is from the selected fileset.
 * Its public source base and this child register only after the original family loads.
 * No physical MMIO implementation, RAM disk, write command or Data store in this target. */
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <libkern/OSKextLib.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
#include "nvme_window.h"
#include "verified_root.h"
#include "VerifiedBlockPolicy.h"

extern kmod_info_t g_kernel_kmod_info;
extern "C" void base_init(void) __asm__("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
extern "C" void disk_init(void) __asm__("__GLOBAL__sub_I_virt_root.cpp");
extern "C" bool native_source_root_policies_load(void);
extern "C" const uint8_t verified_root_key[];
extern "C" const vr_crypto vr_xnu_crypto;
static const OSMetaClass *parent;
static vr_view view;
static IOLock *lock;
static uint8_t snapshot[RO_PAGE];
static bool failed;

extern "C" const OSMetaClass *native_source_storage_parent(void) {
    if (!parent) panic("TCG disk constructed before IOStorageFamily");
    return parent;
}

/* Execution checkpoints, including negative cases. No disk or kernel data exported. */
extern "C" __attribute__((used,noinline)) void denali_root_event(unsigned event, unsigned index,
                                                                unsigned count, unsigned status) {
    IOLog("C2 root: stage=%u index=%u count=%u status=%u\n", event, index, count, status);
}

/* The DMA arena is never the verified snapshot. Serialize the queue and the copy out of it. */
static bool fetch(uint32_t page) {
    if (failed) return false;
    unsigned io = denali_tcg_read(page, snapshot);
    unsigned rc = io ? 100 + io : (unsigned)vr_verify_block(&view, page, snapshot, RO_PAGE, &vr_xnu_crypto);
    denali_root_event(4, page, 1, rc);
    if (rc) {
        failed = true;
        denali_tcg_close();
    }
    return !rc;
}

class DenaliTestDisk final : public IOBlockStorageDevice {
    OSDeclareDefaultStructors(DenaliTestDisk)
public:
    bool start(IOService *provider) override {
        if (!IOBlockStorageDevice::start(provider)) return false;
        denali_root_event(5, 0, ROOT_PAGES, 0);
        registerService();
        return true;
    }
    IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
    IOReturn doFormatMedia(UInt64) override { return kIOReturnNotWritable; }
    UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
    char *getVendorString() override { return const_cast<char *>("Denali"); }
    char *getProductString() override { return const_cast<char *>("C2Root"); }
    char *getRevisionString() override { return const_cast<char *>("1"); }
    char *getAdditionalDeviceInfoString() override { return const_cast<char *>("TCG read-only"); }
    IOReturn reportBlockSize(UInt64 *out) override { *out = 512; return kIOReturnSuccess; }
    IOReturn reportMaxValidBlock(UInt64 *out) override { *out = ROOT_PAGES * 8 - 1; return kIOReturnSuccess; }
    IOReturn reportEjectability(bool *out) override { *out = false; return kIOReturnSuccess; }
    IOReturn reportRemovability(bool *out) override { *out = false; return kIOReturnSuccess; }
    IOReturn reportMediaState(bool *present, bool *changed) override {
        *present = true;
        if (changed) *changed = false;
        return kIOReturnSuccess;
    }
    IOReturn reportWriteProtection(bool *out) override { *out = true; return kIOReturnSuccess; }
    IOReturn getWriteCacheState(bool *out) override { *out = false; return kIOReturnSuccess; }
    IOReturn setWriteCacheState(bool) override { return kIOReturnUnsupported; }
    IOReturn doSynchronizeCache() override { return kIOReturnSuccess; }
    IOReturn doSynchronize(UInt64, UInt64, IOOptionBits) override { return kIOReturnSuccess; }
    IOReturn doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block, UInt64 count,
                              IOStorageAttributes *, IOStorageCompletion *completion) override {
        const UInt64 limit = ROOT_PAGES * 8;
        if (!buffer || !completion || !completion->action || !count || block >= limit || count > limit-block ||
            buffer->getLength() < count * 512) return kIOReturnBadArgument;
        if (buffer->getDirection() != kIODirectionIn) return kIOReturnNotWritable;
        UInt64 remaining = count * 512, copied = 0;
        IOReturn status = kIOReturnSuccess;
        IOLockLock(lock);
        while (remaining) {
            UInt64 pos = block * 512 + copied;
            unsigned off = pos % RO_PAGE;
            UInt64 bytes = remaining < RO_PAGE-off ? remaining : RO_PAGE-off;
            if (!fetch((uint32_t)(pos / RO_PAGE)) || buffer->writeBytes(copied, snapshot + off, bytes) != bytes) {
                status = kIOReturnIOError;
                break;
            }
            copied += bytes;
            remaining -= bytes;
        }
        IOLockUnlock(lock);
        denali_root_event(6, (unsigned)block, (unsigned)copied, (unsigned)status);
        completion->action(completion->target, completion->parameter, status, copied);
        return kIOReturnSuccess;
    }
};
OSDefineMetaClassAndStructors(DenaliTestDisk, IOBlockStorageDevice)

extern "C" void denali_root_start(void) {
    static unsigned attempted;
    unsigned requested = 0;
    if (!PE_parse_boot_argn("denali-tcg-root", &requested, sizeof(requested)) || requested != 1 ||
        __atomic_exchange_n(&attempted, 1, __ATOMIC_ACQ_REL)) return;
    OSReturn rc = OSKextLoadKextWithIdentifier("com.apple.iokit.IOStorageFamily");
    const OSSymbol *name = OSSymbol::withCString("IOBlockStorageDevice");
    parent = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
    if (name) name->release();
    denali_root_event(1, parent ? parent->getClassSize() : 0, sizeof(IOBlockStorageDevice), (unsigned)rc);
    if (rc != kOSReturnSuccess || !parent || parent->getClassSize() != sizeof(IOBlockStorageDevice)) return;
    if (!native_source_root_policies_load() || verified_root_policy_count != 1) {
        denali_root_event(2, 0, 0, 1);
        return;
    }
    const auto &p = verified_root_policies[0];
    const uint8_t uuid[16] = {0x14,0x55,0x49,0x72,0x1b,0x69,0x41,0x4a,0x94,0x89,0x32,0x68,0x6a,0x45,0x93,0x8f};
    if (vr_open(p.manifest, p.manifestBytes, verified_root_key, 1, &vr_xnu_crypto, &view) != VR_OK ||
        view.image_bytes != ROOT_PAGES * RO_PAGE || view.block_count != ROOT_PAGES || view.generation != 1 ||
        memcmp(view.volume_uuid, uuid, sizeof(uuid))) {
        denali_root_event(2, 0, 0, 2);
        return;
    }
    denali_root_event(2, (unsigned)view.generation, (unsigned)view.block_count, 0);
    lock = IOLockAlloc();
    if (!lock) return;
    unsigned opened = denali_tcg_open();
    denali_root_event(3, 0, 0, opened);
    if (opened || !fetch(0) || !fetch(ROOT_PAGES-1)) return;
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) panic("TCG disk: no class registration handle");
    base_init();
    disk_init();
    if (OSMetaClass::postModLoad(handle) != kOSReturnSuccess) panic("TCG disk: class registration failed");
    OSDictionary *matching = IOService::serviceMatching("IOPlatformExpertDevice");
    IOService *provider = matching ? IOService::waitForMatchingService(matching, 5000000000ULL) : nullptr;
    auto *disk = new DenaliTestDisk;
    if (!provider || !disk || !disk->init(static_cast<OSDictionary *>(nullptr)) ||
        !disk->attach(provider) || !disk->start(provider))
        panic("TCG disk: start failed");
    provider->release();
}
