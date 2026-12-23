/* Private QEMU-only publisher. No root selection, writes or physical transport. */
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <libkern/OSKextLib.h>
#include <mach/kmod.h>
#include "nvme_composite_window.h"

extern kmod_info_t g_kernel_kmod_info;
extern "C" void base_init(void) __asm__("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
extern "C" void disk_init(void) __asm__("__GLOBAL__sub_I_virt_composite_disk.cpp");
extern "C" unsigned denali_composite_guest_read(uint32_t, void *);
static const OSMetaClass *parent;
static IOLock *lock;
static uint8_t snapshot[RO_PAGE];
static constexpr UInt64 blocks = (UInt64)COMPOSITE_APFS_PAGES*8;

extern "C" const OSMetaClass *native_source_storage_parent(void) {
    if (!parent) panic("TCG composite: IOStorageFamily not loaded");
    return parent;
}

extern "C" __attribute__((noinline,used)) void denali_composite_media(unsigned stage, unsigned value, unsigned status) {
    IOLog("TCG composite media: stage=%u value=%u status=%u\n", stage, value, status);
}

class DenaliCompositeDisk final : public IOBlockStorageDevice {
    OSDeclareDefaultStructors(DenaliCompositeDisk)
public:
    IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
    IOReturn doFormatMedia(UInt64) override { return kIOReturnNotWritable; }
    UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
    char *getVendorString() override { return const_cast<char *>("Denali"); }
    char *getProductString() override { return const_cast<char *>("C2Composite"); }
    char *getRevisionString() override { return const_cast<char *>("1"); }
    char *getAdditionalDeviceInfoString() override { return const_cast<char *>("TCG read-only APFS window"); }
    IOReturn reportBlockSize(UInt64 *out) override { *out = 512; return kIOReturnSuccess; }
    IOReturn reportMaxValidBlock(UInt64 *out) override { *out = blocks-1; return kIOReturnSuccess; }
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
        if (!buffer || !completion || !completion->action || !count || block >= blocks || count > blocks-block ||
            buffer->getLength() < count*512) return kIOReturnBadArgument;
        if (buffer->getDirection() != kIODirectionIn) return kIOReturnNotWritable;
        UInt64 copied = 0, total = count*512;
        IOReturn status = kIOReturnSuccess;
        IOLockLock(lock);
        while (copied < total) {
            UInt64 pos = block*512 + copied, off = pos % RO_PAGE;
            UInt64 len = total-copied < RO_PAGE-off ? total-copied : RO_PAGE-off;
            if (denali_composite_guest_read((uint32_t)(pos/RO_PAGE), snapshot) ||
                buffer->writeBytes(copied, snapshot+off, len) != len) {
                status = kIOReturnIOError;
                break;
            }
            copied += len;
        }
        IOLockUnlock(lock);
        completion->action(completion->target, completion->parameter, status, copied);
        return kIOReturnSuccess;
    }
};
OSDefineMetaClassAndStructors(DenaliCompositeDisk, IOBlockStorageDevice)

// Retain the published device for this single, terminal TCG boot.
static IOService *g_disk;
extern "C" const char *denali_composite_bsd_name(void) {
    if (!g_disk) return nullptr;
    // Data volume UUID from the pinned composite fixture's read-only inventory.
    // The whole-store BSD node can be valid yet is not a Data volume selector.
    constexpr char data_uuid[] = "AC324734-2ADC-48E5-BCB1-180829A0C903";
    auto *match = IOService::serviceMatching("IOMedia");
    auto *props = OSDictionary::withCapacity(1);
    auto *uuid = OSString::withCString(data_uuid);
    const bool selected = match && props && uuid && props->setObject("UUID", uuid) &&
                          match->setObject("IOPropertyMatch", props);
    if (uuid) uuid->release();
    if (props) props->release();
    if (!selected) { if (match) match->release(); return nullptr; }
    auto *media = IOService::waitForMatchingService(match, 10000000000ULL);
    if (!media) { denali_composite_media(43, 0, 0); return nullptr; }
    auto *provider = media->getProvider();
    for (unsigned depth = 0; provider && provider != g_disk && depth < 16; ++depth)
        provider = provider->getProvider();
    auto *bsd_object = media->copyProperty("BSD Name");
    auto *bsd = OSDynamicCast(OSString, bsd_object);
    static char name[32];
    name[0] = '\0';
    if (provider == g_disk && bsd && bsd->getLength() && bsd->getLength() < sizeof(name))
        strlcpy(name, bsd->getCStringNoCopy(), sizeof(name));
    denali_composite_media(43, provider == g_disk, bsd ? bsd->getLength() : 0);
    if (bsd_object) bsd_object->release();
    media->release();
    denali_composite_media(4, name[0] != '\0', 0);
    return name[0] ? name : nullptr;
}

extern "C" unsigned denali_composite_publish(void) {
    extern volatile int native_apfs_load_status;
    extern volatile uint32_t native_apfs_registered;
    const OSReturn rc = OSKextLoadKextWithIdentifier("com.apple.iokit.IOStorageFamily");
    denali_composite_media(37, (unsigned)native_apfs_load_status, native_apfs_registered);
    denali_composite_media(38, (unsigned)rc, 0);
    if (rc || native_apfs_load_status) return 1;
    const OSSymbol *name = OSSymbol::withCString("IOBlockStorageDevice");
    parent = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
    if (name) name->release();
    denali_composite_media(1, parent ? parent->getClassSize() : 0, sizeof(IOBlockStorageDevice));
    if (!parent || parent->getClassSize() != sizeof(IOBlockStorageDevice)) return 1;
    lock = IOLockAlloc();
    if (!lock) return 2;

    auto *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) return 3;
    base_init();
    disk_init();
    if (OSMetaClass::postModLoad(handle) != kOSReturnSuccess) return 4;

    auto *match = IOService::serviceMatching("IOPlatformExpertDevice");
    auto *provider = match ? IOService::waitForMatchingService(match, 5000000000ULL) : nullptr;
    if (!provider) return 5;
    auto *disk = new DenaliCompositeDisk;
    const bool inited = disk && disk->init(static_cast<OSDictionary *>(nullptr));
    const bool attached = inited && disk->attach(provider);
    const bool started = attached && disk->start(provider);
    denali_composite_media(30, started, attached);
    if (started) {
        g_disk = disk;
        disk->registerService();
    } else {
        if (attached) disk->detach(provider);
        if (disk) disk->release();
    }
    provider->release();
    return started ? 0 : 6;
}
