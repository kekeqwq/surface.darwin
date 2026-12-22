/* Private QEMU-only publisher. No root selection, writes or physical transport. */
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <libkern/OSKextLib.h>
#include <mach/kmod.h>
struct vfstable {
    const void *vfc_vfsops;
    char vfc_name[16];
    int vfc_typenum;
    int vfc_refcount;
    int vfc_flags;
    void *vfc_mountroot;
    struct vfstable *vfc_next;
};
extern struct vfstable *vfsconf;
extern "C" void mount_list_lock(void);
extern "C" void mount_list_unlock(void);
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

extern "C" unsigned denali_composite_publish(void) {
    OSReturn rc = OSKextLoadKextWithIdentifier("com.apple.iokit.IOStorageFamily");
    const OSSymbol *name = OSSymbol::withCString("IOBlockStorageDevice");
    parent = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
    if (name) name->release();
    denali_composite_media(1, parent ? parent->getClassSize() : 0, (unsigned)rc);
    if (rc != kOSReturnSuccess || !parent || parent->getClassSize() != sizeof(IOBlockStorageDevice)) return 1;
    lock = IOLockAlloc();
    if (!lock) return 2;
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
   
    if (!handle) return 3;
    base_init();
    disk_init();
   
    if (OSMetaClass::postModLoad(handle) != kOSReturnSuccess) return 4;
    auto *match = IOService::serviceMatching("IOPlatformExpertDevice");
    auto *provider = match ? IOService::waitForMatchingService(match, 5000000000ULL) : nullptr;
   
    if (!provider) return 5;
    auto *disk = new DenaliCompositeDisk;
    bool inited = disk && disk->init(static_cast<OSDictionary *>(nullptr));
    bool attached = inited && disk->attach(provider);
    bool started = attached && disk->start(provider);
    if (!started) { if (attached) disk->detach(provider); if (disk) disk->release(); provider->release(); return 6; }
    disk->registerService();
    denali_composite_media(1, 7, 0);
    IOService *media = nullptr;
    for (unsigned attempt = 0; attempt < 200 && !media; ++attempt) {
        auto *iter = disk->getChildIterator(gIOServicePlane);
        while (iter) {
            auto *driver = OSDynamicCast(IOService, iter->getNextObject());
            if (!driver) break;
            auto *candidate = driver->getChildEntry(gIOServicePlane);
            if (!candidate || !candidate->metaCast("IOMedia")) continue;
            auto *size = OSDynamicCast(OSNumber, candidate->getProperty("Size"));
            if (size && size->unsigned64BitValue() == blocks*512 && candidate->getProperty("Whole") == kOSBooleanTrue &&
                candidate->getProperty("Writable") == kOSBooleanFalse) {
                denali_composite_media(2, COMPOSITE_APFS_PAGES, 0);
                media = OSDynamicCast(IOService, candidate);
            }
        }
        if (iter) iter->release();
        if (!media) IODelay(100000);
    }
    if (!media) { if (disk) disk->release(); provider->release(); return 8; }
    OSReturn apfs_rc = OSKextLoadKextWithIdentifier("com.apple.filesystems.apfs");
    unsigned registered = 0, scanned = 0, first = 0;
    for (unsigned attempt = 0; attempt < 100 && !registered; ++attempt) {
        scanned = 0;
        mount_list_lock();
        for (struct vfstable *entry = vfsconf; entry; entry = entry->vfc_next) {
            if (!scanned) first = (unsigned char)entry->vfc_name[0];
            if (!strncmp(entry->vfc_name, "apfs", sizeof(entry->vfc_name))) registered++;
            if (++scanned > 64) break;
        }
        mount_list_unlock();
        if (!registered) IODelay(100000);
    }
    denali_composite_media(3, registered, scanned | (first << 8) | ((unsigned)apfs_rc << 16));
    bool probed = false;
    for (unsigned attempt = 0; attempt < 200 && !probed; ++attempt) {
        auto *iter = media->getChildIterator(gIOServicePlane);
        while (iter) {
            auto *child = OSDynamicCast(IOService, iter->getNextObject());
            if (child) { denali_composite_media(4, 1, 0); probed = true; break; }
        }
        if (iter) iter->release();
        if (!probed) IODelay(100000);
    }
    if (disk) disk->release();
    provider->release();
    return probed ? 0 : 9;
}
