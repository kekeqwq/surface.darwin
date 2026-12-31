/* Read-only Samsung NS1 for the Denali recovery environment.
 * Controller buffers are private to the one-request-at-a-time NVMe queue.
 * No caller-owned page is ever a PRP. Completion is outside the controller lock.
 */
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <IOKit/storage/IOStorageProtocolCharacteristics.h>

extern "C" bool denali_recovery_online(void);
extern "C" IOReturn denali_recovery_read(uint64_t, unsigned, void *);
extern "C" IOService *denali_recovery_disk(void);

class DenaliRecoveryDisk : public IOBlockStorageDevice {
    OSDeclareDefaultStructors(DenaliRecoveryDisk)
    static constexpr UInt64 sectors = 2000409264ULL;
public:
    bool start(IOService *provider) override;
    IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
    IOReturn doFormatMedia(UInt64) override { return kIOReturnNotWritable; }
    UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
    char *getVendorString() override { return const_cast<char *>("Samsung"); }
    char *getProductString() override { return const_cast<char *>("Denali NVMe NS1"); }
    char *getRevisionString() override { return const_cast<char *>("1"); }
    char *getAdditionalDeviceInfoString() override { return const_cast<char *>("Recovery read only"); }
    IOReturn reportBlockSize(UInt64 *size) override { *size=512; return kIOReturnSuccess; }
    IOReturn reportMaxValidBlock(UInt64 *end) override { *end=sectors-1; return kIOReturnSuccess; }
    IOReturn reportEjectability(bool *value) override { *value=false; return kIOReturnSuccess; }
    IOReturn reportRemovability(bool *value) override { *value=false; return kIOReturnSuccess; }
    IOReturn reportMediaState(bool *present,bool *changed) override {
        *present=denali_recovery_online();
        if (changed) *changed=false;
        return kIOReturnSuccess;
    }
    IOReturn reportWriteProtection(bool *ro) override { *ro=true; return kIOReturnSuccess; }
    IOReturn getWriteCacheState(bool *enabled) override { *enabled=false; return kIOReturnSuccess; }
    IOReturn setWriteCacheState(bool) override { return kIOReturnNotWritable; }
    IOReturn doSynchronizeCache() override {
        return denali_recovery_online() ? kIOReturnSuccess : kIOReturnNotReady;
    }
    IOReturn doSynchronize(UInt64,UInt64,IOOptionBits) override { return doSynchronizeCache(); }
    IOReturn doAsyncReadWrite(IOMemoryDescriptor *,UInt64,UInt64,
                              IOStorageAttributes *,IOStorageCompletion *) override;
};
OSDefineMetaClassAndStructors(DenaliRecoveryDisk,IOBlockStorageDevice)

bool DenaliRecoveryDisk::start(IOService *provider) {
    if (!denali_recovery_online() || !IOBlockStorageDevice::start(provider)) return false;
    OSDictionary *protocol=OSDictionary::withCapacity(2);
    OSString *location=OSString::withCString(kIOPropertyInternalKey);
    OSString *kind=OSString::withCString("PCI-Express");
    bool ready=protocol && location && kind &&
        protocol->setObject(kIOPropertyPhysicalInterconnectLocationKey,location) &&
        protocol->setObject(kIOPropertyPhysicalInterconnectTypeKey,kind) &&
        setProperty(kIOPropertyProtocolCharacteristicsKey,protocol);
    OSSafeReleaseNULL(kind);
    OSSafeReleaseNULL(location);
    OSSafeReleaseNULL(protocol);
    if (!ready) return false;
    registerService();
    return true;
}

IOReturn DenaliRecoveryDisk::doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block, UInt64 count,
                                              IOStorageAttributes *, IOStorageCompletion *completion) {
    if (!buffer || !completion || !completion->action || !count || block>=sectors ||
        count>sectors-block || buffer->getLength()<count*512) return kIOReturnBadArgument;
    if (buffer->getDirection()!=kIODirectionIn) return kIOReturnNotWritable;
    if (!denali_recovery_online()) return kIOReturnNotReady;
    void *page=IOMalloc(4096);
    if (!page) return kIOReturnNoMemory;
    IOReturn status=kIOReturnSuccess;
    UInt64 done=0;
    while (count) {
        const unsigned n=count>=8 ? 8 : unsigned(count);
        status=denali_recovery_read(block,n,page);
        if (status!=kIOReturnSuccess) break;
        const IOByteCount copied=buffer->writeBytes(done,page,n*512);
        done+=copied;
        if (copied!=n*512) { status=kIOReturnUnderrun; break; }
        count-=n;
        block+=n;
    }
    IOFree(page,4096);
    completion->action(completion->target,completion->parameter,status,done);
    return kIOReturnSuccess;
}

extern "C" IOService *denali_recovery_disk(void) {
    return new DenaliRecoveryDisk;
}
