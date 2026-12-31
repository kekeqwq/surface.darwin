/* The only nonzero sectors outside the signed APFS range are the original
 * protective MBR, primary GPT and its backup from this same Apple image.
 * The build supplies those five sectors privately. There is no physical I/O.
 */
#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/c++/OSData.h>

extern "C" uintptr_t ml_static_ptovirt(uintptr_t);
extern "C" IOService *denali_base_disk(void);
extern "C" void denali_base_note(unsigned);

namespace denalibase {
static constexpr UInt64 first=40, count=3608576, blocks=first+count+33;
static const unsigned char zeros[512]={};
static const unsigned char *root;
static unsigned seen;
static void note(unsigned flag) {
    if (!(__atomic_fetch_or(&seen,flag,__ATOMIC_RELAXED)&flag)) denali_base_note(flag);
}
static bool locate() {
    IORegistryEntry *node=IORegistryEntry::fromPath("/chosen/memory-map",gIODTPlane);
    if (!node) return false;
    OSData *data=OSDynamicCast(OSData,node->getProperty("DenaliBase"));
    UInt64 spec[2]={};
    if (data && data->getLength()==sizeof(spec)) memcpy(spec,data->getBytesNoCopy(),sizeof(spec));
    node->release();
    if (spec[0]!=denali_image_address || spec[1]!=count*512) return false;
    const uintptr_t address=ml_static_ptovirt(spec[0]);
    if (!address || ml_static_ptovirt(spec[0]+spec[1]-4096)!=address+spec[1]-4096) return false;
    const unsigned char *p=reinterpret_cast<const unsigned char *>(address);
    if (memcmp(p+32,"NXSB",4) || memcmp(p,nx_prefix,64)) return false;
    root=p;
    note(1);
    return true;
}
static IOReturn read(IOMemoryDescriptor *dst,UInt64 block,UInt64 remaining,
                     IOStorageCompletion *completion) {
    if (!dst || !completion || !completion->action || !remaining ||
        block>=blocks || remaining>blocks-block || dst->getLength()<remaining*512)
        return kIOReturnBadArgument;
    if (dst->getDirection()!=kIODirectionIn) return kIOReturnNotWritable;
    if (!root) return kIOReturnNotReady;
    UInt64 done=0;
    IOReturn status=kIOReturnSuccess;
    while (remaining) {
        const unsigned char *p=zeros;
        UInt64 n=1;
        if (block>=first && block<first+count) {
            const UInt64 available=first+count-block;
            n=remaining<available ? remaining : available;
            if (n>256) n=256;
            p=root+(block-first)*512;
            note(block==first ? 8U : 16U);
        } else if (block<3) {
            p=prefix+block*512;
            note(2);
        } else if (block==first+count || block==blocks-1) {
            p=suffix+(block==blocks-1 ? 512 : 0);
            note(4);
        }
        const IOByteCount copied=dst->writeBytes(done,p,n*512);
        done+=copied;
        if (copied!=n*512) { status=kIOReturnUnderrun; break; }
        remaining-=n;
        block+=n;
    }
    completion->action(completion->target,completion->parameter,status,done);
    return kIOReturnSuccess;
}
}

class DenaliBaseDisk : public IOBlockStorageDevice {
    OSDeclareDefaultStructors(DenaliBaseDisk)
public:
    bool start(IOService *provider) override;
    IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
    IOReturn doFormatMedia(UInt64) override { return kIOReturnNotWritable; }
    UInt32 doGetFormatCapacities(UInt64 *,UInt32) const override { return 0; }
    char *getVendorString() override { return const_cast<char *>("Denali"); }
    char *getProductString() override { return const_cast<char *>("BaseSystem"); }
    char *getRevisionString() override { return const_cast<char *>("1"); }
    char *getAdditionalDeviceInfoString() override { return const_cast<char *>("Memory read only"); }
    IOReturn reportBlockSize(UInt64 *size) override { *size=512; return kIOReturnSuccess; }
    IOReturn reportMaxValidBlock(UInt64 *end) override { *end=denalibase::blocks-1; return kIOReturnSuccess; }
    IOReturn reportEjectability(bool *value) override { *value=false; return kIOReturnSuccess; }
    IOReturn reportRemovability(bool *value) override { *value=false; return kIOReturnSuccess; }
    IOReturn reportMediaState(bool *present,bool *changed) override {
        *present=denalibase::root!=nullptr;
        if (changed) *changed=false;
        return kIOReturnSuccess;
    }
    IOReturn reportWriteProtection(bool *ro) override { *ro=true; return kIOReturnSuccess; }
    IOReturn getWriteCacheState(bool *enabled) override { *enabled=false; return kIOReturnSuccess; }
    IOReturn setWriteCacheState(bool) override { return kIOReturnNotWritable; }
    IOReturn doSynchronizeCache() override { return kIOReturnSuccess; }
    IOReturn doSynchronize(UInt64,UInt64,IOOptionBits) override { return kIOReturnSuccess; }
    IOReturn doAsyncReadWrite(IOMemoryDescriptor *dst,UInt64 block,UInt64 count,
                              IOStorageAttributes *,IOStorageCompletion *completion) override {
        return denalibase::read(dst,block,count,completion);
    }
};
OSDefineMetaClassAndStructors(DenaliBaseDisk,IOBlockStorageDevice)

bool DenaliBaseDisk::start(IOService *provider) {
    if (!denalibase::locate() || !IOBlockStorageDevice::start(provider)) return false;
    OSDictionary *protocol=OSDictionary::withCapacity(2);
    OSString *location=OSString::withCString(kIOPropertyExternalKey);
    OSString *kind=OSString::withCString(kIOPropertyInterconnectRAMKey);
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
extern "C" IOService *denali_base_disk(void) { return new DenaliBaseDisk; }
