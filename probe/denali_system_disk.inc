/* Two types of cached sectors are usable, verbatim and verified-zero.
 * Any other sector must be supplied by a subsequent cache or a full disk.
 * The first missing LBA remains visible across subsequent requests. */
extern "C" IOService *denali_system_disk(void);
extern "C" void denali_missing_sector(unsigned, unsigned);
namespace denalisystem {
static const unsigned char *image;
static const unsigned char zero[4096]={};
static bool locate() {
    IORegistryEntry *node=IORegistryEntry::fromPath("/chosen/memory-map",gIODTPlane);
    if (!node) return false;
    OSData *data=OSDynamicCast(OSData,node->getProperty("DenaliSystem"));
    UInt64 spec[2]={};
    if (data && data->getLength()==sizeof(spec)) memcpy(spec,data->getBytesNoCopy(),sizeof(spec));
    node->release();
    if (spec[0]!=address || spec[1]!=bytes) return false;
    uintptr_t p=ml_static_ptovirt(address);
    if (!p || ml_static_ptovirt(address+bytes-4096)!=p+bytes-4096) return false;
    image=reinterpret_cast<const unsigned char *>(p);
    if (image[510]!=0x55 || image[511]!=0xaa || memcmp(image+512,"EFI PART",8)) return false;
    denali_base_note(0x1000U);
    return true;
}

static IOReturn read(IOMemoryDescriptor *dst,UInt64 block,UInt64 remaining,IOStorageCompletion *completion) {
    if (!dst || !completion || !completion->action || !remaining || block>=blocks ||
        remaining>blocks-block || dst->getLength()<remaining*512) return kIOReturnBadArgument;
    if (dst->getDirection()!=kIODirectionIn) return kIOReturnNotWritable;
    if (!image) return kIOReturnNotReady;
    UInt64 done=0;
    IOReturn status=kIOReturnSuccess;
    for (auto &run : runs) {
        if (!remaining) break;
        if (block<run.start || block-run.start>=run.count) continue;
        if (run.offset==-2) {
            denali_missing_sector((unsigned)block,(unsigned)remaining);
            status=kIOReturnIOError;
            break;
        }
        while (remaining && block-run.start<run.count) {
            const unsigned char *data=zero;
            UInt64 n=run.count-(block-run.start);
            if (n>remaining) n=remaining;
            if (run.offset==-1) {
                if (n>8) n=8;
            } else {
                if (n>256) n=256;
                UInt64 index=UInt64(run.offset)+(block-run.start);
                if (index>=bytes/512 || n>bytes/512-index) {
                    status=kIOReturnIOError;
                    break;
                }
                data=image+index*512;
            }
            IOByteCount copied=dst->writeBytes(done,data,n*512);
            done+=copied;
            if (copied!=n*512) {
                status=kIOReturnUnderrun;
                break;
            }
            remaining-=n;
            block+=n;
        }
        if (status!=kIOReturnSuccess) break;
    }
    if (remaining && status==kIOReturnSuccess) status=kIOReturnIOError;
    completion->action(completion->target,completion->parameter,status,done);
    return kIOReturnSuccess;
}
}
