/* Keep the partition bytes in their checked EFI allocation. Reconstitute only
 * the original GPT wrapper, then hand the immutable ranges to the XNU
 * disk-image entry point. The storage controller, disk and partitions are
 * all published by Apple's DiskImages stack. */
#include <IOKit/IOTypes.h>
extern "C" addr64_t kvtophys(vm_offset_t);
extern "C" void di_root_ramfile(IORegistryEntry *);
extern "C" bool denali_ramfile_attach(void);

namespace denalibase {
static unsigned char before[40*512], after[33*512];
static_assert(sizeof(prefix)==1536 && sizeof(suffix)==1024, "original GPT sector counts");
static_assert(sizeof(before)+count*512+sizeof(after)==blocks*512, "unexpected raw disk size");

static bool add_pages(IOAddressRange *list, unsigned &n, const void *p, unsigned bytes) {
    vm_offset_t va=reinterpret_cast<vm_offset_t>(p);
    while (bytes) {
        if (n>=16) return false;
        const addr64_t pa=kvtophys(va);
        const unsigned room=4096U-unsigned(va&4095U);
        const unsigned take=bytes<room ? bytes:room;
        if (!pa || kvtophys(va+take-1)!=pa+take-1) return false;
        list[n].address=pa;
        list[n].length=take;
        ++n;
        va+=take;
        bytes-=take;
    }
    return true;
}
}

extern "C" bool denali_ramfile_attach(void) {
    using namespace denalibase;
    if (root || !locate() || kvtophys(reinterpret_cast<vm_offset_t>(root))!=denali_image_address ||
        kvtophys(reinterpret_cast<vm_offset_t>(root)+count*512-1)!=denali_image_address+count*512-1)
        return false;
    memcpy(before,prefix,sizeof(prefix));
    memcpy(after,suffix,512);
    memcpy(after+sizeof(after)-512,suffix+512,512);
    IOAddressRange extents[16]={};
    unsigned n=0;
    if (!add_pages(extents,n,before,sizeof(before)) || n>=16) return false;
    extents[n].address=denali_image_address;
    extents[n++].length=count*512;
    if (!add_pages(extents,n,after,sizeof(after))) return false;
    UInt64 length=blocks*512, total=0;
    for (unsigned i=0;i<n;i++) total+=extents[i].length;
    if (total!=length) return false;
    IORegistryEntry *info=new IORegistryEntry;
    if (!info) return false;
    bool ready=info->init() && info->setProperty("boot-ramdmg-size",&length,sizeof(length)) &&
               info->setProperty("boot-ramdmg-extents",extents,n*sizeof(extents[0]));
    if (ready) di_root_ramfile(info);
    info->release();
    return ready;
}
