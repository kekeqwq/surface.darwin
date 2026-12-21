/* TCG only. The loader hands over ONE verified-by-fixture geometry: a 16 MiB
 * synthetic HFS+ md0 followed by a packed disposable 32 MiB APFS disk. Neither
 * represents a system image or authorizes media access. No NVMe or board hooks. */
#ifndef DENALI_TCG_APFS
#error "TCG scratch filesystems only"
#endif
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOBSD.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <libkern/OSKextLib.h>
#include <libkern/crypto/sha2.h>
#include <mach/kmod.h>
#include <mach/machine.h>
#include <machine/machine_routines.h>
#include <vm/vm_kern.h>
#include <pexpert/pexpert.h>
#include "apfs_fixture.h"
#include "start_data_disk.inc"

extern "C" {
extern unsigned long gPhysBase, gPhysSize;
extern volatile int native_apfs_load_status;
extern volatile uint32_t native_apfs_registered, native_ram_block_ready, native_ram_block_sparse;
extern volatile uint64_t native_ram_block_bytes;
extern uint8_t native_ram_block_seed_sha256[32];
void source_base_init(void) __asm__("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
void source_ram_init(void) __asm__("__GLOBAL__sub_I_NativeRamBlock.cpp");
__attribute__((noinline,used)) void denali_apfs_event(unsigned code, unsigned a, unsigned b, unsigned c) {
    __asm__ volatile("" : : "r"(code), "r"(a), "r"(b), "r"(c) : "memory");
}
}
extern kmod_info_t g_kernel_kmod_info;
static const OSMetaClass *parent;
static unsigned mode;
extern "C" const OSMetaClass *native_source_storage_parent(void) {
    if (!parent) panic("TCG APFS: IOStorageFamily not loaded");
    return parent;
}

// Never leave the trailing seed addressable through md0. Never offer both keys to NativeRamBlock.
static bool split_fixture(IORegistryEntry *map, uint64_t root[2]) {
    auto *descriptor = OSDynamicCast(OSData, map->getProperty("RAMDisk"));
    if (!descriptor || descriptor->getLength() != 16 || map->getProperty("PackedRAMDisk")) return false;
    uint64_t original[2];
    memcpy(original, descriptor->getBytesNoCopy(), sizeof(original));
    const uint64_t pa = original[0], bytes = original[1];
    const uint64_t first = 16ULL << 20, tail = encoded_size;
    if ((pa & 4095) || pa < gPhysBase || bytes > gPhysSize || pa - gPhysBase > gPhysSize - bytes ||
        !tail || tail > (4ULL << 20) || bytes != first + ((tail + 4095) & ~4095ULL)) return false;
    auto *raw = reinterpret_cast<const uint8_t *>(ml_static_ptovirt(pa));
    if (!raw || memcmp(raw + 1024, "H+\0\4", 4) || memcmp(raw + first, "DBRDISK1", 8)) return false;
    SHA256_CTX ctx;
    uint8_t digest[32];
    SHA256_Init(&ctx); SHA256_Update(&ctx, raw, bytes); SHA256_Final(digest, &ctx);
    if (memcmp(digest, fixture_hash, sizeof(digest))) return false;
    root[0] = pa; root[1] = first;
    uint64_t packed[2] = {pa + first, tail};
    map->removeProperty("RAMDisk");
    return !map->getProperty("RAMDisk") && map->setProperty("PackedRAMDisk", packed, sizeof(packed));
}

extern "C" void denali_apfs_start(void) {
    unsigned selected = 0;
    if (mode || !PE_parse_boot_argn("tcgapfs", &selected, sizeof(selected)) || !selected || selected > 2) return;
    const OSReturn rc = OSKextLoadKextWithIdentifier("com.apple.iokit.IOStorageFamily");
    denali_apfs_event(1, unsigned(native_apfs_load_status), native_apfs_registered, unsigned(rc));
    // The immediate VFS snapshot may precede APFS media matching. Also check
    // the live vfstable after publication and the mounted filesystem itself.
    if (rc || native_apfs_load_status) return;
    const OSSymbol *name = OSSymbol::withCString("IOBlockStorageDevice");
    parent = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
    if (name) name->release();
    denali_apfs_event(2, parent ? parent->getClassSize() : 0, sizeof(IOBlockStorageDevice), selected);
    if (!parent || parent->getClassSize() != sizeof(IOBlockStorageDevice)) return;
    auto *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) return;
    source_base_init(); source_ram_init();
    if (OSMetaClass::postModLoad(handle) != kOSReturnSuccess) return;
    OSDictionary *matching = IOService::serviceMatching("IOPlatformExpertDevice");
    auto *provider = matching ? IOService::waitForMatchingService(matching, 5000000000ULL) : nullptr;
    auto *map = IORegistryEntry::fromPath("/chosen/memory-map", gIODTPlane);
    uint64_t root[2] = {};
    if (!provider || !map || !split_fixture(map, root)) panic("TCG APFS: unexpected input");
    start_data_disk(provider);
    map->removeProperty("PackedRAMDisk");
    if (map->getProperty("PackedRAMDisk") || !map->setProperty("RAMDisk", root, sizeof(root))) panic("TCG APFS: md0 range");
    map->release(); provider->release();
    const bool valid = native_ram_block_ready && native_ram_block_sparse && native_ram_block_bytes == (32ULL << 20) &&
                       !memcmp(native_ram_block_seed_sha256, seed_hash, 32);
    denali_apfs_event(3, unsigned(root[1]), unsigned(native_ram_block_bytes), valid);
    if (valid) mode = selected;
}

// Observe the actual APFS volume even in the wrong-UUID case. Its publication is not selection.
extern "C" unsigned denali_apfs_published(void) {
    if (!mode) return 0;
    OSDictionary *matching = IOService::serviceMatching("IOMedia");
    auto *properties = OSDictionary::withCapacity(1);
    auto *wanted = OSString::withCString(volume_uuid[0]);
    if (!matching || !properties || !wanted || !properties->setObject("UUID", wanted) ||
        !matching->setObject("IOPropertyMatch", properties)) return 0;
    properties->release(); wanted->release();
    auto *media = IOService::waitForMatchingService(matching, 10000000000ULL);
    auto *name = media ? OSDynamicCast(OSString, media->getProperty(kIOBSDNameKey)) : nullptr;
    auto *identity = media ? OSDynamicCast(OSString, media->getProperty("UUID")) : nullptr;
    bool valid = name && name->getLength() && identity && !strcmp(identity->getCStringNoCopy(), volume_uuid[0]);
    denali_apfs_event(4, media != nullptr, name != nullptr, valid);
    if (media) media->release();
    return valid ? mode : 0;
}
