// One auxiliary SystemOS over the read-only, synthetic TCG NVMe. Neither a system root nor a board driver.
#if !defined(DENALI_TCG_SYSTEM) || !defined(DENALI_TCG_ROOT) || !NATIVE_VERIFIED_BLOCK || !NATIVE_VERIFIED_POLICY_HANDOFF || !NATIVE_UFS_SOURCE_API
#error SystemOS requires the isolated signed TCG transport
#endif
#include "system_includes.inc"
#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/OSKextLib.h>
#include <mach/kmod.h>
#include <mach/machine.h>
#include "nvme_window.h"
#include "system_fixture.h"
#include "RootTransportLayout.h"
#include "RootDiagnostics.h"
#include "RootPublication.h"
#include "RootWindowRead.h"
#include "VerifiedTableCache.h"

static constexpr uint64_t mdBytes = 16ULL << 20, first = ROOT_LBA / 8, image = 256, pages = 712192;
static constexpr uint64_t table = image + pages, tablePages = pages / 128;
static_assert(ROOT_LBA == 32768 && ROOT_SECTORS == 5810176 && ROOT_PAGES == 718080 && tablePages == 5564);
static_assert(table + tablePages <= ROOT_PAGES && sizeof(fileHashes) == 47*32);
extern kmod_info_t g_kernel_kmod_info;
extern "C" {
extern unsigned long gPhysBase, gPhysSize;
extern volatile int native_apfs_load_status;
void base_init(void) __asm__("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
void window_init(void) __asm__("__GLOBAL__sub_I_virt_system.cpp");
bool native_source_root_policies_load(void);
__attribute__((noinline,used)) void denali_system_event(unsigned code, unsigned a, unsigned b, unsigned c) {
    __asm__ volatile("" : : "r"(code), "r"(a), "r"(b), "r"(c) : "memory");
}
__attribute__((noinline,used)) void denali_system_complete(const void *device, unsigned status, uint64_t bytes) {
    __asm__ volatile("" : : "r"(device), "r"(status), "r"(bytes) : "memory");
}
}
static const OSMetaClass *parent;
static UfsRootDiagnostics gRootDiagnostic;
static bool gRootDiagnosticEnabled;
static volatile unsigned progress;
static const char *volatile native_ufs_root_failure;
static IOLock *transport;
static bool online;
extern "C" void boot_progress_poll(void) { __atomic_fetch_add(&progress, 1u, __ATOMIC_RELAXED); }
extern "C" const OSMetaClass *native_source_storage_parent(void) {
    if (!parent) panic("SystemOS before IOStorageFamily");
    return parent;
}
static bool range(uint64_t *start, uint64_t *end, const char **) {
    if (!online) return false;
    *start = first; *end = first+ROOT_PAGES-1;
    return true;
}
extern "C" __attribute__((noinline,used)) IOReturn denali_system_read(unsigned lun, uint64_t lba, uint32_t count, void *dst) {
    if (!transport || lun || !dst || !count || count > kDataMax/4096 || lba < first) return kIOReturnBadArgument;
    const uint64_t pos = lba-first;
    if (!((pos == 0 && count == 1) || (pos >= image && pos <= table-count) ||
          (pos >= table && pos <= table+tablePages-count))) return kIOReturnBadArgument;
    IOLockLock(transport);
    unsigned rc = online ? RO_OK : RO_ARGUMENT;
    for (unsigned i = 0; !rc && i < count; i++)
        rc = denali_tcg_read(static_cast<uint32_t>(pos)+i, static_cast<uint8_t *>(dst)+4096*i);
    IOLockUnlock(transport);
    return rc == RO_OK ? kIOReturnSuccess : kIOReturnIOError;
}
#define hostRead4k denali_system_read
#define sp11NvmeRootRange range
#include "RootLayout.h"
#undef sp11NvmeRootRange
#include "system_window.inc"
#undef hostRead4k

static NativeUfsBlock *published;
static bool matches(const void *ptr, size_t bytes, const uint8_t expected[32]) {
    uint8_t digest[32];
    return vr_xnu_crypto.sha256(ptr, bytes, digest) && !memcmp(digest, expected, sizeof(digest));
}
// The independent host catalog walk supplies the 47 APFS logical file hashes. The plist is zero-extended to 4 KiB.
extern "C" __attribute__((noinline,used)) bool denali_system_verify(unsigned index, const void *ptr, unsigned length) {
    if (!ptr || index >= 47 || length != (index == 46 ? 4096u : 16384u)) return false;
    bool valid = matches(ptr, length, fileHashes+index*32);
    denali_system_event(20, index, length, valid);
    return valid;
}
static bool scratch(IORegistryEntry *map) {
    auto *property = OSDynamicCast(OSData, map->getProperty("RAMDisk"));
    if (!property || property->getLength() != 16 || map->getProperty("PackedRAMDisk")) return false;
    uint64_t region[2];
    memcpy(region, property->getBytesNoCopy(), sizeof(region));
    const uint64_t pa = region[0];
    if (region[1] != mdBytes || (pa & 4095) || pa < gPhysBase || mdBytes > gPhysSize || pa-gPhysBase > gPhysSize-mdBytes)
        return false;
    auto *raw = reinterpret_cast<const uint8_t *>(ml_static_ptovirt(pa));
    return raw && matches(raw, mdBytes, mdHash);
}
extern "C" void denali_system_start(void) {
    unsigned mode = 0;
    if (transport || !PE_parse_boot_argn("tcgsys", &mode, sizeof(mode)) || mode != 1) return;
    auto *map = IORegistryEntry::fromPath("/chosen/memory-map", gIODTPlane);
    if (!map || !scratch(map)) panic("TCG: invalid md0");
    map->release();
    const OSReturn rc = OSKextLoadKextWithIdentifier("com.apple.iokit.IOStorageFamily");
    const OSSymbol *base = OSSymbol::withCString("IOBlockStorageDevice");
    parent = base ? OSMetaClass::getMetaClassWithName(base) : nullptr;
    if (base) base->release();
    denali_system_event(1, unsigned(native_apfs_load_status), unsigned(rc), parent ? parent->getClassSize() : 0);
    if (rc || native_apfs_load_status || !parent || parent->getClassSize() != sizeof(IOBlockStorageDevice)) return;
    bool policies = native_source_root_policies_load();
    denali_system_event(2, policies, unsigned(verified_root_policy_count), unsigned(mdBytes));
    if (!policies || verified_root_policy_count != 3 || !(transport = IOLockAlloc())) return;
    unsigned status = denali_tcg_open();
    online = !status;
    denali_system_event(16, status, first, ROOT_PAGES);
    if (!online) return;
    RootLayout layout{};
    const char *reason = nullptr;
    if (!findRootLayout(&layout, &reason) || layout.manifestStatus || layout.windows != 1 || layout.objects != 1 ||
        layout.imageBytes != 4096*ROOT_PAGES || layout.userdataFirst != first || layout.userdataLast != first+ROOT_PAGES-1 ||
        !matches(gScratch, 4096, layoutHash)) return;
    const RootWindow &sys = layout.window[0], &policy = layout.object[0];
    if (strcmp(sys.name, "SystemOS") || strcmp(policy.name, "SystemOS.vroot") || sys.offset != image*4096 ||
        sys.size != pages*4096 || policy.offset != table*4096 || policy.size != tablePages*4096) return;
    const char *names[1] = {sys.name};
    UfsRootPlan plan{};
    if (ufsBuildRootPlan(names, 1, plan)) panic("SystemOS alone is not a system root");
    gRootObjects = 1; gRootObjectBase = first*4096; gRootObject[0] = policy;
    auto *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) return;
    base_init(); window_init();
    if (OSMetaClass::postModLoad(handle) != kOSReturnSuccess) return;
    auto *window = OSTypeAlloc(NativeUfsBlock);
    if (!window || !window->init(static_cast<OSDictionary *>(nullptr))) return;
    bool ready = window->configure(sys.name, first*4096+sys.offset, sys.size);
    denali_system_event(3, ready, gRootDiagnostic.verify, gVrootCache.count);
    if (!ready) { window->release(); return; }
    char uuid[37] = {};
    if (!window->signedVolumeUuid(uuid) || strcmp(uuid, SYSTEM_UUID)) return;
    auto *matching = IOService::serviceMatching("IOPlatformExpertDevice");
    auto *service = matching ? IOService::waitForMatchingService(matching, 5000000000ULL) : nullptr;
    if (!service || !window->attach(service) || !window->start(service)) return;
    service->release();
    bool ro = false;
    if (window->reportWriteProtection(&ro) || !ro) return;
    published = window;
    denali_system_event(4, 1, 1, 1);
}
extern "C" bool denali_system_ready(void) {
    if (!published) return false;
    auto *matching = IOService::serviceMatching("IOMedia");
    auto *properties = OSDictionary::withCapacity(1);
    auto *identity = OSString::withCString(SYSTEM_UUID);
    if (!matching || !properties || !identity || !properties->setObject("UUID", identity) ||
        !matching->setObject("IOPropertyMatch", properties)) return false;
    identity->release(); properties->release();
    auto *media = IOService::waitForMatchingService(matching, 10000000000ULL);
    if (!media) return false;
    media->release();
    return mediaWithUuidExists(SYSTEM_UUID, published);
}
extern "C" void denali_system_stop(void) {
    if (!transport) return;
    IOLockLock(transport);
    online = false;
    denali_tcg_close();
    denali_system_event(13, unsigned(native_ufs_verified_blocks), progress, unsigned(native_ufs_block_failures));
    denali_system_event(14, unsigned(gVrootCache.stats.hits), unsigned(gVrootCache.stats.reads), unsigned(gVrootCache.stats.failures));
    denali_system_event(15, unsigned(gWindowRequests), unsigned(gWindowBytes), unsigned(native_ufs_integrity_failures));
    IOLockUnlock(transport);
}
