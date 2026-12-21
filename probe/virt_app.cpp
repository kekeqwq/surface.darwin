// TCG unit of the signed, read-only App window. No MMIO, disk, store, OS window or root selection.
#if !defined(DENALI_TCG_APP) || !NATIVE_VERIFIED_BLOCK || !NATIVE_VERIFIED_POLICY_HANDOFF || !NATIVE_UFS_SOURCE_API
#error App window requires signed policy handoff in the isolated TCG test
#endif
#include "app_includes.inc"
#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/OSKextLib.h>
#include <mach/kmod.h>
#include <mach/machine.h>
#include "app_fixture.h"
#include "RootTransportLayout.h"
#include "RootDiagnostics.h"
#include "RootPublication.h"
#include "RootWindowRead.h"
#include "VerifiedTableCache.h"

extern kmod_info_t g_kernel_kmod_info;
extern "C" {
extern unsigned long gPhysBase, gPhysSize;
extern volatile int native_apfs_load_status;
void base_init(void) __asm__("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
void window_init(void) __asm__("__GLOBAL__sub_I_virt_app.cpp");
bool native_source_root_policies_load(void);
__attribute__((noinline,used)) void denali_app_event(unsigned code, unsigned a, unsigned b, unsigned c) {
    __asm__ volatile("" : : "r"(code), "r"(a), "r"(b), "r"(c) : "memory");
}
}
static constexpr uint64_t mdBytes = 16ULL<<20, windowBytes = 52ULL<<20, appTableBytes = windowBytes/128;
static constexpr uint64_t appStart = 1ULL<<20, tableStart = appStart+windowBytes, span = tableStart+(1ULL<<20);
static const uint8_t *memory;
static const OSMetaClass *parent;
static UfsRootDiagnostics gRootDiagnostic;
static bool gRootDiagnosticEnabled;
static volatile unsigned progress;
static const char *volatile native_ufs_root_failure;
extern "C" void boot_progress_poll(void) { __atomic_fetch_add(&progress, 1u, __ATOMIC_RELAXED); }
extern "C" const OSMetaClass *native_source_storage_parent(void) {
    if (!parent) panic("App before IOStorageFamily");
    return parent;
}

// The transport exposes only the manifest, the App image and App.vroot. Padding is inaccessible.
static bool appRange(uint64_t *first, uint64_t *last, const char **) {
    if (!memory) return false;
    *first = 0; *last = span/4096-1;
    return true;
}
extern "C" __attribute__((noinline,used)) IOReturn denali_app_read(unsigned lun, uint64_t lba, uint32_t blocks, void *dst) {
    if (!memory || lun || !dst || !blocks || blocks > kDataMax/4096 || lba > span/4096-blocks) return kIOReturnBadArgument;
    const uint64_t begin = lba*4096, end = begin+blocks*4096;
    if (!((!begin && blocks == 1) || (begin >= appStart && end <= tableStart) ||
          (begin >= tableStart && end <= tableStart+appTableBytes))) return kIOReturnBadArgument;
    memcpy(dst, memory+begin, blocks*4096);
    return kIOReturnSuccess;
}
#define hostRead4k denali_app_read
#define sp11NvmeRootRange appRange
#include "RootLayout.h"
#undef sp11NvmeRootRange
#include "app_window.inc"
#undef hostRead4k

static NativeUfsBlock *published;
static bool matches(const void *ptr, size_t bytes, const uint8_t expected[32]) {
    uint8_t digest[32];
    return vr_xnu_crypto.sha256(ptr, bytes, digest) && !memcmp(digest, expected, sizeof(digest));
}
static bool split(IORegistryEntry *map) {
    auto *property = OSDynamicCast(OSData, map->getProperty("RAMDisk"));
    if (!property || property->getLength() != 16 || map->getProperty("PackedRAMDisk")) return false;
    uint64_t region[2];
    memcpy(region, property->getBytesNoCopy(), sizeof(region));
    const uint64_t pa = region[0], bytes = region[1];
    if (bytes != mdBytes+span || (pa & 4095) || pa < gPhysBase || bytes > gPhysSize || pa-gPhysBase > gPhysSize-bytes)
        return false;
    auto *raw = reinterpret_cast<const uint8_t *>(ml_static_ptovirt(pa));
    if (!raw || !matches(raw, mdBytes, app_md_hash) || !matches(raw+mdBytes, 4096, app_layout_hash)) return false;
    region[1] = mdBytes;
    if (!map->setProperty("RAMDisk", region, sizeof(region))) return false;
    memory = raw+mdBytes;
    return true;
}
extern "C" void denali_app_start(void) {
    unsigned mode = 0;
    if (memory || !PE_parse_boot_argn("tcgapp", &mode, sizeof(mode)) || mode != 1) return;
    auto *map = IORegistryEntry::fromPath("/chosen/memory-map", gIODTPlane);
    if (!map || !split(map)) panic("App: invalid RAM ranges");
    map->release();
    const OSReturn rc = OSKextLoadKextWithIdentifier("com.apple.iokit.IOStorageFamily");
    const OSSymbol *base = OSSymbol::withCString("IOBlockStorageDevice");
    parent = base ? OSMetaClass::getMetaClassWithName(base) : nullptr;
    if (base) base->release();
    denali_app_event(1, unsigned(native_apfs_load_status), unsigned(rc), parent ? parent->getClassSize() : 0);
    if (rc || native_apfs_load_status || !parent || parent->getClassSize() != sizeof(IOBlockStorageDevice)) return;
    bool policies = native_source_root_policies_load();
    denali_app_event(2, policies, unsigned(verified_root_policy_count), unsigned(mdBytes));
    if (!policies || verified_root_policy_count != 3) return;
    RootLayout layout{};
    const char *reason = nullptr;
    if (!findRootLayout(&layout, &reason) || layout.manifestStatus || layout.windows != 1 || layout.objects != 1 ||
        layout.imageBytes != span || layout.userdataFirst || layout.userdataLast != span/4096-1) return;
    const RootWindow &app = layout.window[0], &table = layout.object[0];
    if (strcmp(app.name, "App") || strcmp(table.name, "App.vroot") || app.offset != appStart || app.size != windowBytes ||
        table.offset != tableStart || table.size != appTableBytes) return;
    // Explicitly reject this partial layout as a boot plan. Only the standalone child is under test.
    const char *names[1] = {app.name};
    UfsRootPlan plan{};
    if (ufsBuildRootPlan(names, 1, plan)) panic("App alone is not a system");
    gRootObjects = 1; gRootObjectBase = 0; gRootObject[0] = table;
    auto *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) return;
    base_init(); window_init();
    if (OSMetaClass::postModLoad(handle) != kOSReturnSuccess) return;
    auto *window = OSTypeAlloc(NativeUfsBlock);
    if (!window || !window->init(static_cast<OSDictionary *>(nullptr))) return;
    bool ready = window->configure(app.name, app.offset, app.size);
    denali_app_event(3, ready, gRootDiagnostic.verify, gVrootCache.count);
    if (!ready) { window->release(); return; }
    char uuid[37] = {};
    if (!window->signedVolumeUuid(uuid) || strcmp(uuid, APP_UUID)) return;
    auto *matching = IOService::serviceMatching("IOPlatformExpertDevice");
    auto *service = matching ? IOService::waitForMatchingService(matching, 5000000000ULL) : nullptr;
    if (!service || !window->attach(service) || !window->start(service)) return;
    service->release();
    bool ro = false;
    if (window->reportWriteProtection(&ro) || !ro) return;
    published = window;
    denali_app_event(4, 1, 1, 1);
}
extern "C" bool denali_app_ready(void) {
    if (!published) return false;
    auto *matching = IOService::serviceMatching("IOMedia");
    auto *properties = OSDictionary::withCapacity(1);
    auto *identity = OSString::withCString(APP_UUID);
    if (!matching || !properties || !identity || !properties->setObject("UUID", identity) ||
        !matching->setObject("IOPropertyMatch", properties)) return false;
    identity->release(); properties->release();
    auto *media = IOService::waitForMatchingService(matching, 10000000000ULL);
    if (!media) return false;
    media->release();
    return mediaWithUuidExists(APP_UUID, published);
}
extern "C" void denali_app_finish(void) {
    denali_app_event(13, unsigned(native_ufs_verified_blocks), progress, unsigned(native_ufs_block_failures));
    denali_app_event(14, unsigned(gVrootCache.stats.hits), unsigned(gVrootCache.stats.reads), unsigned(gVrootCache.stats.failures));
    denali_app_event(15, unsigned(gWindowRequests), unsigned(gWindowBytes), unsigned(native_ufs_integrity_failures));
}
