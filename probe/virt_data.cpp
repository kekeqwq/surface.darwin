/* TCG test only. Not a generic disk driver or a Surface boot candidate. No board service.
 * Hand the real NativeRamBlock a single disposable store through the SP11 C queue core.
 * The only permitted mutations are a fixed sequence on an exact synthetic fixture. */
#ifndef DENALI_TCG_DATA
#error "only build this with the synthetic Data profile"
#endif
#include <IOKit/IOLib.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/OSKextLib.h>
#include <libkern/crypto/sha2.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
extern "C" {
#include "sp11_nvme_core.h"
#include "data_fixture.h"
extern volatile uint32_t native_ram_block_ready, native_ram_block_sparse;
extern volatile uint32_t native_data_persist_state, native_data_persist_header, native_data_write_back;
extern volatile uint64_t native_ram_block_bytes, native_ram_block_resident_bytes, native_data_persist_present;
extern volatile uint64_t native_data_persist_errors, native_data_flushes, native_data_flush_blocks;
extern uint8_t native_ram_block_seed_sha256[32];
void base_init(void) __asm__("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
void ram_init(void) __asm__("__GLOBAL__sub_I_NativeRamBlock.cpp");
// This synthetic non-filesystem seed has no APFS UUID. Expose the existing member, not a replacement implementation.
void attach_store(IOBlockStorageDevice *) __asm__("__ZN14NativeRamBlock11attachStoreEv");
__attribute__((noinline, used)) void denali_data_event(unsigned kind, unsigned a, unsigned b, unsigned c) {
    IOLog("TCG Data: %u %u %u %u\n", kind, a, b, c);
}
}
extern kmod_info_t g_kernel_kmod_info;

namespace {
constexpr unsigned First = 32768, Sectors = 131072, Pages = 64, Blocks = Pages + 2, Page = 4096;
constexpr unsigned Lbas = Blocks * 8;
static const OSMetaClass *parent;
static unsigned mode, started;
static thread_t owner;
static sp11_nvme_ctrl ctrl;
static volatile uint32_t *cfg, *bar;
static IOBufferMemoryDescriptor *dma;
static uint8_t scratch[Blocks * Page];
static bool enabled, qualified, opened, failed;
static unsigned position;

// A fixed, finite script, not a generic authorization for this partition. 66 denotes a synchronization.
static const unsigned createOps[] = {1, Blocks, 0, Blocks, 2, 3, 65, Blocks, 1, Blocks};
static const unsigned faultOps[] = {4, Blocks};
bool permit(unsigned op) {
    if (failed || !opened || current_thread() != owner) return false;
    if ((mode == 1 && position < sizeof(createOps)/sizeof(unsigned) && createOps[position] == op) ||
        (mode == 3 && position < sizeof(faultOps)/sizeof(unsigned) && faultOps[position] == op)) {
        ++position;
        return true;
    }
    failed = true;
    return false;
}

// Keep the mappings and any DMA allocation pinned for the lifetime of this one-shot emulator instance.
volatile uint32_t *map(uint64_t pa, unsigned length) {
    auto *desc = IOMemoryDescriptor::withPhysicalAddress(pa, length, kIODirectionInOut);
    auto *mapping = desc ? desc->map(kIOMapInhibitCache) : nullptr;
    return mapping ? reinterpret_cast<volatile uint32_t *>(mapping->getVirtualAddress()) : nullptr;
}
void fence() { __asm__ volatile("dsb sy" ::: "memory"); }
uint32_t load(void *, uint32_t off) { uint32_t v = bar[off/4]; fence(); return v; }
void store(void *, uint32_t off, uint32_t value) { bar[off/4] = value; fence(); }
void coherent(void *, uint64_t, size_t) { fence(); }
uint64_t now(void *) {
    uint64_t ticks = 0, ns = 0;
    clock_get_uptime(&ticks);
    absolutetime_to_nanoseconds(ticks, &ns);
    return ns / 1000;
}
void delay(void *, uint32_t us) { IODelay(us); }
bool same(uint32_t sector, uint32_t count, const uint8_t digest[32]) {
    if (!count || count > Lbas || sp11_nvme_read(&ctrl, sector, count, scratch)) return false;
    SHA256_CTX ctx;
    uint8_t actual[32];
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, scratch, count * 512);
    SHA256_Final(actual, &ctx);
    return !memcmp(actual, digest, 32);
}
bool tables() { return same(0, 34, primary_hash) && same(Sectors - 33, 33, backup_hash); }
unsigned inspect(bool alternate) {
    // QEMU virt highmem=off, 00:03.0. Never invoke the board ECAM probe or its MMIO accessors.
    cfg = map(0x3f018000, Page);
    if (!cfg || cfg[0] != 0x00101b36 || (cfg[2] >> 8) != 0x010802 || cfg[5]) return 1;
    uint32_t low = cfg[4], base = low & ~15u;
    if ((low & 7) != 4 || (base & 0x1fff) || base < 0x10000000 || base > 0x3eff0000 - 0x2000) return 2;
    bar = map(base, 0x2000);
    if (!bar) return 3;
    constexpr unsigned size = SP11_NVME_ARENA_BYTES;
    dma = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,
        (IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous, size, 0xfffff000ULL);
    if (!dma || dma->prepare() != kIOReturnSuccess) return 4;
    IOByteCount span = 0;
    uint64_t pa = dma->getPhysicalSegment(0, &span, kIOMemoryMapperNone);
    auto *ptr = static_cast<uint8_t *>(dma->getBytesNoCopy());
    if (!ptr || pa < 0x40000000 || pa > 0x80000000 - size || span < size || (pa & (Page-1))) return 5;
    cfg[1] = (cfg[1] & 0xffff) | 0x406;
    fence();
    enabled = true;
    if ((cfg[1] & 0x406) != 0x406 || ((load(nullptr, 4) & 15) != 0)) return 6;
    const sp11_nvme_ops ops = {nullptr, nullptr, nullptr, load, store, coherent, coherent, now, delay};
    if (sp11_nvme_init(&ctrl, &ops, ptr, pa, size, nullptr)) return 7;
    if (strcmp(ctrl.model, "QEMU NVMe Ctrl") || strcmp(ctrl.serial, "C2DataOnly") ||
        ctrl.total_lbas != Sectors || ctrl.lba_bytes != 512 || ctrl.max_transfer_bytes != 131072) return 8;
    if (!tables()) return 9;
    if (sp11_nvme_parse_gpt(&ctrl) || ctrl.gpt_part_count != 1 || ctrl.gpt_parts[0].entry_1based != 7 ||
        ctrl.gpt_parts[0].first_lba != First || ctrl.gpt_parts[0].last_lba != First + Lbas - 1 ||
        ctrl.gpt_parts[0].is_apfs || ctrl.allow_write) return 10;
    // Even the reset case requires the full synthetic window to be blank. No reset on a resumed store.
    if (mode == 1 ? !same(First, Lbas, empty_hash) :
        (!same(First, Lbas, committed_hash) && (mode != 2 || !same(First, Lbas, interrupted_hash)))) return 11;
    if (alternate && mode != 2) return 12;
    if (sp11_nvme_arm_write_fence(&ctrl, 7, false, mode != 2) || ctrl.write_first_lba != First ||
        ctrl.write_last_lba != First + Lbas - 1 || ctrl.allow_write != (mode != 2)) return 13;
    qualified = true;
    return 0;
}
void close() {
    qualified = opened = ctrl.allow_write = ctrl.fence_armed = false;
    unsigned stopped = 0;
    if (enabled) {
        store(nullptr, SP11_NVME_REG_CC, 0);
        for (unsigned i = 0; i < 100000; ++i) {
            if (!(load(nullptr, SP11_NVME_REG_CSTS) & SP11_NVME_CSTS_RDY)) { stopped = 1; break; }
            IODelay(10);
        }
        cfg[1] = cfg[1] & 0xfffb;
        fence();
        if (cfg[1] & 4) stopped = 0;
    }
    denali_data_event(9, (unsigned)ctrl.writes, (unsigned)ctrl.flushes, stopped);
}
}

extern "C" const OSMetaClass *native_source_storage_parent(void) {
    if (!parent) panic("TCG Data: no storage family");
    return parent;
}
extern "C" unsigned native_ufs_store_mode(void) { return qualified && current_thread() == owner ? 2 : 0; }
extern "C" unsigned native_ufs_store_gpt_check(void) {
    if (!native_ufs_store_mode() || failed || !tables()) { failed = true; return 1; }
    return 0;
}
extern "C" int native_ufs_store_open(uint64_t blocks, uint64_t *first, const char **why) {
    if (why) *why = "not a synthetic store";
    if (!native_ufs_store_mode() || failed || opened || blocks != Blocks || !first) return 0;
    *first = First / 8;
    opened = true;
    return 1;
}
extern "C" int native_ufs_store_read(uint64_t block, uint32_t n, void *dest) {
    if (current_thread() != owner || failed || !opened || !n || !dest || block >= Blocks || n > Blocks-block) return 0;
    if (sp11_nvme_read(&ctrl, First + block*8, n*8, dest)) failed = true;
    return !failed;
}
extern "C" int native_ufs_store_write(uint64_t block, uint32_t n, const void *src) {
    if (block >= Blocks || n != 1 || !src || !permit((unsigned)block)) return 0;
    if (sp11_nvme_write(&ctrl, First + block*8, 8, src)) failed = true;
    return !failed;
}
extern "C" int native_ufs_store_write_cached(uint64_t block, uint32_t n, const void *src) {
    // The pinned SP11 C core is stronger than this contract: every Write sets FUA.
    return native_ufs_store_write(block, n, src);
}
extern "C" int native_ufs_store_sync(void) {
    if (!permit(Blocks)) return 0;
    if (mode == 3 || sp11_nvme_flush(&ctrl)) failed = true; // mode 3: fail BEFORE bitmap publication.
    return !failed;
}

namespace {
struct Result { unsigned calls; IOReturn status; UInt64 bytes; };
void complete(void *opaque, void *, IOReturn status, UInt64 bytes) {
    auto *r = static_cast<Result *>(opaque);
    ++r->calls; r->status = status; r->bytes = bytes;
}
// Test the actual NativeRamBlock virtual requests and callbacks. No filesystem or synthetic success completions.
bool request(IOBlockStorageDevice *disk, unsigned sector, unsigned n, unsigned fill = 0, bool reject = false) {
    unsigned bytes = n * 512;
    auto *mem = IOBufferMemoryDescriptor::withCapacity(bytes, fill ? kIODirectionOut : kIODirectionIn);
    if (!mem) return false;
    auto *p = static_cast<uint8_t *>(mem->getBytesNoCopy());
    memset(p, (int)(fill ? fill : 0xee), bytes);
    Result result = {};
    IOStorageCompletion completion = {&result, complete, nullptr};
    IOReturn rc = disk->doAsyncReadWrite(mem, sector, n, nullptr, &completion);
    bool ok = !rc && result.calls == 1 && !result.status && result.bytes == bytes;
    if (sector == Pages*8) ok = rc == kIOReturnBadArgument && !result.calls;
    else if (reject) ok = !rc && result.calls == 1 && result.status == kIOReturnIOError && !result.bytes;
    else if (!fill && ok) {
        for (unsigned i = 0; i < bytes; ++i) {
            unsigned at = sector + i / 512;
            unsigned expected = at == 7 || at == 8 ? 0xa5 : at == 511 ? 0xc3 : at < 8 ? 0x35 : at >= 504 ? 0x6c : 0;
            if (p[i] != expected) { ok = false; break; }
        }
    }
    mem->release();
    denali_data_event(5, sector, n, ok ? fill : ~0u);
    return ok;
}
bool exercise(IOBlockStorageDevice *disk) {
    if (!request(disk, 512, 1, 0xdf)) return false;
    if (mode == 1 && (!request(disk, 7, 2, 0xa5) || !request(disk, 511, 1, 0xc3) || disk->doSynchronize(0, 0, 0)))
        return false;
    if (!request(disk, 0, 24) || !request(disk, 504, 8) || disk->doSynchronize(0, 0, 0)) return false;
    if (mode == 3) {
        if (!request(disk, 16, 8, 0xb7) || disk->doSynchronize(0, 0, 0) != kIOReturnIOError ||
            !request(disk, 24, 8, 0xd9, true)) return false;
        return failed && position == 2 && native_data_persist_state == 5 && native_data_persist_errors == 1;
    }
    return !failed && position == (mode == 1 ? 10u : 0u) && native_data_persist_present == 3 && !native_data_persist_errors;
}
}
extern "C" void denali_data_start(void) {
    unsigned reset = 0;
    if (__atomic_exchange_n(&started, 1, __ATOMIC_ACQ_REL) || !PE_parse_boot_argn("denali-tcg-data", &mode, sizeof(mode)) ||
        !mode || mode > 3 || (PE_parse_boot_argn("data-reset", &reset, sizeof(reset)) && reset != 1) ||
        reset != (mode == 1 ? 1u : 0u)) return;
    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    OSData *mark = chosen ? OSDynamicCast(OSData, chosen->getProperty("denali-virt-data")) : nullptr;
    const uint32_t tag = 1;
    bool ok = mark && mark->getLength() == 4 && !memcmp(mark->getBytesNoCopy(), &tag, sizeof(tag));
    if (chosen) chosen->release();
    if (!ok) return;
    owner = current_thread();
    OSReturn rc = OSKextLoadKextWithIdentifier("com.apple.iokit.IOStorageFamily");
    const OSSymbol *name = OSSymbol::withCString("IOBlockStorageDevice");
    parent = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
    if (name) name->release();
    denali_data_event(1, parent ? parent->getClassSize() : 0, sizeof(IOBlockStorageDevice), (unsigned)rc);
    if (rc != kOSReturnSuccess || !parent || parent->getClassSize() != sizeof(IOBlockStorageDevice)) return;
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) return;
    base_init();
    ram_init();
    if (OSMetaClass::postModLoad(handle) != kOSReturnSuccess) return;
    OSDictionary *matching = IOService::serviceMatching("IOPlatformExpertDevice");
    IOService *provider = matching ? IOService::waitForMatchingService(matching, 5000000000ULL) : nullptr;
    auto *disk = OSDynamicCast(IOBlockStorageDevice, OSMetaClass::allocClassWithName("NativeRamBlock"));
    if (!provider || !disk || !disk->init(static_cast<OSDictionary *>(nullptr)) || !disk->attach(provider) ||
        !disk->start(provider)) return;
    provider->release();
    bool alternate = !memcmp(native_ram_block_seed_sha256, foreign_hash, 32);
    if (!native_ram_block_ready || !native_ram_block_sparse || native_ram_block_bytes != Pages*Page ||
        (!alternate && memcmp(native_ram_block_seed_sha256, seed_hash, 32))) return;
    denali_data_event(2, (unsigned)native_ram_block_bytes, (unsigned)native_ram_block_resident_bytes, alternate);
    unsigned code = inspect(alternate);
    denali_data_event(3, mode, code, (unsigned)ctrl.reads);
    if (!code) {
        attach_store(disk);
        denali_data_event(4, native_data_persist_state, native_data_persist_header, native_data_write_back);
        if (!alternate && !failed && opened && native_data_write_back && native_data_persist_state == (mode == 1 ? 3u : 2u)) {
            ok = exercise(disk);
            denali_data_event(6, native_data_persist_state, (unsigned)native_data_flushes, (unsigned)native_data_flush_blocks);
            denali_data_event(7, position, (unsigned)native_data_persist_errors, ok);
        }
    }
    close();
}
