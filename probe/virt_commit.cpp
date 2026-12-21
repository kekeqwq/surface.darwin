/* QEMU-only APFS store. This is NOT a physical controller implementation.
 * All requests must be for one ephemeral GPT fixture. The complete pre-boot
 * window is compared to the per-boot ADT digest before arming a write fence.
 * No callbacks use arbitrary devices, partitions, transfer sizes or MMIO bases. */
#if !defined(DENALI_TCG_COMMIT) || !defined(DENALI_TCG_APFS)
#error "synthetic TCG store only"
#endif
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <kern/clock.h>
#include <libkern/crypto/sha2.h>
#include <pexpert/pexpert.h>
extern "C" {
#include "sp11_nvme_core.h"
#include "commit_fixture.h"
extern volatile uint32_t native_data_persist_state, native_data_write_back;
extern volatile uint64_t native_data_persist_errors, native_ram_block_failures;
extern uint8_t native_ram_block_seed_sha256[32];
__attribute__((noinline,used)) void denali_commit_event(unsigned kind, unsigned a, unsigned b, unsigned c) {
    __asm__ volatile("" : : "r"(kind), "r"(a), "r"(b), "r"(c) : "memory");
}
}
namespace {
constexpr unsigned First = 32768, Sectors = 131072, Page = 4096, Pages = 8192, Blocks = Pages + 2, Lbas = Blocks * 8;
static volatile uint32_t *cfg, *bar;
static sp11_nvme_ctrl ctrl;
static IOBufferMemoryDescriptor *dma;
static IOLock *lock;
static uint8_t scratch[SP11_NVME_DATA_MAX], known[Page], pending[Page];
static bool enabled, qualified, opened, failed;
static unsigned phase, started, headerStep, writtenPages;

// Reuse only the verified virt_data QEMU MMIO, DMA and initialization sequence.
#include "commit_bus.inc"

struct Locked {
    Locked() { IOLockLock(lock); }
    ~Locked() { IOLockUnlock(lock); }
};
bool matches(const void *data, unsigned n, const uint8_t *expected) {
    uint8_t digest[32];
    SHA256_CTX hash;
    SHA256_Init(&hash); SHA256_Update(&hash, data, n); SHA256_Final(digest, &hash);
    return !memcmp(digest, expected, 32);
}
unsigned inspect(const uint8_t expected[32]) {
    unsigned rc = controller();
    if (rc) return rc;
    uint8_t digest[32];
    SHA256_CTX hash;
    SHA256_Init(&hash);
    for (unsigned offset = 0; offset < Lbas;) {
        unsigned n = Lbas-offset;
        if (n > sizeof(scratch)/512) n = sizeof(scratch)/512;
        if (sp11_nvme_read(&ctrl, First+offset, n, scratch)) return 11;
        if (!offset && phase == 2) {
            if (!matches(scratch, Page, header_hash)) return 12;
            memcpy(known, scratch+Page, Page);
            bool any = false;
            for (unsigned i = 0; i < Page; ++i) {
                if (i >= Pages/8 && known[i]) return 13;
                if (known[i]) any = true;
            }
            if (!any) return 14;
            headerStep = 4;
        }
        SHA256_Update(&hash, scratch, n * 512);
        offset += n;
    }
    SHA256_Final(digest, &hash);
    if (memcmp(digest, expected, 32) || (phase == 1 && memcmp(digest, blank_hash, 32))) return 15;
    if (sp11_nvme_arm_write_fence(&ctrl, 7, false, true) || ctrl.write_first_lba != First ||
        ctrl.write_last_lba != First+Lbas-1 || !ctrl.allow_write || !ctrl.fence_armed) return 16;
    qualified = true;
    return 0;
}

bool acceptWrite(unsigned block, unsigned n, const uint8_t *src) {
    if (headerStep < 4) {
        // First boot only: zero bitmap, Flush, exact generation-1 header, Flush.
        if (phase != 1 || n != 1) return false;
        if (headerStep == 0 && block == 1 && matches(src, Page, zero_hash)) { ++headerStep; return true; }
        if (headerStep == 2 && block == 0 && matches(src, Page, header_hash)) { ++headerStep; return true; }
        return false;
    }
    if (!block) return false;
    if (block == 1) {
        if (n != 1) return false;
        bool gained = false;
        for (unsigned i = 0; i < Page; ++i) {
            if ((known[i] & src[i]) != known[i] || (src[i] & ~(known[i] | pending[i]))) return false;
            if (src[i] != known[i]) gained = true;
        }
        if (!gained) return false;
        memcpy(known, src, Page);
    } else {
        for (unsigned k = block-2; k < block-2+n; ++k) pending[k>>3] |= uint8_t(1u << (k & 7));
    }
    return true;
}
}

extern "C" unsigned denali_commit_begin(void) {
    unsigned reset = 0, fua = 0;
    if (__atomic_exchange_n(&started, 1, __ATOMIC_ACQ_REL) || !PE_parse_boot_argn("tcgcommit", &phase, sizeof(phase)) ||
        (phase != 1 && phase != 2) || !PE_parse_boot_argn("data-fua", &fua, sizeof(fua)) || fua != 1 ||
        (PE_parse_boot_argn("data-reset", &reset, sizeof(reset)) && reset != 1) || reset != (phase == 1 ? 1u : 0u) ||
        memcmp(native_ram_block_seed_sha256, expected_seed, 32)) return 0;
    auto *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    auto *tag = chosen ? OSDynamicCast(OSData, chosen->getProperty("denali-store-sha256")) : nullptr;
    const bool marked = tag && tag->getLength() == 32 && !chosen->getProperty("ephemeral-storage");
    uint8_t expected[32];
    if (marked) memcpy(expected, tag->getBytesNoCopy(), sizeof(expected));
    if (chosen) chosen->release();
    if (!marked || !(lock = IOLockAlloc())) return 0;
    Locked guard;
    unsigned rc = inspect(expected);
    denali_commit_event(1, phase, rc, unsigned(ctrl.reads));
    return rc ? 0 : phase;
}
extern "C" unsigned native_ufs_store_mode(void) {
    if (!lock) return 0;
    Locked guard;
    return qualified && !failed ? 2 : 0;
}
extern "C" unsigned native_ufs_store_gpt_check(void) {
    if (!lock) return 1;
    Locked guard;
    if (!qualified || failed || !tables()) { failed = true; return 1; }
    return 0;
}
extern "C" int native_ufs_store_open(uint64_t blocks, uint64_t *first, const char **why) {
    if (!lock) return 0;
    Locked guard;
    if (why) *why = "wrong synthetic APFS store";
    if (!qualified || failed || opened || blocks != Blocks || !first) { failed = true; return 0; }
    *first = First / 8;
    opened = true;
    return 1;
}
extern "C" int native_ufs_store_read(uint64_t block, uint32_t n, void *dst) {
    if (!lock) return 0;
    Locked guard;
    if (!qualified || !opened || failed || !dst || block >= Blocks || !n || n > 32 || n > Blocks-block ||
        ctrl.reads >= 4096 || sp11_nvme_read(&ctrl, First + block*8, n*8, dst)) failed = true;
    return !failed;
}
extern "C" int native_ufs_store_write(uint64_t block, uint32_t n, const void *src) {
    if (!lock) return 0;
    Locked guard;
    if (!qualified || !opened || failed || !src || block >= Blocks || !n || n > 32 || n > Blocks-block ||
        ctrl.writes >= 2048 || writtenPages+n > 4096 || !acceptWrite(unsigned(block), n, static_cast<const uint8_t *>(src)) ||
        sp11_nvme_write(&ctrl, First + block*8, n*8, src)) { failed = true; return 0; }
    writtenPages += n;
    return 1;
}
extern "C" int native_ufs_store_write_cached(uint64_t, uint32_t, const void *) {
    panic("TCG APFS store: cached write forbidden");
}
extern "C" int native_ufs_store_sync(void) {
    if (!lock) return 0;
    Locked guard;
    if (!qualified || !opened || failed || phase != 1 || (headerStep != 1 && headerStep != 3) ||
        sp11_nvme_flush(&ctrl)) { failed = true; return 0; }
    ++headerStep;
    return 1;
}
extern "C" void denali_commit_stop(void) {
    if (!lock) return;
    Locked guard;
    if (qualified) {
        if (!opened || headerStep != 4 || native_data_write_back || native_data_persist_errors ||
            native_ram_block_failures || ctrl.refused || ctrl.dead || failed || sp11_nvme_flush(&ctrl)) failed = true;
        for (unsigned i = 0; i < Page; ++i) if (pending[i] & ~known[i]) failed = true;
    }
    denali_commit_event(2, native_data_persist_state, failed, writtenPages);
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
    // DMA and mappings remain pinned until the virtual machine exits, even on failure.
    denali_commit_event(3, unsigned(ctrl.writes), unsigned(ctrl.flushes), stopped);
}
