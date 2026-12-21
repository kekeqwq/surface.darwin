// Only in the DEVELOPMENT, single-vCPU TCG publisher. No physical devices or writable windows.
#if !DEVELOPMENT || !defined(DENALI_TCG_TRIAD) || !defined(DENALI_TCG_ROOT) || !NATIVE_VERIFIED_BLOCK || \
    !NATIVE_VERIFIED_POLICY_HANDOFF || !NATIVE_UFS_SOURCE_API || !defined(__arm64__)
#error fixed read-only triad only
#endif
#include "nvme_window.h"
#include "RootTransportLayout.h"
#include "RootPublication.h"
#include "RootWindowRead.h"
#include "VerifiedTableCache.h"
#include "triad_layout.inc"

static_assert(ROOT_LBA == 32768 && ROOT_SECTORS == 34447360 && ROOT_PAGES == 4297728);
static_assert(10 + 1 + 27644 + 5564 + 104 + 8192 < 0xae00, "leave room for GPT, tables and bounded metadata I/O");
static constexpr uint64_t firstPage = ROOT_LBA / 8;
static IOLock *readLock;
static bool live;
extern "C" void denali_triad_stop(void);
extern "C" __attribute__((noinline, used)) void denali_triad_event(uint64_t type, uint64_t a, uint64_t b, uint64_t c) {
    __asm__ volatile("" : : "r"(type), "r"(a), "r"(b), "r"(c) : "memory");
}
static bool hostBringUp(const char **why) {
    if (readLock || verified_root_policy_count != 3 || !(readLock = IOLockAlloc())) {
        *why = "TCG: one three-header session required";
        return false;
    }
    unsigned status = denali_tcg_open();
    live = !status;
    denali_triad_event(1, status, native_ufs_root_step, verified_root_policy_count);
    if (status) *why = "TCG: invalid triad namespace";
    return live;
}
static bool triadRange(uint64_t *first, uint64_t *last, const char **) {
    if (!live || !readLock) return false;
    *first = firstPage;
    *last = firstPage + ROOT_PAGES - 1;
    return true;
}
static bool triadInside(uint64_t pos, unsigned pages, unsigned start, unsigned length) {
    return pos >= start && pages <= length && pos - start <= length - pages;
}
extern "C" __attribute__((noinline, used)) IOReturn denali_triad_read(unsigned lun, uint64_t lba, uint32_t pages, void *dst) {
    if (lun || !readLock || !dst || !pages || pages > kDataMax / 4096 || lba < firstPage) return kIOReturnBadArgument;
    const uint64_t pos = lba - firstPage;
    // One manifest or a range inside exactly one image or external table; exclude alignment gaps.
    if (!((!pos && pages == 1) || triadInside(pos, pages, 256, 3538432) || triadInside(pos, pages, 3538688, 712192) ||
          triadInside(pos, pages, 4250880, 13312) || triadInside(pos, pages, 4264192, 27644) ||
          triadInside(pos, pages, 4291840, 5564) || triadInside(pos, pages, 4297472, 104))) return kIOReturnBadArgument;
    IOLockLock(readLock);
    unsigned status = live ? RO_OK : RO_ARGUMENT;
    for (unsigned i = 0; !status && i < pages; ++i)
        status = denali_tcg_read(static_cast<uint32_t>(pos) + i, static_cast<uint8_t *>(dst) + 4096*i);
    if (!status && !pos) {
        uint8_t digest[32];
        if (!vr_xnu_crypto.sha256(dst, 4096, digest) || !vrootSame(digest, triadLayout, 32)) status = RO_ENTRY;
    }
    IOLockUnlock(readLock);
    return status == RO_OK ? kIOReturnSuccess : kIOReturnIOError;
}
#define hostRead4k denali_triad_read
#define sp11NvmeRootRange triadRange
#include "RootLayout.h"
#undef sp11NvmeRootRange
