// Included only by the synthetic NativeUfs.cpp derivative. No physical transport or persistence.
#if !defined(DENALI_TCG_PAIR) || !NATIVE_VERIFIED_BLOCK || !NATIVE_VERIFIED_POLICY_HANDOFF || !NATIVE_UFS_SOURCE_API
#error TCG signed root pair only
#endif
#include "nvme_window.h"
#include "RootTransportLayout.h"
#include "RootPublication.h"
#include "RootWindowRead.h"
#include "VerifiedTableCache.h"

static_assert(ROOT_LBA == 32768 && ROOT_SECTORS == 262144 && ROOT_PAGES == 75 * 256);
static constexpr uint64_t firstPage = ROOT_LBA / 8;
static IOLock *readLock;
extern "C" __attribute__((noinline, used)) void denali_pair_event(uint64_t type, uint64_t a, uint64_t b, uint64_t c) {
    __asm__ volatile("" : : "r"(type), "r"(a), "r"(b), "r"(c) : "memory");
}
static bool hostBringUp(const char **why) {
    if (readLock || !(readLock = IOLockAlloc())) { *why = "TCG: single session"; return false; }
    unsigned status = denali_tcg_open();
    denali_pair_event(1, status, native_ufs_root_step, verified_root_policy_count);
    if (status) { *why = "TCG: invalid namespace"; return false; }
    return true;
}
static bool pairRange(uint64_t *first, uint64_t *last, const char **) {
    if (!readLock) return false;
    *first = firstPage;
    *last = firstPage + ROOT_PAGES - 1;
    return true;
}
static bool inside(uint64_t pos, unsigned pages, unsigned start, unsigned length) {
    return pos >= start && pages <= length && pos - start <= length - pages;
}
extern "C" __attribute__((noinline, used)) IOReturn denali_pair_read(unsigned lun, uint64_t lba, uint32_t pages, void *dst) {
    if (lun || !readLock || !dst || !pages || pages > kDataMax / 4096 || lba < firstPage) return kIOReturnBadArgument;
    const uint64_t pos = lba - firstPage;
    // Only the layout, two actual volumes and the exact external tables. Never alignment padding.
    if (!((!pos && pages == 1) || inside(pos, pages, 256, 10240) || inside(pos, pages, 41*256, 8192) ||
          inside(pos, pages, 73*256, 80) || inside(pos, pages, 74*256, 64))) return kIOReturnBadArgument;
    IOLockLock(readLock);
    unsigned status = RO_OK;
    for (unsigned i = 0; !status && i < pages; ++i)
        status = denali_tcg_read(static_cast<uint32_t>(pos) + i, static_cast<uint8_t *>(dst) + 4096*i);
    IOLockUnlock(readLock);
    return status == RO_OK ? kIOReturnSuccess : kIOReturnIOError;
}
#define hostRead4k denali_pair_read
#define sp11NvmeRootRange pairRange
#include "RootLayout.h"
#undef sp11NvmeRootRange
