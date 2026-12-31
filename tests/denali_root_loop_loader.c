/* Host-only replay of the pinned field loader. The allocated buffer contains
 * bytes for comparison only. No jump, no firmware calls, no physical addresses. */
#include "denali_parser_host.h"
#include "denali_head_attrs.h"
#include <inttypes.h>

#define CopyMem memcpy
#define SIZE_KC 0x8804000
#define SIZE_TC 451264
#define BASE_PA UINT64_C(0x880004000)

#include "field-entry.inc"
static unsigned char image[SIZE_KC], cache[SIZE_TC], tree[ADT_LIMIT];
static EFI_MEMORY_ATTRIBUTE_PROTOCOL attr;
static UINT64 start, extent, reject, pages[2048];
static unsigned reads, locations, expected, visits;
static const UINT64 offsets[] = {
#include "offsets.inc"
};

static EFI_STATUS EFIAPI get(EFI_MEMORY_ATTRIBUTE_PROTOCOL *self, EFI_PHYSICAL_ADDRESS page, UINT64 n, UINT64 *flags) {
    assert(self == &attr && n == EFI_PAGE_SIZE && (page & 4095) == 0);
    assert(page >= start && page - start <= extent - 4096);
    if (!reject) {
        assert(reads < sizeof(pages)/sizeof(*pages));
        pages[reads] = page - start;
    }
    reads++;
    *flags = page == reject ? EFI_MEMORY_RP : 0;
    return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI locate(EFI_GUID *guid, VOID *key, VOID **out) {
    const EFI_GUID id = EFI_MEMORY_ATTRIBUTE_PROTOCOL_GUID;
    assert(memcmp(guid, &id, sizeof id) == 0 && key == NULL && out && !*out);
    locations++;
    *out = &attr;
    return EFI_SUCCESS;
}

static int verify_bytes(UINT64 Address, UINT64 HeadSize) {
    EFI_BOOT_SERVICES bs = {.LocateProtocol = locate};
    EFI_BOOT_SERVICES *gBS = &bs;
    EFI_STATUS Status = EFI_SUCCESS;
    struct denali_head_attrs HeadAttrs;
    UINTN ShadowLine = 0;
    attr.GetMemoryAttributes = get;
    locations = reads = 0;
#include "field-compare.inc"
    return 1;
Fail:
    assert(ShadowLine && Status == EFI_COMPROMISED_DATA);
    return 0;
}

static int replay(const unsigned char *Image, UINTN ImageSize, const unsigned char *Tree, UINTN TreeSize,
                  const unsigned char *TrustCaches, UINTN TrustCacheSize) {
    UINT64 Address = start, WindowSize = 0;
    UINTN Offset = 0, Index, RamdiskOffset = MAX_UINTN, TrustCacheOffset = MAX_UINTN, ShadowLine = 0;
    UINTN AddonOffset = MAX_UINTN, PolicyOffset = MAX_UINTN, ExcludedOffset = MAX_UINTN, ExcludedCapacity = 0;
    UINTN InputsOffset = MAX_UINTN;
    const VOID *Addon = NULL, *Policies = NULL;
    BOOLEAN KeepPacked = FALSE;
    KERNEL Kernel;
    LAYOUT Layout;
    EFI_STATUS Status = ParseKernel(Image, ImageSize, &Kernel);
    if (EFI_ERROR(Status)) return 0;
    if (!AdtNode(Tree, TreeSize, &Offset, 0, 3, &RamdiskOffset, &TrustCacheOffset, &AddonOffset, &PolicyOffset,
                 &WindowSize, &KeepPacked, &ExcludedOffset, &ExcludedCapacity, &InputsOffset)) return 0;
    if (Offset != TreeSize || WindowSize != (UINT64_C(6)<<30) || KeepPacked ||
        ExcludedOffset == MAX_UINTN || ExcludedCapacity != 64 || InputsOffset != MAX_UINTN ||
        RamdiskOffset != MAX_UINTN || AddonOffset != MAX_UINTN || PolicyOffset != MAX_UINTN ||
        TrustCacheOffset > TreeSize || TreeSize-TrustCacheOffset < 16 || !IsZeroBuffer(Tree+TrustCacheOffset, 16) ||
        !ValidTrustCaches(TrustCaches, TrustCacheSize)) return 0;
#include "field-layout.inc"
    PlaceImage(Address, &Kernel, TreeSize, 0, TrustCacheSize, 0, 0, &Layout);
    UINT64 Used = Layout.Used, HeadSize = ALIGN_VALUE(Used + DARWIN_WINDOW_RESERVE(WindowSize), EFI_PAGE_SIZE);
    UINT64 Allocated = extent, ArgsAddress = Layout.Args, TreeAddress = Layout.Tree, TrustCacheAddress = Layout.TrustCache;
#include "field-copy.inc"
    assert(HeadSize == extent);
    assert(BASE_PA + (Kernel.Entry - Kernel.Base) == UINT64_C(0x884b98488));
    assert(BASE_PA + ArgsAddress - Address == UINT64_C(0x888808000));
    assert(Copied == 136986624 && sizeof(offsets)/sizeof(offsets[0]) == 67);
    if (!verify_bytes(Address, HeadSize)) return 0;
    expected = reads;
    visits = locations;
    assert(expected == 2*visits);
    return 1;
Fail:
    assert(ShadowLine && Status == EFI_COMPROMISED_DATA);
    return 0;
}

int main(int argc, char **argv) {
    assert(argc == 7);
    extent = 243761152;
    void *mem = NULL;
    assert(!posix_memalign(&mem, 16384, extent) && mem);
    start = (UINT64)(UINTN)mem;
    assert(bytes(argv[1], image, sizeof image) == SIZE_KC);
    assert(bytes(argv[2], cache, sizeof cache) == SIZE_TC);
    UINTN n = bytes(argv[3], tree, sizeof tree);
    assert(n == 11592);
    assert(replay(image, SIZE_KC, tree, n, cache, SIZE_TC));
    unsigned char *raw = mem;
    for (unsigned i = 0; i < sizeof(offsets)/sizeof(offsets[0]); ++i) {
        assert(offsets[i] < SIZE_KC);
        raw[offsets[i]] ^= 1;
        assert(!verify_bytes(start, extent));
        raw[offsets[i]] ^= 1;
    }
    assert(verify_bytes(start, extent));
    for (unsigned i = 0; i < expected; ++i) {
        reject = start + pages[i];
        assert(!verify_bytes(start, extent));
    }
    reject = 0;
    assert(verify_bytes(start, extent));
    assert(!replay(image, SIZE_KC-1, tree, n, cache, SIZE_TC));
    assert(!replay(image, SIZE_KC, tree, n-1, cache, SIZE_TC));
    assert(!replay(image, SIZE_KC, tree, n, cache, SIZE_TC-1));
    for (int i = 4; i < argc; ++i) {
        assert(bytes(argv[i], image, sizeof image) == SIZE_KC);
        assert(!replay(image, SIZE_KC, tree, n, cache, SIZE_TC));
    }
    free(mem);
    printf("%u %u\n", visits, expected);
    for (unsigned i = 0; i < expected; ++i) printf("%" PRIu64 "\n", (uint64_t)pages[i]);
    return 0;
}
