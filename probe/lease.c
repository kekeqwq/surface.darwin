/* Denali P1: one reversible pre-EBS allocation. Not a loader. No payload,
 * command line, runtime services, storage, direct framebuffer or device I/O.
 * In particular the claimed range is never dereferenced, even on success. */
#include "map.h"
#include <Uefi.h>
#include <BootVideo.h>

#define OFFSET UINT64_C(0x4000) /* MH_FILESET base modulo DarwinBoot's 2 MiB block */
#define IMAGE_LIMIT (256u * 1024u)
#define HZ 19200000u
#define SAMPLE_US 50000u
#ifdef P1_TCG
/* Only in the temporary test executable. No guest input selects the bank. */
#define BANK UINT64_C(0x48000000)
#define LIMIT UINT64_C(0x60000000)
#define WANT (UINT64_C(256) << 20)
#define LABEL "TCG"
#define HOLD_US 1000000u
#else
#define BANK DENALI_BASE
#define LIMIT DENALI_END
#define WANT REQUEST
#define LABEL "DENALI"
#define HOLD_US 10000000u
#endif
#define PAGES (WANT / EFI_PAGE_SIZE)
_Static_assert(EFI_PAGE_SIZE == 4096 && sizeof(EFI_MEMORY_DESCRIPTOR) == 40 &&
               offsetof(EFI_MEMORY_DESCRIPTOR, PhysicalStart) == 8 &&
               offsetof(EFI_MEMORY_DESCRIPTOR, NumberOfPages) == 24 &&
               offsetof(EFI_MEMORY_DESCRIPTOR, Attribute) == 32, "map prefix");
_Static_assert(EfiConventionalMemory == 7 && EFI_MEMORY_WB == 8 &&
               EFI_MEMORY_DESCRIPTOR_VERSION == 1 && sizeof(UINTN) == 8, "memory ABI");
_Static_assert(WANT % GRANULE == 0 && OFFSET < GRANULE && OFFSET % 4096 == 0 &&
               LIMIT - BANK >= WANT + OFFSET, "window geometry");

/* The only BaseMemoryLib operation needed by the pinned BootVideo.h. */
VOID *EFIAPI ZeroMem(VOID *p, UINTN n) {
    volatile UINT8 *b = p;
    while (n--) *b++ = 0;
    return p;
}

static EFI_GUID graphics = EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID;
static _Alignas(8) UINT8 descriptors[MAP_BYTES];
static UINT8 *volatile buffer = descriptors; /* PE DIR64 relocation */
extern const UINT8 __ImageBase[];

typedef struct {
    UINTN bytes, stride, key;
    UINT32 version;
} Map;
typedef struct {
    UINT64 base, available, attr;
    UINTN stride, maps, held, restored;
    EFI_STATUS alloc, release;
} Trial;

static int platform(UINT64 el, UINT64 midr, UINT64 hz) {
    if (el != 4 || hz != HZ) return 0;
#ifdef P1_TCG
    return midr == 0x414fd0b1;
#else
    return midr == 0x512f0011 || midr == 0x511f0011;
#endif
}

/* Firmware controls the stride and the descriptor order. P0's observer checks
 * geometry, integer overflow and overlap of the entire map, not just RAM. Its
 * rounded free-space estimate is deliberately NOT used for placement here. */
static int sample(EFI_BOOT_SERVICES *bs, const UINT64 *video, Map *m) {
    m->bytes = MAP_BYTES;
    m->stride = m->key = m->version = 0;
    struct observation ignored;
    UINT8 *p = buffer;
    return p == descriptors &&
           bs->GetMemoryMap(&m->bytes, (EFI_MEMORY_DESCRIPTOR *)p, &m->key,
                            &m->stride, &m->version) == EFI_SUCCESS &&
           observe(descriptors, m->bytes, m->stride, m->version, DENALI_END,
                   video[0], video[1], &ignored);
}

/* A stricter contract than either adjacent-range coalescing or a sparse
 * window: the entire request must fit ONE write-back conventional descriptor.
 * Refuse its whole span on GOP aliasing. Keep the fileset's low 21 bits. */
static void choose(const Map *m, const UINT64 *video, Trial *t) {
    for (UINTN i = 0; i < m->bytes; i += m->stride) {
        const UINT8 *p = descriptors + i;
        UINT64 lo = le64(p+8), hi = lo + (le64(p+24) << 12), attr = le64(p+32);
        if ((UINT32)le64(p) != EfiConventionalMemory || !(attr & EFI_MEMORY_WB) ||
            (attr & ~UINT64_C(0x1f)) || hi <= BANK || lo >= LIMIT ||
            (lo < video[0] + video[1] && video[0] < hi)) continue;
        if (lo < BANK) lo = BANK;
        if (hi > LIMIT) hi = LIMIT;
        UINT64 start = ((lo + GRANULE - 1) & ~(GRANULE - 1)) + OFFSET;
        if (start >= hi || hi - start < t->available ||
            (hi - start == t->available && start >= t->base)) continue;
        t->base = start;
        t->available = hi - start;
        t->attr = attr;
    }
}

static int covers(const Map *m, const Trial *t, UINT32 type) {
    if (m->stride != t->stride) return 0;
    for (UINTN i = 0; i < m->bytes; i += m->stride) {
        const UINT8 *p = descriptors + i;
        UINT64 lo = le64(p+8), hi = lo + (le64(p+24) << 12);
        if (lo <= t->base && t->base + WANT <= hi)
            return (UINT32)le64(p) == type && le64(p+32) == t->attr;
    }
    return 0;
}

static int disjoint(const Trial *t, const VOID *ptr, UINTN size) {
    UINTN address = (UINTN)ptr;
    return size <= MAX_UINTN - address && (address >= t->base + WANT || address + size <= t->base);
}

/* Never guess ownership on a nonconforming AllocateAddress result. Once an
 * exact allocation succeeds there is exactly one FreePages, even if the map
 * call fails or the next map is untrustworthy. No logging inside the lease. */
static const char *lease(EFI_BOOT_SERVICES *bs, const UINT64 *video, Trial *t) {
    Map before, held, after;
    if (!sample(bs, video, &before)) return "MAP";
    t->maps = 1;
    t->stride = before.stride;
    choose(&before, video, t);
    if (t->available < WANT) return "SHORT";
    if (!disjoint(t, __ImageBase, IMAGE_LIMIT) || !disjoint(t, descriptors, MAP_BYTES) ||
        !disjoint(t, &before, sizeof(before)) || !disjoint(t, t, sizeof(*t)) ||
        !disjoint(t, bs, sizeof(*bs))) return "ALIAS";
    EFI_PHYSICAL_ADDRESS address = t->base;
    t->alloc = bs->AllocatePages(AllocateAddress, EfiLoaderCode, PAGES, &address);
    if (t->alloc != EFI_SUCCESS) return "DECLINED";
    if (address != t->base) return "WRONG-ADDRESS";
    int middle = sample(bs, video, &held);
    t->maps += middle;
    t->held = middle && held.key != before.key && covers(&held, t, EfiLoaderCode);
    t->release = bs->FreePages(address, PAGES);
    int final = sample(bs, video, &after);
    t->maps += final;
    t->restored = final && after.key != before.key && (!middle || after.key != held.key) &&
                  covers(&after, t, EfiConventionalMemory);
    if (t->release != EFI_SUCCESS) return "FREE-FAILED";
    if (!t->restored) return "NOT-RESTORED";
    return t->held ? "RELEASED" : "BAD-HELD-MAP";
}

static EFI_STATUS text(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *out, const char *s) {
    CHAR16 buf[80];
    UINTN i = 0;
    while (*s && i < 79) buf[i++] = (UINT8)*s++;
    buf[i] = 0;
    return out->OutputString(out, buf);
}

static void field(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *out, const char *name, UINT64 value) {
    char digits[17];
    UINTN n = sizeof(digits);
    digits[--n] = 0;
    do { digits[--n] = "0123456789abcdef"[value & 15]; value >>= 4; } while (value);
    text(out, name);
    text(out, digits+n);
}

#ifndef P1_HOST_TEST
static UINT64 ticks(void) {
    UINT64 v;
    __asm__ volatile("isb; mrs %0, CNTVCT_EL0" : "=r"(v) :: "memory");
    return v;
}
#endif

static int video_info(EFI_GRAPHICS_OUTPUT_PROTOCOL *gop, UINT64 *video) {
    if (!gop || !gop->Mode || gop->Mode->Mode >= gop->Mode->MaxMode ||
        DarwinBootVideoFromGop(gop, video) != EFI_SUCCESS || gop->Mode->Info->Version) return 0;
    /* Exclude the entire aperture, not just row bytes times visible height. */
    video[1] = gop->Mode->FrameBufferSize;
    return 1;
}

static int unchanged(EFI_GRAPHICS_OUTPUT_PROTOCOL *gop, UINT32 mode, const UINT64 *video) {
    UINT64 now[6];
    if (!video_info(gop, now) || gop->Mode->Mode != mode) return 0;
    for (unsigned i = 0; i < 6; ++i) if (video[i] != now[i]) return 0;
    return 1;
}

static const char *probe(EFI_BOOT_SERVICES *bs, UINT64 el, UINT64 midr, UINT64 hz,
                         Trial *t, UINT64 *video, UINT64 *elapsed) {
    if (!platform(el, midr, hz)) return "CPU";
    VOID *iface = NULL;
    if (bs->LocateProtocol(&graphics, NULL, &iface) != EFI_SUCCESS || !video_info(iface, video)) return "GOP";
    EFI_GRAPHICS_OUTPUT_PROTOCOL *gop = iface;
    UINT32 mode = gop->Mode->Mode;
    UINT64 start = ticks();
    if (bs->Stall(SAMPLE_US) != EFI_SUCCESS) return "TIMER";
    *elapsed = ticks() - start;
    /* Sanity only: Stall and CNTVCT may share the very same clock. */
    if (*elapsed < HZ * 45u / 1000 || *elapsed > HZ / 5) return "TIMER";
    if (!unchanged(gop, mode, video)) return "GOP-CHANGED";
    const char *result = lease(bs, video, t);
    if (!t->held || !t->restored || t->release != EFI_SUCCESS) return result;
    return unchanged(gop, mode, video) ? result : "GOP-CHANGED";
}

/* Keep the set of firmware entry points visible at one call boundary. */
__attribute__((noinline)) static int services(EFI_ALLOCATE_PAGES take, EFI_FREE_PAGES give,
        EFI_GET_MEMORY_MAP map, EFI_STALL wait, EFI_LOCATE_PROTOCOL locate, EFI_TEXT_STRING print) {
    return take && give && map && wait && locate && print;
}

static EFI_STATUS run(EFI_SYSTEM_TABLE *st, UINT64 el, UINT64 midr, UINT64 hz) {
    if (!st || st->Hdr.Signature != EFI_SYSTEM_TABLE_SIGNATURE || st->Hdr.HeaderSize < sizeof(*st) ||
        !st->ConOut || !st->BootServices) return EFI_INVALID_PARAMETER;
    EFI_BOOT_SERVICES *bs = st->BootServices;
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *out = st->ConOut;
    if (bs->Hdr.Signature != EFI_BOOT_SERVICES_SIGNATURE || bs->Hdr.HeaderSize < sizeof(*bs) ||
        !services(bs->AllocatePages, bs->FreePages, bs->GetMemoryMap, bs->Stall, bs->LocateProtocol, out->OutputString))
        return EFI_INVALID_PARAMETER;
    if (text(out, "\r\nDENALI-P1 " LABEL " ENTER\r\n") != EFI_SUCCESS) return EFI_DEVICE_ERROR;
    Trial t;
    UINT64 video[6], elapsed = 0;
    ZeroMem(&t, sizeof(t));
    ZeroMem(video, sizeof(video));
    t.alloc = t.release = EFI_NOT_STARTED;
    const char *result = probe(bs, el, midr, hz, &t, video, &elapsed);
    field(out, "EL=", el >> 2); field(out, " MIDR=", midr); field(out, " HZ=", hz);
    field(out, " TICKS=", elapsed);
    field(out, "\r\nGOP WIDTH=", video[3]); field(out, " HEIGHT=", video[4]); field(out, " ROW=", video[2]);
    field(out, "\r\nMAP STRIDE=", t.stride); field(out, " AVAILABLE=", t.available);
    field(out, " WANT=", WANT); field(out, " DELTA=", t.base ? t.base - BANK : 0);
    field(out, "\r\nALLOC=", t.alloc); field(out, " FREE=", t.release);
    field(out, "\r\nMAPS=", t.maps); field(out, " HELD=", t.held); field(out, " RESTORED=", t.restored);
    text(out, "\r\nP1 RESULT "); text(out, result); text(out, "\r\n");
    bs->Stall(HOLD_US);
    text(out, "DENALI-P1 DONE\r\n");
    return t.alloc == EFI_SUCCESS && (t.release != EFI_SUCCESS || !t.restored) ? EFI_DEVICE_ERROR : EFI_SUCCESS;
}

#ifndef P1_HOST_TEST
EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *st) {
    (void)image;
    UINT64 el, hz, midr;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    __asm__ volatile("mrs %0, CNTFRQ_EL0" : "=r"(hz));
    __asm__ volatile("mrs %0, MIDR_EL1" : "=r"(midr));
    return run(st, el, midr, hz);
}
#endif
