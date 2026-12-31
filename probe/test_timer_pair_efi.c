/* QEMU-only EFI application. Use only allocated virt RAM and the pinned
 * DarwinEnter object. No board driver, config, fixed Denali map or storage. */
#include "denali_timer_pair.h"
#if defined(IIDR_TEST)
#define SURVEY_TAG L"IIDR"
#elif defined(ICC_TEST)
#define SURVEY_TAG L"ICC"
#endif
#if defined(SOURCE_TEST) || defined(STATUS_TEST) || defined(SURVEY_TAG)
#define SURVEY_TEST 1
#define DENALI_GTDT_EFI 1
#include "denali_timer_gtdt.h"
#ifdef STATUS_TEST
#include "denali_timer_status.h"
#define SURVEY_BEFORE_MAP status_before_map
#elif defined(SOURCE_TEST)
#include "denali_timer_source.h"
#define SURVEY_BEFORE_MAP source_before_map
#endif
#elif defined(NOTIFY_TEST)
#include "test_timer_notify.h"
#elif defined(PERIOD_TEST)
#include "denali_timer_period.h"
#elif defined(TRACK_TEST)
#include "denali_timer_track.h"
#elif defined(CADENCE_TEST)
#include "denali_timer_cadence.h"
#endif
#include "pair_page.h"
#define BASE UINT64_C(0x41004000)
#define FB UINT64_C(0x42000000)
#define VIDEO_BYTES (11520u * 1920u)
static EFI_MEMORY_DESCRIPTOR map[4096];
static EFI_MEMORY_DESCRIPTOR *volatile scratch = map;
VOID EFIAPI DarwinEnter(UINT64, UINT64, UINT64, UINT64, UINT64, UINT64);

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *st) {
    EFI_BOOT_SERVICES *bs = st->BootServices;
    EFI_PHYSICAL_ADDRESS base = BASE, fb = FB;
#ifdef SURVEY_TEST
    struct timer_gtdt t;
    enum gtdt_status status = denali_efi_gtdt(st, scratch, sizeof map, &t);
    if (status == GTDT_NO_ACPI)
        st->ConOut->OutputString(st->ConOut, L"GTDT no ACPI\r\n");
    else if (status == GTDT_OK && t.virtual_id == 27 && t.physical_id == 30 && !(t.flags & 1))
        st->ConOut->OutputString(st->ConOut, L"GTDT virtual=27 physical=30 level\r\n");
    else return EFI_ABORTED;
#ifdef SURVEY_TAG
    /* This independent test app has no pre-map protocol observer. */
    (void)pair_leave;
    if (!pair_context()) {
        st->ConOut->OutputString(st->ConOut, SURVEY_TAG L" STOP 00000001\r\n");
        return EFI_ABORTED;
    }
#else
    if (!SURVEY_BEFORE_MAP(st->ConOut, bs)) return EFI_ABORTED;
#endif
#elif defined(PERIOD_TEST)
    if (!period_before_map(st->ConOut, bs)) return EFI_ABORTED;
#elif defined(TRACK_TEST)
    if (!track_before_map(st->ConOut)) return EFI_ABORTED;
#elif defined(CADENCE_TEST)
    if (!cadence_before_map(st->ConOut)) return EFI_ABORTED;
#endif
    if (!pair_context() || bs->AllocatePages(AllocateAddress, EfiLoaderCode, 8, &base) || base != BASE ||
        bs->AllocatePages(AllocateAddress, EfiLoaderData, VIDEO_BYTES/4096, &fb) || fb != FB) return EFI_ABORTED;
    bs->SetMem((void *)base, 32768, 0);
    bs->SetMem((void *)fb, VIDEO_BYTES, 0);
    bs->CopyMem((void *)base, (void *)page, sizeof page);
    UINT64 *a = (UINT64 *)(base + 0x4000);
    a[0] = 0x20002; a[2] = base; a[3] = 0x180000000;
    a[5] = fb; a[6] = 1; a[7] = 11520; a[8] = 2880; a[9] = 1920; a[10] = 32;
#ifdef SURVEY_TEST
    volatile UINT64 *accepted = (void *)(base + 0x3000); /* QMP-only receipt, not a PAIR record */
#else
    volatile struct pair_record *slot = (void *)(base + 0x3000);
#endif
    EFI_GET_MEMORY_MAP get = bs->GetMemoryMap;
    EFI_EXIT_BOOT_SERVICES leave = bs->ExitBootServices;
#ifdef NOTIFY_TEST
    struct notify_trace *trace = (void *)(base + 0x3040);
    if (!notify_start(bs, trace)) return EFI_ABORTED;
    st->ConOut->OutputString(st->ConOut, L"QEMU NOTIFY: BEFORE + EXIT registered\r\n");
#endif
#ifdef SURVEY_TAG
    st->ConOut->OutputString(st->ConOut, L"EFI " SURVEY_TAG L": virt RAM prepared; attempting EBS\r\n");
#elif defined(STATUS_TEST)
    st->ConOut->OutputString(st->ConOut, L"EFI STATUS: virt RAM prepared; attempting EBS\r\n");
#elif defined(SOURCE_TEST)
    st->ConOut->OutputString(st->ConOut, L"EFI SOURCE: virt RAM prepared; attempting EBS\r\n");
#else
    st->ConOut->OutputString(st->ConOut, L"EFI PAIR: virt RAM prepared; attempting EBS\r\n");
#endif
    for (unsigned i = 1; i <= 3; ++i) {
        UINTN size = sizeof map, key, stride;
        UINT32 version;
#ifdef SURVEY_TEST
        if (get(&size, scratch, &key, &stride, &version) != EFI_SUCCESS || *accepted) break;
#else
        if (get(&size, scratch, &key, &stride, &version) != EFI_SUCCESS || !pair_ready(slot)) break;
#endif
#ifdef PAIR_TEST_STALE_KEY
        /* Negative control in this virt-only application, never in the gate.
         * Use a wrong first key, then the freshly acquired key without any
         * intervening services. pair_ready must find an untouched mailbox. */
        if (i == 1) key ^= 1;
#endif
#ifdef SURVEY_TEST
        EFI_STATUS rc = leave(image, key);
        if (rc == EFI_SUCCESS) *accepted = i;
#elif defined(NOTIFY_TEST)
        EFI_STATUS rc = notify_leave(leave, image, key, slot, i, trace);
#else
        EFI_STATUS rc = pair_leave(leave, image, key, slot, i);
#endif
        if (rc == EFI_SUCCESS) {
            DarwinEnter((UINT64)a, base+512, base, 32768, fb, VIDEO_BYTES);
            break;
        }
        if (rc != EFI_INVALID_PARAMETER) break;
    }
    for (;;) __asm__ volatile ("wfe");
}
