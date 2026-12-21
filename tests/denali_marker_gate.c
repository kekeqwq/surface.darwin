/* Host-only, no real EFI calls. Verify the ordered callbacks on every path. */
#include <assert.h>
#include <string.h>
#include "../probe/denali_marker_gate.h"

#define B UINT64_C(0x880004000)
#ifdef DENALI_FIRST_CPU_ONLY
#define N UINT64_C(243761152)
#define PARAM UINT64_C(0x888808000)
#ifdef DENALI_C_ENTRY_ONLY
#define PC UINT64_C(0x884b96488)
#else
#define PC UINT64_C(0x884b97488)
#endif
#define TOP UINT64_C(0x88887c000)
#else
#define N UINT64_C(0x6008000)
#define PARAM (B+0x4000)
#define PC (B+512)
#define TOP (B+0x8000)
#endif
#define F UINT64_C(0xe4800000)
static EFI_MEMORY_DESCRIPTOR map[4];
static DARWIN_BOOT_ARGS args;
static struct marker_request req;
static unsigned gets, exits, retries, mutate_at, mutation;
static EFI_STATUS exit_result;

static EFI_STATUS EFIAPI capture(UINTN *size, EFI_MEMORY_DESCRIPTOR *m, UINTN *key, UINTN *stride, UINT32 *version) {
    assert(gets == exits && gets < 3 && *size == sizeof(map) && m == map);
    *key = 100 + 17 * ++gets;
    *stride = sizeof(*m);
    *version = 1;
    *size = 3*sizeof(*m);
    m[0] = (EFI_MEMORY_DESCRIPTOR){.Type=EfiConventionalMemory, .PhysicalStart=B+N, .NumberOfPages=1000, .Attribute=0x100f};
    m[1] = (EFI_MEMORY_DESCRIPTOR){.Type=EfiLoaderCode, .PhysicalStart=B, .NumberOfPages=N/4096, .Attribute=0x100f};
    m[2] = (EFI_MEMORY_DESCRIPTOR){.Type=EfiReservedMemoryType, .PhysicalStart=0x2000, .NumberOfPages=1};
    if (gets == mutate_at) switch (mutation) {
        case 1: return EFI_BUFFER_TOO_SMALL;
        case 2: *version = 2; break;
        case 3: *stride = 0; break;
        case 4: *size += 1; break;
        case 5: *size = sizeof(map)+sizeof(*m); break;
        case 6: m[1].Type = EfiLoaderData; break;
        case 7: m[1].Attribute |= EFI_MEMORY_XP; break;
        case 8: m[1].NumberOfPages--; break;
        case 9: m[2] = m[1]; break;
        case 10: m[0].PhysicalStart -= 4096; break;
        case 11: m[2].NumberOfPages = MAX_UINT64; break;
        case 12: m[1].VirtualStart = B; break;
        case 13: args.Video[2]++; break;
        case 14: req.gop.bytes = MAX_UINT64; break;
        case 15: m[1].Attribute |= EFI_MEMORY_RUNTIME; break;
        default: assert(0);
    }
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI leave(EFI_HANDLE h, UINTN key) {
    assert(h == &req && gets == exits+1 && key == 100+17*gets);
    return ++exits <= retries ? EFI_INVALID_PARAMETER : exit_result;
}
static void reset(void) {
    args = (DARWIN_BOOT_ARGS){.Revision=2, .Version=2, .VirtualBase=UINT64_C(0xfffffff007004000),
        .PhysicalBase=B, .MemorySize=DENALI_WINDOW_BYTES, .TopOfKernelData=TOP,
        .Video={F,1,11520,2880,1920,32}};
    req = (struct marker_request){&req,capture,leave,map,sizeof(map),B,N,PARAM,PC,&args,
                                  {F,11520*1920,2880,1920,2880,1}};
    gets = exits = retries = mutate_at = mutation = 0;
    exit_result = EFI_SUCCESS;
}
#ifdef MARKER_DISPATCH_HOST_TEST
#include <setjmp.h>
#include "../probe/denali_marker_confirm.h"
static unsigned ticks, ready;
static EFI_INPUT_KEY input;
static EFI_STATUS EFIAPI read_key(EFI_SIMPLE_TEXT_INPUT_PROTOCOL *in, EFI_INPUT_KEY *key) {
    assert(in && key);
    if (ticks != ready) return EFI_NOT_READY;
    *key = input;
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI stall(UINTN us) {
    assert(us == 100000 && ++ticks <= 300);
    return EFI_SUCCESS;
}
static void confirmation_cases(void) {
    EFI_SIMPLE_TEXT_INPUT_PROTOCOL in = {.ReadKeyStroke=read_key};
    input.UnicodeChar = 'M';
    assert(!MarkerConfirmed(&in, stall) && !ticks); /* queued M */
    ready = 301;
    assert(!MarkerConfirmed(&in, stall) && ticks == 300);
    ready = 1;
    for (unsigned c = 0; c <= 127; ++c) {
        input.UnicodeChar = (CHAR16)c;
        ticks = 0;
        assert(MarkerConfirmed(&in, stall) == (c == 'm' || c == 'M') && ticks == 1);
    }
    ticks = 0; input.ScanCode = 1; input.UnicodeChar = 'm';
    assert(!MarkerConfirmed(&in, stall));
}
#include "../probe/denali_marker_dispatch.h"
static jmp_buf terminal;
static unsigned entered;
void marker_test_park(void) { longjmp(terminal, 1); }
VOID EFIAPI DarwinEnter(UINT64 args_pa, UINT64 entry, UINT64 base, UINT64 size, UINT64 video, UINT64 bytes) {
    assert(args_pa == PARAM && entry == PC && base == B && size == N &&
           video == F && bytes == 11520*1920 && ++entered == 1);
    /* Deliberately return: must park, not unwind to the loader. */
}
static void dispatch_cases(void) {
    reset(); req.allocated = DENALI_WINDOW_BYTES;
    denali_marker_dispatch(&req);
    assert(!gets && !entered);
    reset(); retries = 1; mutate_at = 2; mutation = 9;
    if (!setjmp(terminal)) { denali_marker_dispatch(&req); assert(0); }
    assert(gets == 2 && exits == 1 && !entered);
    reset(); retries = 3;
    if (!setjmp(terminal)) { denali_marker_dispatch(&req); assert(0); }
    assert(gets == 3 && exits == 3 && !entered);
    reset(); retries = 1;
    if (!setjmp(terminal)) { denali_marker_dispatch(&req); assert(0); }
    assert(gets == 2 && exits == 2 && entered == 1);
}
#endif
int main(void) {
#ifdef MARKER_DISPATCH_HOST_TEST
    confirmation_cases();
    dispatch_cases();
#endif
    for (unsigned i = 0; i <= 3; ++i) {
        reset(); retries = i;
        assert(denali_marker_gate(&req) == (i == 3 ? MARKER_PARK : MARKER_ENTER));
        assert(gets == exits && gets == (i == 3 ? 3 : i+1));
    }
    for (unsigned i = 1; i <= 3; ++i) {
        for (unsigned j = 1; j <= 15; ++j) {
            reset(); retries = i-1; mutate_at = i; mutation = j;
            assert(denali_marker_gate(&req) == (i == 1 ? MARKER_REFUSE : MARKER_PARK));
            assert(gets == i && exits == i-1);
        }
        reset(); retries = i-1; exit_result = EFI_DEVICE_ERROR;
        assert(denali_marker_gate(&req) == MARKER_PARK && gets == i && exits == i);
    }
    reset(); req.entry_pa++;
    assert(denali_marker_gate(&req) == MARKER_REFUSE && !gets);
    reset(); req.gop.bytes--;
    assert(denali_marker_gate(&req) == MARKER_REFUSE && !gets);
    reset(); req.allocated = DENALI_WINDOW_BYTES;
    assert(denali_marker_gate(&req) == MARKER_REFUSE && !gets);
    reset(); req.gop.bytes = B-F+1;
    assert(denali_marker_gate(&req) == MARKER_REFUSE && !gets);
}
