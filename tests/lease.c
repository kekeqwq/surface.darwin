/* The full Denali application against inert UEFI tables. No host firmware or
 * privileged instructions. The advertised memory addresses are never mapped. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <Uefi.h>
#define P1_HOST_TEST 1
static UINT64 clock_value;
static UINT64 ticks(void) { return clock_value; }
#include "../probe/lease.c"
const UINT8 __ImageBase[1] = {0};
_Static_assert(BANK == 0x880000000ULL && LIMIT == 0xc00000000ULL && PAGES == 1572864, "Denali only");

static EFI_GRAPHICS_OUTPUT_MODE_INFORMATION info;
static EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE mode;
static EFI_GRAPHICS_OUTPUT_PROTOCOL gop;
static EFI_BOOT_SERVICES boot;
static EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL out;
static EFI_SYSTEM_TABLE st;
static int maps, issued, freed, calls, cases;
static UINTN stride;
static EFI_PHYSICAL_ADDRESS expected;
static char output[1024], actions[16];

enum fault {
    OK, NO_GOP, WRONG_PIXEL, BAD_MODE, BAD_INFO, BAD_ROW, BAD_BYTES, BAD_RANGE, HIGH_FB,
    CHANGED_EARLY, CHANGED_LATE, STALLED, TOO_FAST, STALL_FAILED, BAD_PRINT,
    LARGE_MAP, BAD_VERSION, OVERLAP, RUNTIME, NOT_WB, SPLIT, TIGHT, UNALIGNED,
    DENIED, WRONG_RETURN, HELD_FAIL, HELD_FAKE, HELD_SHORT, HELD_KEY, HELD_ATTR, HELD_STRIDE,
    FREE_FAIL, AFTER_FAIL, AFTER_SHORT, AFTER_ATTR, AFTER_KEY, AFTER_OLD_KEY, AFTER_STILL_HELD
};
static enum fault fault;
static void action(char id) {
    assert(calls < (int)sizeof(actions)-1);
    actions[calls++] = id;
}
static EFI_STATUS EFIAPI print(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *s, CHAR16 *line) {
    assert(s == &out && (!issued || freed || fault == DENIED || fault == WRONG_RETURN));
    if (fault == BAD_PRINT) return EFI_DEVICE_ERROR;
    size_t n = strlen(output);
    while (*line) {
        assert(*line < 128 && n+1 < sizeof(output));
        output[n++] = (char)*line++;
    }
    output[n] = 0;
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI wait_us(UINTN us) {
    if (us == HOLD_US) { action('W'); return EFI_SUCCESS; }
    assert(us == 50000);
    action('T');
    if (fault == STALL_FAILED) return EFI_UNSUPPORTED;
    if (fault == CHANGED_EARLY) ++info.PixelsPerScanLine;
    clock_value += fault == TOO_FAST ? HZ : fault == STALLED ? 0 : HZ / 20;
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI locate(EFI_GUID *guid, VOID *registration, VOID **iface) {
    EFI_GUID expected_guid = EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID;
    assert(!memcmp(guid, &expected_guid, sizeof(*guid)) && !registration && !*iface);
    action('G');
    if (fault == NO_GOP) return EFI_NOT_FOUND;
    *iface = &gop;
    return EFI_SUCCESS;
}
static void put(UINT8 *p, UINT32 type, UINT64 start, UINT64 length, UINT64 attr) {
    EFI_MEMORY_DESCRIPTOR d = {.Type=type, .PhysicalStart=start, .NumberOfPages=length>>12, .Attribute=attr};
    memcpy(p, &d, sizeof(d));
}
static EFI_STATUS EFIAPI memory(UINTN *size, EFI_MEMORY_DESCRIPTOR *data, UINTN *key, UINTN *step, UINT32 *version) {
    assert(*size == MAP_BYTES && (void *)data == descriptors && !*key && !*step && !*version);
    action('M');
    assert(++maps <= 3);
    *version = fault == BAD_VERSION ? 2 : 1;
    *step = (fault == HELD_STRIDE && maps == 2) ? stride+8 : stride;
    *key = 100+maps;
    *size = *step*2;
    UINT8 *p = (UINT8 *)data;
    memset(p, 0xa5, *size);
    put(p, EfiReservedMemoryType, 0x100000, 0x2000000, 0);
    p += *step;
    if (maps == 1) {
        assert(!issued && !freed);
        if (fault == LARGE_MAP) { *size = MAP_BYTES+8; return EFI_BUFFER_TOO_SMALL; }
        UINT64 attr = fault == NOT_WB ? 1 : fault == RUNTIME ? EFI_MEMORY_RUNTIME|8 : 8;
        UINT64 start = BANK+(fault == UNALIGNED ? 4096 : 0);
        UINT64 length = fault == TIGHT ? WANT : LIMIT-start;
        put(p, EfiConventionalMemory, start, length, attr);
        if (fault == OVERLAP) put((UINT8 *)data, EfiRuntimeServicesData, BANK+WANT, 4096, EFI_MEMORY_RUNTIME);
        if (fault == SPLIT) {
            put((UINT8 *)data, 7, BANK+WANT/2, WANT/2+OFFSET, 8);
            put(p, 7, BANK, WANT/2, 8);
        }
    } else if (maps == 2) {
        assert(issued == 1 && !freed);
        if (fault == HELD_FAIL) return EFI_DEVICE_ERROR;
        if (fault == HELD_KEY) *key = 101;
        put(p, fault == HELD_FAKE ? 7 : 1, expected, WANT-(fault == HELD_SHORT ? 4096 : 0), fault == HELD_ATTR ? 9 : 8);
    } else {
        assert(issued == 1 && freed == 1);
        if (fault == AFTER_FAIL) return EFI_BUFFER_TOO_SMALL;
        if (fault == AFTER_KEY) *key = 102;
        if (fault == AFTER_OLD_KEY) *key = 101;
        put(p, (fault == AFTER_STILL_HELD || fault == FREE_FAIL) ? 1 : 7, BANK,
            fault == AFTER_SHORT ? WANT : LIMIT-BANK, fault == AFTER_ATTR ? 9 : 8);
    }
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI take(EFI_ALLOCATE_TYPE type, EFI_MEMORY_TYPE kind, UINTN pages, EFI_PHYSICAL_ADDRESS *address) {
    assert(type == AllocateAddress && kind == EfiLoaderCode && pages == PAGES && *address == expected);
    assert(maps == 1 && !issued && !freed);
    ++issued;
    action('A');
    if (fault == WRONG_RETURN) *address += 4096;
    return fault == DENIED ? EFI_OUT_OF_RESOURCES : EFI_SUCCESS;
}
static EFI_STATUS EFIAPI give(EFI_PHYSICAL_ADDRESS address, UINTN pages) {
    assert(address == expected && pages == PAGES && maps == 2 && issued == 1 && !freed);
    ++freed;
    action('F');
    if (fault == CHANGED_LATE) mode.FrameBufferBase += 4096;
    return fault == FREE_FAIL ? EFI_DEVICE_ERROR : EFI_SUCCESS;
}
static void reset(enum fault f) {
    fault = f;
    info = (EFI_GRAPHICS_OUTPUT_MODE_INFORMATION){.HorizontalResolution=2880, .VerticalResolution=1920,
        .PixelFormat=PixelBlueGreenRedReserved8BitPerColor, .PixelsPerScanLine=2944};
    mode = (EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE){.MaxMode=2, .Mode=1, .Info=&info, .SizeOfInfo=sizeof(info),
        .FrameBufferBase=0x100000, .FrameBufferSize=0x2000000};
    gop.Mode = &mode;
    out.OutputString = print;
    boot = (EFI_BOOT_SERVICES){.Hdr={.Signature=EFI_BOOT_SERVICES_SIGNATURE, .HeaderSize=sizeof(boot)},
        .Stall=wait_us, .LocateProtocol=locate, .GetMemoryMap=memory, .AllocatePages=take, .FreePages=give};
    st = (EFI_SYSTEM_TABLE){.Hdr={.Signature=EFI_SYSTEM_TABLE_SIGNATURE, .HeaderSize=sizeof(st)},
        .ConOut=&out, .BootServices=&boot};
    expected = BANK+OFFSET+(f == UNALIGNED ? GRANULE : 0);
    maps = issued = freed = calls = 0;
    clock_value = 0;
    output[0] = 0;
    memset(actions, 0, sizeof(actions));
    if (f == WRONG_PIXEL) info.PixelFormat = PixelRedGreenBlueReserved8BitPerColor;
    if (f == BAD_MODE) mode.Mode = 2;
    if (f == BAD_INFO) --mode.SizeOfInfo;
    if (f == BAD_ROW) info.PixelsPerScanLine = 2879;
    if (f == BAD_BYTES) mode.FrameBufferSize = 2944*4*1920-1;
    if (f == BAD_RANGE) mode.FrameBufferBase = MAX_UINT64-4095;
    if (f == HIGH_FB) mode.FrameBufferBase = BANK+WANT-4096;
}
static void check(enum fault f, const char *order, const char *reason, EFI_STATUS status) {
    reset(f);
    assert(run(&st, 4, 0x512f0011, HZ) == status);
    assert(!strcmp(actions, order));
    assert(strstr(output, "DENALI-P1 DENALI ENTER\r\n") && strstr(output, "WANT=180000000") &&
           strstr(output, reason) && strstr(output, "DENALI-P1 DONE\r\n"));
    if (f == OK || f == UNALIGNED) {
        assert(strstr(output, "ALLOC=0 FREE=0\r\nMAPS=3 HELD=1 RESTORED=1\r\n"));
        assert(strstr(output, f == OK ? "DELTA=4000\r\n" : "DELTA=204000\r\n"));
    } else assert(!strstr(output, "RESULT RELEASED"));
    ++cases;
}
int main(void) {
    assert(platform(4, 0x511f0011, HZ) && platform(4, 0x512f0011, HZ));
    assert(!platform(8, 0x511f0011, HZ) && !platform(4, 0x511f0011, 24000000) && !platform(4, 0x414fd0b1, HZ));
    reset(OK);
    assert(run(&st, 8, 0x511f0011, HZ) == EFI_SUCCESS && !strcmp(actions, "W") && strstr(output, "RESULT CPU"));
    reset(BAD_PRINT);
    assert(run(&st, 4, 0x511f0011, HZ) == EFI_DEVICE_ERROR && !calls);
    reset(OK);
    assert(run(NULL, 4, 0, 0) == EFI_INVALID_PARAMETER);
    --st.Hdr.HeaderSize;
    assert(run(&st, 4, 0, 0) == EFI_INVALID_PARAMETER);
    reset(OK);
    boot.FreePages = NULL;
    assert(run(&st, 4, 0, 0) == EFI_INVALID_PARAMETER && !calls);
    reset(OK);
    boot.Hdr.Signature = 0;
    assert(run(&st, 4, 0, 0) == EFI_INVALID_PARAMETER && !calls);
    for (stride = 40; stride <= 64; stride += 8) {
        check(OK, "GTMAMFMW", "RESULT RELEASED", 0);
        check(UNALIGNED, "GTMAMFMW", "RESULT RELEASED", 0);
        for (int f = NO_GOP; f <= BAD_RANGE; f++) check(f, "GW", "RESULT GOP", 0);
        for (int f = STALLED; f <= STALL_FAILED; f++) check(f, "GTW", "RESULT TIMER", 0);
        check(CHANGED_EARLY, "GTW", "RESULT GOP-CHANGED", 0);
        check(CHANGED_LATE, "GTMAMFMW", "RESULT GOP-CHANGED", 0);
        for (int f = LARGE_MAP; f <= OVERLAP; f++) check(f, "GTMW", "RESULT MAP", 0);
        for (int f = RUNTIME; f <= TIGHT; f++) check(f, "GTMW", "RESULT SHORT", 0);
        check(HIGH_FB, "GTMW", "RESULT SHORT", 0);
        check(DENIED, "GTMAW", "RESULT DECLINED", 0);
        check(WRONG_RETURN, "GTMAW", "RESULT WRONG-ADDRESS", EFI_DEVICE_ERROR);
        for (int f = HELD_FAIL; f <= HELD_STRIDE; f++) check(f, "GTMAMFMW", "RESULT BAD-HELD-MAP", 0);
        check(FREE_FAIL, "GTMAMFMW", "RESULT FREE-FAILED", EFI_DEVICE_ERROR);
        for (int f = AFTER_FAIL; f <= AFTER_STILL_HELD; f++) check(f, "GTMAMFMW", "RESULT NOT-RESTORED", EFI_DEVICE_ERROR);
    }
    printf("PASS: %d Denali memory trials, four strides, exact release and refusal controls\n", cases);
}
