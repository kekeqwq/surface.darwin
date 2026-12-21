#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../probe/denali_boot_window.h"

#define P UINT64_C(4096)
#define B UINT64_C(0x880004000)
#define N (UINT64_C(240) << 20)
#define H (B+N)
#define E (B+DENALI_WINDOW_BYTES)
#define STRIDE 48u
#define TABLE (16u*DENALI_EXCLUSIONS)

static void row(unsigned char *out, unsigned type, uint64_t base, uint64_t end) {
    const uint64_t pages = (end-base)/P;
    const uint64_t attr = 8;
    memset(out, 0, STRIDE);
    out[0] = (unsigned char)type;
    memcpy(out+8, &base, 8);
    memcpy(out+24, &pages, 8);
    memcpy(out+32, &attr, 8);
}

static uint64_t value(const unsigned char *out) {
    uint64_t x;
    memcpy(&x, out, sizeof(x));
    return x;
}

int main(void) {
    unsigned char map[3*STRIDE], outside[TABLE] = {0}, buf[TABLE+2], saved[TABLE+2];
    unsigned char *ad = buf+1;
    memset(buf, 0x7e, sizeof(buf));
    row(map, 1, B, H);
    row(map+STRIDE, 7, H, E-P);
    row(map+2*STRIDE, 2, E-P, E);
    DARWIN_BOOT_ARGS args = {.Revision = 2, .Version = 2, .PhysicalBase = B, .MemorySize = DENALI_WINDOW_BYTES,
                             .TopOfKernelData = H-DENALI_WINDOW_BYTES/64, .MemorySizeActual = 10};
    struct denali_gop_snapshot gop = {H+P+4, 3*P, 32, 32, 32, 1};
    const struct denali_range keep[] = {{H, 2*P}, {H+7*P, P}};
    args.Video[0] = gop.base;
    args.Video[1] = 1;
    args.Video[2] = 128;
    args.Video[3] = args.Video[4] = 32;
    args.Video[5] = 32;

    DARWIN_BOOT_ARGS before;
    memcpy(&before, &args, sizeof(before));
    memcpy(saved, buf, sizeof(saved));
    outside[7] = 1;
    assert(!denali_boot_window_publish(map, sizeof(map), STRIDE, 1, N, &gop, keep, 2, outside, TABLE, ad, TABLE, &args));
    outside[7] = 0;
    assert(!denali_boot_window_publish(map, sizeof(map), STRIDE, 2, N, &gop, keep, 2, outside, TABLE, ad, TABLE, &args));
    assert(!denali_boot_window_publish(map, sizeof(map), STRIDE, 1, N, &gop, keep, 2, outside, TABLE, ad, TABLE-1, &args));
    assert(!denali_boot_window_publish(map, sizeof(map), STRIDE, 1, N-P, &gop, keep, 2, outside, TABLE, ad, TABLE, &args));
    struct denali_gop_snapshot wrong = gop;
    wrong.base += 4;
    assert(!denali_boot_window_publish(map, sizeof(map), STRIDE, 1, N, &wrong, keep, 2, outside, TABLE, ad, TABLE, &args));
    wrong = gop;
    wrong.bytes = 4095;
    assert(!denali_boot_window_publish(map, sizeof(map), STRIDE, 1, N, &wrong, keep, 2, outside, TABLE, ad, TABLE, &args));
    map[0] = 2;  // allocated head is EfiLoaderCode, not conventional
    assert(denali_boot_window_publish(map, sizeof(map), STRIDE, 1, N, &gop, keep, 2, outside, TABLE, ad, TABLE, &args));
    map[0] = 3;
    assert(!denali_boot_window_publish(map, sizeof(map), STRIDE, 1, N, &gop, keep, 2, outside, TABLE, ad, TABLE, &args));
    map[0] = 1;
    assert(denali_boot_window_publish(map, sizeof(map), STRIDE, 1, N, &gop, keep, 2, outside, TABLE, ad, TABLE, &args));
    assert(args.MemorySizeActual == DENALI_WINDOW_BYTES-7*P);
    before.MemorySizeActual = args.MemorySizeActual;
    assert(!memcmp(&args, &before, sizeof(args)));
    assert(value(ad) == H && value(ad+8) == 5*P);
    assert(value(ad+16) == H+7*P && value(ad+24) == P);
    assert(value(ad+32) == E-P && value(ad+40) == P);
    assert(buf[0] == 0x7e && buf[TABLE+1] == 0x7e);
    for (size_t i = 0; i < TABLE; i++) assert(!outside[i] && (i < 48 || !ad[i]));
    puts("PASS: Denali boot_args and unaligned ADT exclusions publish only on validated handoff");
    return 0;
}
