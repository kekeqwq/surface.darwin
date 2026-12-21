#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "map.h"

static uint8_t map[512];
static struct observation run;
#define GIB (UINT64_C(1) << 30)
#define RUNTIME (UINT64_C(1) << 63)

static void put(size_t i, uint64_t value) {
    for (size_t j = 0; j < 8; ++j) map[i+j] = (uint8_t)(value >> (8*j));
}
static void desc(size_t i, uint32_t type, uint64_t addr, uint64_t bytes, uint64_t attr) {
    put(i, type); put(i+8, addr); put(i+24, bytes >> 12); put(i+32, attr);
}
static int scan(size_t count, size_t stride, uint64_t limit) {
    return observe(map, count * stride, stride, 1, limit, 0x100000, 0x800000, &run);
}

int main(void) {
    const uint64_t base = DENALI_BASE, bigger = UINT64_C(0x1000000000);
    for (size_t stride = 40; stride <= 64; stride += 8) {
        memset(map, 0xa5, sizeof(map));
        desc(0, 7, base, 30*GIB, 8);
        assert(scan(1, stride, bigger) && run.size == 30*GIB); /* 32 GiB control */
        assert(scan(1, stride, DENALI_END) && run.start == base && run.size == 14*GIB);
        desc(0, 7, base + 4096, REQUEST, 8);
        assert(scan(1, stride, DENALI_END) && run.start == base + GRANULE && run.size < REQUEST);
        desc(0, 7, base + 9*GIB, 5*GIB, 8);
        desc(stride, 7, base, 5*GIB, 8);
        desc(2*stride, 6, base + 5*GIB, 4*GIB, RUNTIME | 8);
        assert(scan(3, stride, DENALI_END) && run.size == 5*GIB); /* unsorted gap */
        desc(2*stride, 0, base + 4*GIB, 4096, 0);
        assert(!scan(3, stride, DENALI_END) && !run.size && !run.start);
        desc(0, 7, base, REQUEST, RUNTIME | 8);
        assert(scan(1, stride, DENALI_END) && !run.size);
        desc(0, 7, base, REQUEST, 0);
        assert(scan(1, stride, DENALI_END) && !run.size);
        desc(0, 4, base, REQUEST, 8);
        assert(scan(1, stride, DENALI_END) && !run.size);
        desc(0, 7, base, REQUEST, 8);
        assert(scan(1, stride, DENALI_END) && run.size == REQUEST);
        assert(observe(map, stride, stride, 1, DENALI_END, base + 1, 4096, &run) && !run.size);
        assert(!observe(map, stride, stride, 1, DENALI_END, UINT64_MAX, 2, &run));
        assert(!observe(map, stride - 1, stride, 1, DENALI_END, 1, 1, &run));
        assert(!observe(map, stride, stride, 2, DENALI_END, 1, 1, &run));
        desc(0, 7, base + 1, REQUEST, 8);
        assert(!scan(1, stride, DENALI_END));
        desc(0, 7, base, 0, 8);
        assert(!scan(1, stride, DENALI_END));
        put(24, UINT64_MAX);
        assert(!scan(1, stride, DENALI_END));
        desc(0, 7, UINT64_MAX - 4095, 4096, 8);
        assert(!scan(1, stride, DENALI_END));
    }
    assert(!scan(1, 0, DENALI_END) && !scan(1, 32, DENALI_END) && !scan(1, 41, DENALI_END));
    assert(!observe(map, MAP_BYTES + 1, 48, 1, DENALI_END, 1, 1, &run));
    puts("PASS: 16/32 GiB, EFI stride 40/48/56/64, holes, runtime, GOP, overflow and invalid maps");
}
