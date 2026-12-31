/* Host-only fixtures, with the configuration array separate from ACPI RAM. */
#include "denali_timer_gtdt.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static _Alignas(4096) uint8_t ram[8192];
static uint8_t descriptors[3 * 48];
static uint8_t *const config = ram;
static uint8_t *const root = ram + 4096;
static uint8_t *const xsdt = ram + 4200;
static uint8_t *const gt = ram + 4600;
static struct gtdt_map map;

static void put(uint8_t *p, uint64_t value, size_t n) {
    for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)(value >> (8 * i));
}

static void sum(uint8_t *p, size_t n, size_t byte) {
    uint8_t total = 0;
    for (size_t i = 0; i < n; ++i) total += p[i];
    p[byte] -= total;
}

static void setup(void) {
    memset(descriptors, 0, sizeof descriptors);
    memset(ram, 0, sizeof ram);
    map = (struct gtdt_map){descriptors, 96, 48};
    for (int i = 0; i < 2; ++i) {
        uint8_t *d = descriptors + 48*i;
        d[0] = i ? 9 : 6;
        put(d + 8, (uintptr_t)(ram + i*4096), 8);
        d[24] = 1;
        d[32] = 8;
    }
    const uint8_t guid[] = {0x71,0xe8,0x68,0x88,0xf1,0xe4,0xd3,0x11,0xbc,0x22,0,0x80,0xc7,0x3c,0x88,0x81};
    memcpy(config, guid, 16);
    put(config + 16, (uintptr_t)root, 8);
    memcpy(root, "RSD PTR ", 8);
    root[15] = 2;
    root[20] = 36;
    put(root + 24, (uintptr_t)xsdt, 8);
    sum(root, 20, 8);
    sum(root, 36, 32);
    memcpy(xsdt, "XSDT", 4);
    xsdt[4] = 44;
    put(xsdt + 36, (uintptr_t)gt, 8);
    sum(xsdt, 44, 9);
    memcpy(gt, "GTDT", 4);
    gt[4] = 104;
    gt[8] = 3;
    gt[56] = 30;
    gt[64] = 27;
    gt[68] = 6;
    sum(gt, 104, 9);
}

static void expect(enum gtdt_status status) {
    struct timer_gtdt out = {99,99,99,99};
    assert(denali_gtdt(map, 1, (uintptr_t)config, 2, &out) == status);
    if (status == GTDT_OK) {
        assert(out.revision == gt[8] && out.physical_id == 30 && out.virtual_id == gt[64] && out.flags == gt[68]);
    } else {
        assert(out.revision == 99 && out.physical_id == 99 && out.virtual_id == 99 && out.flags == 99);
    }
    setup();
}

int main(int argc, char **argv) {
    setup();
    if (argc > 1) {
        /* Public X1E80100 sample, not the owner's machine. Its GTDT revision 2
         * contains a 60-byte zero tail. Checksum the full declared extent,
         * consume the fixed fields only, and reject even a trailing change. */
        assert(argc == 2 && !strcmp(argv[1], "--reference"));
        uint8_t data[156];
        assert(fread(data, 1, sizeof data, stdin) == sizeof data && fgetc(stdin) == EOF);
        assert(data[8] == 2 && data[64] == 27 && data[68] == 4);
        memcpy(gt, data, sizeof data);
        expect(GTDT_OK);
        memcpy(gt, data, sizeof data);
        gt[155] ^= 1;
        expect(GTDT_INVALID);
    }
    expect(GTDT_OK);
    descriptors[48] = 10; gt[64] = 22; gt[68] = 1; sum(gt, 104, 9); expect(GTDT_OK);
    gt[4] = 96; gt[8] = 2; sum(gt, 96, 9); expect(GTDT_OK);
    config[12] ^= 0xc0; expect(GTDT_NO_ACPI);
    memcpy(config + 24, config, 24); expect(GTDT_DUPLICATE);
    map.stride = 0; expect(GTDT_MAP);
    map.length--; expect(GTDT_MAP);
    map.length = sizeof descriptors; memcpy(descriptors + 96, descriptors, 48); expect(GTDT_MAP);
    descriptors[0] = 11; expect(GTDT_MAP);
    descriptors[48] = 11; expect(GTDT_RSDP);
    descriptors[48 + 33] = 0x20; expect(GTDT_RSDP);
    put(config + 16, UINT64_MAX - 20, 8); expect(GTDT_RSDP);
    root[8]++; sum(root, 36, 32); expect(GTDT_RSDP);
    root[32]++; expect(GTDT_RSDP);
    xsdt[9]++; expect(GTDT_XSDT);
    xsdt[4] = 45; sum(xsdt, 45, 9); expect(GTDT_XSDT);
    put(xsdt + 36, 0x17080000, 8); sum(xsdt, 44, 9); expect(GTDT_CHILD);
    put(xsdt + 36, (uintptr_t)(ram + 8190), 8); sum(xsdt, 44, 9); expect(GTDT_CHILD);
    xsdt[4] = 52; put(xsdt + 44, (uintptr_t)gt, 8); sum(xsdt, 52, 9); expect(GTDT_DUPLICATE);
    gt[0] = 'x'; expect(GTDT_MISSING);
    gt[9]++; expect(GTDT_INVALID);
    gt[4] = 96; sum(gt, 96, 9); expect(GTDT_INVALID);
    put(gt + 4, 4096, 4); expect(GTDT_INVALID);
    return 0;
}
