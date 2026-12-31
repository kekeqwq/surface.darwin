/* Read only the four EL1/EL2 timer declarations, never the addresses in GTDT.
 * Pre-EBS, identity mapped, AArch64 UEFI v1 descriptor prefix. A missing or
 * untrusted table means unavailable, never an implicit default INTID. */
#ifndef DENALI_TIMER_GTDT_H
#define DENALI_TIMER_GTDT_H
#include <stddef.h>
#include <stdint.h>

struct timer_gtdt {
    uint32_t revision, virtual_id, flags, physical_id;
};

enum gtdt_status {
    GTDT_OK, GTDT_NO_ACPI, GTDT_MAP, GTDT_RSDP, GTDT_XSDT, GTDT_CHILD, GTDT_MISSING, GTDT_INVALID, GTDT_DUPLICATE
};

struct gtdt_map {
    const uint8_t *data;
    size_t length, stride;
};

static uint32_t gtdt_u32(const uint8_t *p) {
    return p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Both RSDP.XsdtAddress and XSDT entry 0 are unaligned. */
static uint64_t gtdt_u64(const uint8_t *p) {
    return gtdt_u32(p) | ((uint64_t)gtdt_u32(p + 4) << 32);
}

static int gtdt_sum_ok(const uint8_t *p, size_t n) {
    uint8_t sum = 0;
    for (size_t i = 0; i < n; ++i) sum += p[i];
    return sum == 0;
}

/* One non-overlapping WB descriptor, no read protection. Boot/runtime data
 * are allowed ONLY for the firmware's array of configuration table pointers. */
static const uint8_t *gtdt_span(struct gtdt_map map, uint64_t addr, size_t bytes, int config) {
    if (!addr || !bytes || bytes > UINT64_MAX - addr) return NULL;
    int found = 0;
    for (size_t i = 0; i < map.length; i += map.stride) {
        const uint8_t *p = map.data + i;
        uint64_t start = gtdt_u64(p + 8), pages = gtdt_u64(p + 24);
        if ((start & 4095) || !pages || pages > (UINT64_MAX - start) / 4096) return NULL;
        uint64_t end = start + pages * 4096;
        if (addr >= end || addr + bytes <= start) continue;
        uint32_t type = gtdt_u32(p);
        if (found || start > addr || addr + bytes > end || (gtdt_u64(p + 32) & 0x2008) != 8 ||
            !(type == 9 || type == 10 || (config && (type == 4 || type == 6)))) return NULL;
        found = 1;
    }
    return found ? (const uint8_t *)(uintptr_t)addr : NULL;
}

static enum gtdt_status denali_gtdt(struct gtdt_map map, unsigned version, uint64_t config,
                                    size_t count, struct timer_gtdt *out) {
    if (!out || !map.data || !map.length || map.length > 256 * 1024 || version != 1 ||
        map.stride < 40 || map.stride > 256 || (map.stride & 7) || map.length % map.stride ||
        count > 512) return GTDT_MAP;
    if (!count) return GTDT_NO_ACPI;
    const uint8_t *tables = gtdt_span(map, config, count * 24, 1);
    if (!tables) return GTDT_MAP;
    uint64_t root = 0;
    for (size_t i = 0; i < count; ++i) {
        const uint8_t *t = tables + 24 * i;
        /* EFI_ACPI_20_TABLE_GUID, little-endian EFI_GUID representation. */
        if (gtdt_u64(t) != UINT64_C(0x11d3e4f18868e871) ||
            gtdt_u64(t + 8) != UINT64_C(0x81883cc7800022bc)) continue;
        if (root) return GTDT_DUPLICATE;
        root = gtdt_u64(t + 16);
        if (!root) return GTDT_RSDP;
    }
    if (!root) return GTDT_NO_ACPI;
    const uint8_t *rsdp = gtdt_span(map, root, 36, 0);
    if (!rsdp || gtdt_u64(rsdp) != UINT64_C(0x2052545020445352) || rsdp[15] != 2 ||
        gtdt_u32(rsdp + 20) != 36 || !gtdt_sum_ok(rsdp, 20) || !gtdt_sum_ok(rsdp, 36)) return GTDT_RSDP;
    uint64_t xsdt = gtdt_u64(rsdp + 24);
    const uint8_t *x = gtdt_span(map, xsdt, 36, 0);
    if (!x || gtdt_u32(x) != 0x54445358) return GTDT_XSDT;
    size_t length = gtdt_u32(x + 4);
    if (length < 36 || length > 36 + 512 * 8 || (length - 36) % 8 ||
        !gtdt_span(map, xsdt, length, 0) || !gtdt_sum_ok(x, length)) return GTDT_XSDT;
    const uint8_t *gt = NULL;
    for (size_t i = 36; i < length; i += 8) {
        uint64_t child = gtdt_u64(x + i);
        const uint8_t *t = gtdt_span(map, child, 36, 0);
        if (!t) return GTDT_CHILD;
        if (gtdt_u32(t) != 0x54445447) continue;
        if (gt) return GTDT_DUPLICATE;
        size_t n = gtdt_u32(t + 4);
        if ((t[8] != 2 && t[8] != 3) || n < (t[8] == 2 ? 96u : 104u) || n > 65536 ||
            !gtdt_span(map, child, n, 0) || !gtdt_sum_ok(t, n)) return GTDT_INVALID;
        gt = t;
    }
    if (!gt) return GTDT_MISSING;
    out->revision = gt[8];
    out->virtual_id = gtdt_u32(gt + 64);
    out->flags = gtdt_u32(gt + 68);
    out->physical_id = gtdt_u32(gt + 56);
    return GTDT_OK;
}

#ifdef DENALI_GTDT_EFI
/* Caller supplies existing scratch space, before M and before every final map. */
_Static_assert(sizeof(EFI_CONFIGURATION_TABLE) == 24 && offsetof(EFI_CONFIGURATION_TABLE, VendorTable) == 16,
               "UEFI configuration entry");
_Static_assert(sizeof(EFI_MEMORY_DESCRIPTOR) == 40 && EfiACPIReclaimMemory == 9 && EfiACPIMemoryNVS == 10 &&
               EfiBootServicesData == 4 && EfiRuntimeServicesData == 6 && EFI_MEMORY_RP == 0x2000 && EFI_MEMORY_WB == 8,
               "UEFI memory types");
static enum gtdt_status denali_efi_gtdt(EFI_SYSTEM_TABLE *st, EFI_MEMORY_DESCRIPTOR *scratch, UINTN capacity,
                                         struct timer_gtdt *out) {
    UINTN size = capacity, key, stride;
    UINT32 version;
    if (!scratch || !capacity || !st || st->Hdr.HeaderSize < sizeof(*st) || !st->BootServices ||
        !st->BootServices->GetMemoryMap ||
        st->BootServices->GetMemoryMap(&size, scratch, &key, &stride, &version) != EFI_SUCCESS ||
        size > capacity) return GTDT_MAP;
    struct gtdt_map map = {(const uint8_t *)scratch, size, stride};
    return denali_gtdt(map, version, (UINTN)st->ConfigurationTable, st->NumberOfTableEntries, out);
}
#endif
#endif
