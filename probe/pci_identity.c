/* PCIe6a identity prototype. Never use this observation to enable DMA or reset a controller. */
#include "pci_identity.h"
#include <stddef.h>
#include <Protocol/PciIo.h>

#define SEGMENT 6u
#define ROOT_ID 0x011117cbu
#define ENDPOINT_ID 0xa80b144du
#define NO_BUS MAX_UINTN

_Static_assert(sizeof(UINTN) == 8 && offsetof(EFI_PCI_IO_PROTOCOL, Pci.Read) == 48 &&
               offsetof(EFI_PCI_IO_PROTOCOL, GetLocation) == 112, "AArch64 EFI PCI I/O ABI");

typedef struct {
    UINT32 ident, class_revision, header, routing, lo, hi;
    UINT16 command;
} Config;

static enum denali_pci_result locate(EFI_PCI_IO_PROTOCOL *io, UINTN *target) {
    UINTN seg = MAX_UINTN, bus = MAX_UINTN, dev = MAX_UINTN, fn = MAX_UINTN;
    if (!io || !io->GetLocation || io->GetLocation(io, &seg, &bus, &dev, &fn) != EFI_SUCCESS ||
        seg > 0xffffu || bus > 255u || dev > 31u || fn > 7u) return DENALI_PCI_LOCATION;
    *target = seg == SEGMENT && bus <= 1u && !dev && !fn ? bus : NO_BUS;
    return DENALI_PCI_OBSERVED;
}

static int word(EFI_PCI_IO_PROTOCOL *io, UINT32 offset, UINT32 *value) {
    *value = 0xffffffffu;
    return io->Pci.Read(io, EfiPciIoWidthUint32, offset, 1, value) == EFI_SUCCESS;
}

static enum denali_pci_result snapshot(EFI_PCI_IO_PROTOCOL *io, UINTN bus, Config *out) {
    if (!io->Pci.Read || !word(io, 0, &out->ident) || !word(io, 8, &out->class_revision) || !word(io, 12, &out->header))
        return DENALI_PCI_CONFIG;
    if (out->ident != (bus ? ENDPOINT_ID : ROOT_ID) ||
        out->class_revision >> 8 != (bus ? 0x010802u : 0x060400u) ||
        ((out->header >> 16) & 0x7fu) != (bus ? 0u : 1u)) return DENALI_PCI_IDENTITY;
    /* PCI status can be asynchronous; don't capture it or equate it to ownership. */
    out->command = 0xffffu;
    if (io->Pci.Read(io, EfiPciIoWidthUint16, 4, 1, &out->command) != EFI_SUCCESS || out->command & ~0x07ffu)
        return DENALI_PCI_CONFIG;
    if (!bus) {
        if (!word(io, 0x18, &out->routing)) return DENALI_PCI_CONFIG;
        out->routing &= 0x00ffffffu;
        if ((out->routing & 0xffffu) != 0x100u || out->routing >> 16 < 1u) return DENALI_PCI_BUS;
    } else {
        if (!word(io, 0x10, &out->lo)) return DENALI_PCI_CONFIG;
        if ((out->lo & 7u) == 4u) {
            if (!word(io, 0x14, &out->hi)) return DENALI_PCI_CONFIG;
        } else if (out->lo & 7u) return DENALI_PCI_BAR;
        UINT64 address = (UINT64)out->hi << 32 | (out->lo & ~15u);
        if (!address || address & 4095u) return DENALI_PCI_BAR;
    }
    return DENALI_PCI_OBSERVED;
}

static int matches(const Config *a, const Config *b) {
    /* Compare defined fields, not padding or the unrelated cache line/latency fields. */
    return a->ident == b->ident && a->class_revision == b->class_revision && a->command == b->command &&
           !((a->header ^ b->header) & 0x00ff0000u) && a->routing == b->routing && a->lo == b->lo && a->hi == b->hi;
}

static enum denali_pci_result inspect(EFI_BOOT_SERVICES *bs, EFI_GUID *guid, EFI_HANDLE image, EFI_HANDLE handle,
                                     UINTN *target, UINTN expected, Config *values) {
    VOID *protocol = NULL;
    if (bs->OpenProtocol(handle, guid, &protocol, image, NULL, EFI_OPEN_PROTOCOL_GET_PROTOCOL) != EFI_SUCCESS)
        return DENALI_PCI_OPEN;
    EFI_PCI_IO_PROTOCOL *io = protocol;
    enum denali_pci_result r = locate(io, target);
    if (!r && values) {
        if (*target != expected) r = DENALI_PCI_CHANGED;
        else r = snapshot(io, expected, values);
        if (!r) {
            Config repeat = {0};
            r = locate(io, target);
            if (!r && *target != expected) r = DENALI_PCI_CHANGED;
            if (!r) r = snapshot(io, expected, &repeat);
            if (!r && !matches(values, &repeat)) r = DENALI_PCI_CHANGED;
        }
    }
    if (bs->CloseProtocol(handle, guid, image, NULL) != EFI_SUCCESS) return DENALI_PCI_CLOSE;
    return r;
}

enum denali_pci_result denali_pci_observe(EFI_HANDLE image, EFI_SYSTEM_TABLE *st, struct denali_pci_observation *out) {
    if (!out) return DENALI_PCI_TABLE;
    *out = (struct denali_pci_observation){0};
    if (!image || !st || st->Hdr.Signature != EFI_SYSTEM_TABLE_SIGNATURE || st->Hdr.HeaderSize < sizeof(*st) ||
        !st->BootServices) return DENALI_PCI_TABLE;
    EFI_BOOT_SERVICES *bs = st->BootServices;
    if (bs->Hdr.Signature != EFI_BOOT_SERVICES_SIGNATURE || bs->Hdr.HeaderSize < sizeof(*bs) ||
        !bs->LocateHandle || !bs->OpenProtocol || !bs->CloseProtocol) return DENALI_PCI_TABLE;
    EFI_GUID guid = EFI_PCI_IO_PROTOCOL_GUID;
    EFI_HANDLE handles[DENALI_PCI_HANDLES], fixed[2] = {0};
    /* Avoid a compiler-inserted runtime memset in the freestanding object. */
    volatile EFI_HANDLE *clear = handles;
    for (UINTN i = 0; i < DENALI_PCI_HANDLES; ++i) clear[i] = NULL;
    UINTN bytes = sizeof(handles);
    if (bs->LocateHandle(ByProtocol, &guid, NULL, &bytes, handles) != EFI_SUCCESS ||
        !bytes || bytes > sizeof(handles) || bytes % sizeof(*handles)) return DENALI_PCI_ENUMERATION;
    for (UINTN i = 0; i < bytes / sizeof(*handles); ++i) {
        if (!handles[i] || handles[i] == image) return DENALI_PCI_HANDLE;
        for (UINTN j = 0; j < i; ++j)
            if (handles[i] == handles[j]) return DENALI_PCI_HANDLE;
    }
    for (UINTN i = 0; i < bytes / sizeof(*handles); ++i) {
        UINTN bus = NO_BUS;
        enum denali_pci_result r = inspect(bs, &guid, image, handles[i], &bus, NO_BUS, NULL);
        if (r == DENALI_PCI_LOCATION) continue; /* one bad handle does not invalidate the rest */
        if (r) return r;
        if (bus == NO_BUS) continue;
        if (fixed[bus]) return DENALI_PCI_AMBIGUOUS;
        fixed[bus] = handles[i];
    }
    if (!fixed[0] || !fixed[1]) return DENALI_PCI_MISSING;
    Config port = {0}, drive = {0};
    for (UINTN i = 0; i < 2; ++i) {
        UINTN bus = NO_BUS;
        enum denali_pci_result r = inspect(bs, &guid, image, fixed[i], &bus, i, i ? &drive : &port);
        if (r) return r;
    }
    *out = (struct denali_pci_observation){
        .bar0_bus = (UINT64)drive.hi << 32 | (drive.lo & ~15u), .bridge_command = port.command,
        .endpoint_command = drive.command, .bridge_revision = (UINT8)port.class_revision,
        .endpoint_revision = (UINT8)drive.class_revision, .subordinate_bus = (UINT8)(port.routing >> 16),
        .bar0_64bit = (drive.lo & 7u) == 4u, .bar0_prefetchable = (drive.lo & 8u) != 0u
    };
    return DENALI_PCI_OBSERVED;
}
