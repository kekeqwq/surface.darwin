/* PCIe6a drain observation. Never use this to enable DMA or reset a controller. */
#include "pci_drain.h"
#include "pci_identity.h"
#include <stddef.h>
#include <Protocol/PciIo.h>

#define SEGMENT 6u
#define POLLS 200u
#define STALL_US 500u
#define CAP_PCI_EXP 0x10u
#define CAP_LINK_STATUS 0x12u
#define CSTS_RDY 0x00010000u
#define NO_BUS MAX_UINTN

_Static_assert(offsetof(EFI_PCI_IO_PROTOCOL, Pci.Read) == 48 &&
               offsetof(EFI_PCI_IO_PROTOCOL, GetLocation) == 112, "AArch64 EFI PCI I/O ABI");

static int word(EFI_PCI_IO_PROTOCOL *io, UINT32 offset, UINT32 *value) {
    *value = 0xffffffffu;
    return io->Pci.Read(io, EfiPciIoWidthUint32, offset, 1, value) == EFI_SUCCESS;
}

static enum denali_pci_drain_result locate(EFI_PCI_IO_PROTOCOL *io, UINTN *target) {
    UINTN seg = MAX_UINTN, bus = MAX_UINTN, dev = MAX_UINTN, fn = MAX_UINTN;
    if (!io || !io->GetLocation || io->GetLocation(io, &seg, &bus, &dev, &fn) != EFI_SUCCESS ||
        seg > 0xffffu || bus > 255u || dev > 31u || fn > 7u) return DENALI_DRAIN_LOCATION;
    *target = seg == SEGMENT && bus <= 1u && !dev && !fn ? bus : NO_BUS;
    return DENALI_DRAIN_DRAINED;
}

/* Walk the configuration-space capability list (max 8 entries) for the
 * PCI Express capability. Returns the capability offset or 0. */
static UINT32 capability(EFI_PCI_IO_PROTOCOL *io, UINT32 *offset) {
    UINT32 cap = 0;
    if (!word(io, 0x34, &cap)) return 0;
    cap &= 0xffu;
    for (unsigned i = 0; i < 8 && cap; ++i) {
        UINT32 next = 0, id = 0;
        if (!word(io, cap, &next)) return 0;
        id = next & 0xffu;
        *offset = cap;
        if (id == CAP_PCI_EXP) return cap;
        cap = (next >> 8) & 0xffu;
    }
    return 0;
}

static enum denali_pci_drain_result open_handle(EFI_BOOT_SERVICES *bs, EFI_GUID *guid, EFI_HANDLE image,
                                               EFI_HANDLE handle, EFI_PCI_IO_PROTOCOL **io) {
    VOID *protocol = NULL;
    if (bs->OpenProtocol(handle, guid, &protocol, image, NULL, EFI_OPEN_PROTOCOL_GET_PROTOCOL) != EFI_SUCCESS)
        return DENALI_DRAIN_OPEN;
    *io = protocol;
    return DENALI_DRAIN_DRAINED;
}

enum denali_pci_drain_result denali_pci_drain(EFI_HANDLE image, EFI_SYSTEM_TABLE *st,
                                             struct denali_pci_drain *out) {
    if (!out) return DENALI_DRAIN_TABLE;
    *out = (struct denali_pci_drain){0};
    if (!image || !st || st->Hdr.Signature != EFI_SYSTEM_TABLE_SIGNATURE || st->Hdr.HeaderSize < sizeof(*st) ||
        !st->BootServices) return DENALI_DRAIN_TABLE;
    EFI_BOOT_SERVICES *bs = st->BootServices;
    if (bs->Hdr.Signature != EFI_BOOT_SERVICES_SIGNATURE || bs->Hdr.HeaderSize < sizeof(*bs) ||
        !bs->LocateHandle || !bs->OpenProtocol || !bs->CloseProtocol || !bs->Stall) return DENALI_DRAIN_TABLE;
    /* Identity first: the drain report is meaningless for a wrong device. */
    struct denali_pci_observation obs;
    if (denali_pci_observe(image, st, &obs) != DENALI_PCI_OBSERVED) return DENALI_DRAIN_OBSERVE;
    EFI_GUID guid = EFI_PCI_IO_PROTOCOL_GUID;
    EFI_HANDLE handles[DENALI_PCI_HANDLES], fixed[2] = {0};
    volatile EFI_HANDLE *clear = handles;
    for (UINTN i = 0; i < DENALI_PCI_HANDLES; ++i) clear[i] = NULL;
    UINTN bytes = sizeof(handles);
    if (bs->LocateHandle(ByProtocol, &guid, NULL, &bytes, handles) != EFI_SUCCESS ||
        !bytes || bytes > sizeof(handles) || bytes % sizeof(*handles)) return DENALI_DRAIN_ENUMERATION;
    for (UINTN i = 0; i < bytes / sizeof(*handles); ++i) {
        if (!handles[i] || handles[i] == image) return DENALI_DRAIN_HANDLE;
        for (UINTN j = 0; j < i; ++j)
            if (handles[i] == handles[j]) return DENALI_DRAIN_HANDLE;
    }
    for (UINTN i = 0; i < bytes / sizeof(*handles); ++i) {
        EFI_PCI_IO_PROTOCOL *io = NULL;
        enum denali_pci_drain_result r = open_handle(bs, &guid, image, handles[i], &io);
        if (r) return r;
        UINTN bus = NO_BUS;
        r = locate(io, &bus);
        if (bs->CloseProtocol(handles[i], &guid, image, NULL) != EFI_SUCCESS) return DENALI_DRAIN_CLOSE;
        if (r) return r;
        if (bus == NO_BUS) continue;
        if (fixed[bus]) return DENALI_DRAIN_AMBIGUOUS;
        fixed[bus] = handles[i];
    }
    if (!fixed[0] || !fixed[1]) return DENALI_DRAIN_MISSING;
    EFI_PCI_IO_PROTOCOL *port = NULL;
    enum denali_pci_drain_result r = open_handle(bs, &guid, image, fixed[0], &port);
    if (r) return r;
    UINT32 link_status = 0;
    UINT16 bridge = 0xffff;
    r = DENALI_DRAIN_CAP;
    if (capability(port, &link_status)) {
        link_status += CAP_LINK_STATUS;
        r = DENALI_DRAIN_ACTIVE;
        UINT32 status = 0;
        for (UINTN poll = 0; poll < POLLS; ++poll) {
            if (!word(port, link_status, &status)) { r = DENALI_DRAIN_CONFIG; break; }
            out->polls = (UINT16)(poll + 1);
            if (!(status & CSTS_RDY)) { out->link_down = TRUE; r = DENALI_DRAIN_DRAINED; break; }
            if (poll + 1 < POLLS && bs->Stall(STALL_US) != EFI_SUCCESS) { r = DENALI_DRAIN_CONFIG; break; }
        }
    }
    if (port->Pci.Read(port, EfiPciIoWidthUint16, 4, 1, &bridge) != EFI_SUCCESS) r = DENALI_DRAIN_CONFIG;
    out->bridge_command = bridge;
    if (bs->CloseProtocol(fixed[0], &guid, image, NULL) != EFI_SUCCESS) return DENALI_DRAIN_CLOSE;
    EFI_PCI_IO_PROTOCOL *drive = NULL;
    r = open_handle(bs, &guid, image, fixed[1], &drive) ? DENALI_DRAIN_OPEN : r;
    UINT16 endpoint = 0xffff;
    if (drive) {
        if (drive->Pci.Read(drive, EfiPciIoWidthUint16, 4, 1, &endpoint) != EFI_SUCCESS) r = DENALI_DRAIN_CONFIG;
        if (bs->CloseProtocol(fixed[1], &guid, image, NULL) != EFI_SUCCESS) return DENALI_DRAIN_CLOSE;
    } else {
        return DENALI_DRAIN_OPEN;
    }
    out->endpoint_command = endpoint;
    return r;
}
