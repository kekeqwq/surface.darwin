/* Synthetic EFI callbacks for the read-only PCIe drain observation. */
#include "../probe/pci_drain.h"
#include "../probe/pci_identity.h"
#include <Protocol/PciIo.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

static EFI_GUID guid = EFI_PCI_IO_PROTOCOL_GUID;
static char image, token[4];
static EFI_PCI_IO_PROTOCOL proto[4];
static unsigned opens, leaves, locations, reads, writes, stalls, link_polls;
static int current;
static enum variant {
    DRAINED, ACTIVE, DRAINED_LATE, CAP_MISSING, CAP_CHAIN, CONFIGERR, STALLERR,
    NOCAPREAD, NOLOCATION, OPENERR, CLOSEERR
} mode;

static EFI_STATUS EFIAPI enumerate(EFI_LOCATE_SEARCH_TYPE search, EFI_GUID *id, VOID *key,
                                     UINTN *bytes, EFI_HANDLE *out) {
    assert(search == ByProtocol && !memcmp(id, &guid, sizeof(*id)) && !key &&
           *bytes == DENALI_PCI_HANDLES*sizeof(*out) && out && current == -1);
    const EFI_HANDLE order[] = {token+3, token+1, token+2, token};
    for (unsigned i = 0; i < 4; ++i) out[i] = order[i];
    *bytes = sizeof(order);
    return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI open_one(EFI_HANDLE h, EFI_GUID *id, VOID **io, EFI_HANDLE agent, EFI_HANDLE child, UINT32 flags) {
    assert(h && io && !*io && id && !memcmp(id, &guid, sizeof(*id)) && agent == &image && !child &&
           flags == EFI_OPEN_PROTOCOL_GET_PROTOCOL && current == -1);
    int index = (int)((char *)h-token);
    assert(index >= 0 && index < 4);
    if (mode == OPENERR && index == 1 && opens >= 6) return EFI_ACCESS_DENIED;
    current = index;
    ++opens;
    *io = proto+index;
    return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI close_one(EFI_HANDLE h, EFI_GUID *id, EFI_HANDLE agent, EFI_HANDLE child) {
    assert(current >= 0 && h == token+current && !memcmp(id, &guid, sizeof(*id)) && agent == &image && !child);
    int index = current;
    current = -1;
    ++leaves;
    return mode == CLOSEERR && index == 1 && leaves >= 7 ? EFI_DEVICE_ERROR : EFI_SUCCESS;
}

static EFI_STATUS EFIAPI stall(UINTN microseconds) {
    assert(current >= 0 && microseconds == 500);
    ++stalls;
    return mode == STALLERR ? EFI_DEVICE_ERROR : EFI_SUCCESS;
}

static EFI_STATUS EFIAPI location(EFI_PCI_IO_PROTOCOL *io, UINTN *seg, UINTN *bus, UINTN *dev, UINTN *fn) {
    assert(current >= 0 && io == proto+current);
    ++locations;
    *seg = current == 2 ? 4u : 6u;
    *bus = current == 0 ? 0u : 1u;
    *dev = current == 3 ? 1u : 0u;
    if (mode == NOLOCATION && current == 1 && opens >= 6) return EFI_NOT_FOUND;
    *fn = 0;
    return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI read_config(EFI_PCI_IO_PROTOCOL *io, EFI_PCI_IO_PROTOCOL_WIDTH width,
                                      UINT32 offset, UINTN count, VOID *value) {
    assert((current == 0 || current == 1) && io == proto+current && count == 1 && value);
    const int drive = current;
    ++reads;
    if (offset == 4) {
        assert(width == EfiPciIoWidthUint16);
        *(UINT16 *)value = 6;
        return EFI_SUCCESS;
    }
    assert(width == EfiPciIoWidthUint32);
    UINT32 word;
    switch (offset) {
    case 0: word = drive ? 0xa80b144d : 0x011117cb; break;
    case 8: word = drive ? 0x01080201 : 0x06040003; break;
    case 12: word = drive ? 0 : 0x00810000; break;
    case 0x18: assert(!drive); word = 0x18010100; break;
    case 0x10: assert(drive); word = 0x74000004; break;
    case 0x14: assert(drive); word = 2; break;
    case 0x34:
        if (mode == NOCAPREAD && !drive) return EFI_TIMEOUT;
        word = mode == CAP_MISSING ? 0 : 0x00000050;
        break;
    case 0x50: /* first capability: MSI id 0x11, next 0x54 (or PCIe id 0x10, next 0) */
        word = mode == CAP_CHAIN ? 0x00005411 : 0x00000010;
        break;
    case 0x54: /* second capability: PCIe id 0x10, end of chain */
        word = 0x00000010;
        break;
    case 0x66: /* Link Status (cap 0x54 + 0x12) */
        assert(!drive);
        if (mode == CONFIGERR) return EFI_TIMEOUT;
        ++link_polls;
        word = mode == DRAINED || (mode == DRAINED_LATE && link_polls >= 4) ? 0 : 0x00010000;
        break;
    case 0x62: /* Link Status (cap 0x50 + 0x12) */
        assert(!drive);
        if (mode == CONFIGERR) return EFI_TIMEOUT;
        ++link_polls;
        word = mode == DRAINED || (mode == DRAINED_LATE && link_polls >= 4) ? 0 : 0x00010000;
        break;
    default: assert(!"unapproved PCI offset"); return EFI_UNSUPPORTED;
    }
    *(UINT32 *)value = word;
    return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI forbidden_write(EFI_PCI_IO_PROTOCOL *io, EFI_PCI_IO_PROTOCOL_WIDTH width,
                                          UINT32 offset, UINTN count, VOID *value) {
    (void)io; (void)width; (void)offset; (void)count; (void)value;
    ++writes;
    return EFI_UNSUPPORTED;
}

static void test(enum variant trial, enum denali_pci_drain_result expected) {
    mode = trial;
    opens = leaves = locations = reads = writes = stalls = link_polls = 0;
    current = -1;
    for (unsigned i = 0; i < 4; ++i) {
        proto[i] = (EFI_PCI_IO_PROTOCOL){0};
        proto[i].GetLocation = location;
        proto[i].Pci.Read = read_config;
        proto[i].Pci.Write = forbidden_write;
    }
    EFI_BOOT_SERVICES bs = {.Hdr = {.Signature = EFI_BOOT_SERVICES_SIGNATURE, .HeaderSize = sizeof(bs)},
                             .LocateHandle = enumerate, .OpenProtocol = open_one, .CloseProtocol = close_one,
                             .Stall = stall};
    EFI_SYSTEM_TABLE st = {.Hdr = {.Signature = EFI_SYSTEM_TABLE_SIGNATURE, .HeaderSize = sizeof(st)}, .BootServices = &bs};
    struct denali_pci_drain out = {.polls = 1, .link_down = TRUE, .bridge_command = 1, .endpoint_command = 1};
    assert(denali_pci_drain(&image, &st, &out) == expected);
    assert(opens == leaves && current == -1 && !writes);
    if (expected == DENALI_DRAIN_DRAINED) {
        assert(out.link_down && out.polls == (trial == DRAINED ? 1u : 4u) && out.bridge_command == 6 && out.endpoint_command == 6);
        assert(stalls == (trial == DRAINED ? 0u : 3u));
    } else if (expected == DENALI_DRAIN_ACTIVE) {
        assert(!out.link_down && out.polls == 200 && stalls == 199);
    } else {
        assert(out.polls == 0 || out.polls == 1 || expected == DENALI_DRAIN_CONFIG);
    }
}

int main(void) {
    assert(denali_pci_drain(NULL, NULL, NULL) == DENALI_DRAIN_TABLE);
    struct denali_pci_drain out = {.polls = 1};
    assert(denali_pci_drain(&image, NULL, &out) == DENALI_DRAIN_TABLE && !out.polls);
    test(DRAINED, DENALI_DRAIN_DRAINED);
    test(ACTIVE, DENALI_DRAIN_ACTIVE);
    test(DRAINED_LATE, DENALI_DRAIN_DRAINED);
    test(CAP_MISSING, DENALI_DRAIN_CAP);
    test(CAP_CHAIN, DENALI_DRAIN_ACTIVE);
    test(CONFIGERR, DENALI_DRAIN_CONFIG);
    test(STALLERR, DENALI_DRAIN_CONFIG);
    test(NOCAPREAD, DENALI_DRAIN_CAP);
    test(NOLOCATION, DENALI_DRAIN_OBSERVE);
    test(OPENERR, DENALI_DRAIN_OPEN);
    test(CLOSEERR, DENALI_DRAIN_CLOSE);
    puts("PASS: 11 PCIe drain scenarios; identity first, capability chain, bounded CSTS.RDY polls, matched close; no writes");
}
