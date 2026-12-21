/* The real PCI observation code calls only these synthetic EFI callbacks. */
#include "../probe/pci_identity.h"
#include <Protocol/PciIo.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

static EFI_GUID guid = EFI_PCI_IO_PROTOCOL_GUID;
static char image, token[4];
static EFI_PCI_IO_PROTOCOL proto[4];
static unsigned opens, leaves, locations, reads, writes, config_port, config_drive;
static int current;
static enum variant {
    OK64, OK32, NONE, LARGE, SHORT, ZERO, OVERREPORTED, DUPHANDLE, NULLHANDLE, MISSING, AMBIGUOUS,
    OPENERR, CLOSEERR, NOINTERFACE, NOLOCATION, BADLOCATION, SHORTLOCATION, DRIFT,
    CONFIGERR, NOWRITEBACK, NOCONFIG, WRONGPORT, WRONGDEVICE, WRONGCLASS, HEADER, ROUTE, BADCOMMAND,
    BAR_IO, BAR_ZERO, BAR_RESERVED, BAR_UNALIGNED, BAR_UNSTABLE, COMMAND_UNSTABLE, IRRELEVANT_HEADER
} mode;

static EFI_STATUS EFIAPI enumerate(EFI_LOCATE_SEARCH_TYPE search, EFI_GUID *id, VOID *key,
                                     UINTN *bytes, EFI_HANDLE *out) {
    assert(search == ByProtocol && !memcmp(id, &guid, sizeof(*id)) && !key &&
           *bytes == DENALI_PCI_HANDLES*sizeof(*out) && out && current == -1 && !opens);
    if (mode == NONE) return EFI_NOT_FOUND;
    if (mode == LARGE) { *bytes += sizeof(*out); return EFI_BUFFER_TOO_SMALL; }
    /* Deliberately unordered, including matching bus/device/function on a different segment. */
    const EFI_HANDLE order[] = {token+3, token+1, token+2, token};
    for (unsigned i = 0; i < 4; ++i) out[i] = order[i];
    *bytes = sizeof(order);
    if (mode == SHORT) --*bytes;
    if (mode == ZERO) *bytes = 0;
    if (mode == OVERREPORTED) *bytes = (DENALI_PCI_HANDLES+1)*sizeof(*out);
    if (mode == DUPHANDLE) out[3] = out[1];
    if (mode == NULLHANDLE) out[3] = NULL;
    return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI open_one(EFI_HANDLE h, EFI_GUID *id, VOID **io, EFI_HANDLE agent, EFI_HANDLE child, UINT32 flags) {
    assert(h && io && !*io && id && !memcmp(id, &guid, sizeof(*id)) && agent == &image && !child &&
           flags == EFI_OPEN_PROTOCOL_GET_PROTOCOL && current == -1);
    int index = (int)((char *)h-token);
    assert(index >= 0 && index < 4);
    if (mode == OPENERR && index == 1) return EFI_ACCESS_DENIED;
    current = index;
    ++opens;
    if (mode != NOINTERFACE || index != 1) *io = proto+index;
    return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI close_one(EFI_HANDLE h, EFI_GUID *id, EFI_HANDLE agent, EFI_HANDLE child) {
    assert(current >= 0 && h == token+current && !memcmp(id, &guid, sizeof(*id)) && agent == &image && !child);
    int index = current;
    current = -1;
    ++leaves;
    return mode == CLOSEERR && index == 1 ? EFI_DEVICE_ERROR : EFI_SUCCESS;
}

static EFI_STATUS EFIAPI location(EFI_PCI_IO_PROTOCOL *io, UINTN *seg, UINTN *bus, UINTN *dev, UINTN *fn) {
    assert(current >= 0 && io == proto+current);
    ++locations;
    *seg = current == 2 || (current == 1 && mode == MISSING) ? 4u : 6u;
    *bus = current == 0 ? 0u : 1u;
    *dev = current == 3 && mode != AMBIGUOUS ? 1u : 0u;
    if (mode != SHORTLOCATION || current != 1) *fn = 0;
    if (current == 1 && mode == BADLOCATION) *dev = 32;
    if (current == 1 && mode == DRIFT && config_drive) *bus = 2;
    return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI read_config(EFI_PCI_IO_PROTOCOL *io, EFI_PCI_IO_PROTOCOL_WIDTH width,
                                      UINT32 offset, UINTN count, VOID *value) {
    assert((current == 0 || current == 1) && io == proto+current && count == 1 && value && opens > 4);
    const int drive = current;
    ++reads;
    if (offset == 4) {
        assert(width == EfiPciIoWidthUint16);
        *(UINT16 *)value = mode == BADCOMMAND ? 0xffff : mode == COMMAND_UNSTABLE && drive && config_drive > 1 ? 2 : 6;
        return EFI_SUCCESS;
    }
    assert(width == EfiPciIoWidthUint32);
    UINT32 word;
    switch (offset) {
    case 0:
        if (drive) ++config_drive;
        else ++config_port;
        if (mode == CONFIGERR && drive) return EFI_TIMEOUT;
        if (mode == NOWRITEBACK && drive) return EFI_SUCCESS;
        word = drive ? mode == WRONGDEVICE ? 0xa80c144d : 0xa80b144d : mode == WRONGPORT ? 0x011217cb : 0x011117cb;
        break;
    case 8: word = drive ? mode == WRONGCLASS ? 0x01080101 : 0x01080201 : 0x06040003; break;
    case 12:
        word = drive ? mode == HEADER ? 0x00010000 : 0 : 0x00810000;
        if (mode == IRRELEVANT_HEADER && drive && config_drive == 2) word |= 0xff001234;
        break;
    case 0x18:
        assert(!drive);
        word = mode == ROUTE ? 0x00010200 : 0x18010100;
        break;
    case 0x10:
        assert(drive);
        switch (mode) {
        case OK32: word = 0x74000008; break;
        case BAR_IO: word = 0x74000001; break;
        case BAR_ZERO: word = 0; break;
        case BAR_RESERVED: word = 0x74000006; break;
        case BAR_UNALIGNED: word = 0x74000108; break;
        case BAR_UNSTABLE: word = config_drive == 1 ? 0x74000004 : 0x74001004; break;
        default: word = 0x74000004; break;
        }
        break;
    case 0x14:
        assert(drive && mode != OK32);
        word = 2;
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

static void test(enum variant trial, enum denali_pci_result expected) {
    mode = trial;
    opens = leaves = reads = locations = writes = config_port = config_drive = 0;
    current = -1;
    for (unsigned i = 0; i < 4; ++i) {
        proto[i] = (EFI_PCI_IO_PROTOCOL){0};
        proto[i].GetLocation = mode == NOLOCATION && i == 1 ? NULL : location;
        proto[i].Pci.Read = mode == NOCONFIG && i == 1 ? NULL : read_config;
        proto[i].Pci.Write = forbidden_write;
    }
    EFI_BOOT_SERVICES bs = {.Hdr = {.Signature = EFI_BOOT_SERVICES_SIGNATURE, .HeaderSize = sizeof(bs)},
                             .LocateHandle = enumerate, .OpenProtocol = open_one, .CloseProtocol = close_one};
    EFI_SYSTEM_TABLE st = {.Hdr = {.Signature = EFI_SYSTEM_TABLE_SIGNATURE, .HeaderSize = sizeof(st)}, .BootServices = &bs};
    struct denali_pci_observation obs = {.bar0_bus = 1, .bridge_command = 1, .endpoint_revision = 1};
    assert(denali_pci_observe(&image, &st, &obs) == expected);
    assert(opens == leaves && current == -1 && !writes);
    if (expected == DENALI_PCI_OBSERVED) {
        assert(opens == 6 && locations == 8 && config_port == 2 && config_drive == 2 && reads == (trial == OK32 ? 20u : 22u));
        assert(obs.bar0_bus == (trial == OK32 ? 0x74000000ULL : 0x274000000ULL) && obs.bridge_command == 6 &&
               obs.endpoint_command == 6 && obs.bridge_revision == 3 && obs.endpoint_revision == 1 &&
               obs.subordinate_bus == 1 && obs.bar0_64bit == (trial != OK32) && obs.bar0_prefetchable == (trial == OK32));
    } else {
        assert(!obs.bar0_bus && !obs.bridge_command && !obs.endpoint_command && !obs.bridge_revision &&
               !obs.endpoint_revision && !obs.subordinate_bus && !obs.bar0_64bit && !obs.bar0_prefetchable);
        if (expected >= DENALI_PCI_ENUMERATION && expected <= DENALI_PCI_AMBIGUOUS) assert(!reads);
        if (mode == WRONGPORT || mode == ROUTE) assert(!config_drive);
    }
}

int main(void) {
    assert(denali_pci_observe(NULL, NULL, NULL) == DENALI_PCI_TABLE);
    struct denali_pci_observation out = {.bar0_bus = 1};
    assert(denali_pci_observe(&image, NULL, &out) == DENALI_PCI_TABLE && !out.bar0_bus);
    const enum denali_pci_result cases[] = {
        DENALI_PCI_OBSERVED, DENALI_PCI_OBSERVED, DENALI_PCI_ENUMERATION, DENALI_PCI_ENUMERATION,
        DENALI_PCI_ENUMERATION, DENALI_PCI_ENUMERATION, DENALI_PCI_ENUMERATION, DENALI_PCI_HANDLE, DENALI_PCI_HANDLE,
        DENALI_PCI_MISSING, DENALI_PCI_AMBIGUOUS, DENALI_PCI_OPEN, DENALI_PCI_CLOSE, DENALI_PCI_LOCATION, DENALI_PCI_LOCATION,
        DENALI_PCI_LOCATION, DENALI_PCI_LOCATION, DENALI_PCI_CHANGED, DENALI_PCI_CONFIG, DENALI_PCI_IDENTITY,
        DENALI_PCI_CONFIG, DENALI_PCI_IDENTITY, DENALI_PCI_IDENTITY, DENALI_PCI_IDENTITY, DENALI_PCI_IDENTITY,
        DENALI_PCI_BUS, DENALI_PCI_CONFIG, DENALI_PCI_BAR, DENALI_PCI_BAR, DENALI_PCI_BAR, DENALI_PCI_BAR,
        DENALI_PCI_CHANGED, DENALI_PCI_CHANGED, DENALI_PCI_OBSERVED
    };
    _Static_assert(sizeof(cases)/sizeof(*cases) == IRRELEVANT_HEADER+1, "fixture cases");
    for (unsigned i = 0; i < sizeof(cases)/sizeof(*cases); ++i) test((enum variant)i, cases[i]);
    puts("PASS: 34 PCI identity scenarios; pinned segment/BDF, bounded configuration reads, matched close; no writes");
}
