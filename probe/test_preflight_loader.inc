// Simulate only the PCI I/O calls used by TcgReadTicket. Each lookup receives a private
// configuration copy; neither a retained page nor cleared Command asserts that a reboot happened.
using UINTN = size_t;
using INT32 = int32_t;
using UINT32 = uint32_t;
using UINT16 = uint16_t;
using UINT8 = uint8_t;
using CHAR8 = char;
using VOID = void;
using EFI_STATUS = int;
using EFI_GUID = unsigned;
using EFI_HANDLE = void *;
enum { EFI_SUCCESS, EFI_UNSUPPORTED, EFI_DEVICE_ERROR, EFI_COMPROMISED_DATA };
enum { ByProtocol = 1, EFI_PCI_IO_PROTOCOL_GUID = 17, EfiPciIoWidthUint16 = 2, EfiPciIoWidthUint32 = 4 };
static uint32_t config[12];
static unsigned accesses, bars;
struct EFI_PCI_IO_PROTOCOL {
    EFI_STATUS GetLocation(EFI_PCI_IO_PROTOCOL *io, UINTN *s, UINTN *b, UINTN *d, UINTN *f) {
        assert(io == this);
        *s = *b = *f = 0;
        *d = 5;
        return EFI_SUCCESS;
    }
    struct {
        EFI_STATUS Read(EFI_PCI_IO_PROTOCOL *, int width, int offset, int n, void *out) {
            if (accesses == 0) {
                assert(width == 4 && !offset && n == 12);
                memcpy(out, config, sizeof(config));
            } else {
                assert(accesses == 4 && width == 2 && offset == 4 && n == 1 && !config[1]);
                memcpy(out, config+1, 2);
            }
            ++accesses;
            return EFI_SUCCESS;
        }
        EFI_STATUS Write(EFI_PCI_IO_PROTOCOL *, int width, int offset, int n, UINT16 *value) {
            assert(width == 2 && offset == 4 && n == 1);
            assert((accesses == 1 && *value == 2 && !config[1]) || (accesses == 3 && !*value && config[1] == 2));
            config[1] = *value;
            ++accesses;
            return EFI_SUCCESS;
        }
    } Pci;
    struct {
        EFI_STATUS Read(EFI_PCI_IO_PROTOCOL *, int width, int bar, int offset, int n, UINT32 *out) {
            assert(accesses == 2 && !bars && width == 4 && bar == 2 && !offset && n == 1024 && config[1] == 2);
            memcpy(out, ram, sizeof(ram));
            ++bars;
            ++accesses;
            return EFI_SUCCESS;
        }
    } Mem;
};
static EFI_PCI_IO_PROTOCOL device;
static EFI_HANDLE handle = &device;
struct BootServices {
    EFI_STATUS LocateHandleBuffer(int by, EFI_GUID *guid, void *key, UINTN *n, EFI_HANDLE **out) {
        assert(by == ByProtocol && *guid == EFI_PCI_IO_PROTOCOL_GUID && !key);
        *n = 1;
        *out = &handle;
        return EFI_SUCCESS;
    }
    EFI_STATUS HandleProtocol(EFI_HANDLE h, EFI_GUID *guid, void **out) {
        assert(h == &device && *guid == EFI_PCI_IO_PROTOCOL_GUID);
        *out = h;
        return EFI_SUCCESS;
    }
};
static BootServices services, *gBS = &services;
static void FreePool(EFI_HANDLE *h) { assert(h == &handle); }
#define EFI_ERROR(status) ((status) != EFI_SUCCESS)
#define STATIC static
#define CONST const
#define CompareMem memcmp
#define AsciiStrnCmp strncmp
#define AsciiStrCmp strcmp
#define CopyMem memcpy
#define ZeroMem(dest,n) memset(dest,0,n)
#define Print(...) ((void)0)
#include "host_efi.inc"

static EFI_STATUS attempt_loader(bool cleared) {
    static const char prefix[] = "-v serial=3 serial-device-name=uart vc-text=1 timebase-hz=19200000 debug=0x14e "
        "cpus=1 smp=0 armcpu-spi-ipi=0 armcpu-self-ipi=0 window-auto=0 use_contiguous_hint=0 ml-timeout-global-scale=100 "
        "rd=md0 offline-apfs-load=1 tcgapfs=1 data-fua=1 ";
    char line[320], original[320];
    snprintf(line, sizeof(line), "%stcgcommit=1 data-reset=1 launchdsuffix=denali tcgp=1", prefix);
    strcpy(original, line);
    uint8_t claim[32];
    memcpy(claim, blank_hash, sizeof(claim));
    memcpy(config, pci, sizeof(config));
    if (cleared) config[1] = 0;
    const bool accessible = !config[1];
    const bool valid = fault == Clean || fault == FinishStuck;
    accesses = bars = 0;
    const EFI_STATUS status = TcgWarm(claim, line);
    assert(status == (!accessible ? EFI_UNSUPPORTED : valid ? EFI_SUCCESS : EFI_COMPROMISED_DATA));
    assert(bars == unsigned(accessible) && accesses == (accessible ? 5U : 1U));
    assert(config[1] == (cleared ? 0U : pci[1]));
    if (status == EFI_SUCCESS) {
        assert(!memcmp(claim, expected_next, sizeof(claim)) && !strncmp(line, prefix, sizeof(prefix)-1));
        assert(!strcmp(line+sizeof(prefix)-1, "tcgcommit=2 launchdsuffix=denali tcgp=1"));
    } else {
        assert(!memcmp(claim, blank_hash, sizeof(claim)) && !strcmp(line, original));
    }
    return status;
}
