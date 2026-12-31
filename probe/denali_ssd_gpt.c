/* Surface Pro 11 Denali. Manual EFI application. Use only the firmware's
 * existing PCI and Block I/O protocols. No volume mount or controller reset.
 * No device writes, namespace commands, configuration changes, EBS or variables.
 */
#include "pci_identity.h"
#include <Protocol/BlockIo.h>
#include <Protocol/DevicePath.h>
#include <Protocol/PciIo.h>
#include <stddef.h>

#define LAST 2000409263ULL
#define PAGE 4096U
#define TABLE 16384U
#define PAGES 7U
#define COUNT 256U
#define LAYOUT_END 2000408575ULL

_Static_assert(sizeof(UINTN) == 8 && sizeof(NVME_NAMESPACE_DEVICE_PATH) == 16, "EFI ABI");
_Static_assert(offsetof(EFI_BLOCK_IO_PROTOCOL, ReadBlocks) == 24, "block protocol ABI");

static EFI_GUID blk = EFI_BLOCK_IO_PROTOCOL_GUID;
static EFI_GUID path = EFI_DEVICE_PATH_PROTOCOL_GUID;
static EFI_GUID pci = EFI_PCI_IO_PROTOCOL_GUID;
static const char title[] = "DENALI SSD 01    UEFI / READ ONLY    no XNU\r\n";
static const char *volatile banner = title;
static EFI_HANDLE app;
static EFI_BOOT_SERVICES *bs;
static EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *con;
static EFI_HANDLE handles[COUNT];
static UINTN nblocks, possible, passed;
static UINT64 last_status;
static int close_failed;

static void say(const char *text) {
    CHAR16 line[80];
    UINTN i = 0;
    while (text[i] && i < 79) {
        line[i] = (UINT8)text[i];
        ++i;
    }
    line[i] = 0;
    con->OutputString(con, line);
}

static void number(const char *text, UINT64 value, unsigned digits) {
    CHAR16 line[20];
    say(text);
    for (unsigned i = 0; i < digits; ++i)
        line[i] = "0123456789ABCDEF"[(value >> (4*(digits-1-i))) & 15];
    line[digits] = 0;
    con->OutputString(con, line);
}

static int same(const UINT8 *a, const UINT8 *b, unsigned n) {
    for (unsigned i = 0; i < n; ++i) if (a[i] != b[i]) return 0;
    return 1;
}

static int zero(const UINT8 *a, unsigned n) {
    for (unsigned i = 0; i < n; ++i) if (a[i]) return 0;
    return 1;
}

static UINT64 le(const UINT8 *p, unsigned n) {
    UINT64 r = 0;
    while (n) r = (r << 8) | p[--n];
    return r;
}

static UINT32 crc(const UINT8 *p, unsigned n, int header) {
    UINT32 r = 0xffffffffU;
    for (unsigned i = 0; i < n; ++i) {
        if (!header || i < 16 || i >= 20) r ^= p[i];
        for (unsigned bit = 0; bit < 8; ++bit)
            r = (r >> 1) ^ ((0U - (r & 1U)) & 0xedb88320U);
    }
    return ~r;
}

static VOID *get(EFI_HANDLE handle, EFI_GUID *id) {
    VOID *iface = NULL;
    EFI_STATUS s = bs->OpenProtocol(handle, id, &iface, app, NULL, EFI_OPEN_PROTOCOL_GET_PROTOCOL);
    if (s != EFI_SUCCESS) return NULL;
    if (!iface && bs->CloseProtocol(handle, id, app, NULL) != EFI_SUCCESS) close_failed = 1;
    return iface;
}

static void put(EFI_HANDLE handle, EFI_GUID *id) {
    if (bs->CloseProtocol(handle, id, app, NULL) != EFI_SUCCESS) close_failed = 1;
}

/* The PCI match must be the parent of this namespace, not just any
 * Samsung device present elsewhere. Accept just the NS1 node and End. */
static int internal(EFI_HANDLE h) {
    EFI_DEVICE_PATH_PROTOCOL *dp = get(h, &path);
    if (!dp) return 0;
    EFI_DEVICE_PATH_PROTOCOL *tail = dp;
    EFI_HANDLE parent = NULL;
    int ok = 0;
    if (bs->LocateDevicePath(&pci, &tail, &parent) == EFI_SUCCESS && parent && tail && tail != dp &&
        tail->Type == MESSAGING_DEVICE_PATH && tail->SubType == MSG_NVME_NAMESPACE_DP &&
        le(tail->Length, 2) == sizeof(NVME_NAMESPACE_DEVICE_PATH) && le((UINT8 *)tail+4, 4) == 1) {
        const UINT8 *end = (const UINT8 *)tail + sizeof(NVME_NAMESPACE_DEVICE_PATH);
        EFI_PCI_IO_PROTOCOL *io = get(parent, &pci);
        if (io) {
            UINTN seg = ~0ULL, bus = ~0ULL, dev = ~0ULL, fn = ~0ULL;
            UINT32 id = 0, cc = 0;
            ok = le(end, 4) == 0x0004ff7f && io->GetLocation && io->Pci.Read &&
                 io->GetLocation(io, &seg, &bus, &dev, &fn) == EFI_SUCCESS &&
                 seg == 6 && bus == 1 && dev == 0 && fn == 0 &&
                 io->Pci.Read(io, EfiPciIoWidthUint32, 0, 1, &id) == EFI_SUCCESS && id == 0xa80b144d &&
                 io->Pci.Read(io, EfiPciIoWidthUint32, 8, 1, &cc) == EFI_SUCCESS && (cc >> 8) == 0x010802;
            put(parent, &pci);
        }
    }
    put(h, &path);
    return ok && !close_failed;
}

static int geometry(const EFI_BLOCK_IO_PROTOCOL *io) {
    const EFI_BLOCK_IO_MEDIA *m = io->Media;
    return m && io->ReadBlocks && m->MediaPresent && !m->LogicalPartition && !m->RemovableMedia &&
           m->LastBlock == LAST && m->BlockSize == 512 && m->IoAlign <= PAGE &&
           !(m->IoAlign & (m->IoAlign-1));
}

static int read_blocks(EFI_BLOCK_IO_PROTOCOL *io, UINT32 id, UINT64 lba, unsigned size, UINT8 *out) {
    /* These are the only extents the application can request. */
    if (!((size == 512 && (lba == 0 || lba == 1 || lba == LAST)) ||
          (size == TABLE && (lba == 2 || lba == LAST-32))) || ((UINTN)out & (PAGE-1)) ||
        !geometry(io) || io->Media->MediaId != id) return 0;
    /* Poison even the scratch area before each read, so an unchanged
     * buffer from a previous successful request cannot pass the comparison. */
    volatile UINT8 *fill = out;
    for (unsigned i = 0; i < size; ++i) fill[i] = (UINT8)(0x5aU + passed);
    last_status = io->ReadBlocks(io, id, lba, size, out);
    if (last_status != EFI_SUCCESS || !geometry(io) || io->Media->MediaId != id) return 0;
    ++passed;
    return 1;
}

static int header(const UINT8 *p, UINT64 here, UINT64 other, UINT64 table) {
    return same(p, (const UINT8 *)"EFI PART", 8) && le(p+8, 4) == 0x10000 && le(p+12, 4) == 92 &&
           crc(p, 92, 1) == le(p+16, 4) && !le(p+20, 4) && le(p+24, 8) == here && le(p+32, 8) == other &&
           le(p+40, 8) >= 34 && le(p+40, 8) <= 2048 && le(p+48, 8) >= LAYOUT_END &&
           le(p+48, 8) <= LAST-33 && !zero(p+56, 16) && le(p+72, 8) == table &&
           le(p+80, 4) == 128 && le(p+84, 4) == 128;
}

static int layout(const UINT8 *p) {
    static const UINT8 esp[] = {0x28,0x73,0x2a,0xc1,0x1f,0xf8,0xd2,0x11,0xba,0x4b,0x00,0xa0,0xc9,0x3e,0xc9,0x3b};
    const UINT8 *q = p+128;
    if (!same(p, esp, 16) || zero(q, 16) || same(q, esp, 16) || zero(p+16, 16) ||
        zero(q+16, 16) || same(p+16, q+16, 16) || le(p+32, 8) != 2048 ||
        le(p+40, 8) != 1822719 || le(q+32, 8) != 1822720 || le(q+40, 8) != LAYOUT_END) return 0;
    for (unsigned i = 2; i < 128; ++i) if (!zero(p+i*128, 16)) return 0;
    return 1;
}

static const char *survey(EFI_BLOCK_IO_PROTOCOL *io, UINT8 *base) {
    UINT32 id = io->Media->MediaId;
    UINT8 *mbr = base, *main = base+PAGE, *back = base+2*PAGE, *entries = base+3*PAGE;
    /* Keep the original MBR, both headers and the primary table intact.
     * Compare every subsequent read from a disjoint scratch area. */
    UINT8 *other = base+PAGES*PAGE;
    const UINT8 ro = io->Media->ReadOnly;
    say("PCI 0006:01:00.0   144D:A80B   NS1   2000409264 x 512\r\n");
    say(ro ? "Media reports read-only\r\n" : "Media RO flag = 0   (writes NOT tested)\r\n");
    if (!read_blocks(io,id,0,512,mbr)) return "READ MBR";
    if (mbr[510] != 0x55 || mbr[511] != 0xaa || mbr[450] != 0xee ||
        le(mbr+454,4) != 1 || le(mbr+458,4) != LAST) return "PROTECTIVE MBR";
    if (!read_blocks(io,id,1,512,main)) return "READ PRIMARY HEADER";
    if (!header(main,1,LAST,2)) return "PRIMARY HEADER / CRC";
    if (!read_blocks(io,id,2,TABLE,entries)) return "READ PRIMARY TABLE";
    UINT32 check = crc(entries,TABLE,0);
    if (check != le(main+88,4)) return "PRIMARY TABLE CRC";
    number("Primary GPT OK   table CRC32 = ", check, 8);
    say("\r\n");
    if (!read_blocks(io,id,LAST,512,back)) return "READ BACKUP HEADER";
    if (!header(back,LAST,1,LAST-32) || !same(main+40,back+40,32) || !same(main+80,back+80,12))
        return "BACKUP HEADER / CRC / PAIR";
    if (!read_blocks(io,id,LAST-32,TABLE,other)) return "READ BACKUP TABLE";
    if (crc(other,TABLE,0) != check || !same(entries,other,TABLE)) return "BACKUP TABLE / CRC";
    say("Backup GPT OK    both tables identical\r\n");
    if (!layout(entries)) return "CURRENT PARTITION LAYOUT";
    say("ESP 2048-1822719   P2 1822720-2000408575   OK\r\n");
    if (!read_blocks(io,id,LAST-32,TABLE,other) || !same(other,entries,TABLE) ||
        !read_blocks(io,id,LAST,512,other) || !same(other,back,512) ||
        !read_blocks(io,id,2,TABLE,other) || !same(other,entries,TABLE) ||
        !read_blocks(io,id,1,512,other) || !same(other,main,512) ||
        !read_blocks(io,id,0,512,other) || !same(other,mbr,512) || ro != io->Media->ReadOnly)
        return "REPEAT READ / MEDIA CHANGED";
    return NULL;
}

static const char *run(void) {
    UINTN bytes = sizeof(handles);
    if (bs->LocateHandle(ByProtocol, &blk, NULL, &bytes, handles) != EFI_SUCCESS ||
        !bytes || bytes > sizeof(handles) || bytes % sizeof(EFI_HANDLE)) return "BLOCK ENUMERATION";
    nblocks = bytes / sizeof(EFI_HANDLE);
    EFI_HANDLE target = NULL;
    for (UINTN i=0; i<nblocks; ++i) {
        EFI_HANDLE h = handles[i];
        if (!h || h == app) return "BLOCK HANDLE";
        EFI_BLOCK_IO_PROTOCOL *b = get(h, &blk);
        if (!b) return "BLOCK OPEN";
        if (geometry(b)) {
            ++possible;
            if (internal(h)) target = h;
        }
        put(h, &blk);
        if (close_failed) return "PROTOCOL CLOSE";
    }
    if (possible != 1 || !target) return "EXPECTED ONE INTERNAL SAMSUNG NS1";
    EFI_BLOCK_IO_PROTOCOL *io = get(target, &blk);
    if (!io) return "TARGET OPEN";
    const char *error = "SECOND IDENTITY";
    if (geometry(io) && internal(target)) {
        EFI_PHYSICAL_ADDRESS pa = 0;
        error = "ALIGNED BUFFER";
        if (bs->AllocatePages(AllocateAnyPages,EfiLoaderData,PAGES+4,&pa) == EFI_SUCCESS) {
            if (pa && !(pa & (PAGE-1)) && pa <= MAX_UINT64-(PAGES+4)*PAGE)
                error = survey(io,(UINT8 *)(UINTN)pa);
            if (bs->FreePages(pa,PAGES+4) != EFI_SUCCESS) error = "BUFFER RELEASE";
        }
    }
    put(target, &blk);
    return close_failed ? "TARGET CLOSE" : error;
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *st) {
    if (!image || !st || st->Hdr.Signature != EFI_SYSTEM_TABLE_SIGNATURE || st->Hdr.HeaderSize < sizeof(*st) ||
        !(con=st->ConOut) || !con->OutputString || !(bs=st->BootServices) ||
        bs->Hdr.Signature != EFI_BOOT_SERVICES_SIGNATURE || bs->Hdr.HeaderSize < sizeof(*bs) ||
        !bs->OpenProtocol || !bs->CloseProtocol || !bs->LocateDevicePath || !bs->LocateHandle ||
        !bs->AllocatePages || !bs->FreePages || !bs->Stall || banner != title) return EFI_INVALID_PARAMETER;
    app = image;
    UINT64 el, midr, freq;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    __asm__ volatile("mrs %0, MIDR_EL1" : "=r"(midr));
    __asm__ volatile("mrs %0, CNTFRQ_EL0" : "=r"(freq));
    if (con->ClearScreen) con->ClearScreen(con);
    say(banner);
    const char *error = "CPU";
    if (el == 4 && (midr == 0x512f0011 || midr == 0x511f0011) && freq == 19200000) {
        struct denali_pci_observation info;
        enum denali_pci_result result = denali_pci_observe(image,st,&info);
        error = "PCI IDENTITY";
        if (!result && info.bar0_64bit && !info.bar0_prefetchable) error = run();
        else number("P2 status ",result,2);
    }
    number(" Block handles ",nblocks,3);
    number("   size matches ",possible,2);
    number("   reads (hex) ",passed,2);
    say("\r\n");
    if (error || passed != 10 || close_failed) {
        say("SSD01 STOP   ");
        say(error ? error : "INCOMPLETE");
        number("   IO ",last_status,16);
        say("\r\n");
    } else {
        say("SSD01 READ PASS   2 x 67 sectors equal   ZERO WRITES\r\n");
    }
    say("Photo now. Returning to menu in 60 seconds.\r\n");
    for (unsigned i = 0; i < 60; ++i) if (bs->Stall(1000000) != EFI_SUCCESS) break;
    return error || close_failed || passed != 10 ? EFI_DEVICE_ERROR : EFI_SUCCESS;
}
