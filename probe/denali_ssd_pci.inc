/* Read-only firmware metadata. Only SSD03 reports this. A firmware bus
 * address is not permission to map it after ExitBootServices. */
#include <IndustryStandard/Acpi10.h>
#include "denali_timer_gtdt.h"
static EFI_SYSTEM_TABLE *machine;

static int mcfg_read(struct gtdt_map map, unsigned rev, UINT64 *base, UINT8 *end) {
    struct timer_gtdt tmp;
    const UINTN count = machine->NumberOfTableEntries;
    const UINTN addr = (UINTN)machine->ConfigurationTable;
    /* Reuse the field RSDP/XSDT checks including bounds, attributes and
     * checksums, rejecting an absent, duplicate or untrusted ACPI root. */
    if (denali_gtdt(map,rev,addr,count,&tmp) != GTDT_OK) return 0;
    const UINT8 *tables = gtdt_span(map,addr,count*24,1);
    if (!tables) return 0;
    UINT64 root = 0;
    for (UINTN i=0; i<count; ++i) {
        const UINT8 *p = tables+24*i;
        if (gtdt_u64(p) == UINT64_C(0x11d3e4f18868e871) && gtdt_u64(p+8) == UINT64_C(0x81883cc7800022bc))
            root = gtdt_u64(p+16);
    }
    const UINT8 *rsdp = gtdt_span(map,root,36,0);
    if (!rsdp || !gtdt_sum_ok(rsdp,36)) return 0;
    const UINT64 xsdt = gtdt_u64(rsdp+24);
    const UINT8 *x = gtdt_span(map,xsdt,36,0);
    if (!x) return 0;
    UINT32 length = gtdt_u32(x+4);
    if (length < 36 || length > 4132 || (length-36)%8 || !gtdt_span(map,xsdt,length,0) ||
        gtdt_u32(x) != 0x54445358 || !gtdt_sum_ok(x,length)) return 0;
    unsigned seen=0, count6=0;
    for (unsigned i=36; i<length; i+=8) {
        UINT64 child=gtdt_u64(x+i);
        const UINT8 *t=gtdt_span(map,child,36,0);
        if (!t) return 0;
        if (gtdt_u32(t) != 0x4746434d) continue;
        UINT32 size=gtdt_u32(t+4);
        if (++seen != 1 || t[8]!=1 || size<60 || size>44+256*16 || (size-44)%16 ||
            !gtdt_span(map,child,size,0) || !gtdt_sum_ok(t,size) || !zero(t+36,8)) return 0;
        for (unsigned j=44; j<size; j+=16) {
            const UINT8 *e=t+j;
            if (le(e+8,2)!=6) continue;
            UINT64 at=gtdt_u64(e);
            if (++count6!=1 || !at || (at & 0xfffff) || e[10] || !e[11] ||
                at > MAX_UINT64-(((UINT64)e[11]+1)<<20) || !zero(e+12,4)) return 0;
            *base=at;
            *end=e[11];
        }
    }
    return seen==1 && count6==1;
}

static void firmware_map(void) {
    const UINTN limit = 256*1024;
    VOID *data=NULL;
    UINTN key, stride, size=limit;
    UINT32 rev;
    UINT64 base=0;
    UINT8 end=0;
    int ok=0;
    if (bs->AllocatePool && bs->FreePool && bs->GetMemoryMap &&
        bs->AllocatePool(EfiLoaderData,limit,&data)==EFI_SUCCESS && data) {
        if (bs->GetMemoryMap(&size,data,&key,&stride,&rev)==EFI_SUCCESS && size<=limit)
            ok=mcfg_read((struct gtdt_map){data,size,stride},rev,&base,&end);
        if (bs->FreePool(data)!=EFI_SUCCESS) close_failed=1;
    }
    if (ok) {
        number("MCFG seg6 base ",base,16);
        number(" buses 00-",end,2);
        say("\r\n");
    } else say("MCFG seg6 unavailable\r\n");
}

static void aperture(EFI_HANDLE disk) {
    firmware_map();
    EFI_DEVICE_PATH_PROTOCOL *dp=get(disk,&path);
    if (!dp) return;
    EFI_DEVICE_PATH_PROTOCOL *left=dp;
    EFI_HANDLE parent=NULL;
    int valid=0;
    if (bs->FreePool && bs->LocateDevicePath(&pci,&left,&parent)==EFI_SUCCESS &&
        parent && left && left->Type==MESSAGING_DEVICE_PATH && left->SubType==MSG_NVME_NAMESPACE_DP) {
        EFI_PCI_IO_PROTOCOL *io=get(parent,&pci);
        if (io) {
            VOID *attributes=NULL;
            UINTN seg=0,bus=0,dev=99,fn=99;
            UINT32 id=0,low=0,high=0;
            if (io->GetLocation && io->Pci.Read && io->GetBarAttributes &&
                io->GetLocation(io,&seg,&bus,&dev,&fn)==EFI_SUCCESS && seg==6 && bus==1 && !dev && !fn &&
                io->Pci.Read(io,EfiPciIoWidthUint32,0,1,&id)==EFI_SUCCESS && id==0xa80b144d &&
                io->Pci.Read(io,EfiPciIoWidthUint32,16,1,&low)==EFI_SUCCESS && (low&15)==4 &&
                io->Pci.Read(io,EfiPciIoWidthUint32,20,1,&high)==EFI_SUCCESS &&
                io->GetBarAttributes(io,0,NULL,&attributes)==EFI_SUCCESS && attributes) {
                const EFI_ACPI_ADDRESS_SPACE_DESCRIPTOR *d=attributes;
                const UINT64 bus_address=((UINT64)high<<32)|(low&~15U);
                if (d->Desc==ACPI_ADDRESS_SPACE_DESCRIPTOR && d->Len==sizeof(*d)-3 &&
                    !d->ResType && d->AddrLen==16384 && d->AddrRangeMin && !(d->AddrRangeMin&0x3fff) &&
                    d->AddrRangeMin <= MAX_UINT64-16383 && d->AddrRangeMin+d->AddrTranslationOffset==bus_address) {
                    number("BAR0 host ",d->AddrRangeMin,16);
                    number(" bus ",bus_address,16);
                    say(" size 4000\r\n");
                    valid=1;
                }
                if (bs->FreePool(attributes)!=EFI_SUCCESS) close_failed=1;
            }
            put(parent,&pci);
        }
    }
    put(disk,&path);
    if (!valid) say("BAR0 translation unavailable\r\n");
}
