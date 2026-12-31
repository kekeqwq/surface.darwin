/* Bound SSD04's three CPU read mappings to this boot. The MCFG decoder below
 * is copied directly from the SSD03 application at build time. */
#include "pci_identity.c"
#undef SEGMENT
#include <IndustryStandard/Acpi10.h>
#include "denali_timer_gtdt.h"

static UINT64 le(const UINT8 *b, unsigned n) {
    UINT64 v=0;
    for (unsigned i=0;i<n;++i) v |= (UINT64)b[i]<<(8*i);
    return v;
}

static int zero(const UINT8 *b,unsigned n) {
    for (unsigned i=0;i<n;++i) if (b[i]) return 0;
    return 1;
}

/* SSD03_MCFG */

static int ssd_mcfg(VOID) {
    UINTN n=256*1024, key, stride;
    UINT32 rev;
    VOID *data=NULL;
    if (!gBS->AllocatePool || !gBS->FreePool || !gBS->GetMemoryMap ||
        gBS->AllocatePool(EfiLoaderData,n,&data)!=EFI_SUCCESS || !data) return 0;
    UINT64 base=0;
    UINT8 end=0;
    int ok=gBS->GetMemoryMap(&n,data,&key,&stride,&rev)==EFI_SUCCESS && n<=256*1024 &&
        mcfg_read((struct gtdt_map){data,n,stride},rev,&base,&end) && base==0x70000000 && end==1;
    return gBS->FreePool(data)==EFI_SUCCESS && ok;
}

static int ssd_bar(EFI_HANDLE image) {
    EFI_GUID guid=EFI_PCI_IO_PROTOCOL_GUID;
    EFI_HANDLE handles[DENALI_PCI_HANDLES];
    UINTN size=sizeof(handles);
    if (gBS->LocateHandle(ByProtocol,&guid,NULL,&size,handles)!=EFI_SUCCESS ||
        !size || size>sizeof(handles) || size%sizeof(EFI_HANDLE)) return 0;
    unsigned found=0;
    for (UINTN i=0;i<size/sizeof(EFI_HANDLE);++i) {
        VOID *p=NULL;
        if (gBS->OpenProtocol(handles[i],&guid,&p,image,NULL,EFI_OPEN_PROTOCOL_GET_PROTOCOL)!=EFI_SUCCESS)
            return 0;
        EFI_PCI_IO_PROTOCOL *io=p;
        UINTN bus=NO_BUS;
        int ok=1;
        if (!locate(io,&bus) && bus==1) {
            VOID *mem=NULL;
            UINT32 lo=0,hi=1;
            ok=++found==1 && io->Pci.Read && io->GetBarAttributes &&
                word(io,16,&lo) && lo==0x70300004U && word(io,20,&hi) && !hi &&
                io->GetBarAttributes(io,0,NULL,&mem)==EFI_SUCCESS && mem;
            if (ok) {
                const EFI_ACPI_ADDRESS_SPACE_DESCRIPTOR *d=mem;
                ok=d->Desc==ACPI_ADDRESS_SPACE_DESCRIPTOR && d->Len==sizeof(*d)-3 &&
                    d->ResType==0 && d->AddrRangeMin==0x70300000ULL &&
                    d->AddrTranslationOffset==0 && d->AddrLen==0x4000;
                if (gBS->FreePool(mem)!=EFI_SUCCESS) ok=0;
            }
        }
        if (gBS->CloseProtocol(handles[i],&guid,image,NULL)!=EFI_SUCCESS || !ok) return 0;
    }
    return found==1;
}

static int ssd04_guard(EFI_HANDLE image) {
    struct denali_pci_observation dev;
    if (denali_pci_observe(image,gST,&dev)!=DENALI_PCI_OBSERVED ||
        dev.bar0_bus!=0x70300000 || !dev.bar0_64bit || dev.bar0_prefetchable ||
        dev.subordinate_bus!=1 || !(dev.endpoint_command&2) || !(dev.bridge_command&2)) return 1;
    if (!ssd_mcfg()) return 2;
    if (!ssd_bar(image)) return 3;
    return 0;
}
#undef ROOT_ID
#undef ENDPOINT_ID
#undef NO_BUS
