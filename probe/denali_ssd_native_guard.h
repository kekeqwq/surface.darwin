/* SSD09. Inspect the Surface controller's mapping of the actual five
 * image pages while they are empty. Never submit a firmware command or
 * transfer a live mapping across ExitBootServices. The XNU driver has
 * to establish DMA independently by completing its own Identify. */
static int ssd09_quarantine;
static UINTN ssd09_step;
static UINT64 ssd09_bus;
static int ssd09_pages(EFI_PCI_IO_PROTOCOL *io,UINT64 address) {
    UINT64 flags=0;
    ssd09_step=1;
    if (!io->Map || !io->Unmap || !io->Attributes || !address || (address&4095) ||
        address>=(1ULL<<40)-5*4096 || ssd09_quarantine ||
        io->Attributes(io,EfiPciIoAttributeOperationGet,0,&flags)!=EFI_SUCCESS ||
        flags!=0xc600U) return 0;
    for (unsigned i=0;i<5;i++) {
        UINT64 pa=address+4096*i;
        for (unsigned direction=0;direction<2;direction++) {
            VOID *cookie=NULL;
            UINTN bytes=4096;
            EFI_PHYSICAL_ADDRESS bus=0;
            ssd09_step=2+2*i+direction;
            EFI_STATUS st=io->Map(io,direction ? EfiPciIoOperationBusMasterWrite :
                EfiPciIoOperationBusMasterRead,(VOID *)(UINTN)pa,&bytes,&bus,&cookie);
            ssd09_bus=bus;
            if (st!=EFI_SUCCESS) return 0;
            if (io->Unmap(io,cookie)!=EFI_SUCCESS) {
                ssd09_quarantine=1;
                return 0;
            }
            if (bytes!=4096 || bus!=pa) return 0;
        }
    }
    return 1;
}
