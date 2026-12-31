/* SSD05. The firmware remains the only queue owner. No change to PCI or NVMe
 * registers, device power, interrupt routing, storage contents or UEFI settings.
 * A common-buffer observation is only valid for this live protocol instance. */
#include <Protocol/NvmExpressPassthru.h>
static EFI_GUID nvme_pass = EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL_GUID;
static UINT32 observed_start;
static UINT32 stage05;
static UINT32 last_completion;

static int common05(EFI_PCI_IO_PROTOCOL *io) {
    if (!io->Attributes || !io->AllocateBuffer || !io->Map || !io->Unmap || !io->FreeBuffer)
        return 0;
    VOID *host=NULL, *cookie=NULL;
    EFI_PHYSICAL_ADDRESS dev=0;
    UINT64 attr=0;
    UINTN bytes=16*PAGE;
    stage05=1;
    last_status=io->Attributes(io,EfiPciIoAttributeOperationGet,0,&attr);
    if (last_status!=EFI_SUCCESS) return 0;
    number("PCI attrs ",attr,8);
    if ((attr&EFI_PCI_DEVICE_ENABLE & ~EFI_PCI_IO_ATTRIBUTE_IO)!=
        (EFI_PCI_IO_ATTRIBUTE_MEMORY|EFI_PCI_IO_ATTRIBUTE_BUS_MASTER)) return 0;
    stage05=2;
    last_status=io->AllocateBuffer(io,AllocateAnyPages,EfiBootServicesData,16,&host,0);
    if (last_status!=EFI_SUCCESS || !host) return 0;
    int ok=0;
    if (!((UINTN)host & (PAGE-1)) && (UINTN)host<=MAX_UINT64-bytes) {
        volatile UINT8 *buffer=host;
        for (UINTN i=0;i<bytes;++i) buffer[i]=0;
        stage05=3;
        last_status=io->Map(io,EfiPciIoOperationBusMasterCommonBuffer,host,&bytes,&dev,&cookie);
        if (last_status==EFI_SUCCESS) {
            number("  common bytes ",bytes,5);
            number("  host-hi ",(UINTN)host>>32,2);
            number("  bus-hi ",dev>>32,2);
            say(dev==(UINTN)host ? "  SAME\r\n" : "  TRANSLATED\r\n");
            ok=bytes==16*PAGE && dev && !(dev & (PAGE-1)) && dev<=MAX_UINT64-bytes;
            stage05=4;
            last_status=io->Unmap(io,cookie);
            if (last_status!=EFI_SUCCESS) return 0; /* never free a still mapped buffer */
        }
    }
    EFI_STATUS freed=io->FreeBuffer(io,16,host);
    if (freed!=EFI_SUCCESS) {stage05=5; last_status=freed; return 0;}
    return ok;
}

/* Identify (CNS 1/0) and a single logical page of the existing file.
 * The firmware is responsible for its own mappings and completion queue. */
static int packet05(EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *n, UINT8 *b, unsigned op) {
    if (op>=18 || ((UINTN)b & (PAGE-1))) return 0;
    EFI_NVM_EXPRESS_COMMAND cmd={0};
    EFI_NVM_EXPRESS_COMPLETION cqe={0};
    EFI_NVM_EXPRESS_PASS_THRU_COMMAND_PACKET pkt={0};
    volatile UINT8 *dst=b;
    for (unsigned i=0;i<PAGE;++i) dst[i]=0xa5;
    pkt.NvmeCmd=&cmd;
    pkt.NvmeCompletion=&cqe;
    pkt.CommandTimeout=50000000; /* 5 seconds in 100 ns units */
    pkt.TransferBuffer=b;
    pkt.TransferLength=PAGE;
    cmd.Nsid=op ? 1U : 0U;
    if (op<2) {
        pkt.QueueType=NVME_ADMIN_QUEUE;
        cmd.Cdw0.Opcode=6;
        cmd.Cdw10=1-op;
        cmd.Flags=CDW10_VALID;
    } else {
        if (observed_start!=0x80080U) return 0;
        pkt.QueueType=NVME_IO_QUEUE;
        cmd.Cdw0.Opcode=2;
        cmd.Cdw10=observed_start+8*(op-2);
        cmd.Cdw12=7; /* 8 logical sectors */
        cmd.Flags=CDW10_VALID|CDW11_VALID|CDW12_VALID;
    }
    stage05=0x10+op;
    last_status=n->PassThru(n,cmd.Nsid,&pkt,NULL);
    last_completion=cqe.DW3>>17;
    return last_status==EFI_SUCCESS && !last_completion && pkt.TransferLength==PAGE;
}

static const char *identify05(EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *n, UINT8 *b) {
    if (!n->Mode || !n->PassThru || (n->Mode->Attributes&3)!=1 ||
        n->Mode->IoAlign>PAGE || (n->Mode->IoAlign & (n->Mode->IoAlign-1)))
        return "NVM MODE";
    number("PassThru flags ",n->Mode->Attributes,4);
    number("  align ",n->Mode->IoAlign,4);
    number("  version ",n->Mode->NvmeVersion,8);
    say("\r\n");
    if (!packet05(n,b,0)) return "IDENTIFY CTL";
    /* Do not print the serial number, model string, or any unique IDs. */
    if (le(b,2)!=0x144d || !le(b+516,4) || (b[512]&15)!=6 || (b[513]&15)!=4)
        return "IDENTIFY CTL FORMAT";
    number("VID ",le(b,2),4);
    number("  MDTS ",b[77],2);
    number("  SQ/CQ ",le(b+512,2),4);
    number("  NN ",le(b+516,4),8);
    number("  VWC ",b[525],2);
    say("\r\n");
    if (!packet05(n,b,1)) return "IDENTIFY NS";
    UINT32 fmt=b[26]&15;
    const UINT8 *lbaf=b+128+4*fmt;
    if (le(b,8)!=LAST+1 || le(b+8,8)!=LAST+1 || (b[26]&0xf0) || (b[29]&7) ||
        fmt>b[25] || le(lbaf,2) || lbaf[2]!=9) return "NS1 GEOMETRY";
    number("NS1 NSZE ",le(b,8),8);
    number("  FLBAS ",b[26],2);
    say("  512 B  metadata 0\r\n");
    for (unsigned k=0;k<16;++k) {
        if (!packet05(n,b,k+2)) return "NVME READ";
        pattern(scratch,k);
        if (!same(b,scratch,PAGE)) return "NVME DATA";
    }
    say("PassThru READ 16 x 4 KiB + pattern match\r\n");
    return NULL;
}

static const char *observe05(EFI_HANDLE disk,UINT8 *b) {
    if (observed_start!=0x80080U || close_failed || passed!=10 || !internal(disk))
        return "FILE EXTENT / DEVICE";
    struct denali_pci_observation d;
    if (denali_pci_observe(app,machine,&d)!=DENALI_PCI_OBSERVED ||
        d.bar0_bus!=0x70300000 || !d.bar0_64bit || d.bar0_prefetchable ||
        d.subordinate_bus!=1 || !(d.bridge_command&2) || (d.endpoint_command&6)!=6)
        return "PCI RECHECK";
    number("PCI CMD bridge ",d.bridge_command,4);
    number("  SSD ",d.endpoint_command,4);
    say("\r\n");
    EFI_DEVICE_PATH_PROTOCOL *dp=get(disk,&path);
    if (!dp) return "TARGET PATH";
    EFI_DEVICE_PATH_PROTOCOL *tail=dp;
    EFI_HANDLE parent=NULL;
    int match=bs->LocateDevicePath(&pci,&tail,&parent)==EFI_SUCCESS && tail && parent && tail!=dp &&
        tail->Type==MESSAGING_DEVICE_PATH && tail->SubType==MSG_NVME_NAMESPACE_DP &&
        le(tail->Length,2)==sizeof(NVME_NAMESPACE_DEVICE_PATH) && le((UINT8 *)tail+4,4)==1;
    put(disk,&path);
    if (!match || close_failed) return "NAMESPACE PATH";
    EFI_PCI_IO_PROTOCOL *io=get(parent,&pci);
    if (!io) return "PCI PARENT";
    UINTN seg=0,bus=0,dev=99,fn=99;
    UINT32 v[14];
    int ok=io->GetLocation && io->Mem.Read && io->Pci.Read &&
        io->GetLocation(io,&seg,&bus,&dev,&fn)==EFI_SUCCESS && seg==6 && bus==1 && !dev && !fn &&
        io->Pci.Read(io,EfiPciIoWidthUint32,0,1,v)==EFI_SUCCESS && v[0]==0xa80b144d;
    /* No reads across the reserved offsets. Never dereference queue addresses. */
    static const UINT8 offsets[]={0,1,2,5,7,9,10,11,12,13};
    for (UINTN i=0;i<sizeof(offsets) && ok;++i) {
        unsigned index=offsets[i];
        last_status=io->Mem.Read(io,EfiPciIoWidthUint32,0,4*index,1,v+index);
        ok=last_status==EFI_SUCCESS;
    }
    const char *err="NVME REGISTERS";
    if (ok && (v[0]&65535) && (v[1]&32) && v[5]==0x00460001 && (v[7]&31)==1) {
        number("CAP ",v[1],8); number("",v[0],8); number("  VS ",v[2],8);
        number("  AQA ",v[9],8);
        say("\r\n");
        UINT64 sq=v[10]|((UINT64)v[11]<<32),cq=v[12]|((UINT64)v[13]<<32);
        number("CC ",v[5],8); number("  CSTS ",v[7],8);
        number("  distinct aligned queues ",sq && cq && sq!=cq && !((sq|cq)&4095),1);
        say("\r\n");
        err=common05(io) ? NULL : "PCI COMMON BUFFER";
    }
    put(parent,&pci);
    if (err || close_failed) return err ? err : "PCI CLOSE";
    EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *n=get(parent,&nvme_pass);
    if (!n) return "NO NVME PASS THRU";
    err=identify05(n,b);
    volatile UINT8 *z=b;
    for (unsigned i=0;i<PAGE;++i) z[i]=0;
    put(parent,&nvme_pass);
    return err;
}
