/* Shared Surface-only firmware support. The caller supplies the observed,
 * pinned PCI and Block I/O predicates and a private disk plan. */
#include <Protocol/LoadedImage.h>
#include <Protocol/NvmExpressPassthru.h>
#include "denali_ssd_geometry.h"
#include "denali_26c91_hash.h"

#define D91_CHUNK (2U<<20)
#define D91_MAX (128U<<10)
#define D91_BOOT 2048ULL
#define D91_ROOT 2099200ULL
#define D91_END 2000408576ULL
#define D91_RECORD (D91_BOOT-8)
#define D91_ROOT_SIZE 17507024896ULL
#define D91_ROOT_END (D91_ROOT+D91_ROOT_SIZE/512)

_Static_assert(D91_ROOT_END<D91_END-2048 && D91_END<=LAST-32,"unexpected overlap");
_Static_assert(D91_ROOT-D91_BOOT==2097152 && D91_RECORD>=34,"ESP or journal");
#define D91_DATA_META_END (D91_DATA+8ULL*(1+D91_BITS))
_Static_assert(D91_DATA>D91_ROOT_END+8192 && !(D91_DATA&7) && D91_BITS*4096==D91_CHUNK &&
               D91_DATA_META_END+(64ULL<<21)+(1ULL<<21)==D91_END,"Data placement");

static EFI_GUID loaded_id=EFI_LOADED_IMAGE_PROTOCOL_GUID;
static EFI_GUID nvme_id=EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL_GUID;
static EFI_HANDLE target91;
static EFI_BLOCK_IO_PROTOCOL *drive91;
static UINT32 media91;
static UINT8 *buf91,*check91;
static UINT8 controller_id[32];
static UINT64 last_lba;
static UINT64 watch_tick;

static void fill91(UINT8 *to,UINT8 v,unsigned n) {
    volatile UINT8 *p=to;
    for (unsigned i=0;i<n;i++) p[i]=v;
}

static void copy91(UINT8 *to,const UINT8 *from,unsigned n) {
    for (unsigned i=0;i<n;i++) to[i]=from[i];
}

static int wdog91(void) {
    UINT64 t;
    __asm__ volatile("isb\n\tmrs %0,cntvct_el0":"=r"(t)::"memory");
    if (watch_tick && t-watch_tick < 19200000ULL*30) return 1;
    if (!bs->SetWatchdogTimer) return 0;
    EFI_STATUS s=bs->SetWatchdogTimer(300,0x44454e414c493931ULL,0,NULL);
    if (s!=EFI_SUCCESS && s!=EFI_UNSUPPORTED) { last_status=s; return 0; }
    watch_tick=t;
    return 1;
}

static int live91(void) {
    return drive91 && geometry(drive91) && drive91->Media->MediaId==media91 && !close_failed;
}

/* Only read from the single observed PCI parent. No vendor command, namespace
 * management, protocol reset or controller-specific register access. */
static int identify91(EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *n,unsigned ns) {
    if (!n || !n->PassThru || !n->Mode || !(n->Mode->Attributes&EFI_NVM_EXPRESS_PASS_THRU_ATTRIBUTES_PHYSICAL)
        || n->Mode->IoAlign>PAGE || (n->Mode->IoAlign&(n->Mode->IoAlign-1)) || ns>1) return 0;
    EFI_NVM_EXPRESS_COMMAND cmd={0};
    EFI_NVM_EXPRESS_COMPLETION cqe={0};
    EFI_NVM_EXPRESS_PASS_THRU_COMMAND_PACKET pkt={0};
    fill91(buf91,0xa5,PAGE);
    pkt.NvmeCmd=&cmd;
    pkt.NvmeCompletion=&cqe;
    pkt.CommandTimeout=50000000;
    pkt.TransferBuffer=buf91;
    pkt.TransferLength=PAGE;
    pkt.QueueType=NVME_ADMIN_QUEUE;
    cmd.Nsid=ns;
    cmd.Cdw0.Opcode=6;
    cmd.Cdw10=1-ns;
    cmd.Flags=CDW10_VALID;
    last_status=n->PassThru(n,ns,&pkt,NULL);
    if (last_status!=EFI_SUCCESS || (cqe.DW3>>17) || pkt.TransferLength!=PAGE) return 0;
    if (!ns) {
        if (le(buf91,2)!=0x144d || buf91[77]!=5 || le(buf91+512,2)!=0x4466 ||
            le(buf91+516,4)!=1 || buf91[525]!=5 || zero(buf91+4,20)) return 0;
        /* Serial and model stay on the Surface. Only a digest binds a resumed transaction. */
        d91_hash(buf91,64,controller_id);
        fill91(buf91,0,PAGE);
        return 1;
    }
    struct ns07 info=geometry07(buf91);
    return !valid07(&info) && info.capacity==LAST+1 && info.features==0x10 && info.nlbaf==1 &&
           info.flbas==0x10 && !info.dps && !info.index && !(buf91[99]&1);
}

static int bind91(void) {
    if (!live91() || !internal(target91)) return 0;
    EFI_DEVICE_PATH_PROTOCOL *dp=get(target91,&path);
    if (!dp) return 0;
    EFI_DEVICE_PATH_PROTOCOL *tail=dp;
    EFI_HANDLE parent=NULL;
    int ok=bs->LocateDevicePath(&pci,&tail,&parent)==EFI_SUCCESS && tail && parent && tail!=dp &&
           tail->Type==MESSAGING_DEVICE_PATH && tail->SubType==MSG_NVME_NAMESPACE_DP &&
           le(tail->Length,2)==16 && le((UINT8 *)tail+4,4)==1;
    put(target91,&path);
    if (!ok || close_failed) return 0;
    EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *n=get(parent,&nvme_id);
    if (!n) return 0;
    ok=identify91(n,0) && identify91(n,1);
    put(parent,&nvme_id);
    return ok && live91();
}

static const char *open_disk91(void) {
    UINTN bytes=sizeof(handles);
    if (bs->LocateHandle(ByProtocol,&blk,NULL,&bytes,handles)!=EFI_SUCCESS || !bytes ||
        bytes>sizeof(handles) || bytes%sizeof(EFI_HANDLE)) return "BLOCK HANDLES";
    nblocks=bytes/sizeof(EFI_HANDLE);
    for (UINTN i=0;i<nblocks;i++) {
        EFI_HANDLE h=handles[i];
        if (!h || h==app) return "BLOCK HANDLE";
        EFI_BLOCK_IO_PROTOCOL *b=get(h,&blk);
        if (!b) return "BLOCK OPEN";
        if (geometry(b)) {
            possible++;
            if (internal(h)) target91=h;
        }
        put(h,&blk);
        if (close_failed) return "BLOCK CLOSE";
    }
    if (possible!=1 || !target91) return "EXPECTED ONE SAMSUNG NS1";
    drive91=get(target91,&blk);
    if (!drive91 || !geometry(drive91)) return "DEVICE CHANGED";
    media91=drive91->Media->MediaId;
    if (!bind91()) return "CONTROLLER OR NS1";
    say("PCI 0006:01:00.0  Samsung 144D:A80B  NS1  2000409264 x 512\r\n");
    return NULL;
}

static int legal_read91(UINT64 lba,unsigned n) {
    if (!n || n>D91_CHUNK || n%512 || lba>LAST || n/512>LAST+1-lba) return 0;
    UINT64 stop=lba+n/512;
    return stop<=34 || lba>=LAST-32 || (lba>=D91_RECORD && stop<=D91_ROOT_END) ||
           (lba>=D91_END-2048 && stop<=D91_END) || (lba>=D91_DATA && stop<=D91_DATA_META_END);
}

static int rd91(UINT64 lba,unsigned n,UINT8 *dst) {
    if (((UINTN)dst&(PAGE-1)) || !legal_read91(lba,n)) return 0;
    while (n) {
        unsigned size=n<D91_MAX?n:D91_MAX;
        if (!live91() || !wdog91()) return 0;
        last_lba=lba;
        last_status=drive91->ReadBlocks(drive91,media91,lba,size,dst);
        if (last_status!=EFI_SUCCESS || !live91()) return 0;
        lba+=size/512;
        n-=size;
        dst+=size;
    }
    return 1;
}

static int exact91(UINT64 lba,unsigned bytes,const UINT8 *expected) {
    if (!bytes || bytes>D91_CHUNK || expected==check91) return 0;
    for (unsigned k=0;k<bytes;k+=512) check91[k]=(UINT8)~expected[k];
    return rd91(lba,bytes,check91) && same(expected,check91,bytes);
}

static int new_gpt91(void) {
    return exact91(0,512,d91_pmbr) && exact91(1,512,d91_primary) && exact91(2,TABLE,d91_entries)
        && exact91(LAST,512,d91_backup) && exact91(LAST-32,TABLE,d91_entries);
}
