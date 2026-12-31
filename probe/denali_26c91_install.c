/* Manual, destructive installation for a single Denali. USB is read-only.
 * The generated headers bind the known pre-install partition map, exact
 * trial file, private post-install GPT and verified boot / root inputs.
 */
#include "d91_observed.h"
#include "d91_plan.h"
#include "denali_26c91_io.h"

/* Only the partition which loaded the installer may supply the input files. */
static EFI_HANDLE src_handle;
static EFI_FILE_PROTOCOL *src_dir;
static EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *src_fs;
static EFI_BLOCK_IO_PROTOCOL *src_io;
static UINT32 src_id;
static UINT8 *chunk_pins,*esp_first;
static unsigned step91,object91,chunk91;
static const char *label91="select";
static UINT64 matched91,written91;
static int armed91,resume91,audit91;

/* Ignore volatile USB bus/port numbers. Check the loaded image's ancestry
 * through USB to exactly the FAT partition we packaged. */
static int usb_path91(EFI_HANDLE handle) {
    UINT8 *dp=get(handle,&path);
    if (!dp) return 0;
    unsigned nusb=0,ok=0;
    for (unsigned off=0;off<=1024-4;) {
        const UINT8 *p=dp+off;
        unsigned n=(unsigned)le(p+2,2);
        if (n<4 || n>1024-off || p[0]==END_DEVICE_PATH_TYPE) break;
        if (p[0]==MESSAGING_DEVICE_PATH &&
            (p[1]==MSG_USB_DP || p[1]==MSG_USB_CLASS_DP || p[1]==MSG_USB_WWID_DP)) nusb++;
        if (p[0]==MEDIA_DEVICE_PATH) {
            ok=nusb && p[1]==MEDIA_HARDDRIVE_DP && n==sizeof(HARDDRIVE_DEVICE_PATH) &&
               le(p+4,4)==1 && le(p+16,8)==60086272 && le(p+n,4)==0x0004ff7f;
            break;
        }
        off+=n;
    }
    put(handle,&path);
    return ok && !close_failed;
}

static int same_usb91(void) {
    if (!src_io || !src_io->Media || close_failed) return 0;
    EFI_BLOCK_IO_MEDIA *m=src_io->Media;
    return m->MediaPresent && m->LogicalPartition && m->MediaId==src_id &&
           m->LastBlock==60086271 && m->BlockSize==512 && src_handle!=target91;
}

static int open_usb91(void) {
    EFI_LOADED_IMAGE_PROTOCOL *li=get(app,&loaded_id);
    if (!li) return 0;
    int ok=li->LoadOptions && li->LoadOptionsSize==sizeof(d91_confirm) &&
           same(li->LoadOptions,(const UINT8 *)d91_confirm,sizeof(d91_confirm));
    audit91=li->LoadOptions && li->LoadOptionsSize==sizeof(d91_audit) &&
            same(li->LoadOptions,(const UINT8 *)d91_audit,sizeof(d91_audit));
    ok |= audit91;
    src_handle=li->DeviceHandle;
    put(app,&loaded_id);
    if (!ok || !src_handle || src_handle==target91 || !usb_path91(src_handle)) return 0;
    src_io=get(src_handle,&blk);
    if (!src_io || !src_io->Media) return 0;
    src_id=src_io->Media->MediaId;
    if (!same_usb91()) return 0;
    src_fs=get(src_handle,&sfs);
    if (!src_fs || !src_fs->OpenVolume) return 0;
    last_status=src_fs->OpenVolume(src_fs,&src_dir);
    return last_status==EFI_SUCCESS && src_dir && src_dir->Open && src_dir->Close;
}

static void close_usb91(void) {
    if (src_dir && (!src_dir->Close || src_dir->Close(src_dir)!=EFI_SUCCESS)) close_failed=1;
    if (src_fs) put(src_handle,&sfs);
    if (src_io) put(src_handle,&blk);
    src_dir=NULL;
    src_fs=NULL;
    src_io=NULL;
}

static EFI_FILE_PROTOCOL *file91(CHAR16 *name,unsigned bytes) {
    if (!same_usb91() || !src_dir) return NULL;
    EFI_FILE_PROTOCOL *f=NULL;
    last_status=src_dir->Open(src_dir,&f,name,EFI_FILE_MODE_READ,0);
    if (last_status!=EFI_SUCCESS || !f) return NULL;
    UINTN n=sizeof(scratch);
    if (f->Read && f->Close && f->GetInfo &&
        (last_status=f->GetInfo(f,&info_id,&n,scratch))==EFI_SUCCESS &&
        n>=SIZE_OF_EFI_FILE_INFO+2 && n<=sizeof(scratch)) {
        const EFI_FILE_INFO *info=(const EFI_FILE_INFO *)scratch;
        if (info->Size>=SIZE_OF_EFI_FILE_INFO+2 && info->Size<=n && info->FileSize==bytes &&
            !(info->Attribute&EFI_FILE_DIRECTORY)) return f;
    }
    if (!f->Close || f->Close(f)!=EFI_SUCCESS) close_failed=1;
    return NULL;
}

static int take91(EFI_FILE_PROTOCOL *f,UINT8 *dst,unsigned bytes) {
    if (!bytes || bytes>D91_CHUNK || !same_usb91() || !wdog91()) return 0;
    for (unsigned i=0;i<bytes;) {
        UINTN n=bytes-i;
        last_status=f->Read(f,&n,dst+i);
        if (last_status!=EFI_SUCCESS || n==0 || n>bytes-i) return 0;
        i+=(unsigned)n;
    }
    return same_usb91();
}

static int done91(EFI_FILE_PROTOCOL *f,int ok) {
    if (ok) {
        UINTN n=1;
        last_status=f->Read(f,&n,scratch);
        ok=last_status==EFI_SUCCESS && !n;
    }
    if (f->Close(f)!=EFI_SUCCESS) close_failed=1;
    return ok && same_usb91();
}

static void decimal91(unsigned n) {
    char s[12];
    unsigned i=sizeof(s)-1;
    s[i]=0;
    do {s[--i]='0'+(n%10);n/=10;} while (n);
    say(s+i);
}

static void progress91(const char *what,unsigned current,unsigned total) {
    say("\r");
    say(what);
    say("  ");
    say(label91);
    say("  ");
    decimal91(current);
    say(" / ");
    decimal91(total);
    say("     ");
}

/* All file offsets, hashes and target windows derive from compiled metadata.
 * No disk number, device name, command, path or address comes from the menu. */
static int index91(void) {
    EFI_FILE_PROTOCOL *f=file91(L"\\DENALI91\\CHUNKS.SHA",D91_PINS*32);
    if (!f || !done91(f,take91(f,chunk_pins,D91_PINS*32)) ||
        !hash_ok(chunk_pins,D91_PINS*32,d91_index_hash)) return 0;
    unsigned start=0;
    UINT64 last=D91_ROOT+8;
    for (unsigned i=0;i<23;i++) {
        const struct d91_span *s=d91_parts+i;
        if (!s->length || s->length>(1U<<30) || s->first!=start) return 0;
        start+=(s->length+D91_CHUNK-1)/D91_CHUNK;
        if (i==22) {
            if (s->lba || s->length!=1712) return 0;
        } else if (i==21) {
            if (s->lba!=D91_ROOT || s->length!=PAGE) return 0;
        } else {
            if ((s->length%PAGE) || (s->lba&7) || s->lba<last ||
                s->lba>=D91_ROOT_END || s->length/512>D91_ROOT_END-s->lba) return 0;
            last=s->lba+s->length/512;
        }
    }
    return start==D91_PINS && d91_esp.lba==D91_BOOT && d91_esp.length>=PAGE*1024 &&
        d91_esp.length<=(D91_ROOT-D91_BOOT)*512 && !(d91_esp.length%PAGE) &&
        d91_boot_count==(d91_esp.length+D91_CHUNK-1)/D91_CHUNK;
}

enum area91 { A_RECORD,A_CONTENT,A_HEADER,A_ESP,A_OLD_END,A_BACKUP,A_MAIN,A_DATA };

static int permit91(enum area91 area,UINT64 lba,unsigned n) {
    if (!armed91 || audit91 || !live91() || !same_usb91() || !drive91->WriteBlocks ||
        !drive91->FlushBlocks || drive91->Media->ReadOnly || !legal_read91(lba,n)) return 0;
    const UINT64 end=lba+n/512;
    switch (area) {
    case A_RECORD: return lba==D91_RECORD && n==PAGE;
    case A_DATA: return (lba==D91_DATA && n==PAGE) || (lba==D91_DATA+8 && n==D91_BITS*PAGE);
    case A_CONTENT: return lba>=D91_ROOT+8 && end<=D91_ROOT_END && !(lba&7) && !(n%PAGE);
    case A_HEADER: return lba==D91_ROOT && n==PAGE;
    case A_ESP: return lba>=D91_BOOT && end<=D91_ROOT && !(lba&7) && !(n%PAGE);
    case A_OLD_END: return lba==D91_END-2048 && n==1048576;
    case A_BACKUP: return (lba==LAST-32 && n==TABLE) || (lba==LAST && n==512);
    case A_MAIN: return (lba==2 && n==TABLE) || (lba<=1 && n==512);
    }
    return 0;
}

static int flush91(void) {
    if (!armed91 || audit91 || !live91() || !drive91->FlushBlocks) return 0;
    last_status=drive91->FlushBlocks(drive91);
    return last_status==EFI_SUCCESS && live91();
}

static int output91(enum area91 area,UINT64 lba,unsigned n,const UINT8 *src) {
    if (!permit91(area,lba,n) || !src || src==check91) return 0;
    if (src!=buf91) copy91(buf91,src,n);
    unsigned pos=0;
    while (pos<n) {
        unsigned size=n-pos<D91_MAX?n-pos:D91_MAX;
        if (!live91() || !wdog91() || !same_usb91()) return 0;
        last_lba=lba+pos/512;
        last_status=drive91->WriteBlocks(drive91,media91,last_lba,size,buf91+pos);
        if (last_status!=EFI_SUCCESS || !live91()) return 0;
        written91+=size;
        pos+=size;
    }
    return flush91() && exact91(lba,n,buf91);
}

enum operation91 { CHECK_USB,COPY_DISK,CHECK_DISK };

static int span91(unsigned index,enum operation91 how) {
    if (index>23 || (how==COPY_DISK && (!armed91 || audit91))) return 0;
    const struct d91_span *s=index==23?&d91_esp:d91_parts+index;
    const UINT8 *pins=index==23?d91_boot_pins:chunk_pins+32*s->first;
    enum area91 area=index==23?A_ESP:index==21?A_HEADER:A_CONTENT;
    if (!s->lba && how!=CHECK_USB) return index==22;
    object91=index;
    label91=s->label;
    EFI_FILE_PROTOCOL *f=NULL;
    if (how!=CHECK_DISK) {
        f=file91(s->name,s->length);
        if (!f) return 0;
    }
    unsigned pos=0;
    unsigned chunks=(s->length+D91_CHUNK-1)/D91_CHUNK;
    const char *what=how==CHECK_USB?"1/4 USB":how==CHECK_DISK?"Audit SSD":index==23?"3/4 ESP":"2/4 SSD";
    for (chunk91=0;pos<s->length;chunk91++) {
        unsigned n=s->length-pos;
        if (n>D91_CHUNK) n=D91_CHUNK;
        const UINT8 *expected=pins+32*chunk91;
        UINT64 lba=s->lba+pos/512;
        if (chunk91%16==0) progress91(what,chunk91,chunks);
        if (how==CHECK_DISK) {
            fill91(check91,0xa5,n);
            if (!rd91(lba,n,check91) || !hash_ok(check91,n,expected)) break;
        } else {
            if (!take91(f,buf91,n) || !hash_ok(buf91,n,expected)) break;
            if (how==COPY_DISK && index==23 && !pos) {
                if (n!=D91_CHUNK) break;
                copy91(esp_first,buf91,n);
            } else if (how==COPY_DISK) {
                int found=0;
                if (resume91) {
                    fill91(check91,0xa5,n);
                    if (!rd91(lba,n,check91)) break;
                    found=hash_ok(check91,n,expected);
                }
                if (found) matched91+=n;
                else if (!output91(area,lba,n,buf91) || !hash_ok(check91,n,expected)) break;
            }
        }
        pos+=n;
    }
    int ok=pos==s->length && chunk91==chunks;
    if (f) ok=done91(f,ok);
    if (ok) progress91(what,chunks,chunks);
    return ok;
}

static int clear91(enum area91 area,UINT64 first,UINT64 stop) {
    if (first>=stop || (first&7) || (stop&7) || stop>D91_END) return 0;
    fill91(buf91,0,D91_CHUNK);
    while (first<stop) {
        unsigned n=(unsigned)(stop-first>D91_CHUNK/512?D91_CHUNK:(stop-first)*512);
        if (!output91(area,first,n,buf91)) return 0;
        first+=n/512;
    }
    return 1;
}

static UINT8 marker91[PAGE];

/* A partial install leaves this one transaction marker in the reserved
 * space before the ESP. It is never sufficient by itself to select a disk. */
static void make_marker91(void) {
    fill91(marker91,0,PAGE);
    copy91(marker91,(const UINT8 *)"D91WRITE",8);
    copy91(marker91+8,controller_id,32);
    copy91(marker91+40,d91_index_hash,32);
    copy91(marker91+72,d91_plan_hash,32);
    copy91(marker91+104,d91_boot_hash,32);
    d91_hash(d91_data,PAGE,marker91+136);
    d91_hash(marker91,PAGE-32,marker91+PAGE-32);
}

static int side91(int backup) {
    UINT64 self=backup?LAST:1,other=backup?1:LAST,table=backup?LAST-32:2;
    if (!rd91(self,512,buf91) || !header(buf91,self,other,table) || !rd91(table,TABLE,check91)) return 0;
    if (same(buf91,backup?d91_backup:d91_primary,512) && same(check91,d91_entries,TABLE)) return 1;
    return le(buf91+88,4)==TRIAL_TABLE && crc(check91,TABLE,0)==TRIAL_TABLE && layout(check91);
}

static const char *old_disk91(void) {
    if (!live91() || !internal(target91) || !drive91->WriteBlocks || !drive91->FlushBlocks ||
        drive91->Media->ReadOnly) return "WRITABLE INTERNAL SSD";
    if (resume91) {
        if (!exact91(D91_RECORD,PAGE,marker91) || !(side91(0) || side91(1))) return "RESUME BINDING";
        return NULL;
    }
    passed=0;
    const char *why=survey(drive91,buf91);
    if (why) return why;
    return file_trial(target91,drive91,buf91,media91);
}

static const char *execute91(void) {
    step91=1;
    if (!qualify_sha()) return "SHA256 KNOWN ANSWERS";
    say(use_armsha?"SHA256 hardware OK\r\n":"SHA256 scalar OK\r\n");
    if (!wdog91()) return "WATCHDOG";
    step91=2;
    const char *why=open_disk91();
    if (why) return why;
    step91=3;
    if (!open_usb91()) return "MANUAL MENU OR SOURCE USB";
    if (audit91) say("Cold audit - read-only. No installation or changes.\r\n");
    else say("WIPE Samsung and install 27.3.1. Stay on AC. Do not remove USB.\r\n");
    step91=4;
    if (!index91()) return "INDEX OR RANGES";
    if (audit91) {
        step91=5;
        if (!new_gpt91()) return "INSTALLED GPT";
        for (unsigned i=0;i<24;i++) if (!span91(i,CHECK_DISK)) return "AUDIT DISK DATA";
        /* The bitmap may have changed since install. Only its identity header is fixed. */
        if (!exact91(D91_DATA,PAGE,d91_data)) return "PERSISTENT DATA IDENTITY";
        if (!new_gpt91() || written91 || armed91) return "AUDIT END";
        return NULL;
    }

    step91=6;
    make_marker91();
    if (!rd91(D91_RECORD,PAGE,check91)) return "RECOVERY RECORD";
    resume91=same(check91,marker91,PAGE);
    if (!resume91 && same(check91,marker91,8)) return "OTHER INCOMPLETE TRANSACTION";
    if (new_gpt91()) return "INSTALLED. USE AUDIT OR INTERNAL BOOT";
    step91=7;
    why=old_disk91();
    if (why) return why;
    say(resume91?"Resuming matching interrupted install.\r\n":"SSD09 restored test file OK.\r\n");
    say("Checking every USB object before writes. This can take many minutes.\r\n");
    step91=8;
    for (unsigned i=0;i<24;i++) if (!span91(i,CHECK_USB)) return "SOURCE FILE OR HASH";
    say("\r\nAll source files OK. Checking target again.\r\n");
    step91=9;
    if (!bind91() || !same(controller_id,marker91+8,32) || !same_usb91() ||
        !hash_ok(chunk_pins,D91_PINS*32,d91_index_hash)) return "TARGET OR INDEX CHANGED";
    why=old_disk91();
    if (why) return why;
    if (!wdog91() || !live91() || !same_usb91() || close_failed) return "LAST CHECK";
    say("WRITING INTERNAL SAMSUNG. DO NOT POWER OFF.\r\n");
    armed91=1;

    step91=10;
    label91="journal";
    if (!resume91 && !output91(A_RECORD,D91_RECORD,PAGE,marker91)) return "JOURNAL WRITE";
    if (!exact91(D91_RECORD,PAGE,marker91)) return "JOURNAL VERIFY";
    step91=11;
    /* Keep the manifest and FAT superblock invalid until their payloads are in place. */
    if (!clear91(A_HEADER,D91_ROOT,D91_ROOT+8)) return "RESET ROOT HEADER";
    UINT64 cursor=D91_ROOT+8;
    for (unsigned i=0;i<21;i++) {
        const struct d91_span *s=d91_parts+i;
        if (cursor<s->lba && !clear91(A_CONTENT,cursor,s->lba)) return "ALIGNMENT GAP";
        step91=12;
        if (!span91(i,COPY_DISK)) return "OBJECT WRITE OR COMPARE";
        cursor=s->lba+s->length/512;
    }
    if (cursor<D91_ROOT_END && !clear91(A_CONTENT,cursor,D91_ROOT_END)) return "ROOT END GAP";
    step91=13;
    say("\r\nThree system images and three policy tables verified on SSD.\r\n");
    label91="old labels";
    if (!clear91(A_OLD_END,D91_END-2048,D91_END)) return "OLD END LABELS";
    /* Initialize once during the destructive transaction. On all following
     * boots the store must match, never discard on an ordinary startup. */
    label91="Data";
    if (!clear91(A_DATA,D91_DATA,D91_DATA+8) ||
        !clear91(A_DATA,D91_DATA+8,D91_DATA_META_END) ||
        !output91(A_DATA,D91_DATA,PAGE,d91_data) || !exact91(D91_DATA,PAGE,d91_data))
        return "DATA STORE INITIALIZATION";
    if (!clear91(A_ESP,D91_BOOT,D91_BOOT+D91_CHUNK/512)) return "RESET BOOT HEADER";
    UINT64 end=D91_BOOT+d91_esp.length/512;
    if (end<D91_ROOT && !clear91(A_ESP,end,D91_ROOT)) return "ESP FREE SPACE";
    step91=14;
    if (!span91(23,COPY_DISK) || !hash_ok(esp_first,D91_CHUNK,d91_boot_pins) ||
        !output91(A_ESP,D91_BOOT,D91_CHUNK,esp_first) || !hash_ok(check91,D91_CHUNK,d91_boot_pins))
        return "BOOT PACKAGE";
    step91=15;
    if (!span91(21,COPY_DISK) || !flush91() || !exact91(D91_RECORD,PAGE,marker91)) return "ROOT HEADER";
    step91=16;
    say("\r\n4/4 Committing backup GPT, then primary GPT.\r\n");
    label91="backup GPT";
    if (!output91(A_BACKUP,LAST-32,TABLE,d91_entries) || !output91(A_BACKUP,LAST,512,d91_backup) ||
        !exact91(LAST-32,TABLE,d91_entries) || !exact91(LAST,512,d91_backup)) return "BACKUP GPT";
    step91=17;
    label91="primary GPT";
    if (!output91(A_MAIN,2,TABLE,d91_entries) || !output91(A_MAIN,0,512,d91_pmbr) ||
        !output91(A_MAIN,1,512,d91_primary) || !flush91() || !new_gpt91()) return "PRIMARY GPT";
    step91=18;
    label91="final";
    if (!clear91(A_RECORD,D91_RECORD,D91_BOOT) || !new_gpt91() || !flush91()) return "FINAL COMMIT";
    return NULL;
}

/* Always stop after modifying the partition table. A fresh boot makes
 * firmware enumerate the new disk with no stale FAT handles. */
EFI_STATUS EFIAPI efi_main(EFI_HANDLE image,EFI_SYSTEM_TABLE *st) {
    if (!image || !st || st->Hdr.Signature!=EFI_SYSTEM_TABLE_SIGNATURE ||
        st->Hdr.HeaderSize<sizeof(*st) || !(con=st->ConOut) || !con->OutputString ||
        !(bs=st->BootServices) || bs->Hdr.Signature!=EFI_BOOT_SERVICES_SIGNATURE ||
        bs->Hdr.HeaderSize<sizeof(*bs) || !bs->OpenProtocol || !bs->CloseProtocol ||
        !bs->LocateDevicePath || !bs->LocateHandle || !bs->AllocatePages || !bs->FreePages ||
        !bs->Stall || !bs->SetWatchdogTimer || banner!=title) return EFI_INVALID_PARAMETER;
    app=image;
    UINT64 el,midr,freq;
    __asm__ volatile("mrs %0, CurrentEL":"=r"(el));
    __asm__ volatile("mrs %0, MIDR_EL1":"=r"(midr));
    __asm__ volatile("mrs %0, CNTFRQ_EL0":"=r"(freq));
    if (con->ClearScreen) con->ClearScreen(con);
    say(banner);
    const char *why="CPU";
    if (el==4 && (midr==0x512f0011 || midr==0x511f0011) && freq==19200000) {
        struct denali_pci_observation info;
        why="PCI IDENTITY";
        if (!denali_pci_observe(image,st,&info) && info.bar0_64bit && !info.bar0_prefetchable) {
            EFI_PHYSICAL_ADDRESS mem=0;
            UINTN pages=(3*D91_CHUNK+D91_PINS*32+PAGE-1)/PAGE;
            why="WORKSPACE";
            if (bs->AllocatePages(AllocateAnyPages,EfiLoaderData,pages,&mem)==EFI_SUCCESS) {
                if (mem && !(mem&(PAGE-1)) && mem<=MAX_UINT64-pages*PAGE) {
                    buf91=(UINT8 *)(UINTN)mem;
                    check91=buf91+D91_CHUNK;
                    esp_first=check91+D91_CHUNK;
                    chunk_pins=esp_first+D91_CHUNK;
                    why=execute91();
                    close_usb91();
                    if (drive91) put(target91,&blk);
                    if (!why && close_failed) why="PROTOCOL CLOSE";
                }
                if (bs->FreePages(mem,pages)!=EFI_SUCCESS && !why) why="WORKSPACE RELEASE";
            }
        }
    }
    say("\r\n");
    if (why) {
        say("SSD10 STOP  step ");
        decimal91(step91);
        say("  ");
        say(why);
        say("\r\n");
        say(label91);
        number("   object ",object91,2);
        number("  chunk ",chunk91,4);
        number("  LBA ",last_lba,8);
        number("  IO ",last_status,16);
        say("\r\n");
        if (armed91) say("Writes possible. Keep the same USB and photograph this screen.\r\n");
        else say("No writes by this run. Photograph this screen.\r\n");
    } else if (audit91) {
        say("SSD10 AUDIT PASS  GPT + boot files + 26C91 objects on internal SSD\r\n");
    } else {
        say("SSD10 INSTALL PASS  27.3.1 26C91  Samsung NS1\r\n");
        say("GPT x2, EFI, OS, SystemOS, App, Data store and hashes verified.\r\n");
    }
    number("Bytes written (hex) ",written91,12);
    number("   resumed ",matched91,12);
    say("\r\n");
    if (armed91) {
        say("Hold power to shut down. ");
        say(why?"Keep USB for recovery.\r\n":"Then remove USB and boot internal SSD.\r\n");
        for (;;) {
            if (!wdog91()) break;
            if (bs->Stall(1000000)!=EFI_SUCCESS) break;
        }
    } else {
        say("Returning to menu in 90 seconds.\r\n");
        for (unsigned i=0;i<90;i++) if (bs->Stall(1000000)!=EFI_SUCCESS) break;
    }
    return why?EFI_DEVICE_ERROR:EFI_SUCCESS;
}
