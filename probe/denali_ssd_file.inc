/* Shared by two field-only applications built from a pinned GPT reader.
 * The creator is a separate, manual entry. No raw media writes. No delete,
 * resize, SetInfo or existing-file write. The reader has no creation path.
 */
#include <Protocol/SimpleFileSystem.h>
#include <Guid/FileSystemInfo.h>
#include <Guid/FileInfo.h>
#include "ssd_trial.h"

#define TEST_BYTES (16U*PAGE)
#define ESP_SECTORS 1820672ULL
static EFI_GUID sfs = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
static EFI_GUID info_id = EFI_FILE_INFO_ID;
static EFI_GUID fs_id = EFI_FILE_SYSTEM_INFO_ID;
static CHAR16 test_name[] = TRIAL_NAME;
static UINT8 scratch[PAGE] __attribute__((aligned(16)));
static UINT8 verify_area[PAGE] __attribute__((aligned(16)));
_Static_assert(sizeof(HARDDRIVE_DEVICE_PATH) == 42 && sizeof(test_name) == 26, "partition node or name");

static int esp_path(const UINT8 *disk, const UINT8 *entry, const UINT8 *child) {
    /* Match the entire device path through the namespace, then the
     * exact partition GUID, number, interval and end-of-path node. */
    for (unsigned off=0; off<1024;) {
        const UINT8 *a = disk+off, *b = child+off;
        const unsigned n = (unsigned)le(a+2,2);
        if (le(a,4) == 0x0004ff7f) {
            return off && b[0] == MEDIA_DEVICE_PATH && b[1] == MEDIA_HARDDRIVE_DP &&
                   le(b+2,2) == sizeof(HARDDRIVE_DEVICE_PATH) && le(b+4,4) == 1 &&
                   le(b+8,8) == 2048 && le(b+16,8) == ESP_SECTORS &&
                   same(b+24,entry+16,16) && b[40] == MBR_TYPE_EFI_PARTITION_TABLE_HEADER &&
                   b[41] == SIGNATURE_TYPE_GUID && le(b+42,4) == 0x0004ff7f;
        }
        if (n < 4 || n > 1024-off || n != le(b+2,2) || !same(a,b,n)) return 0;
        off += n;
    }
    return 0;
}

static int esp_media(EFI_BLOCK_IO_PROTOCOL *b) {
    EFI_BLOCK_IO_MEDIA *m = b->Media;
    return m && m->LogicalPartition && !m->RemovableMedia && m->MediaPresent &&
           m->BlockSize == 512 && m->LastBlock == ESP_SECTORS-1;
}

static EFI_HANDLE find_esp(EFI_HANDLE target, const UINT8 *entry) {
    const UINT8 *device = get(target, &path);
    if (!device) return NULL;
    EFI_HANDLE found = NULL;
    unsigned count = 0;
    for (UINTN i=0; i<nblocks; ++i) {
        EFI_HANDLE part = handles[i];
        if (part == target) continue;
        EFI_BLOCK_IO_PROTOCOL *b = get(part, &blk);
        if (!b) { count=2; break; }
        if (esp_media(b)) {
            const UINT8 *child = get(part, &path);
            if (child) {
                if (esp_path(device, entry, child)) {
                    found = part;
                    ++count;
                }
                put(part, &path);
            }
        }
        put(part, &blk);
    }
    put(target, &path);
    return count == 1 && !close_failed ? found : NULL;
}

static int acceptable(EFI_FILE_PROTOCOL *f, UINT64 expected) {
    UINTN size = sizeof(scratch);
    if (!f || !f->GetInfo || !f->Close ||
        (last_status=f->GetInfo(f,&info_id,&size,scratch)) != EFI_SUCCESS ||
        size < SIZE_OF_EFI_FILE_INFO+sizeof(test_name) || size > sizeof(scratch)) return 0;
    const EFI_FILE_INFO *info = (const EFI_FILE_INFO *)scratch;
    if (info->Size < SIZE_OF_EFI_FILE_INFO+sizeof(test_name) || info->Size > size || info->FileSize != expected ||
        (info->Attribute & ~((UINT64)EFI_FILE_ARCHIVE)) != 0) return 0;
    for (unsigned i=0; i<sizeof(test_name)/sizeof(CHAR16); ++i)
        if (info->FileName[i] != test_name[i]) return 0;
    return 1;
}

static void pattern(UINT8 *buf, unsigned index) {
    /* Public per-build test bytes. No state from the real machine. */
    UINT32 x = TRIAL_SEED ^ (0x9e3779b9U * (index+1));
    for (UINTN i=0; i<PAGE; ++i) {
        x ^= x<<13;
        x ^= x>>17;
        x ^= x<<5;
        buf[i] = (UINT8)x;
    }
}

static const char *verify_file(EFI_FILE_PROTOCOL *dir) {
    EFI_FILE_PROTOCOL *f = NULL;
    last_status = dir->Open(dir,&f,test_name,EFI_FILE_MODE_READ,0);
    if (last_status != EFI_SUCCESS || !f) return "TEST FILE OPEN";
    const char *err = "TEST FILE ID / SIZE";
    if (acceptable(f,TEST_BYTES) && f->Read) {
        err = NULL;
        for (unsigned i=0; i<TEST_BYTES/PAGE; ++i) {
            UINTN len = PAGE;
            pattern(scratch,i);
            for (unsigned k=0; k<PAGE; ++k) verify_area[k] = (UINT8)~scratch[k];
            last_status = f->Read(f,&len,verify_area);
            if (last_status != EFI_SUCCESS || len != PAGE || !same(verify_area,scratch,PAGE)) {
                number("Mismatch page ",i,2);
                err = "TEST FILE DATA";
                break;
            }
        }
        if (!err) {
            UINTN len = 1;
            last_status = f->Read(f,&len,verify_area);
            if (last_status != EFI_SUCCESS || len != 0) err = "TEST FILE EOF";
        }
    }
    return !f->Close || f->Close(f) != EFI_SUCCESS ? "READER CLOSE" : err;
}

#if TRIAL_CREATE
static const char *create_file(EFI_FILE_PROTOCOL *dir, EFI_BLOCK_IO_PROTOCOL *whole,
                               EFI_BLOCK_IO_PROTOCOL *part, UINT32 disk_id, UINT32 esp_id) {
    UINTN size = sizeof(scratch);
    if (!dir->GetInfo || (last_status=dir->GetInfo(dir,&fs_id,&size,scratch)) != EFI_SUCCESS ||
        size < SIZE_OF_EFI_FILE_SYSTEM_INFO + sizeof(CHAR16) || size > sizeof(scratch)) return "VOLUME INFO";
    const EFI_FILE_SYSTEM_INFO *v = (const EFI_FILE_SYSTEM_INFO *)scratch;
    if (v->Size < SIZE_OF_EFI_FILE_SYSTEM_INFO+sizeof(CHAR16) || v->Size > size ||
        v->ReadOnly || v->VolumeSize < (800ULL<<20) ||
        v->VolumeSize > ESP_SECTORS*512 || v->FreeSpace > v->VolumeSize ||
        v->FreeSpace < (32ULL<<20)) return "VOLUME NOT SUITABLE";
    EFI_FILE_PROTOCOL *f = NULL;
    last_status = dir->Open(dir,&f,test_name,EFI_FILE_MODE_READ,0);
    if (last_status == EFI_SUCCESS) {
        if (f && f->Close) f->Close(f);
        return "NAME EXISTS - NOTHING WRITTEN";
    }
    if (last_status != EFI_NOT_FOUND || !geometry(whole) || !esp_media(part) ||
        whole->Media->MediaId != disk_id || part->Media->MediaId != esp_id ||
        whole->Media->ReadOnly || part->Media->ReadOnly || !whole->FlushBlocks || close_failed)
        return "NOT ABSENT / MISMATCH / READ ONLY";
    f = NULL;
    last_status = dir->Open(dir,&f,test_name,EFI_FILE_MODE_READ|EFI_FILE_MODE_WRITE|EFI_FILE_MODE_CREATE,0);
    if (last_status != EFI_SUCCESS || !f) return "CREATE FAILED";
    const char *err = "NEW FILE ATTRIBUTES";
    if (acceptable(f,0) && f->Write && f->Flush) {
        err = NULL;
        for (unsigned i=0; i<TEST_BYTES/PAGE; ++i) {
            UINTN len = PAGE;
            pattern(scratch,i);
            last_status = f->Write(f,&len,scratch);
            if (last_status != EFI_SUCCESS || len != PAGE) { err="WRITE FAILED"; break; }
        }
        if (!err && (last_status=f->Flush(f)) != EFI_SUCCESS) err="FILE FLUSH";
    }
    if (!f->Close || f->Close(f) != EFI_SUCCESS) return "FILE CLOSE";
    if (err) return err;
    if (!geometry(whole) || !esp_media(part) || whole->Media->MediaId != disk_id || part->Media->MediaId != esp_id)
        return "DEVICE CHANGED";
    if ((last_status=whole->FlushBlocks(whole)) != EFI_SUCCESS) return "DISK FLUSH";
    say("New file written, flushed and closed. Reopening.\r\n");
    return NULL;
}
#endif

#if !TRIAL_CREATE
#include "denali_ssd_extent.inc"
#endif

static const char *file_trial(EFI_HANDLE target, EFI_BLOCK_IO_PROTOCOL *io, UINT8 *base, UINT32 media_id) {
    const UINT8 *entries = base+3*PAGE;
    if (passed != 10 || close_failed || !geometry(io) || media_id != io->Media->MediaId ||
        !layout(entries) || crc(entries,TABLE,0) != TRIAL_TABLE || !internal(target))
        return "GPT / NS1 NOT THE OBSERVED DISK";
    EFI_HANDLE h = find_esp(target,entries);
    if (!h) return "NO UNIQUE ESP HANDLE";
    EFI_BLOCK_IO_PROTOCOL *part = get(h,&blk);
    if (!part) return "PARTITION MEDIA";
    const char *err = "ESP FILE SYSTEM";
    if (esp_media(part)) {
        UINT32 esp_id = part->Media->MediaId;
        EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs = get(h,&sfs);
        if (fs) {
            EFI_FILE_PROTOCOL *dir = NULL;
            if (fs->OpenVolume && (last_status=fs->OpenVolume(fs,&dir)) == EFI_SUCCESS && dir) {
                err = "ROOT DIRECTORY";
                if (dir->Open && dir->Close) {
                    say("ESP trial file: ");
                    con->OutputString(con,test_name);
                    say("  65536 bytes\r\n");
#if TRIAL_CREATE
                    err = create_file(dir,io,part,media_id,esp_id);
#else
                    err = NULL;
#endif
                    if (!err) err = verify_file(dir);
                }
                if (!dir->Close || dir->Close(dir) != EFI_SUCCESS) err = "DIRECTORY CLOSE";
            }
            put(h,&sfs);
#if !TRIAL_CREATE
            if (!err && !close_failed) {
                struct trial_fat fat;
                fat.part=part;
                fat.id=esp_id;
                fat.buf=base;
                UINT32 start=0;
                if (locate_trial(&fat,&start)) {
                    number("FAT chain + 128 sectors OK   first disk LBA hex ",2048U+start,8);
                    say("\r\n");
                } else {
                    say("Separate extent check unavailable. No LBA claim.\r\n");
                }
            }
#endif
        }
        if (!geometry(io) || !esp_media(part) || media_id != io->Media->MediaId || esp_id != part->Media->MediaId)
            err = "DEVICE CHANGED";
    }
    put(h,&blk);
    return close_failed ? "ESP CLOSE" : err;
}
