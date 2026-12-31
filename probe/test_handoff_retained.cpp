// One host process per input, build and profile. Only a bounded byte stream
// from the pinned synthetic archive. No disk handles, real MMIO or guest.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <CommonCrypto/CommonDigest.h>
#include <zlib.h>
extern "C" {
#include "sp11_nvme_core.h"
}
#include "commit_fixture.h"
#include "archive.h"
#define SHA256_CTX CC_SHA256_CTX
#define SHA256_Init CC_SHA256_Init
#define SHA256_Update CC_SHA256_Update
#define SHA256_Final CC_SHA256_Final
#define DEVELOPMENT 1
#define DENALI_TCG_COMMIT 1
#define DENALI_TCG_TICKET 1

static constexpr unsigned First = 32768, Sectors = 131072, Page = 4096, Pages = 8192, Blocks = Pages+2, Lbas = Blocks*8;
static uint8_t medium[Sectors*512], packed[1<<20], arena[SP11_NVME_ARENA_BYTES], scratch[SP11_NVME_DATA_MAX], known[Page];
static uint32_t nvme[12], ram[1024];
static volatile uint32_t *cfg = nvme;
static sp11_nvme_ctrl ctrl;
static bool qualified, opened, failed, enabled, locked;
static unsigned phase, started, headerStep, submitted, completed, event_count, fences;
static unsigned events[3][4];
static Fault fault;

static void check_hash(const void *data, unsigned length, const uint8_t *want) {
    uint8_t hash[32];
    assert(CC_SHA256(data, length, hash) && !memcmp(hash, want, sizeof(hash)));
}

// Mock boot services and /chosen. The only operation on the ticket device in
// the reader is the existing EFI PCI I/O protocol, not a kernel BAR mapping.
static char command[384];
static uint8_t slot[32], native_ram_block_seed_sha256[32];
static bool PE_parse_boot_argn(const char *name, unsigned *out, size_t n) {
    assert(n == sizeof(*out));
    char key[64];
    snprintf(key, sizeof(key), " %s=", name);
    const char *found = strstr(command, key);
    if (!found) return false;
    const char *v = found + strlen(key);
    assert((*v == '1' || *v == '2') && v[1] == ' ' && !strstr(v, key));
    *out = unsigned(*v-'0');
    return true;
}
struct OSData {
    unsigned getLength() { return sizeof(slot); }
    const void *getBytesNoCopy() { return slot; }
};
static constexpr int gIODTPlane = 1;
struct IORegistryEntry {
    static IORegistryEntry *fromPath(const char *path, int plane) {
        assert(!strcmp(path, "/chosen") && plane == gIODTPlane);
        static IORegistryEntry entry;
        return &entry;
    }
    OSData *getProperty(const char *key) {
        static OSData data;
        if (!strcmp(key, "ephemeral-storage")) return nullptr;
        bool retained = !strcmp(key, "denali-retained-sha256");
        assert(retained || !strcmp(key, "denali-store-sha256"));
        const bool use_reader_slot = bool(RETAINED_READER) != (fault == OtherSlot);
        return retained == use_reader_slot || fault == BothSlots ? &data : nullptr;
    }
    void release() {}
};
#define OSDynamicCast(type, ptr) (ptr)
static int lock;
static int IOLockAlloc() { assert(!lock); return 1; }
static void IOLockLock(int l) { assert(l == 1 && !locked); locked = true; }
static void IOLockUnlock(int l) { assert(l == 1 && locked); locked = false; }
static void denali_commit_event(unsigned tag, unsigned a, unsigned b, unsigned c) {
    assert(locked && tag == event_count+1 && tag <= 3);
    const unsigned v[] = {tag, a, b, c};
    memcpy(events[event_count++], v, sizeof(v));
}
static void fence() {}

// Start after Identify/Create I/O queues (CID 5). Drive the original C core's
// SQ/CQ, GPT CRC, parsing and read paths. Only expected READs get a response.
static uint64_t now(void *) { static uint64_t t; return ++t; }
static void doorbell(void *, uint32_t reg, uint32_t value) {
    assert(locked && enabled && nvme[1] == 0x407 && !ctrl.allow_write && !ctrl.fence_armed);
    const unsigned depth = SP11_NVME_IO_DEPTH;
    if (reg == SP11_NVME_REG_DBS+12) {
        assert(submitted == completed+1 && value == ctrl.io_cq_head && value == submitted%depth);
        ++completed;
        return;
    }
    assert(reg == SP11_NVME_REG_DBS+8 && submitted == completed && submitted < 304 && value == (submitted+1)%depth);
    unsigned index = submitted%depth, cid = submitted+5;
    uint32_t sq[16];
    memcpy(sq, arena+SP11_NVME_OFF_IOSQ+64*index, sizeof(sq));
    const unsigned lba = sq[10], sectors = sq[12]+1;
    assert(sq[0] == ((cid<<16) | SP11_NVME_NVM_READ) && sq[1] == 1 && !sq[11]);
    assert(sq[6] == ctrl.dma_phys+SP11_NVME_OFF_DATA && !sq[7]);
    assert(lba == requests[submitted][0] && sectors == requests[submitted][1]);
    assert(sectors && sectors <= sizeof(scratch)/512 && lba <= Sectors-sectors);
    uint8_t *dst = arena+SP11_NVME_OFF_DATA;
    memcpy(dst, medium+lba*512, sectors*512);
    // Affect the returned DMA bytes or CQE only. Never modify the source array.
    if ((fault == BadBackup && cid == 6) || (fault == WindowTail && cid == 296) ||
        (fault == LateTail && cid == 306)) dst[sectors*512-1] ^= 1;
    unsigned status = ((fault == LastEio && cid == 296) || (fault == LateEio && cid == 306)) ? 0x281 : 0;
    const unsigned p = 1 ^ ((submitted/depth)&1);
    assert(p == ctrl.io_cq_phase);
    const uint32_t cq[] = {0, 0, (1U<<16) | value, (status<<17) | (p<<16) | cid};
    memcpy(arena+SP11_NVME_OFF_IOCQ+16*index, cq, sizeof(cq));
    ++submitted;
}
#include "tables.inc"
static unsigned controller() {
    assert(locked && !enabled && !submitted && !ctrl.initialized);
    nvme[0] = 0x00101b36; nvme[1] = 0x407; nvme[4] = 0x10008004;
    ctrl.ops.bar_wr32 = doorbell; ctrl.ops.now_us = now;
    ctrl.dma_virt = arena; ctrl.dma_phys = 0x48000000; ctrl.dma_size = sizeof(arena);
    ctrl.initialized = enabled = true; ctrl.ready_timeout_ms = 1; ctrl.lba_bytes = 512;
    ctrl.max_transfer_bytes = sizeof(scratch); ctrl.total_lbas = Sectors;
    ctrl.io_cq_phase = 1; ctrl.next_cid = 5;
#include "check_gpt.inc"

#if RETAINED_READER
#define DENALI_TCG_RETAINED_READER 1
#include "virt_ticket.h"
static uint8_t pending[Page];
static unsigned writtenPages, native_data_persist_state, native_data_write_back;
static uint64_t native_data_persist_errors, native_ram_block_failures;
static bool disabled;
static void store(void *, uint32_t reg, uint32_t val) {
    assert(locked && !disabled && reg == SP11_NVME_REG_CC && !val);
    disabled = true;
}
static uint32_t load(void *, uint32_t reg) {
    assert(locked && disabled && reg == SP11_NVME_REG_CSTS);
    return 0;
}
static void IODelay(unsigned) { assert(false); }
#include "reader.inc"
#else
static uint32_t pci[12];
static volatile uint32_t *map(uint64_t addr, unsigned bytes) {
    assert(locked && bytes == Page && (addr == 0x3f028000 || addr == 0x1000c000));
    return addr == 0x3f028000 ? pci : ram;
}
static int count_arm(sp11_nvme_ctrl *c, uint32_t entry, bool apfs, bool write) {
    assert(c == &ctrl && locked && entry == 7 && !apfs && write && completed == 292 && !fences);
    ++fences;
    return sp11_nvme_arm_write_fence(c, entry, apfs, write);
}
#define sp11_nvme_arm_write_fence count_arm
#include "warm.inc"
#undef sp11_nvme_arm_write_fence
#endif
#include "pci.inc"

static EFI_STATUS loader() {
    config[0] = TICKET_PCI; config[2] = 0xff0000; config[4] = 0x1000d000;
    config[6] = TICKET_BAR | 12; config[11] = 0x11001af4;
    config[1] = fault == BusyMse || fault == ValidMse ? 2 : 0;
    strcpy(command, RETAINED_READER ? reader_line : warm_line);
    if (fault == WrongLine) strcat(command, " data-reset=1");
    if (!RETAINED_READER) memcpy(slot, blank_hash, sizeof(slot));
    if (fault == Seeded) slot[0] ^= 1;
    char saved[sizeof(command)];
    uint8_t before[32];
    memcpy(saved, command, sizeof(saved));
    memcpy(before, slot, sizeof(before));
#if RETAINED_READER
    const int rc = TcgRetained(slot, command);
    assert(!memcmp(saved, command, sizeof(saved)));
#else
    const int rc = TcgWarm(slot, command);
    memcpy(pci, config, sizeof(config));
#endif
    assert(config[1] == (fault == BusyMse || fault == ValidMse ? 2U : 0U));
    if (rc || !ram[0]) assert(!memcmp(before, slot, 32) && !memcmp(saved, command, sizeof(saved)));
    else assert(!memcmp(slot, ram+2, 32) && !strstr(command, "data-reset=") && strstr(command, " tcgcommit=2 "));
    return rc;
}

#if RETAINED_READER
static unsigned preload() {
    assert(native_ufs_store_mode() == 1 && !native_ufs_store_gpt_check());
    uint64_t first = 0;
    assert(native_ufs_store_open(Blocks, &first, nullptr) && first == First/8);
    unsigned copied = 0;
    for (const auto &span : ranges) {
        const unsigned block = span[0], count = span[1];
        uint8_t dest[SP11_NVME_DATA_MAX];
        memset(dest, 0x5a, sizeof(dest));
        if (!native_ufs_store_read(block, count, dest)) {
            assert((fault == LateTail || fault == LateEio) && block == 178 && count == 11 && failed);
            assert(!native_ufs_store_mode() && !native_ufs_store_read(block, count, dest));
            for (auto v : dest) assert(v == 0x5a); // not even the earlier pages of this request
            return copied;
        }
        assert(!memcmp(dest, medium+First*512+block*Page, count*Page));
        copied += count;
    }
    assert(!native_ufs_store_gpt_check());
    return copied;
}
#endif

int main() {
    const int source = getchar(), scenario = getchar();
    assert(source >= 0 && source < 3 && scenario >= 0 && scenario < FaultCount);
    fault = Fault(scenario);
    assert(fread(ram, 1, sizeof(ram), stdin) == sizeof(ram));
    size_t bytes = fread(packed, 1, sizeof(packed), stdin);
    assert(bytes && bytes < sizeof(packed) && feof(stdin) && !ferror(stdin));
    check_hash(ram, sizeof(ram), page_hash[source]);
    check_hash(packed, unsigned(bytes), packed_hash[source]);
    assert(ticket_generation(ram) == 1);
    switch (fault) {
        case Empty: memset(ram, 0, sizeof(ram)); break;
        case Busy: case BusyMse: ram[0] = TICKET_BUSY; break;
        case BadTail: ram[1023] ^= 1; break;
        case Torn: ram[19] ^= 1; break;
        case PastLimit: ram[1] = TICKET_LAST+1; ram[11] = ~ram[1]; break;
        case Blank: memcpy(ram+2, blank_hash, 32); for (int i=2; i<10; ++i) ram[i+10] = ~ram[i]; break;
        default: break;
    }
    uint32_t prior[1024];
    memcpy(prior, ram, sizeof(prior));
    const int generation = ticket_generation(ram);
    const int status = loader();
    assert(!memcmp(prior, ram, sizeof(prior)));
    unsigned mode = 0, copied = 0, final_mode = 0, stopped = 0, consumed = 0;
    if (!status) {
        uLongf len = sizeof(medium);
        assert(uncompress(medium, &len, packed, bytes) == Z_OK && len == sizeof(medium));
        check_hash(medium, sizeof(medium), medium_hash[source]);
        memcpy(native_ram_block_seed_sha256, expected_seed, 32);
        const unsigned admitted = denali_commit_begin();
        mode = native_ufs_store_mode();
        assert((admitted == 2 && mode) || (!admitted && !mode));
        assert(!denali_commit_begin()); // a second call cannot requalify or switch profiles
#if RETAINED_READER
        if (mode) copied = preload();
        final_mode = native_ufs_store_mode();
        denali_commit_stop();
        assert(!native_ufs_store_mode() && !opened && !qualified && !ctrl.fence_armed && !ctrl.allow_write);
        if (lock) {
            assert(event_count == 3 && !events[1][3] && events[1][2] == unsigned(failed));
            assert(disabled && cfg[1] == 0x403 && events[2][3] == 1);
            stopped = 1;
        }
#else
        (void)&ticketReadback; // no STOP or successor path in this observation
        final_mode = mode;
        consumed = ticketState == 1;
        if (consumed) {
            assert(ticketNumber == 1 && pci[1] == 2 && ram[0] == TICKET_BUSY && fences == 1);
            prior[0] = TICKET_BUSY;
        }
        assert(event_count == unsigned(lock != 0));
#endif
        check_hash(medium, sizeof(medium), medium_hash[source]);
    }
    assert(!memcmp(prior, ram, sizeof(ram)) && !locked && !ctrl.writes && !ctrl.flushes && !ctrl.refused);
    assert(completed == submitted && submitted == ctrl.reads+ctrl.errors);
    assert(ctrl.allow_write == bool(fences) && ctrl.fence_armed == bool(fences));
    const int rc = event_count ? int(events[0][2]) : -1;
    printf("%d %d %d %d %d %u %d %u %u %u %u %u %u %u %u %u %u %u %u %u %u\n",
           source, scenario, RETAINED_READER, generation, status, bars, rc, events[0][3], submitted,
           unsigned(ctrl.reads), unsigned(ctrl.errors), mode, consumed, fences, unsigned(ctrl.allow_write),
           copied, final_mode, stopped, unsigned(failed), unsigned(ctrl.writes), unsigned(ctrl.flushes));
}
