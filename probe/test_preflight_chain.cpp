// Host control only. Start just before STOP, with synthetic counters and a mock queue in RAM.
// No guest, physical MMIO, real reboot, storage handles, input paths, or production data.
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <CommonCrypto/CommonDigest.h>
extern "C" {
#include "sp11_nvme_core.h"
#include "sp11_power_core.h"
}
#include "host_fixture.h"
#define SHA256_CTX CC_SHA256_CTX
#define SHA256_Init CC_SHA256_Init
#define SHA256_Update CC_SHA256_Update
#define SHA256_Final CC_SHA256_Final
#define DEVELOPMENT 1
#define DENALI_TCG_COMMIT 1
#define DENALI_TCG_CYCLE 1
#define DENALI_TCG_TICKET 1
#define DENALI_TCG_REVOKE 1
#define DENALI_TCG_PREFLIGHT 1
#define DENALI_EL0_STORE 1

enum Fault {
    Clean, FlushError, WrongCid, Timeout, BadGpt, LastRead, BadPage, BadTail, BusyBeforeStop, RevokeStuck,
    StopTimeout, MasterStuck, FlushAndTimeout, FlushAndMaster, CopyoutError, StillMounted,
    LateScratch, LateRam, LateReady, LateBusy, LateTail, LateCommand, LateSticky, FinishStuck, Count
};
static Fault fault;
static constexpr unsigned First = 32768, Sectors = 131072, Page = 4096, Blocks = 8194;
static uint8_t arena[SP11_NVME_ARENA_BYTES], scratch[SP11_NVME_DATA_MAX], pending[Page], known[Page];
static uint32_t nvme[12], pci[12], ram[1024];
static volatile uint32_t *cfg = nvme;
static sp11_nvme_ctrl ctrl;
static bool enabled, qualified, opened, failed, locked, disabled;
static unsigned phase, headerStep, writtenPages, submits, completed, delays, requests, finishes, resets, refused, copies;
static unsigned native_data_persist_state = 3, native_data_write_back, denali_el0_scratch;
static uint64_t native_data_persist_errors, native_ram_block_failures;
static uint64_t clock_us;
static int lock = 1;
static void IOLockLock(int l) { assert(l == 1 && !locked); locked = true; }
static void IOLockUnlock(int l) { assert(l == 1 && locked); locked = false; }
static void IODelay(unsigned us) { assert(locked && disabled && us == 10); ++delays; }
static volatile uint32_t *map(uint64_t addr, unsigned bytes) {
    assert(locked && bytes == Page && (addr == 0x3f028000 || addr == 0x1000c000));
    return addr == 0x3f028000 ? pci : ram;
}
static bool flush_error() {
    return fault == FlushError || fault == RevokeStuck || fault == FlushAndTimeout || fault == FlushAndMaster;
}
static bool busy() { return fault == StopTimeout || fault == FlushAndTimeout; }
static bool master() { return fault == MasterStuck || fault == FlushAndMaster; }
static void fence() {
    if (locked && disabled && master()) nvme[1] |= 4;
    if (disabled && !pci[1] && (fault == RevokeStuck || fault == FinishStuck)) {
        assert(locked == (fault == RevokeStuck));
        pci[1] = 2; // Command write failed to stick, not a failure of the page stores.
    }
}
static void store(void *, uint32_t reg, uint32_t value) {
    assert(locked && !disabled && reg == SP11_NVME_REG_CC && !value && !ctrl.allow_write && !ctrl.fence_armed);
    disabled = true;
}
static uint32_t load(void *, uint32_t reg) {
    assert(locked && disabled && reg == SP11_NVME_REG_CSTS);
    return busy() ? SP11_NVME_CSTS_RDY : 0;
}
static uint64_t now(void *) { return clock_us += 1000; }

// Only the final Flush and its optional verification reads. The external C driver itself owns
// queue indexing, phases, CID validation, copying, status decoding and success/error counters.
static void doorbell(void *, uint32_t reg, uint32_t value) {
    assert(locked && !disabled && nvme[1] == 0x407 && pci[1] == 2);
    const unsigned depth = SP11_NVME_IO_DEPTH;
    if (reg == SP11_NVME_REG_DBS+12) {
        assert(submits == completed+1 && value == ctrl.io_cq_head && value == submits%depth);
        ++completed;
        return;
    }
    assert(reg == SP11_NVME_REG_DBS+8 && submits == completed && submits < 260 && value == (submits+1)%depth);
    const unsigned slot = submits%depth, cid = 338+submits++;
    uint32_t sq[16];
    memcpy(sq, arena+SP11_NVME_OFF_IOSQ+64*slot, sizeof(sq));
    assert(sq[0] == ((cid << 16) | (cid == 338 ? SP11_NVME_NVM_FLUSH : SP11_NVME_NVM_READ)) && sq[1] == 1);
    unsigned status = 0;
    if (cid == 338) {
        for (unsigned i = 2; i < 16; ++i) assert(!sq[i]);
        if (fault == Timeout) return; // No completion: let the original deadline expire.
        if (flush_error()) status = 0x280;
    } else {
        assert(ctrl.flushes == 3 && !ctrl.errors && sq[6] == ctrl.dma_phys+SP11_NVME_OFF_DATA && !sq[7] && !sq[11]);
        uint8_t *dst = arena+SP11_NVME_OFF_DATA;
        const unsigned count = sq[12]+1;
        if (cid == 339) {
            assert(!sq[10] && count*512 == sizeof(primary));
            memcpy(dst, primary, sizeof(primary));
            if (fault == BadGpt) dst[512] ^= 1;
        } else if (cid == 340) {
            assert(sq[10] == Sectors-33 && count*512 == sizeof(backup));
            memcpy(dst, backup, sizeof(backup));
        } else {
            const unsigned block = (cid-341)*32;
            assert(sq[10] == First+block*8 && count == (cid == 597 ? 16U : 256U));
            memset(dst, 0, count*512);
            if (block == 160) {
                memset(dst+18*Page, 0xa5, Page);
                if (fault == BadPage) dst[18*Page+5] ^= 1;
            }
            if (cid == 597 && fault == BadTail) dst[2*Page-1] ^= 1;
            if (cid == 597 && fault == LastRead) status = 0x281;
        }
    }
    const uint32_t phase_bit = 1 ^ ((submits-1)/depth & 1);
    assert(phase_bit == ctrl.io_cq_phase);
    const uint32_t cq[] = {0, 0, (1U<<16) | value, (status<<17) | (phase_bit<<16) | (cid+(fault == WrongCid))};
    memcpy(arena+SP11_NVME_OFF_IOCQ+16*slot, cq, sizeof(cq));
}

// Actual sysctl body with a bounded mock SYSCTL_OUT. No sysctl registration on the host.
struct Request { unsigned p; void *newptr; size_t newlen; void *oldptr; size_t oldlen; };
static constexpr unsigned initproc = 1;
static int copyout(Request *req, const unsigned *src, size_t bytes) {
    assert(!locked && bytes == 4 && req->oldlen == bytes);
    if (++copies == 4 && fault == CopyoutError) return EFAULT;
    memcpy(req->oldptr, src, bytes);
    return 0;
}
#define SYSCTL_HANDLER_ARGS (Request *req)
#define SYSCTL_OUT(req,src,n) copyout(req,src,n)
#define SYSCTL_PROC(...)
#include "host_observe.inc"
static unsigned events, stop_value;
static void counted_observe(unsigned kind, unsigned a, unsigned b, unsigned c) {
    assert(locked && ++events == kind);
    if (kind == 1) assert(a == 1 && !b && c == 292);
    if (kind == 2) assert(a == 3 && b == unsigned(failed) && c == 49 && !disabled);
    if (kind == 3) {
        assert(a == 34 && b == ctrl.flushes && disabled && c <= 1);
        stop_value = c;
    }
    cycle_observe(kind, a, b, c);
}
#define cycle_observe counted_observe
#include "host_store.inc"
#undef cycle_observe
#include "test_preflight_loader.inc"

// Count the calls on both sides of the original FINISH. The return from a mock HVC is
// intentionally not a successful reboot. A real successful SYSTEM_RESET would not return.
static int counted_finish(unsigned reset) {
    assert(!locked && reset == 1 && requests == 1 && !finishes);
    ++finishes;
    return denali_ticket_finish(reset);
}
static int32_t cycle_hvc(uint32_t id, uint32_t arg) {
    assert(id == SP11_PSCI_SYSTEM_RESET && !arg && finishes == 1 && !pci[1] && ticketState == 3);
    assert(ticket_generation(ram) == 1 && !memcmp(ram+2, expected_next, 32));
    ++resets;
    return -1;
}
#define kPEHaltCPU SP11_PE_HALT_CPU
#define kPERestartCPU SP11_PE_RESTART_CPU
#define denali_ticket_finish counted_finish
#include "host_action.inc"
#undef denali_ticket_finish

typedef long i64;
typedef unsigned long word;
typedef unsigned u32;
struct Result { i64 lo; };
static Result query(int n, const char *key, word len, u32 *value, word *bytes, int newp, int newlen) {
    assert(n == 274 && !strcmp(key, "kern.denali_store_receipt") && len == strlen(key));
    assert(!newp && !newlen && *bytes == 4 && *value == ~0U);
    Request req{initproc, nullptr, 0, value, *bytes};
    return {-sysctl_denali_store_receipt(&req)};
}
static void say(const char *s) {
    if (!strcmp(s, "restart refused: storage preflight failed; console remains active\n")) ++refused;
    else assert(!strcmp(s, "power: normal restart\n") ||
                !strcmp(s, "store: I/O failure; persistence NOT confirmed\n") ||
                !strcmp(s, "store: readback verified; controller stopped\n"));
}
static int volume(const char *, int show) { assert(!show); return fault == StillMounted; }
static void stop(unsigned stage, i64 status) {
    assert((stage == 135 && status == -1 && requests == 1) || (stage == 138 && !status && !requests));
    throw stage;
}
static i64 reboot_request(unsigned n, int how, int a, int b) {
    assert(n == 55 && !how && !a && !b && !requests && copies == 4 && !locked && disabled && !refused);
    assert(cycle_ready == 1 && ticketState == 2 && pci[1] == 2 && ram[0] == TICKET_BUSY);
    ++requests;
    // Changes after the allowed EL0 decision, not overrides of the decision or PE return value.
    switch (fault) {
        case LateScratch: denali_el0_scratch = 1; break;
        case LateRam: native_ram_block_failures = 1; break;
        case LateReady: cycle_ready = 0; break;
        case LateBusy: ram[0] ^= 1; break;
        case LateTail: ram[1023] ^= 1; break;
        case LateCommand: pci[1] = 3; break;
        case LateSticky: failed = true; break;
        default: break;
    }
    return cycle_action(kPERestartCPU);
}
#define DATA "/System/Volumes/Data"
#define CALL(n,a,b,c,d,e,f) query(n,a,b,c,d,e,f)
#define IO(n,a,b,c) reboot_request(n,a,b,c)
#define PID() 1L
#define REPORT(n,a,b,c,d) ((void)0)
#include "virt_feedback_user.inc"
#include "virt_restart_preflight.inc"

static void prepare(Fault which) {
    fault = which;
    clock_us = submits = completed = delays = requests = finishes = resets = refused = copies = 0;
    feedback_result = restart_attempted = cycle_phase = cycle_ready = denali_feedback_state = 0;
    native_ram_block_failures = denali_el0_scratch = ticketNumber = ticketState = 0;
    events = stop_value = 0;
    failed = qualified = opened = disabled = false;
    enabled = true;
    assert(!locked);
    phase = 1; headerStep = 4; writtenPages = 49;
    memset(arena, 0, sizeof(arena));
    memset(nvme, 0, sizeof(nvme));
    memset(pci, 0, sizeof(pci));
    memset(ram, 0, sizeof(ram));
    memset(ticketNext, 0, sizeof(ticketNext));
    nvme[0] = 0x00101b36; nvme[1] = 0x407; nvme[4] = 0x10008004;
    pci[0] = TICKET_PCI; pci[2] = 0xff0000; pci[4] = 0x1000d000;
    pci[6] = TICKET_BAR | 12; pci[11] = 0x11001af4;
    ctrl = {};
    ctrl.ops.bar_wr32 = doorbell; ctrl.ops.now_us = now;
    ctrl.dma_virt = arena; ctrl.dma_phys = 0x48000000; ctrl.dma_size = sizeof(arena);
    ctrl.initialized = true; ctrl.ready_timeout_ms = 1; ctrl.lba_bytes = 512;
    ctrl.max_transfer_bytes = sizeof(scratch); ctrl.total_lbas = Sectors;
    ctrl.io_cq_phase = 1; ctrl.next_cid = 338; ctrl.reads = 292;
    Locked guard;
    assert(ticketConsume(blank_hash));
    denali_commit_event(1, 1, 0, 292);
    // The preceding APFS writes are NOT executed or claimed by this host control.
    ctrl.reads = 297; ctrl.writes = 34; ctrl.flushes = 2;
    ctrl.allow_write = ctrl.fence_armed = opened = qualified = true;
    memset(scratch, 0, Page);
    ticketRemember(0, 1, scratch);
    for (unsigned k = 1; k < Blocks; ++k) memcpy(ticketPages[k], ticketPages[0], 32);
    memset(scratch, 0xa5, Page);
    ticketRemember(178, 1, scratch);
    if (fault == BusyBeforeStop) ram[1023] ^= 1;
}

static void exercise(Fault which) {
    prepare(which);
    assert(read_feedback(0) == FB_PENDING && pending[0] == 0 && !disabled);
    denali_commit_stop();
    const bool bad = flush_error() || which == WrongCid || which == Timeout || (which >= BadGpt && which <= BusyBeforeStop);
    assert(events == 3 && stop_value == (!master() && !busy()));
    const bool stopped = stop_value != 0;
    const unsigned expected = !stopped ? FB_INVALID : bad ? FB_FAILED : FB_CHECKED;
    assert(!locked && disabled && !qualified && !opened && !ctrl.allow_write && !ctrl.fence_armed);
    assert(failed == bad && denali_feedback_state == expected && cycle_ready == (expected == FB_CHECKED));
    assert(nvme[1] == (master() ? 0x407U : 0x403U) && delays == (busy() ? 100000U : 0U));
    const bool flush_ok = !(flush_error() || which == WrongCid || which == Timeout);
    const unsigned commands = !flush_ok || which == BusyBeforeStop ? 1 : which == BadGpt ? 2 : which == BadPage ? 9 : 260;
    assert(submits == commands && completed == commands-(which == Timeout) && ctrl.next_cid == 338+commands);
    assert(ctrl.flushes == 2U+flush_ok && ctrl.reads == 297+commands-1-(which == LastRead));
    assert(ctrl.errors == (!flush_ok || which == LastRead) && ctrl.dead == (which == WrongCid || which == Timeout));
    assert(ctrl.last_status == (flush_error() ? 0x280 : which == LastRead ? 0x281 : 0));
    const bool revoked = bad && stopped && which != RevokeStuck && which != BusyBeforeStop;
    assert(ticketState == (!bad ? 2U : revoked ? unsigned(TICKET_REVOKED) : unsigned(TICKET_UNCERTAIN)));
    assert(pci[1] == (revoked ? 0U : 2U) && ram[0] == TICKET_BUSY && ticket_generation(ram) == -1);
    const uint8_t none[32] = {};
    assert(!memcmp(ticketNext, bad ? none : expected_next, 32));
    const unsigned at_stop = ticketState, command = pci[1];
    unsigned parked = 0;
    try {
        finish_feedback();
        repeat_feedback();
        restart_preflight();
        restart_preflight();
    } catch (unsigned stage) { parked = stage; }
    const bool allowed = which == Clean || which >= LateScratch;
    assert(requests == unsigned(allowed) && copies == (!stopped ? 2U : allowed ? 4U : 5U));
    assert(parked == (!stopped ? 138U : allowed ? 135U : 0U));
    assert(refused == (stopped && !allowed ? 2U : 0U));
    assert(finishes == (which == Clean || which >= LateBusy) && resets == (which == Clean));
    assert((ticketState == 3) == (which == Clean));
    // A failed last command write can leave syntactically valid RAM despite no HVC.
    const bool valid = which == Clean || which == FinishStuck;
    assert(ticket_generation(ram) == (valid ? 1 : -1));
    if (valid) assert(!memcmp(ram+2, expected_next, 32));
    if (which == FinishStuck) assert(ticketState == 2 && pci[1] == 2 && !resets);
    if (!stopped) assert(cycle_action(kPERestartCPU) == -1 && !finishes);
    assert(submits == commands && !ctrl.allow_write && !ctrl.fence_armed);
    const int unchanged = attempt_loader(false);
    const int cleared = attempt_loader(true);
    printf("%u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %d %d %d\n",
           unsigned(which), submits, completed, unsigned(ctrl.reads-297), unsigned(ctrl.flushes-2),
           unsigned(ctrl.last_status), unsigned(ctrl.dead), unsigned(stopped), at_stop, command,
           feedback_public(denali_feedback_state), copies, refused, parked, requests, finishes, resets, pci[1],
           ticket_generation(ram), unchanged, cleared);
}

int main() {
    unsigned hvc = 0, orphan = 0;
    for (unsigned i = 0; i < Count; ++i) {
        exercise(Fault(i));
        hvc += resets;
        orphan += !resets && ticket_generation(ram) == 1;
    }
    printf("host only: %u scenarios, %u mock HVC, %u valid page without HVC\n", unsigned(Count), hvc, orphan);
}
