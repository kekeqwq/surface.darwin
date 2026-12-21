// Host-only adapter for the pinned display's fence methods. See tools/gop.py for extraction.
#include "NativeScanReturn.h"
#include "NativeSnapshotPin.h"
#include "NativeTimedPresent.h"
// These board hooks report an unknown snapshot, not CPU-only readiness.
namespace fallback {
#include "board-hooks.inc"
static auto detailHook = native_adreno_fences_detail;
static auto legacyHook = native_adreno_fences;
}
#include "upstream-mocks.inc"
#include "driver-types.inc"
struct OSObject;
struct IOMemoryDescriptor;
static uint64_t native_legacy_last_display_wait, native_legacy_e1_stats[16];
static NativeAdrenoSurfaceFenceInfo sample;
static bool knownSurface;
static bool surface(uint64_t start, uint64_t middle, uint64_t last, NativeAdrenoSurfaceFenceInfo *info) {
    assert(start == 4096 && middle == 8192 && last == 12288);
    *info = sample;
    return knownSurface;
}
static unsigned disarms, arms;
static bool byRing;
static uint32_t watched[3];
static void arm(uint32_t a, uint32_t b, uint32_t global, bool ring) {
    ++arms;
    watched[0] = a; watched[1] = b; watched[2] = global; byRing = ring;
}
static void disarm() { ++disarms; }
static decltype(&surface) surfaceHook = nullptr;
static decltype(&arm) armHook = arm;
static decltype(&disarm) disarmHook = disarm;
#define native_adreno_surface_fence (*surfaceHook)
#define native_adreno_arm_display_watch (*armHook)
#define native_adreno_disarm_display_watch (*disarmHook)
struct Display {
#include "driver-fields.inc"
    const OriginalLegacySwapRequest *gpuRequest = nullptr, *validated[8] = {}, *latchRequest = nullptr;
    bool traceGpuComplete = false, gpuRetired = false, transferred = false, phase1 = false;
    bool latchCoarseWake = false, fenceWakeSource = false;
    uint32_t lastFenceWaitUs = 0;
    uint64_t pendingSwapTime = 0, vsyncPllAnchor = 0, measuredPeriod = 0, lastConfirmedLatchAbs = 0;
    uint64_t validatedAt[8] = {}, validatedAtMach[8] = {}, traceRequestIds[8] = {};
    native_timed_present::PeriodEstimator periodEst;
    native_display::SnapshotPin snapshotPin;
    native_display::ScanReturn scanReturn;
    Timer latch, *latchTimer = &latch;
#include "upstream-display.inc"
#include "methods.inc"
};

static void exercise() {
    OriginalLegacySwapRequest a, b;
    Display d{};
    queryDetail = fallback::detailHook;
    queryLegacy = fallback::legacyHook;
    assert(!d.gpuWrote(&a) && !d.fenceCaptured && d.timer.delay == 200);
    clockNow += 250000001;
    assert(!d.gpuWrote(&a) && d.fenceSlow && !d.traceGpuComplete);
    queryDetail = nullptr; queryLegacy = nullptr;
    assert(d.gpuWrote(&b) && !d.traceGpuComplete && lastReason == 0);

    const Display::DirectSlot slot = {nullptr, nullptr, 0, 0, 4096, 8192, 12288};
    d.gopSurfaceFence = d.gopFenceIrq = d.fenceWakeSource = true;
    surfaceHook = surface;
    sample = {99, 92, {9, 18}, {10, 20}, 3, 0, 6};
    assert(!d.gpuWrote(&a, &slot) && !d.fenceCaptured && !arms && d.timer.delay == 200);
    knownSurface = true;
    assert(!d.gpuWrote(&a, &slot) && d.fenceCaptured && arms == 1 && d.timer.delay == 12000);
    assert(d.fenceWatchArmed && byRing && watched[0] == 10 && watched[1] == 20 && watched[2] == 99);
    sample.global_submitted = 120; sample.surf_target[1] = 40;
    sample.ring_done[0] = 10;
    assert(!d.gpuWrote(&a, &slot) && watched[1] == 20 && watched[2] == 99);
    sample.ring_done[1] = 20;
    knownSurface = false;
    assert(!d.gpuWrote(&a, &slot) && d.timer.delay == 200 && d.fenceTarget == 99);
    knownSurface = true;
    clockNow += 100000;
    assert(d.gpuWrote(&a, &slot) && d.traceGpuComplete && !d.fenceWatchArmed && disarms == 1);
    assert(!d.timer.delay && d.pendingE1.valid && d.pendingE1.globalTarget == 99);
    assert(d.pendingE1.surfTarget[1] == 20 && d.pendingE1.fenceWaitUs == 100);
    assert(d.pendingE1.flags == (6 | 32 | 64) && !d.pendingE1.globalReadyUs);

    // An epoch change requires the original global target even if the rings now look complete.
    sample = {125, 100, {1, 2}, {2, 3}, 4, 0, 6};
    assert(!d.gpuWrote(&b, &slot) && byRing);
    ++sample.recovery_epoch;
    sample.ring_done[0] = 2; sample.ring_done[1] = 3;
    assert(!d.gpuWrote(&b, &slot) && !byRing && watched[2] == 125);
    sample.global_retired = 125;
    assert(d.gpuWrote(&b, &slot, &d.stagedE1) && d.stagedE1.valid && (d.stagedE1.flags & 16));
    assert(d.stagedE1.globalReadyUs && d.pendingE1.globalTarget == 99 && disarms == 2);
    sample = {126, 125, {0, 0}, {0, 0}, 5, 0, 1};
    assert(!d.gpuWrote(&a, &slot) && !byRing && d.fenceWatchArmed);
    d.phase1 = d.latchCoarseWake = d.stagedReady = d.timedKickDeferred = true;
    d.latchRequest = &a; d.stagedRequest = &b; d.pendingSlot = 1; d.stagedSlot = 2;
    d.stagedStride = 123; d.latch.setTimeoutUS(999); d.takenSwaps[7] = {&b, 8};
    d.pendingSwapTime = d.periodEst.measured = d.measuredPeriod = d.lastConfirmedLatchAbs = d.vsyncPllAnchor = 1;
    d.validatedAt[7] = d.validatedAtMach[7] = d.traceRequestIds[7] = 123;
    d.scanReturn.taken(8, &b); d.scanReturn.retired(8);
    assert(d.scanReturn.lastShown() == &b && d.snapshotPin.begin(0, &b));
    assert(d.snapshotPin.deferRetireIfNeeded(&a, 42, 0, 1, &b) && d.snapshotPin.deferFallbackKickIfActive());
    const auto prior = native_legacy_swap_timeouts;
    const bool cancelled = d.cancelSwapsAfterTimeout();
    assert(cancelled == !NATIVE_LEGACY_MACOS && native_legacy_swap_timeouts == prior + 1);
    assert(disarms == 3 && !d.fenceWatchArmed && !d.timer.delay && !d.latch.delay && !d.latchRequest);
    assert(!d.stagedRequest && !d.stagedReady && !d.stagedStride && d.stagedSlot == -1 && d.pendingSlot == -1);
    assert(!d.pendingE1.valid && !d.stagedE1.valid && !d.takenSwaps[7].request && !d.scanReturn.lastShown());
    assert(!d.latchCoarseWake && !d.periodEst.measured && !d.measuredPeriod && !d.vsyncPllAnchor);
    assert(!d.lastConfirmedLatchAbs && !d.pendingSwapTime && !d.timedKickDeferred);
    assert(!d.validatedAt[7] && !d.validatedAtMach[7] && !d.traceRequestIds[7]);
    assert(d.snapshotPin.isPinnedSlot(0) && !d.snapshotPin.hasDeferredRetire() && !d.snapshotPin.kickDeferred);
    auto result = d.snapshotPin.end();
    assert(!result.retireRequest && !result.rekick && !d.snapshotPin.active());
    assert(native_legacy_phase1_obs[4] == 1 && phase1Sequence == 2);
}

#if NATIVE_LEGACY_MACOS
int main() {
    exercise();
    std::puts("PASS: macOS timing-slot return and cancellation cleanup");
}
#else
#include "upstream-cases.inc"
#endif
