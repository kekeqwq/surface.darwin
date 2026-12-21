/* Only included by the TCG derivative of LegacyDisplayProbeSP11.cpp. No user client,
 * direct DPU mapping, external device, or caller-supplied addresses. */
#ifndef DENALI_TCG_GOP
#error "synthetic GOP only"
#endif
#include "NativeGOPWire.h"
extern "C" {
extern volatile int native_mobile_graphics_load_status, sheng_software_aes_state;
extern volatile uint32_t native_gop_ready, native_gop_failures;
extern volatile uint64_t native_gop_transfers, native_gop_bytes, native_gop_physical;
void vc_progress_set(boolean_t, uint32_t);
// The exact compiled presenter from the audited archive. The first argument is its single-inheritance this pointer.
IOReturn denali_present(IOService *, task_t, const NGPPresent &, NGPTransfer *)
    __asm__("__ZN18NativeGOPPresenter8transferEP4taskRK10NGPPresentP11NGPTransfer");
__attribute__((used, noinline)) void denali_gop_event(unsigned code, unsigned a, unsigned b, unsigned c) {
    __asm__ volatile("" : : "r"(code), "r"(a), "r"(b), "r"(c) : "memory");
}
void denali_gop_report(void);
void denali_gop_report(void) {
    unsigned mode = 0, phase = 0;
    if (!PE_parse_boot_argn("tcggop", &mode, sizeof(mode)) || mode != 1 ||
        !PE_parse_boot_argn("offline-legacy-phase", &phase, sizeof(phase))) return;
    denali_gop_event(1, unsigned(native_mobile_graphics_load_status), native_legacy_stage, unsigned(native_legacy_meta_status));
    denali_gop_event(2, native_legacy_parent_match, native_legacy_init_result, native_legacy_released);
    denali_gop_event(3, unsigned(native_legacy_surface_status), native_legacy_surface_found, native_legacy_probe_match);
    denali_gop_event(4, native_legacy_start_result, native_legacy_dt_attached, native_legacy_registration_calls);
    denali_gop_event(5, activeLegacyDisplay != nullptr, activeGOPPresenter != nullptr, native_gop_ready);
    denali_gop_event(6, native_legacy_gop_width, native_legacy_gop_height, unsigned(native_legacy_gop_bytes));
    PE_Video video = {};
    const bool valid = PE_current_console(&video) == 0 && video.v_baseAddr && video.v_display == 1 &&
        video.v_rowBytes == 3200 && video.v_width == 800 && video.v_height == 600 && video.v_depth == 32 && !video.v_rotate;
    denali_gop_event(7, valid, valid && native_gop_physical == video.v_baseAddr,
                     valid && native_legacy_gop_physical == video.v_baseAddr);
    denali_gop_event(8, unsigned(sheng_software_aes_state), phase, native_legacy_guard_slot);
    if (!valid || phase != 3 || activeLegacyDisplay || !activeGOPPresenter || !native_gop_ready ||
        native_gop_physical != video.v_baseAddr || native_gop_transfers || native_gop_failures) return;
    constexpr uint32_t width = 800, height = 600, stride = width * 4, bytes = height * stride;
    auto *pixels = static_cast<uint32_t *>(IOMallocData(bytes));
    if (!pixels) return;
    for (uint32_t y = 0; y < height; ++y)
        for (uint32_t x = 0; x < width; ++x)
            pixels[y * width + x] = (((x + 3 * y) & 255) << 16) | (((5 * x + y) & 255) << 8) | ((x ^ y) & 255);
    NGPPresent q = {reinterpret_cast<uint64_t>(pixels), bytes, width, height, stride + 4, NGP_BGRX8888};
    NGPTransfer result = {};
    auto status = denali_present(activeGOPPresenter, kernel_task, q, &result);
    denali_gop_event(9, status == kIOReturnBadArgument, unsigned(result.sequence), unsigned(native_gop_transfers));
    if (status == kIOReturnBadArgument && !native_gop_transfers && !result.sequence && !result.bytes) {
        q.stride = stride;
        vc_progress_set(FALSE, 0);
        PE_initialize_console(nullptr, kPEDisableScreen);
        status = denali_present(activeGOPPresenter, kernel_task, q, &result);
        denali_gop_event(10, unsigned(status), unsigned(result.sequence), unsigned(result.bytes));
        denali_gop_event(11, native_gop_failures, unsigned(native_gop_transfers), unsigned(native_gop_bytes));
    }
    IOFreeData(pixels, bytes);
}
}
