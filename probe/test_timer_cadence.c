/* Host-only scripted PAIR samples. No physical addresses or firmware calls. */
#define PAIR_HOST_TEST 1
#ifdef SOURCE_TEST
#include "denali_timer_source.h"
#define OBSERVE(out) source_before_map((out), &services)
#define BUDGET TRACK_POLLS
#define SAMPLE_CHECKS 2
#define LINE_COUNT 4
#elif defined(PERIOD_TEST)
#include "denali_timer_period.h"
#define OBSERVE(out) period_before_map((out), &services)
#define BUDGET TRACK_POLLS
#elif defined(TRACK_TEST)
#include "denali_timer_track.h"
#define OBSERVE track_before_map
#define BUDGET TRACK_POLLS
#else
#include "denali_timer_cadence.h"
#define OBSERVE cadence_before_map
#define BUDGET CADENCE_POLLS
#endif
#ifndef SOURCE_TEST
#define SAMPLE_CHECKS 1
#define LINE_COUNT 3
#endif
#include <assert.h>
#include <stdio.h>

static struct pair_sample script[1024];
static uint32_t length, context_failure, output_failure, reads, checks, lines;
#ifdef SOURCE_TEST
#include "test_timer_source.inc"
#elif defined(PERIOD_TEST)
#include "test_timer_period.inc"
#endif
static int pair_context(void) { return ++checks != context_failure; }
static void pair_mask_after_success(void) { assert(0 && "no mask or exit in CADENCE"); }
static uint32_t cadence_daif(void) { return 0x280; }
static struct pair_sample pair_sample_now(void) {
    assert(checks == SAMPLE_CHECKS && !lines && reads < BUDGET);
    unsigned index = reads++;
    return script[index < length ? index : length-1];
}
static EFI_STATUS EFIAPI emit(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *out, CHAR16 *s) {
    assert(out && s && ++lines <= LINE_COUNT);
    if (lines == output_failure) return EFI_DEVICE_ERROR;
    unsigned n = 0;
    while (s[n]) {
        assert(n < 80 && s[n] <= 127);
        putchar(s[n++]);
    }
    assert(n >= 2 && s[n-2] == '\r' && s[n-1] == '\n');
    return EFI_SUCCESS;
}
int main(void) {
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL out = {0};
    assert(!OBSERVE(NULL) && !OBSERVE(&out) && !reads && !checks);
    out.OutputString = emit;
    assert(!cadence_line(&out, L"CADENCE L", NULL, 8));
    assert(!cadence_line(&out, L"too long for seven words", NULL, 7) && !lines);
    assert(fread(&length, 4, 1, stdin) == 1 && length && length <= sizeof script / sizeof script[0]);
    assert(fread(&context_failure, 4, 1, stdin) == 1 && fread(&output_failure, 4, 1, stdin) == 1);
#if defined(PERIOD_TEST) || defined(SOURCE_TEST)
    assert(fread(&scenario, 4, 1, stdin) == 1);
    init_timer();
#endif
    assert(fread(script, sizeof script[0], length, stdin) == length && fgetc(stdin) == EOF);
    int ok = OBSERVE(&out);
#ifdef SOURCE_TEST
    printf("CALLS %u %u %u %u\n", locates, getters, v1_reads, v2_reads);
#elif defined(PERIOD_TEST)
    printf("CALLS %u %u\n", locates, getters);
#endif
    printf("RESULT %d %u %u %u\n", ok, reads, checks, lines);
    return 0;
}
