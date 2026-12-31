/* Host-only callback and record producer. No firmware calls or privileged registers. */
#define PAIR_HOST_TEST 1
#include "denali_timer_pair.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static struct pair_record slot;
static struct pair_sample input[2];
static unsigned events, fail, attempt;
static int valid = 1;
static int pair_context(void) { return valid; }
static void pair_mask_after_success(void) { assert(events == 2 && !fail); events++; }
static struct pair_sample pair_sample_now(void) {
    assert(events == 0 || events == 3);
    return input[events++ == 0 ? 0 : 1];
}
static EFI_STATUS EFIAPI leave(EFI_HANDLE handle, UINTN key) {
    assert(handle == &slot && key == 100 + attempt && events++ == 1);
    assert(pair_ready(&slot));
    if (fail == 3) slot.word[7] = 1;
    if (fail == 4) valid = 0;
    if (fail == 3 || fail == 4) fail = 0;
    return fail == 1 ? EFI_INVALID_PARAMETER : fail == 2 ? EFI_DEVICE_ERROR : EFI_SUCCESS;
}
static EFI_STATUS run(unsigned n, unsigned failure) {
    attempt = n;
    events = 0;
    fail = failure;
    return pair_leave(leave, &slot, 100 + n, &slot, n);
}
int main(void) {
    assert(sizeof input == 80 && pair_ready(&slot));
    valid = 0; assert(!pair_ready(&slot)); valid = 1;
    for (unsigned i = 0; i < 8; ++i) {
        slot.word[i] = 1; assert(!pair_ready(&slot)); slot.word[i] = 0;
    }
    assert(run(1, 2) == EFI_DEVICE_ERROR && events == 2 && pair_ready(&slot));
    for (unsigned i = 1; i <= 3; ++i)
        assert(run(i, 1) == EFI_INVALID_PARAMETER && events == 2 && pair_ready(&slot));
    assert(run(1, 3) == EFI_SUCCESS && events == 4 && slot.word[7] == 1 && !slot.word[0]);
    slot.word[7] = 0;
    assert(run(1, 4) == EFI_SUCCESS && events == 4 && !valid && !slot.word[0]);
    valid = 1;
    unsigned n;
    assert(fread(&n, sizeof n, 1, stdin) == 1 && n >= 1 && n <= 3);
    /* Earlier stale-key calls see deliberately different values. */
    memset(input, 0xaa, sizeof input);
    for (unsigned i = 1; i < n; ++i)
        assert(run(i, 1) == EFI_INVALID_PARAMETER && events == 2 && pair_ready(&slot));
    assert(fread(input, sizeof input, 1, stdin) == 1 && fgetc(stdin) == EOF);
    assert(run(n, 0) == EFI_SUCCESS && events == 4 && !pair_ready(&slot));
    assert(slot.word[0] == PAIR_MAGIC && (slot.word[3] & 3) == n);
    assert(fwrite(&slot, sizeof slot, 1, stdout) == 1);
    return 0;
}
