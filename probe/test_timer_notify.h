/* Disposable QEMU EFI app only. QMP reads this separate trace in virt RAM;
 * the ordinary PAIR record still holds only the successful attempt. */
#if !defined(NOTIFY_TEST) || defined(DENALI_FIELD_HEAD) || defined(DENALI_TIMER_PAIR)
#error Notification experiment is not a Denali driver
#endif
#include <Guid/EventGroup.h>

enum notify_stage { N_PRE, N_BEFORE, N_EXIT, N_POST };
struct notify_point {
    uint64_t visits, order, context;
    struct pair_sample sample;
};
struct notify_trace {
    uint64_t active, unexpected, sequence, accepted;
    struct notify_point attempts[3][4];
};
_Static_assert(sizeof(struct notify_trace) == 800, "QMP trace layout");

static void note(volatile struct notify_point *dst, uint64_t order, const struct pair_sample *s) {
    if (++dst->visits != 1) return;
    dst->order = order;
    if (!s) return;
    dst->context = 1;
    dst->sample.ctl = s->ctl;
    dst->sample.cval = s->cval;
    dst->sample.count = s->count;
    dst->sample.cval_again = s->cval_again;
    dst->sample.ctl_again = s->ctl_again;
}

/* No boot services, console, protocol calls, allocations or system writes in
 * the notifications. Outside an active EBS attempt, do not sample at all. */
static void observe(void *context, enum notify_stage stage) {
    volatile struct notify_trace *t = context;
    uint64_t n = t->active;
    if (!n || n > 3) { ++t->unexpected; return; }
    volatile struct notify_point *p = &t->attempts[n-1][stage];
    if (!pair_context()) { note(p, ++t->sequence, NULL); return; }
    struct pair_sample sample = pair_sample_now();
    note(p, ++t->sequence, &sample);
}
static void EFIAPI on_before(EFI_EVENT event, void *context) {
    (void)event;
    observe(context, N_BEFORE);
}
static void EFIAPI on_exit(EFI_EVENT event, void *context) {
    (void)event;
    observe(context, N_EXIT);
}

static int notify_start(EFI_BOOT_SERVICES *bs, struct notify_trace *t) {
    EFI_GUID before = EFI_EVENT_GROUP_BEFORE_EXIT_BOOT_SERVICES;
    EFI_GUID exit_group = EFI_EVENT_GROUP_EXIT_BOOT_SERVICES;
    EFI_EVENT first = NULL, second = NULL;
    if (!bs->CreateEventEx || !bs->CloseEvent ||
        bs->CreateEventEx(EVT_NOTIFY_SIGNAL, TPL_NOTIFY, on_before, t, &before, &first) != EFI_SUCCESS) return 0;
    if (bs->CreateEventEx(EVT_NOTIFY_SIGNAL, TPL_NOTIFY, on_exit, t, &exit_group, &second) == EFI_SUCCESS) return 1;
    bs->CloseEvent(first);
    return 0;
}

static EFI_STATUS notify_leave(EFI_EXIT_BOOT_SERVICES leave, EFI_HANDLE image, UINTN key,
                               volatile struct pair_record *slot, unsigned attempt,
                               volatile struct notify_trace *t) {
    (void)pair_leave;
    if (!attempt || attempt > 3 || t->active || t->accepted) return EFI_ABORTED;
    volatile struct notify_point *points = t->attempts[attempt-1];
    t->active = attempt;
    uint64_t pre_order = ++t->sequence;
    struct pair_sample pre = pair_sample_now();
    EFI_STATUS status = leave(image, key);
    if (status == EFI_SUCCESS) {
        pair_mask_after_success();
        struct pair_sample post = pair_sample_now();
        if (pair_ready(slot)) {
            pair_publish(slot, &pre, &post, attempt);
            t->accepted = attempt;
            note(points+N_POST, ++t->sequence, &post);
        }
    }
    t->active = 0;
    note(points+N_PRE, pre_order, &pre);
    return status;
}
