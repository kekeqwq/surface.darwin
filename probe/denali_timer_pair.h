/* PAIR only: bracket the accepted ExitBootServices callback. No printing,
 * allocation or timer/GIC programming. The field record fits entirely in the
 * zero alignment gap before boot_args; never use this ABI with a kernel. */
#ifndef DENALI_TIMER_PAIR_H
#define DENALI_TIMER_PAIR_H
#include <stdint.h>
#include <Uefi.h>

struct pair_sample {
    uint64_t ctl, cval, count, cval_again, ctl_again;
};
struct pair_record { uint64_t word[8]; };
_Static_assert(sizeof(struct pair_record) == 64, "PAIR scratch size");
#define PAIR_MAGIC UINT64_C(0x50414952)

static inline uint64_t pair_ctl(uint64_t ctl) {
    return ctl & ((ctl & 1) ? 7 : 3);  /* no ISTATUS interpretation if disabled */
}

/* Each row has eight flags and a saturated 32-bit unsigned tick magnitude.
 * Do not infer ISTATUS from the numeric ordering, e.g. for CVAL=~0. */
static inline uint64_t pair_row(uint64_t flags, uint64_t delta) {
    if (delta > UINT32_MAX) { flags |= 128; delta = UINT32_MAX; }
    return flags | (delta << 8);
}

static inline uint64_t pair_timer(const struct pair_sample *s) {
    uint64_t ctl = pair_ctl(s->ctl), v = s->cval, t = s->count;
    if (ctl != pair_ctl(s->ctl_again) || v != s->cval_again) return 0;
    uint64_t flags = ctl | ((t >= v) << 3) | ((v == 0) << 4) | ((v == UINT64_MAX) << 5) | 64;
    return pair_row(flags, t >= v ? t - v : v - t);
}

static inline void pair_publish(volatile struct pair_record *dst, const struct pair_sample *a,
                                const struct pair_sample *b, unsigned attempt) {
    uint64_t pre = pair_timer(a), post = pair_timer(b);
    int valid = (pre & post & 64) != 0;
    int ordered = b->count >= a->count;
    uint64_t flags = attempt | (valid << 2) | ((valid && a->cval == b->cval) << 3) |
                     ((valid && !((a->ctl ^ b->ctl) & 3)) << 4) | (ordered << 5) | ((b->count > a->count) << 6);
    uint64_t span = pair_row(flags, ordered ? b->count - a->count : 0);
    dst->word[1] = pre;
    dst->word[2] = post;
    dst->word[3] = span;
    dst->word[4] = ~pre;
    dst->word[5] = ~post;
    dst->word[6] = ~span;
    dst->word[7] = ~PAIR_MAGIC;
    dst->word[0] = PAIR_MAGIC;
}

#ifdef PAIR_HOST_TEST
static struct pair_sample pair_sample_now(void);
static int pair_context(void);
static void pair_mask_after_success(void);
#else
static inline int pair_context(void) {
    uint64_t el, affinity, hz;
    __asm__ volatile ("mrs %0, CurrentEL\n mrs %1, MPIDR_EL1\n mrs %2, CNTFRQ_EL0"
                      : "=r"(el), "=r"(affinity), "=r"(hz) :: "memory");
    return el == 4 && !(affinity & UINT64_C(0xff00ffffff)) && hz == 19200000;
}

static inline void pair_mask_after_success(void) {
    __asm__ volatile ("msr daifset, #15" ::: "memory");
}

static __attribute__((always_inline)) inline struct pair_sample pair_sample_now(void) {
    struct pair_sample s;
    __asm__ volatile ("isb\n mrs %0, CNTV_CTL_EL0\n mrs %1, CNTV_CVAL_EL0\n"
                      "isb\n mrs %2, CNTVCT_EL0\n isb\n"
                      "mrs %3, CNTV_CVAL_EL0\n mrs %4, CNTV_CTL_EL0\n isb"
                      : "=r"(s.ctl), "=r"(s.cval), "=r"(s.count), "=r"(s.cval_again), "=r"(s.ctl_again)
                      :: "memory");
    return s;
}
#endif

static inline int pair_ready(const volatile struct pair_record *slot) {
    if (!pair_context()) return 0;
    for (unsigned i = 0; i < 8; ++i) if (slot->word[i]) return 0;
    return 1;
}

/* Each attempt gets its own local pre-sample. Nothing survives a failed key. */
static __attribute__((noinline)) EFI_STATUS pair_leave(EFI_EXIT_BOOT_SERVICES leave, EFI_HANDLE image,
                                                       UINTN key, volatile struct pair_record *slot, unsigned attempt) {
    struct pair_sample pre = pair_sample_now();
    EFI_STATUS status = leave(image, key);
    if (status == EFI_SUCCESS) {
        pair_mask_after_success();
        struct pair_sample post = pair_sample_now();
        if (pair_ready(slot)) pair_publish(slot, &pre, &post, attempt);
    }
    return status;
}
#endif
