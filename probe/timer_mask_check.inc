/* Opt-in post-EBS IMASK pulse. No rearm, disable, PPI write or IRQ delivery.
 * Require exactly the field snapshot WETMSIPA=10101010 (W is bit zero).
 * x1=CPU0 SGI frame; x9/x10 must survive until the restore path finishes.
 */
#ifndef DENALI_TIMER_SNAPSHOT
#error The IMASK pulse requires the complete CPU0 snapshot guard
#endif
  mov w14, #1                   // completed entry sample; show it even on refusal
  mov w0, #2                    // blue: no CNTV write on guard mismatch
  cmp w26, #0x55
  b.ne .Lmask_done
#ifdef DENALI_TIMER_DWELL
  // Refuse before masking if the measuring counter is inaccessible or static.
  isb
  mrs x5, cntvct_el0
  mov w8, #0x10000
.Lclock_check:
  isb
  mrs x6, cntvct_el0
  cmp x6, x5
  b.hi .Lclock_ready
  b.lo .Lmask_done
  subs w8, w8, #1
  b.ne .Lclock_check
  b .Lmask_done
.Lclock_ready:
#endif
  mrs x10, cntv_cval_el0
  mrs x9, cntv_ctl_el0
  cmp x9, #5                    // ENABLE + ISTATUS, IMASK clear
  b.ne .Lmask_done
  and x9, x9, #3                // restore only writable bits (1)
  orr x11, x9, #2               // preserve ENABLE, temporarily set IMASK (3)
  mov w15, #4                   // no success unless both readback phases pass
#ifdef DENALI_TIMER_FAULT_PRE
  ldur x17, [x1, #1]
#endif
timer_mask_begin:
  msr cntv_ctl_el0, x11
  isb
  dsb sy
#ifdef DENALI_TIMER_FAULT_POST
  ldur x17, [x1, #1]
#endif
  mrs x12, cntv_ctl_el0
  cmp x12, #7                   // condition still met while output is masked
  b.ne timer_mask_restore
#ifdef DENALI_TIMER_DWELL
#include "timer_dwell_check.inc"
#else
  mov w15, #3                   // yellow if no fall observed in 64 reads
  mov w3, #64
.Lmask_wait_low:
  ldr w2, [x1, #0x200]
  tbz w2, #27, .Lmask_low
  subs w3, w3, #1
  b.ne .Lmask_wait_low
  b timer_mask_restore
.Lmask_low:
  mov w15, #0                   // provisional only
#endif

timer_mask_restore:
  msr cntv_ctl_el0, x9
  isb
  dsb sy
#ifdef DENALI_TIMER_FAULT_CLEANUP
  ldur x17, [x1, #1]
#endif
  mov w0, #4                    // red: incomplete or unexpected readback
  mrs x12, cntv_ctl_el0
  cmp x12, #5
  b.ne .Lmask_done
  mrs x12, cntv_cval_el0
  cmp x12, x10
  b.ne .Lmask_done
  ldr w2, [x1, #0xc04]
  tbnz w2, #23, .Lmask_done
  ldr w2, [x1, #0x100]
  tbnz w2, #27, .Lmask_done
  ldr w2, [x1, #0x300]
  tbnz w2, #27, .Lmask_done
#ifdef DENALI_TIMER_DWELL
  // Allow for a delayed return after CTL/CVAL have already been verified.
  mov w3, #0x10000
  isb
  mrs x5, cntvct_el0
#else
  mov w3, #64
#endif
.Lmask_wait_high:
  ldr w2, [x1, #0x200]
  tbnz w2, #27, .Lmask_high
#ifdef DENALI_TIMER_DWELL
  isb
  mrs x6, cntvct_el0
  sub x6, x6, x5
  cmp x6, #75, lsl #12         // stop waiting at 16 ms or loop budget
  b.hs .Lmask_done
#endif
  subs w3, w3, #1
  b.ne .Lmask_wait_high
  b .Lmask_done
.Lmask_high:
  mov w0, w15
#ifdef DENALI_TIMER_DWELL
  cmp w15, #3
  b.hi .Lmask_done             // no partial data on fault, timeout or bad CTL/CVAL
  and w4, w4, w2
  and w4, w4, #0xffff0000      // PPIs 16..31 high -> low (last) -> high
  orr w26, w26, w4
  mov w14, #3
#endif
.Lmask_done:
