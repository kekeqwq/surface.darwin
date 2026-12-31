/* Timed IMASK variant only. Entry CTL=5, masked CTL=7, x9/x10 saved,
 * w4=entry ISPENDR0. The only branch out of the masked phase is to restore.
 * Sample 0 immediately, then wait >=125,125,250,500,1000,2000,4000 us
 * AFTER the preceding read. At 19.2 MHz these sum to >=153600 ticks.
 * This is a lower bound, not a calibrated timestamp or a wall-clock guarantee.
 */
#ifndef DENALI_TIMER_MASK
#error Dwell requires the guarded IMASK and restoration path
#endif
  mov w3, #0                    // sample index
  mov x7, #1200                 // doubled for the first gap
  mov w8, #0x800000             // shared spin budget, even if CNTVCT stops
  isb
  mrs x5, cntvct_el0
  mov x13, x5
  b .Ldwell_ready
.Ldwell_wait:
  subs w8, w8, #1
  b.eq .Ldwell_timeout
  isb
  mrs x5, cntvct_el0
  sub x6, x5, x13
  cmp x6, #150, lsl #12        // reject overrun or backward jump (32 ms)
  b.hs .Ldwell_timeout
  sub x6, x5, x16
  tbnz x6, #63, .Ldwell_timeout
  cmp x6, x7
  b.lo .Ldwell_wait
.Ldwell_ready:
  isb
timer_dwell_sample:
  ldr w2, [x1, #0x200]
  dsb sy
  isb
  mrs x16, cntvct_el0
  sub x6, x16, x5
  tbnz x6, #63, .Ldwell_timeout
  sub x6, x16, x13
  cmp x6, #150, lsl #12
  b.hs .Ldwell_timeout
  mrs x12, cntv_ctl_el0
  cmp x12, #7
  b.ne timer_mask_restore
  mrs x12, cntv_cval_el0
  cmp x12, x10
  b.ne timer_mask_restore
  ubfx w6, w2, #27, #1
  lsl w6, w6, w3
  orr w26, w26, w6, lsl #8    // bits 8..15: chronological PPI27 samples
  add w3, w3, #1
#ifdef DENALI_TIMER_DWELL_ABORT
  cmp w3, #4                    // QEMU only: partial row must not be published
  b.ne 1f
  ldur x17, [x1, #1]
1:
#endif
#ifdef DENALI_TIMER_DWELL_STALL
  mov w8, #1                    // QEMU only: exercise spin-budget exhaustion
#endif
  cmp w3, #8
  b.eq .Ldwell_complete
  lsl x6, x7, #1
  cmp w3, #2
  csel x7, x7, x6, eq          // second gap repeats the first
  b .Ldwell_wait
.Ldwell_timeout:
  mov w15, #7                   // purple only after restoration checks
  b timer_mask_restore
.Ldwell_complete:
  bic w4, w4, w2               // entry high AND last masked sample low
  tst w2, #(1 << 27)
  mov w15, #3
  csel w15, wzr, w15, eq       // green: last low; yellow: last high. See row 2.
