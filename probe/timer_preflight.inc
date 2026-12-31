#ifdef DENALI_GIC_TC
#define TIMER_PROBE_REDIST 0x080a0000
#define TIMER_PROBE_DIST 0x08000000
#else
#define TIMER_PROBE_REDIST 0x17080000
#define TIMER_PROBE_DIST 0x17000000
#endif

  ldr x19, [x0, #0x28]
  add x19, x19, #256
  ldr x20, [x0, #0x38]
  msr daifset, #15
  mrs x21, vbar_el1
#if defined(DENALI_TIMER_CLEAR_ACTIVE) || defined(DENALI_TIMER_SNAPSHOT)
  mov w26, #0                  // completed W1C stores OR snapshot flags, never both
#endif
#ifdef DENALI_TIMER_MASK
  mov w14, #0                   // no completed input sample yet
#endif
  adr x22, timer_probe_vectors
  msr vbar_el1, x22
  isb
  ldr x0, =TIMER_PROBE_REDIST
  bl timer_preflight_check
  b timer_probe_show

timer_probe_sync:
  mrs x23, elr_el1
  adr x24, timer_preflight_check
  cmp x23, x24
  b.lo timer_probe_outside
  adr x24, timer_preflight_end
  cmp x23, x24
  b.hs timer_probe_outside
#ifdef DENALI_TIMER_MASK
  // Synchronous faults in the write window resume once, only at restoration.
  // A fault during restoration is terminal. Never retry the failed access.
  adr x24, timer_mask_begin
  cmp x23, x24
  b.lo .Lmask_before
  adr x24, timer_mask_restore
  cmp x23, x24
  b.hs timer_probe_outside
  mov w15, #5
  msr elr_el1, x24
  eret
.Lmask_before:
  mov w0, #6
  b timer_probe_show
timer_probe_outside:
  mov w0, #4
#else
#ifdef DENALI_TIMER_ICC
  // A local synchronous fault in the ICC sequence may show the completed
  // prefix only. An earlier fault cannot publish any register rows.
  adr x24, timer_icc_reads
  cmp x23, x24
  b.lo .Lprobe_early_abort
  adr x24, timer_icc_end
  cmp x23, x24
  b.hs .Lprobe_early_abort
  mov w0, #5
  b timer_probe_show
.Lprobe_early_abort:
#endif
  mov w0, #8
  b timer_probe_show
timer_probe_outside:
  mov w0, #9
#endif

timer_probe_show:
  msr vbar_el1, x21
  isb
  adr x22, timer_probe_colors
  ldr w22, [x22, w0, uxtw #2]
#ifdef DENALI_TIMER_SNAPSHOT
  // Draw status last. Never show a partial sample as valid data.
#ifdef DENALI_TIMER_ICC
  cbz w0, .Licc_render
  cmp w0, #3
  ccmp w0, #5, #4, ne
  b.ne .Lprobe_status_tile
.Licc_render:
#elif defined(DENALI_TIMER_MASK)
  cbz w14, .Lprobe_status_tile
#else
  cbnz w0, .Lprobe_status_tile
#endif
  add x17, x19, #80            // first data row: x = 84 + 20*n, last x = 239
#if defined(DENALI_TIMER_DWELL) || defined(DENALI_TIMER_ROUTE)
  mov x13, x17
#endif
#ifdef DENALI_TIMER_ROUTE
  mov w14, #3                   // ICC can also publish a counted prefix
  mov w7, #24                   // entry | CTLR[7:0] | TYPER[15:0]
  mov w16, #32
#else
  mov w16, #8
#endif
.Lsnap_tile:
  mov w27, #0xff0000ff
  tst w26, #1
  csinv w27, w27, wzr, eq      // blue 0, white 1
  mov x28, x17
  mov w23, #16
.Lsnap_row:
  mov x25, x28
  mov w24, #16
.Lsnap_pixel:
  str w27, [x25], #4
  subs w24, w24, #1
  b.ne .Lsnap_pixel
  add x28, x28, x20
  subs w23, w23, #1
  b.ne .Lsnap_row
  lsr w26, w26, #1
  add x17, x17, #80
  subs w16, w16, #1
#ifdef DENALI_TIMER_ROUTE
  b.eq .Lroute_next
  cmp w16, #16
  ccmp w16, w7, #4, ne         // gap at 16 remaining, also at 24 in first row
  b.ne .Lsnap_tile
  add x17, x17, #80            // one blank column between registers
  b .Lsnap_tile
.Lroute_next:
#else
  b.ne .Lsnap_tile
#endif
#if defined(DENALI_TIMER_DWELL) || defined(DENALI_TIMER_ROUTE)
  // w14 is 1 for entry only, 3 for a complete extra pair of rows.
  subs w14, w14, #1
  b.eq .Lrows_drawn
  add x13, x13, x20, lsl #4
  add x13, x13, x20, lsl #2   // next row: y=20 or 40
  mov x17, x13
#ifdef DENALI_TIMER_ROUTE
  cmp w14, #2
  csel w26, w5, w4, eq         // ROUTE P/A then G/I; ICC uses its own packed words
  mov w7, #16
  mov w16, #32                 // x=84..399 and x=424..739, max y=55
#else
  mov w16, #8
  cmp w14, #2
  b.eq .Lsnap_tile
  mov w16, #16                 // last row: x=84..399, y=40..55
#endif
  b .Lsnap_tile
.Lrows_drawn:
#endif
  dsb sy
.Lprobe_status_tile:
#endif
#ifdef DENALI_TIMER_CLEAR_ACTIVE
  // Two independent witnesses: white = store + DSB returned, blue = not observed.
  // They do not imply that a subsequent read found the bit clear.
  mov w25, #0xff0000ff
  tst w26, #1
  csinv w27, w25, wzr, eq
  tst w26, #2
  csinv w28, w25, wzr, eq
#endif
  mov w23, #16
1:
  mov w24, #16
  mov x25, x19
2:
#ifdef DENALI_TIMER_CLEAR_ACTIVE
  str w27, [x25, #80]          // x=84..99: pending
  str w28, [x25, #160]         // x=104..119: active
#endif
  str w22, [x25], #4
  subs w24, w24, #1
  b.ne 2b
  add x19, x19, x20
  subs w23, w23, #1
  b.ne 1b
  dsb sy
  b failed
.balign 4
timer_probe_colors:
.word 0xff00ff00, 0xff909090, 0xff0000ff, 0xffffff00, 0xffff0000
.word 0xff00ffff, 0xffff00ff, 0xffa000ff, 0xff00a0a0, 0xffa0a000

/* CPU0 PPI27 preflight. x0: trusted redistributor base. Read-only by default.
 * Optional wake and either one-shot W1C or a guarded IMASK pulse. Never enable IRQs.
 * Returns w0: 0 quiescent, 1 bad context, 2 WAKER busy, 3 enabled, 4 pending,
 * 5 active, 6 edge-triggered, 7 CNTV already enabled. Scratch x1-x3;
 * w26 holds the clear-active store mask or the snapshot bits. In snapshot
 * mode code 0 means a complete sample, NOT a quiescent timer.
 * For the separate IMASK variant see timer_mask_check.inc for result codes.
 */
.type timer_preflight_check, %function
timer_preflight_check:
  mrs x2, daif
  and x2, x2, #0xc0
  cmp x2, #0xc0
  b.ne .Lprobe_context
  mrs x2, CurrentEL
  cmp x2, #4
  b.ne .Lprobe_context
  mrs x2, mpidr_el1
  ldr x3, =0xff00ffffff
  tst x2, x3
  b.ne .Lprobe_context
  ldr x2, [x0, #8]              // GICR_TYPER affinity
  lsr x2, x2, #32
  cbnz x2, .Lprobe_context
  mrs x2, cntfrq_el0
  ldr x3, =19200000
  cmp x2, x3
  b.ne .Lprobe_context
  ldr w2, [x0, #0x14]           // GICR_WAKER
  tst w2, #6
#ifdef DENALI_TIMER_WAKE
  b.eq .Lprobe_waker_ok
  bic w2, w2, #2               // clear ProcessorSleep only; preserve implementation bits
  str w2, [x0, #0x14]
  dsb sy
#ifdef DENALI_TIMER_SNAPSHOT
  orr w26, w26, #1             // W: wake write and barrier returned
#endif
  mov w3, #0x100000
1:
  ldr w2, [x0, #0x14]
  tst w2, #6
  b.eq .Lprobe_waker_ok
  subs w3, w3, #1
  b.ne 1b
  b .Lprobe_waker
#else
  b.ne .Lprobe_waker
#endif
.Lprobe_waker_ok:
  add x1, x0, #0x10000          // CPU0 SGI/PPI frame
#ifdef DENALI_TIMER_SNAPSHOT
#if !defined(DENALI_TIMER_WAKE) || defined(DENALI_TIMER_CLEAR) || defined(DENALI_TIMER_CLEAR_ACTIVE)
#error Snapshot must never include interrupt clear operations
#endif
  // One ordered series of samples, not a simultaneous capture. Do not short
  // circuit on edge mode or CNTV.ENABLE: their independence is the question.
  ldr w2, [x1, #0xc04]
  ubfx w2, w2, #23, #1
  orr w26, w26, w2, lsl #1    // E: PPI27 edge
  mrs x2, cntv_ctl_el0
  and w2, w2, #7
  tbnz w2, #0, .Lsnap_enabled
  and w2, w2, #2              // ISTATUS is UNKNOWN with ENABLE=0: display 0
.Lsnap_enabled:
  orr w26, w26, w2, lsl #2    // T M S: ENABLE, IMASK, valid ISTATUS
  ldr w2, [x1, #0x100]
#ifdef DENALI_TIMER_ROUTE
#ifdef DENALI_TIMER_MASK
#error Route survey must not change CNTV
#endif
  mov w4, w2                    // enable mask in high half
#endif
  ubfx w2, w2, #27, #1
  orr w26, w26, w2, lsl #5    // I: interrupt enabled
  ldr w2, [x1, #0x200]
#ifdef DENALI_TIMER_DWELL
  mov w4, w2                    // retain the same read: no extra PPI access
#elif defined(DENALI_TIMER_ROUTE)
  lsr w5, w2, #16               // pending in low half
#endif
  ubfx w2, w2, #27, #1
  orr w26, w26, w2, lsl #6    // P: pending
  ldr w2, [x1, #0x300]
#ifdef DENALI_TIMER_ROUTE
  bfxil w2, w5, #0, #16         // preserve active PPIs, replace SGIs with pending PPIs
  mov w5, w2
#endif
  ubfx w2, w2, #27, #1
  orr w26, w26, w2, lsl #7    // A: active
#ifdef DENALI_TIMER_ROUTE
#ifdef DENALI_TIMER_ROUTE_ABORT
  ldur x17, [x1, #1]            // QEMU only: refuse to publish a partial survey
#endif
#ifdef DENALI_TIMER_IIDR
  // Same three instruction slots as ROUTE. Replace the group read and
  // packing with two independent 32-bit IDs. Neither read acknowledges.
  mov x3, #TIMER_PROBE_DIST
  ldr w5, [x3, #8]              // GICD_IIDR, second row
  ldr w4, [x0, #4]              // GICR_IIDR, RD frame, third row
#else
  ldr w2, [x1, #0x80]           // IGROUPR0 raw readback, not proof of ownership
  bfxil w4, w2, #16, #16
  mov x3, #TIMER_PROBE_DIST
#endif
  ldr w2, [x3]                  // GICD_CTLR: visibility context for IGROUPR0
  bfi w26, w2, #8, #8           // raw bits 0..7; bit 6 is RES0 in two-state NS view
#ifdef DENALI_TIMER_ICC
  lsr w6, w2, #31               // same CTLR read: D.RWP
#endif
  ldr w2, [x3, #4]              // GICD_TYPER.SecurityExtn[10] from this same boot
  bfi w26, w2, #16, #16
#endif
#else
  ldr w2, [x1, #0x100]          // ISENABLER0
  tbnz w2, #27, .Lprobe_enabled
#ifdef DENALI_TIMER_CLEAR
  // Do not disturb a live source or an unexpected trigger mode.
  ldr w2, [x1, #0xc04]
  tbnz w2, #23, .Lprobe_edge
  mrs x2, cntv_ctl_el0
  tbnz x2, #0, .Lprobe_cntv
  ldr w2, [x1, #0x200]
  tbz w2, #27, .Lprobe_pending_ok
  mov w2, #(1 << 27)
  str w2, [x1, #0x280]          // ICPENDR0, W1C PPI27 only
  dsb sy
#ifdef DENALI_TIMER_CLEAR_ACTIVE
  orr w26, w26, #1
#endif
  ldr w2, [x1, #0x200]
  tbnz w2, #27, .Lprobe_pending
.Lprobe_pending_ok:
#ifdef DENALI_TIMER_CLEAR_ACTIVE
  ldr w2, [x1, #0x300]
  tbz w2, #27, .Lprobe_active_ok
  mov w2, #(1 << 27)
  str w2, [x1, #0x380]          // ICACTIVER0, W1C PPI27 only
  dsb sy
  orr w26, w26, #2
  ldr w2, [x1, #0x300]
  tbnz w2, #27, .Lprobe_active
.Lprobe_active_ok:
#endif
  // Resample all guards even when both stores were skipped. Never retry W1C.
  dsb sy
  ldr w2, [x1, #0x100]
  tbnz w2, #27, .Lprobe_enabled
#endif
  ldr w2, [x1, #0x200]          // ISPENDR0 (may reassert on deactivation)
  tbnz w2, #27, .Lprobe_pending
  ldr w2, [x1, #0x300]          // ISACTIVER0
  tbnz w2, #27, .Lprobe_active
  ldr w2, [x1, #0xc04]          // ICFGR1, level trigger only
  tbnz w2, #23, .Lprobe_edge
  mrs x2, cntv_ctl_el0
  and x2, x2, #1
  cbnz x2, .Lprobe_cntv
#endif
#ifdef DENALI_TIMER_ICC
#include "timer_icc_check.inc"
#elif defined(DENALI_TIMER_MASK)
#include "timer_mask_check.inc"
#else
  mov w0, #0
#endif
  ret
.Lprobe_context:
  mov w0, #1
  ret
.Lprobe_waker:
  mov w0, #2
  ret
#ifndef DENALI_TIMER_SNAPSHOT
.Lprobe_enabled:
  mov w0, #3
  ret
.Lprobe_pending:
  mov w0, #4
  ret
.Lprobe_active:
  mov w0, #5
  ret
.Lprobe_edge:
  mov w0, #6
  ret
.Lprobe_cntv:
  mov w0, #7
  ret
#endif
timer_preflight_end:
.size timer_preflight_check, .-timer_preflight_check

