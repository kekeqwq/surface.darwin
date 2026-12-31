/* AArch64 leaf check. x0: trusted CPU0 redistributor base; w0: result.
 * No GIC writes, interrupt acknowledge, unmasking DAIF, calls or stack.
 * Requires an awake, level-triggered, disabled and quiescent PPI27.
 */
.type timer_line_check, %function
timer_line_check:
  mrs x2, daif
  and x2, x2, #0xc0
  cmp x2, #0xc0
  b.ne .Lbad_context
  mrs x2, CurrentEL
  cmp x2, #4
  b.ne .Lbad_context
  mrs x2, mpidr_el1
  ldr x3, =0xff00ffffff
  tst x2, x3
  b.ne .Lbad_context
  ldr x2, [x0, #8]              // GICR_TYPER affinity
  lsr x2, x2, #32
  cbnz x2, .Lbad_context
  ldr w2, [x0, #0x14]           // GICR_WAKER
  tst w2, #6
  b.ne .Lbusy
  add x1, x0, #0x10000          // CPU0 SGI/PPI frame
  ldr w2, [x1, #0x100]          // ISENABLER0
  ldr w3, [x1, #0x200]          // ISPENDR0
  ldr w4, [x1, #0x300]          // ISACTIVER0
  orr w2, w2, w3
  orr w2, w2, w4
  tbnz w2, #27, .Lbusy
  ldr w2, [x1, #0xc04]          // ICFGR1, level trigger only
  tbnz w2, #23, .Lbusy
  mrs x9, cntv_ctl_el0
  and x9, x9, #3
  tbnz x9, #0, .Lbusy
  mrs x10, cntv_cval_el0
  mrs x11, cntfrq_el0
  ldr x2, =19200000
  cmp x11, x2
  b.ne .Lbad_context

  mrs x12, cntvct_el0
  add x13, x12, x11, lsr #9     // about 2 ms to assertion
#ifdef DENALI_TIMER_FAULT_PRE
  ldur x17, [x1, #1]           // QEMU-only misaligned load, before any timer write
#endif
timer_line_arm_begin:
  msr cntv_cval_el0, x13
#ifndef DENALI_TIMER_SKIP_ARM
  mov x14, #1                  // ENABLE=1, IMASK=0; DAIF and PPI stay masked
  msr cntv_ctl_el0, x14
#endif
  isb
  mov w15, #3                  // comparator/line not observed
  mov w16, #0x100000
1:
  mrs x14, cntv_ctl_el0
  tbz x14, #2, 2f              // ISTATUS is not an IRQ receipt
  ldr w14, [x1, #0x200]
  tbnz w14, #27, 3f
2:
  mrs x14, cntvct_el0
  sub x14, x14, x12
  cmp x14, x11, lsr #3         // at most 125 ms plus an iteration limit
  b.hs 4f
  subs w16, w16, #1
  b.ne 1b
  b 4f
3:
#ifdef DENALI_TIMER_FAULT_POST
  ldur x17, [x1, #1]           // QEMU-only fault after observing pending
#endif
  mov w15, #0
4:
timer_line_restore:
  msr cntv_ctl_el0, xzr         // drop only the source that this probe asserted
  isb
#ifdef DENALI_TIMER_FAULT_CLEANUP
  ldur x17, [x1, #1]           // QEMU-only fault after disable but before CVAL writeback
#endif
  msr cntv_cval_el0, x10
  msr cntv_ctl_el0, x9
  isb
  dsb sy
  mrs x12, cntvct_el0
  mov w16, #0x100000
5:
  ldr w14, [x1, #0x200]
  tbz w14, #27, 6f
  mrs x14, cntvct_el0
  sub x14, x14, x12
  cmp x14, x11, lsr #3
  b.hs .Lcleanup
  subs w16, w16, #1
  b.ne 5b
  b .Lcleanup
6:
  mrs x14, cntv_cval_el0
  cmp x14, x10
  b.ne .Lcleanup
  mrs x14, cntv_ctl_el0
  and x14, x14, #3
  cmp x14, x9
  b.ne .Lcleanup
  ldr w14, [x1, #0x300]
  tbnz w14, #27, .Lcleanup
  mov w0, w15
  ret
.Lbad_context:
  mov w0, #1
  ret
.Lbusy:
  mov w0, #2
  ret
.Lcleanup:
  mov w0, #4
  ret
timer_line_end:
.size timer_line_check, .-timer_line_check
