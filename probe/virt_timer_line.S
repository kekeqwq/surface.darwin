/* Diskless QEMU fixture. GIC writes here are fixture setup, not the probe. */
.text
.global _start
_start:
  msr daifset, #15
  adr x1, timer_vectors
  msr vbar_el1, x1
  mrs x1, sctlr_el1
  orr x1, x1, #2               // fixture: misaligned load must fault
  msr sctlr_el1, x1
  isb
  mov x21, #0                  // synchronous exception count
  ldr x0, =0x080a0000
  ldr w1, [x0, #0x14]
  bic w1, w1, #2
  str w1, [x0, #0x14]          // wake the virtual redistributor
  dsb sy
  mov w2, #0x100000
1:
  ldr w1, [x0, #0x14]
  tbz w1, #2, 2f
  subs w2, w2, #1
  b.ne 1b
  b fixture_failed
2:
#ifdef DENALI_TIMER_PPI_BUSY
  add x3, x0, #0x10000
  mov w1, #(1 << 27)
  str w1, [x3, #0x100]         // this fixture must be refused before programming CNTV
  dsb sy
#endif
  mrs x19, cntvct_el0
  ldr x1, =192000000
  add x19, x19, x1
  msr cntv_cval_el0, x19       // nonzero sentinel, distinct from the test deadline
#ifdef DENALI_TIMER_SOURCE_BUSY
  mov x20, #3
#else
  mov x20, #2                  // retain the disabled timer's IMASK bit
#endif
  msr cntv_ctl_el0, x20
  isb
  bl timer_line_check
  mrs x1, cntv_cval_el0
  cmp x1, x19
  b.ne fixture_failed
  mrs x1, cntv_ctl_el0
  and x1, x1, #3
  cmp x1, x20
  b.ne fixture_failed
#if defined(DENALI_TIMER_FAULT_PRE) || defined(DENALI_TIMER_FAULT_POST)
  cmp x21, #1
  b.ne fixture_failed
#ifdef DENALI_TIMER_FAULT_PRE
  cmp w0, #6
  b.ne fixture_failed
  adr x0, pre_fault_text
#else
  cmp w0, #5
  b.ne fixture_failed
  adr x0, post_fault_text
#endif
  b finish
#else
  cbnz x21, fixture_failed
  cbz w0, pass
  cmp w0, #2
  b.eq refuse
  cmp w0, #3
  b.eq timeout
  b fixture_failed
#endif
pass:
  adr x0, pass_text
  b finish
refuse:
  adr x0, refuse_text
  b finish
timeout:
  adr x0, timeout_text
  b finish
fixture_failed:
  adr x0, fail_text
finish:
  mov x2, #0x09000000
3:
  ldrb w1, [x0], #1
  cbz w1, 5f
4:
  ldr w3, [x2, #0x18]
  tbnz w3, #5, 4b
  str w1, [x2]
  b 3b
5:
  ldr w0, =0x84000008          // QEMU-only PSCI System Off
  hvc #0
6:
  wfe
  b 6b
pass_text:    .asciz "TIMER LINE PASS PPI27 PENDING THEN CLEAR; CNTV RESTORED\n"
refuse_text:  .asciz "TIMER LINE REFUSE BUSY\n"
timeout_text: .asciz "TIMER LINE TIMEOUT; CNTV RESTORED\n"
fail_text:    .asciz "TIMER LINE FIXTURE FAILED\n"
pre_fault_text:  .asciz "TIMER LINE PRE-ARM FAULT; CNTV UNTOUCHED\n"
post_fault_text: .asciz "TIMER LINE ARMED FAULT; CNTV RESTORED\n"
unsafe_text:  .asciz "TIMER LINE CLEANUP FAULT; RESTORE UNCONFIRMED\n"
.balign 4
#include "timer_line_check.inc"

/* Exact current-EL alignment abort only in the simulator test. The handler
 * preserves x9/x10 (saved control/comparator) and x1 (GIC address).
 */
timer_sync:
  cbnz x21, fixture_failed
  mov x21, #1
  mrs x17, esr_el1
  ubfx x18, x17, #26, #6
  cmp x18, #0x25
  b.ne fixture_failed
  and x17, x17, #0x3f
  cmp x17, #0x21
  b.ne fixture_failed
  mrs x17, far_el1
  add x18, x1, #1
  cmp x17, x18
  b.ne fixture_failed
  mrs x17, elr_el1
  adr x18, timer_line_check
  cmp x17, x18
  b.lo fixture_failed
  adr x18, timer_line_end
  cmp x17, x18
  b.hs fixture_failed
  adr x18, timer_line_arm_begin
  cmp x17, x18
  b.lo timer_prearm_fault
  adr x18, timer_line_restore
  cmp x17, x18
  b.hs timer_cleanup_fault
  mov w15, #5
  b timer_recover

timer_prearm_fault:
  adr x18, timer_prearm_return
  b timer_recover
timer_prearm_return:
  mov w0, #6
  ret
timer_recover:
  msr elr_el1, x18
  eret

timer_cleanup_fault:
#ifdef DENALI_TIMER_FAULT_CLEANUP
  adr x0, unsafe_text          // no resume, don't claim original state restored
  b finish
#else
  b fixture_failed
#endif

.ltorg
.balign 2048
timer_vectors:
.rept 2
  b timer_sync
  .balign 128
  .rept 3
    b fixture_failed
    .balign 128
  .endr
.endr
.rept 8
  b fixture_failed
  .balign 128
.endr
