#ifdef DENALI_GIC_TC
#define TIMER_REDIST 0x080a0000
#else
#define TIMER_REDIST 0x17080000
#endif

  ldr x19, [x0, #0x28]
  add x19, x19, #256
  ldr x20, [x0, #0x38]
  msr daifset, #15
  mrs x21, vbar_el1
  adr x22, timer_vectors
  msr vbar_el1, x22
  isb
  ldr x0, =TIMER_REDIST
  bl timer_line_check
  b timer_show

#include "timer_line_check.inc"

/* The only exception resumption is to the restore entry with x9/x10 intact.
 * Any fault during restoration, or an exception outside the leaf, terminates.
 */
timer_marker_sync:
  mrs x23, esr_el1
  ubfx x23, x23, #26, #6
  cmp x23, #0x25                 // current-EL Data Abort
  b.eq timer_marker_phase
  cmp x23, #0x18                 // trapped system-register access
  b.eq timer_marker_phase
  cbnz x23, timer_marker_uncertain // EC0 may be an undefined system register

timer_marker_phase:
  mrs x23, elr_el1
  adr x24, timer_line_check
  cmp x23, x24
  b.lo timer_marker_uncertain
  adr x24, timer_line_end
  cmp x23, x24
  b.hs timer_marker_uncertain
  adr x24, timer_line_arm_begin
  cmp x23, x24
  b.lo timer_marker_before
  adr x24, timer_line_restore
  cmp x23, x24
  b.hs timer_marker_uncertain
  mov w15, #5
  msr elr_el1, x24
  eret

timer_marker_before:
  mov w0, #6
  b timer_show

timer_marker_uncertain:
  mov w0, #4

timer_show:
  msr vbar_el1, x21
  isb
  adr x22, timer_colors
  ldr w22, [x22, w0, uxtw #2]
  mov w23, #16
1:
  mov w24, #16
  mov x25, x19
2:
  str w22, [x25], #4
  subs w24, w24, #1
  b.ne 2b
  add x19, x19, x20
  subs w23, w23, #1
  b.ne 1b
  dsb sy
  b failed
.balign 4
timer_colors:
.word 0xff00ff00, 0xff909090, 0xff0000ff, 0xffffff00
.word 0xffff0000, 0xff00ffff, 0xffff00ff
