// No controller or timer configuration in the virt launcher. This file is never in a field page.
.text
.global _start
_start:
#ifdef DENALI_ID_TWO_STATE
  // Two-state virt starts at EL3. Set up the usual masked EL1h guest.
  msr daifset, #15
  mrs x1, CurrentEL
  cmp x1, #12
  b.ne .
  mrs x1, scr_el3
  orr x1, x1, #(1 << 10)
  orr x1, x1, #1
  msr scr_el3, x1
  mov x1, #0x3c5
  msr spsr_el3, x1
  adr x1, .Lenter
  msr elr_el3, x1
  eret
.Lenter:
#endif
#ifdef DENALI_ID_WORD0
  // In these controls only, all three loads point into ordinary guest RAM.
  mov x0, #0x44000000
  add x1, x0, #15, lsl #12
  ldr w2, =DENALI_ID_WORD0
  str w2, [x1, #0xfe8]
  ldr w2, =DENALI_ID_WORD1
  str w2, [x0]
  ldr w2, =DENALI_ID_WORD2
  str w2, [x0, #4]
  dsb sy
#endif
#define _start setup_checked_args
#include "gic_survey_tcg_entry.S"
