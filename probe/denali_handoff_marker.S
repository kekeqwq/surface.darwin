// Synthetic Denali OLED marker, not an OS. No stack, calls, firmware or UART.
// Only the observed first-layout boot_args address and OLED geometry are accepted.
.text
.global _start
_start:
  mrs x9, CurrentEL
  cmp x9, #4
  b.ne failed
  mrs x9, SCTLR_EL1
  tbnz x9, #0, failed  // M
  tbnz x9, #2, failed  // C
  tbnz x9, #12, failed // I
  ldr x9, =0x880008000
  cmp x0, x9
  b.ne failed
  ldr w9, [x0]
  ldr w10, =0x00020002 // two little-endian UINT16 fields: revision/version
  cmp w9, w10
  b.ne failed
  ldr x9, [x0, #0x10]
  ldr x10, =0x880004000
  cmp x9, x10
  b.ne failed
  ldr x9, [x0, #0x18]
  ldr x10, =0x180000000
  cmp x9, x10
  b.ne failed
  ldp x9, x10, [x0, #0x28]
  mov x11, #0xe4800000
  cmp x9, x11
  b.ne failed
  cmp x10, #1
  b.ne failed
  ldp x9, x10, [x0, #0x38]
  mov x11, #11520
  cmp x9, x11
  b.ne failed
  cmp x10, #2880
  b.ne failed
  ldp x9, x10, [x0, #0x48]
  cmp x9, #1920
  b.ne failed
  cmp x10, #32
  b.ne failed
#include "tcg_handoff_pixels.inc"
failed:
  wfe
  b failed
.ltorg
