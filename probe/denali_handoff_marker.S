// Synthetic Denali OLED marker, not an OS. No stack, calls, firmware or UART.
#ifdef DENALI_SIMD_MARKER
#include "simd_check.inc"
#endif
// Only the observed first-layout boot_args address and OLED geometry are accepted.
#ifdef DENALI_GIC_TC
#define MARKER_ARGS 0x41008000
#define MARKER_PHYS 0x41004000
#define MARKER_FB 0x42000000
#else
#define MARKER_ARGS 0x880008000
#define MARKER_PHYS 0x880004000
#define MARKER_FB 0xe4800000
#endif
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
  ldr x9, =MARKER_ARGS
  cmp x0, x9
  b.ne failed
  ldr w9, [x0]
  ldr w10, =0x00020002 // two little-endian UINT16 fields: revision/version
  cmp w9, w10
  b.ne failed
  ldr x9, [x0, #0x10]
  ldr x10, =MARKER_PHYS
  cmp x9, x10
  b.ne failed
  ldr x9, [x0, #0x18]
  ldr x10, =0x180000000
  cmp x9, x10
  b.ne failed
  ldp x9, x10, [x0, #0x28]
  mov x11, #MARKER_FB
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
#ifdef DENALI_SIMD_MARKER
  // The exact Denali geometry above bounds a separate tile at x=64..79.
  // This terminal test deliberately leaves interrupts masked.
  ldr x19, [x0, #0x28]
  add x19, x19, #256
  ldr x20, [x0, #0x38]
  // Keep the address and stride unused by the SIMD check or exception entry.
  msr daifset, #15
  mrs x21, vbar_el1
  mrs x22, cpacr_el1
  adr x23, simd_vectors
  msr vbar_el1, x23
  isb
  orr x23, x22, #(3 << 20)
  msr cpacr_el1, x23
  isb
simd_instruction:
  simd_check simd_wrong
  ldr w24, =0xff00ff00  // green: correct result
  b simd_restore
simd_wrong:
  ldr w24, =0xffff00ff  // magenta: wrong result
simd_restore:
  msr cpacr_el1, x22
  msr vbar_el1, x21
  isb
  b simd_tile
simd_sync:
  mrs x23, esr_el1
  ubfx x23, x23, #26, #6
  cmp x23, #7
  b.ne simd_unexpected
  mrs x23, elr_el1
  adr x24, simd_instruction
  cmp x23, x24
  b.ne simd_unexpected
  ldr w24, =0xffff0000  // red: EC 07 at first instruction
  b simd_tile
simd_unexpected:
  ldr w24, =0xff0000ff  // blue: other exception, no resume
simd_tile:
  mov w25, #16
1:
  mov w26, #16
  mov x27, x19
2:
  str w24, [x27], #4
  subs w26, w26, #1
  b.ne 2b
  add x19, x19, x20
  subs w25, w25, #1
  b.ne 1b
  dsb sy
#endif
#ifdef DENALI_GIC_MARKER
#include "gic_survey.inc"
#endif
#ifdef DENALI_TIMER_MARKER
#include "timer_line_marker.inc"
#endif
#ifdef DENALI_TIMER_PROBE_MARKER
#include "timer_preflight.inc"
#endif
#ifdef DENALI_TIMER_PAIR
#include "timer_pair.inc"
#endif
failed:
  wfe
  b failed
.ltorg
#ifdef DENALI_TIMER_SYNDROME
#include "timer_syndrome.inc"
#endif
#ifdef DENALI_TIMER_PROBE_MARKER
.org 1536
timer_probe_vectors:
.rept 2
#ifdef DENALI_TIMER_SYNDROME
  b timer_syndrome_sync
#else
  b timer_probe_sync
#endif
  .balign 128
  .rept 3
    b timer_probe_outside
    .balign 128
  .endr
.endr
.rept 8
  b timer_probe_outside
  .balign 128
.endr
#endif
#ifdef DENALI_TIMER_MARKER
.org 1536
timer_vectors:
.rept 2
  b timer_marker_sync
  .balign 128
  .rept 3
    b timer_marker_uncertain
    .balign 128
  .endr
.endr
.rept 8
  b timer_marker_uncertain
  .balign 128
.endr
#endif
#ifdef DENALI_GIC_MARKER
.org 1536
gic_vectors:
.rept 2
  b gic_sync
  .balign 128
  .rept 3
    b gic_unexpected
    .balign 128
  .endr
.endr
.rept 8
  b gic_unexpected
  .balign 128
.endr
#endif
#ifdef DENALI_SIMD_MARKER
// Mach-O inserts this section at file offset 512. Offset 1536 here then
// places VBAR at offset 2048 of the page, with all 16 slots inside it.
.org 1536
simd_vectors:
.rept 2
  b simd_sync
  .balign 128
  .rept 3
    b simd_unexpected
    .balign 128
  .endr
.endr
.rept 8
  b simd_unexpected
  .balign 128
.endr
#endif
