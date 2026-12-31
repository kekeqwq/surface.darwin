// Post-handoff survey: three read-only MMIO accesses, no acknowledge or writes.
// Denali constants come from the observed Linux DT, not from a guessed SPI range.
#ifdef DENALI_GIC_TC
#define GICD_TYPER 0x08000004
#define GICR0_TYPER 0x080a0008
#define GICR1_TYPER 0x080c0008
#else
#define GICD_TYPER 0x17000004
#define GICR0_TYPER 0x17080008
#define GICR1_TYPER 0x170c0008
#endif

// Each MSB-first stripe is 16 pixels high, 4 pixels per bit. All three
// data rows and the terminal tile have distinct on-screen locations.
.macro gic_stripe bits
  mov w25, #16
1:
  mov x27, x19
  mov w26, #\bits - 1
2:
  lsrv x28, x24, x26
  tst x28, #1
  csel w28, w22, w23, ne
  .rept 4
    str w28, [x27], #4
  .endr
  subs w26, w26, #1
  b.pl 2b
  add x19, x19, x20
  subs w25, w25, #1
  b.ne 1b
  dsb sy
.endm

  mrs x28, mpidr_el1
  ldr x24, =0xff00ffffff
  tst x28, x24
  b.ne failed // only affinity 0 can start the survey
  ldr x19, [x0, #0x28]
  add x19, x19, #256  // start just right of checkerboard
  ldr x20, [x0, #0x38]
  mov x29, x19
  add x29, x29, x20, lsl #5
  add x29, x29, x20, lsl #4 // terminal tile x=64, y=48
  msr daifset, #15
  mrs x21, vbar_el1
  adr x28, gic_vectors
  msr vbar_el1, x28
  isb
  ldr w22, =0xffffffff
  ldr w23, =0xff1828a0
#ifdef DENALI_GIC_FAULT
  udf #0 // Test-only vector control; never built into the field variant.
#endif
  ldr x28, =GICD_TYPER
  ldr w24, [x28]
  gic_stripe 32
  ldr x28, =GICR0_TYPER
#ifdef DENALI_GIC_DATA_ABORT
  ldur x24, [x28, #1] // Test-only misaligned Device read with SCTLR.A=1.
#else
  ldr x24, [x28]
#endif
  gic_stripe 64
  ldr x28, =GICR1_TYPER
  ldr x24, [x28]
  gic_stripe 64
  ldr w24, =0xff00ff00 // green: all three reads returned, not a validation of values
  b gic_end

gic_sync:
  mrs x28, esr_el1
  ubfx x28, x28, #26, #6
  cmp x28, #0x25
  b.ne gic_unexpected
  ldr w24, =0xffff0000 // red: current-EL data abort, no resume
  b gic_end
gic_unexpected:
  ldr w24, =0xffff00ff // magenta: other exception, no resume

gic_end:
  msr vbar_el1, x21
  isb
  mov x19, x29
  mov w22, w24
  mov w23, w24
  gic_stripe 4
