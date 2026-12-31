// Standalone marker after the common Denali EL1, geometry and checkerboard checks.
// CPU0 only. No kernel, interrupt enables, acknowledgement, redistributor or GIC writes.
// x19/x20 are the checked framebuffer and stride. Every store below uses only that pair.
#ifdef DENALI_GIC_TC
#define SURVEY_DISTRIBUTOR 0x08000000
#else
#define SURVEY_DISTRIBUTOR 0x17000000
#endif

.macro id_rect x, y, width, height
  mov x1, \x
  mov x2, #\y
  madd x23, x2, x20, x19
  add x23, x23, x1, lsl #2
  mov w4, #\height
.Lidrow\@:
  mov x24, x23
  mov w3, #\width
.Lidcol\@:
  str w5, [x24], #4
  subs w3, w3, #1
  b.ne .Lidcol\@
  add x23, x23, x20
  subs w4, w4, #1
  b.ne .Lidrow\@
  dsb sy
.endm

  mrs x28, mpidr_el1
  ldr x26, =0xff00ffffff
  tst x28, x26
  b.ne failed
  ldr x19, [x0, #0x28]
  ldr x20, [x0, #0x38]
  msr daifset, #15
  mrs x21, vbar_el1
  adr x28, gic_vectors
  msr vbar_el1, x28
  isb

  // Remove old text only inside the two readout rows. Preserve the first 64 columns.
  mov w5, wzr
  id_rect #64, 0, 2752, 64
  mov x28, #SURVEY_DISTRIBUTOR
  add x27, x28, #15, lsl #12
  // Each read is bracketed by an amber pending tile and a green completed tile.
  // If an exception occurs, no partial packet can be published.
  ldr w5, =0xffff9000
  id_rect #64, 0, 24, 28
id_pidr2:
  ldr w6, [x27, #0xfe8]
  dsb sy
  ldr w5, =0xff00ff00
  id_rect #64, 0, 24, 28
  ldr w5, =0xffff9000
  id_rect #96, 0, 24, 28
id_ctlr:
  ldr w7, [x28]
  dsb sy
  ldr w5, =0xff00ff00
  id_rect #96, 0, 24, 28
  ldr w5, =0xffff9000
  id_rect #128, 0, 24, 28
id_typer:
  ldr w8, [x28, #4]
  dsb sy
  ldr w5, =0xff00ff00
  id_rect #128, 0, 24, 28

  // PIDR2, CTLR and TYPER are three unmodified 32-bit words, MSB first.
  // Append CRC-16/CCITT-FALSE, then draw a complementary copy below each bit.
  mov w9, #0xffff
  mov w10, w6
  mov w11, #32
  mov w12, #0
  mov x13, #216
  mov w14, #0x1021
  ldr w22, =0xff00ceff
  ldr w26, =0xffff9000
.Lidbit:
  sub w11, w11, #1
  lsr w15, w10, w11
  and w15, w15, #1
  cmp w12, #3
  b.eq .Lidshow
  eor w16, w15, w9, lsr #15
  lsl w9, w9, #1
  uxth w9, w9
  tbz w16, #0, .Lidshow
  eor w9, w9, w14
.Lidshow:
  cmp w15, #0
  csel w5, w22, w26, ne
  id_rect x13, 0, 16, 28
  cmp w15, #0
  csel w5, w26, w22, ne
  id_rect x13, 32, 16, 28
  add x13, x13, #20
  tst w11, #7
  b.ne .Lidbit
  add x13, x13, #16
  cbnz w11, .Lidbit
  add w12, w12, #1
  mov w11, #32
  mov w10, w7
  cmp w12, #1
  b.eq .Lidbit
  mov w10, w8
  cmp w12, #2
  b.eq .Lidbit
  mov w10, w9
  mov w11, #16
  cmp w12, #3
  b.eq .Lidbit
  cmp x13, #2680
  b.ne gic_unexpected
  ldr w5, =0xffeb00eb
  id_rect #176, 0, 24, 60
  ldr w5, =0xff00ff00
  id_rect #2676, 0, 24, 60
  b .Lidterminal

gic_sync:
  mrs x28, esr_el1
  ubfx x28, x28, #26, #6
  cmp x28, #0x25
  b.ne gic_unexpected
  ldr w5, =0xffff0000
  b .Lidterminal
gic_unexpected:
  ldr w5, =0xffff00ff
.Lidterminal:
  msr vbar_el1, x21
  isb
  id_rect #64, 32, 88, 28
  b failed
