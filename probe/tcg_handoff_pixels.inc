  // TCG-only ramfb marker. Reached only after the upstream fixture checks.
  ldr x10, [x0, #0x28]  // framebuffer
  ldp x11, x12, [x0, #0x38]  // row bytes, width
  ldr x13, [x0, #0x48]  // height
  cmp x12, #64
  b.lo failed
  cmp x13, #64
  b.lo failed
  cmp x11, #16384
  b.hi failed
  tst x10, #3
  b.ne failed
  tst x11, #3
  b.ne failed
  // Bound arithmetic for the 64 rows we write; never touch padding.
  add x14, x10, x11, lsl #6
  cmp x14, x10
  b.ls failed
  mov w13, #0
.Lpixel_row:
  mov w14, #0
  mov x15, x10
.Lpixel_col:
  eor w16, w14, w13
  ubfx w16, w16, #3, #1
  cmp w16, #0
  csetm w16, eq
  str w16, [x15], #4
  add w14, w14, #1
  cmp w14, #64
  b.lo .Lpixel_col
  add x10, x10, x11
  add w13, w13, #1
  cmp w13, #64
  b.lo .Lpixel_row
  dsb sy
