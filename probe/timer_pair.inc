/* The driver took both samples around the successful EBS call, before the
 * framebuffer marker and head flush. No timer or GIC access in this page.
 * x0 is the already verified boot_args address. The entire 64-byte record is
 * in the same loader allocation, one page before x0, not in the Mach-O. */
  ldr x19, [x0, #0x28]
  add x19, x19, #256
  ldr x20, [x0, #0x38]
  mov w22, #0xffff0000          // red: missing/corrupt record or context
  mrs x1, daif
  and x1, x1, #0x3c0
  cmp x1, #0x3c0
  b.ne .Lpair_result
  sub x3, x0, #1, lsl #12
  ldp x4, x5, [x3]
  ldp x6, x7, [x3, #16]
  ldp x8, x9, [x3, #32]
  ldp x10, x11, [x3, #48]
  mov w12, #0x4952
  movk w12, #0x5041, lsl #16
  cmp x4, x12
  b.ne .Lpair_result
  mvn x11, x11
  cmp x4, x11
  b.ne .Lpair_result
  mvn x8, x8
  cmp x5, x8
  b.ne .Lpair_result
  mvn x9, x9
  cmp x6, x9
  b.ne .Lpair_result
  mvn x10, x10
  cmp x7, x10
  b.ne .Lpair_result
  orr x1, x5, x6
  orr x1, x1, x7
  lsr x1, x1, #40
  cbnz x1, .Lpair_result
  tst x7, #3                    // successful exit attempt 1..3
  b.eq .Lpair_result
  and w1, w5, w6
  ubfx w1, w1, #6, #1
  ubfx w2, w7, #2, #1
  cmp w1, w2
  b.ne .Lpair_result
  mov w22, #0xffffff00          // yellow: unstable or counter not advancing
  cbz w1, .Lpair_draw
  and w2, w7, #0x60
  cmp w2, #0x60
  b.ne .Lpair_draw
  ldr w22, =0xff00ff00          // green: valid pair, not necessarily due or unchanged
.Lpair_draw:
  mov x13, x19
  mov w14, #3
.Lpair_band:
  add x17, x13, #80
  mov w16, #40                  // flags | low 16 | high 16, bit 0 first
.Lpair_tile:
  mov w27, #0xff0000ff
  tst x5, #1
  csinv w27, w27, wzr, eq
  mov x28, x17
  mov w23, #16
.Lpair_row:
  mov x25, x28
  mov w24, #16
.Lpair_pixel:
  str w27, [x25], #4
  subs w24, w24, #1
  b.ne .Lpair_pixel
  add x28, x28, x20
  subs w23, w23, #1
  b.ne .Lpair_row
  lsr x5, x5, #1
  add x17, x17, #80
  subs w16, w16, #1
  b.eq .Lpair_next
  cmp w16, #32
  ccmp w16, #16, #4, ne
  b.ne .Lpair_tile
  add x17, x17, #80
  b .Lpair_tile
.Lpair_next:
  mov x5, x6
  mov x6, x7
  add x13, x13, x20, lsl #4
  add x13, x13, x20, lsl #2
  subs w14, w14, #1
  b.ne .Lpair_band
  dsb sy
.Lpair_result:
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
