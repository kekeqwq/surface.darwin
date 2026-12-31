/* Shared freestanding AdvSIMD known-answer check. Clobbers x1-x3, v0-v1,
 * and flags. Both 64-bit halves must contain eight copies of 7+9. */
.macro simd_check failure
  movi v0.16b, #7
  movi v1.16b, #9
  add v0.16b, v0.16b, v1.16b
  umov x1, v0.d[0]
  umov x2, v0.d[1]
  ldr x3, =0x1010101010101010
  cmp x1, x3
  ccmp x2, x3, #0, eq
  b.ne \failure
.endm
