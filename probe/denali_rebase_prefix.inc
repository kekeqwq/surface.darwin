// First KVA L2 block: full owned suffix only. The original collection
// fixups can read or write these pages. None of this prefix is executable.
    add x14, x25, #14, lsl #12
    cmp x4, x14
    b.hs Ldenali_park
    stp xzr, xzr, [x14]
    stp xzr, xzr, [x14, #16]
    mov x15, #0x603
    orr x15, x15, #0x60000000000000
    orr x15, x15, x23
    mov x16, #4
Lowned_prefix:
    str x15, [x14, x16, lsl #3]
    add x15, x15, #1, lsl #12
    add x16, x16, #1
    cmp x16, #512
    b.lo Lowned_prefix
    ubfx x15, x22, #21, #9
    orr x16, x14, #3
    str x16, [x4, x15, lsl #3]
