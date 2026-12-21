// After the stock builder, replace both roots before writing either TTBR.
// x20 boot_args PA; x22/x23 KVA/PA; x25 aligned 16-page pool; LR unchanged.
.globl _denali_narrow_tables
_denali_narrow_tables:
    cbnz x18, Lnarrow_stop
    mov x9, #0x48000000
    add x9, x9, #4, lsl #12
    cmp x23, x9
    b.ne Lnarrow_denali
    mov x9, #0x36000000
    mov x14, #83
    b Lnarrow_size
Lnarrow_denali:
    mov x9, #0x8800
    lsl x9, x9, #20
    add x9, x9, #4, lsl #12
    cmp x23, x9
    b.ne Lnarrow_stop
    mov x9, #0x180000000
    mov x14, #115
Lnarrow_size:
    cmp x24, x9
    b.ne Lnarrow_stop
    mov x9, #0x8800000
    add x9, x9, #4, lsl #12
    add x9, x23, x9
    // Validate the fixed boot_args placement before reading TopOfKernelData.
    cmp x9, x20
    b.ne Lnarrow_stop
    ldr x10, [x20, #0x20]
    sub x10, x10, x23
    mov x11, #0x8000
    movk x11, #0x887, lsl #16
    cmp x10, x11
    b.ne Lnarrow_stop
    tst x25, #4095
    b.ne Lnarrow_stop
    cmp x25, x23
    b.lo Lnarrow_stop
    add x11, x25, #16, lsl #12
    cmp x11, x20
    b.hi Lnarrow_stop
    // 83 (virt) or 115 (Denali) whole blocks between the partial L3s.
    // Empty all 16 pages, then build two disjoint L1/L2 roots and two shared L3s.
    mov x0, x25
Lnarrow_clear:
    stp xzr, xzr, [x0], #16
    cmp x0, x11
    b.lo Lnarrow_clear
    add x1, x25, #4, lsl #12
    add x2, x25, #5, lsl #12
    mov x3, #0x603
    orr x3, x3, #0x40000000000000
    orr x4, x23, x3
    mov x5, #4
Lnarrow_first:
    str x4, [x1, x5, lsl #3]
    add x4, x4, #1, lsl #12
    add x5, x5, #1
    cmp x5, #512
    b.lo Lnarrow_first
    // x4 now points to block 1 plus page attributes.
    add x6, x4, x14, lsl #21
    mov x5, #0
Lnarrow_last:
    str x6, [x2, x5, lsl #3]
    add x6, x6, #1, lsl #12
    add x5, x5, #1
    cmp x5, #124
    b.lo Lnarrow_last
    and x4, x4, #0xfffffffffffffffd
    mov x0, x25
    add x7, x25, #2, lsl #12
    mov x9, x23
Lnarrow_root:
    ubfx x10, x9, #30, #8
    orr x11, x7, #3
    str x11, [x0, x10, lsl #3]
    ubfx x10, x9, #21, #9
    add x10, x7, x10, lsl #3
    orr x11, x1, #3
    str x11, [x10], #8
    mov x11, x4
    mov x5, x14
Lnarrow_blocks:
    str x11, [x10], #8
    add x11, x11, #0x200000
    subs x5, x5, #1
    b.ne Lnarrow_blocks
    orr x11, x2, #3
    str x11, [x10]
    cmp x0, x25
    b.ne Lnarrow_ready
    add x0, x0, #1, lsl #12
    add x7, x7, #1, lsl #12
    mov x9, x22
    b Lnarrow_root
Lnarrow_stop:
    wfe
    b Lnarrow_stop
Lnarrow_ready:
    dsb sy
