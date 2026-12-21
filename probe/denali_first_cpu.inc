// Included in a separate diagnostic build of XNU start.s only.
// x20..x24 set by the real first-CPU path. Do not touch the stack or tail.
.globl _denali_first_cpu_check
_denali_first_cpu_check:
    mrs x9, CurrentEL
    cmp x9, #4
    b.ne Ldenali_park
    mrs x9, SCTLR_EL1
    tbnz x9, #0, Ldenali_park
    tbnz x9, #2, Ldenali_park
    tbnz x9, #12, Ldenali_park
    mov x9, #0x8800000
    add x9, x9, #4, lsl #12
    add x9, x23, x9
    cmp x20, x9
    b.ne Ldenali_park
    ldp x9, x10, [x20, #0x28]
    cmp x10, #1
    b.ne Ldenali_park
    ldp x11, x12, [x20, #0x38]
    ldp x13, x14, [x20, #0x48]
    cmp x14, #32
    b.ne Ldenali_park
    mov x15, #0x8800
    lsl x15, x15, #20
    add x15, x15, #4, lsl #12
    cmp x23, x15
    b.ne Ldenali_virt
    mov x15, #0x180000000
    cmp x24, x15
    b.ne Ldenali_park
    mov x15, #0xe4800000
    cmp x9, x15
    b.ne Ldenali_park
    mov x15, #11520
    cmp x11, x15
    b.ne Ldenali_park
    cmp x12, #2880
    b.ne Ldenali_park
    cmp x13, #1920
    b.ne Ldenali_park
    b Ldenali_draw
Ldenali_virt:
    // Fixed one-vCPU TCG span layout, not another board.
    mov x15, #0x48000000
    add x15, x15, #4, lsl #12
    cmp x23, x15
    b.ne Ldenali_park
    mov x15, #0x36000000
    cmp x24, x15
    b.ne Ldenali_park
    mov x15, #0x7c7a0000
    cmp x9, x15
    b.ne Ldenali_park
    cmp x11, #3200
    b.ne Ldenali_park
    cmp x12, #800
    b.ne Ldenali_park
    cmp x13, #600
    b.ne Ldenali_park
Ldenali_draw:
    // x=96..207, y=64..127. Four white columns separated by three black ones.
    add x9, x9, x11, lsl #6
    add x9, x9, #384
    mov w10, #64
.globl _denali_first_cpu_draw
_denali_first_cpu_draw:
Ldenali_row:
    mov x12, #0
Ldenali_column:
    tst x12, #16
    csetm w13, eq
    str w13, [x9, x12, lsl #2]
    add x12, x12, #1
    cmp x12, #112
    b.lo Ldenali_column
    add x9, x9, x11
    subs w10, w10, #1
    b.ne Ldenali_row
    dsb sy
.globl _denali_first_cpu_done
_denali_first_cpu_done:
    nop
Ldenali_park:
    wfe
    b Ldenali_park
