// In place of the cold return to arm_init. x0 is the virtual boot_args.
    adr x16, _denali_virtual_pc
    sub x16, x16, x23
    add x16, x16, x22
    br x16
.globl _denali_virtual_pc
_denali_virtual_pc:
    adr x9, _denali_virtual_pc
    cmp x9, x16
    b.ne Ldenali_park
    cmp x9, x22
    b.lo Ldenali_park
    mrs x9, SCTLR_EL1
    tbz x9, #0, Ldenali_park
    tbz x9, #2, Ldenali_park
    tbz x9, #12, Ldenali_park
    mrs x9, MAIR_EL1
    ubfx x9, x9, #24, #8
    cbnz x9, Ldenali_park
    sub x9, x20, x23
    add x9, x9, x22
    cmp x0, x9
    b.ne Ldenali_park
    ldp x9, x10, [x0, #8]
    cmp x9, x22
    b.ne Ldenali_park
    cmp x10, x23
    b.ne Ldenali_park
    // Use 16 bytes immediately below each dedicated early stack top.
    // Confirm writes via the identity alias before popping each pair.
    mov x12, #2
Lvirtual_stack:
    mov x9, sp
    sub x9, x9, x22
    add x9, x9, x23
    cmp x9, x20
    b.hi Ldenali_park
    add x10, x23, #2, lsl #12
    cmp x9, x10
    b.lo Ldenali_park
    stp x16, x12, [sp, #-16]!
    dsb sy
    ldp x10, x11, [x9, #-16]
    cmp x10, x16
    b.ne Ldenali_park
    cmp x11, x12
    b.ne Ldenali_park
    ldp x10, x11, [sp], #16
    cmp x10, x16
    b.ne Ldenali_park
    cmp x11, x12
    b.ne Ldenali_park
    subs x12, x12, #1
    b.eq Lvirtual_draw
    msr SPSel, #1
    b Lvirtual_stack
Lvirtual_draw:
    msr SPSel, #0
    and x9, x23, #0xffffffffc0000000
    mov x10, #0x3e800000
    add x9, x9, x10
    mov x11, x28
