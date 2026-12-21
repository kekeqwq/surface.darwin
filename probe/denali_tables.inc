// Terminal diagnostic after XNU's Lbootstrap_tables_ready barrier. No MMU enable.
.globl _denali_tables_check
_denali_tables_check:
    cbnz x18, Ldenali_park          // only the fixed, unslid fileset
    mrs x9, SPSel
    cbnz x9, Ldenali_park
    mov x9, sp
    msr SPSel, #1
    mov x10, sp
    msr SPSel, #0
    adrp x11, EXT(intstack_top)@page
    add x11, x11, EXT(intstack_top)@pageoff
    sub x11, x11, x23
    add x11, x11, x22
    cmp x9, x11
    b.ne Ldenali_park
    adrp x11, EXT(excepstack_top)@page
    add x11, x11, EXT(excepstack_top)@pageoff
    sub x11, x11, x23
    add x11, x11, x22
    cmp x10, x11
    b.ne Ldenali_park
    cmp x9, x10
    b.eq Ldenali_park
    adrp x11, EXT(arm_init)@page
    add x11, x11, EXT(arm_init)@pageoff
    sub x11, x11, x23
    add x11, x11, x22
    cmp x30, x11
    b.ne Ldenali_park
    // Walk every expected 2 MiB block in both roots. L1 descriptors must
    // name the next pool page exactly before any L2 dereference. No access
    // to the block targets and no use of either stack as memory.
    mov x0, x25
    mov x1, x23
    add x3, x25, #1, lsl #12
    add x4, x25, #16, lsl #12
    mov x5, #0x200000
    mov x6, #0x601
    orr x6, x6, #0x40000000000000
Ldenali_root:
    lsr x7, x24, #21
    and x8, x23, #0xffffffffffe00000
    orr x8, x8, x6
Ldenali_l1:
    add x3, x3, #1, lsl #12
    cmp x3, x4
    b.hs Ldenali_park
    ubfx x9, x1, #30, #8
    ldr x10, [x0, x9, lsl #3]
    orr x11, x3, #3
    cmp x10, x11
    b.ne Ldenali_park
    ubfx x9, x1, #21, #9
Ldenali_l2:
    ldr x10, [x3, x9, lsl #3]
    cmp x10, x8
    b.ne Ldenali_park
    add x8, x8, x5
    add x1, x1, x5
    subs x7, x7, #1
    b.eq Ldenali_root_done
    add x9, x9, #1
    cmp x9, #512
    b.lo Ldenali_l2
    b Ldenali_l1
Ldenali_root_done:
    cmp x0, x25
    b.ne Ldenali_both_done
    add x0, x0, #1, lsl #12
    mov x1, x22
    b Ldenali_root
Ldenali_both_done:
    cmp x2, x3
    b.ne Ldenali_park
    mrs x9, SCTLR_EL1
    tbnz x9, #0, Ldenali_park
    mov x9, x27
    mov x11, x28
