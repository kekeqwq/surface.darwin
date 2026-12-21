// MMU on; validate active translations in both roots, without loading any
// boundary byte. x0 (virtual boot args), x20/x22/x23 and LR remain intact.
    mov x9, #0x8000
    movk x9, #0xa87, lsl #16
    mov x10, #0x48000000
    add x10, x10, #4, lsl #12
    cmp x23, x10
    b.eq Ltranslation_size
    movk x9, #0xe87, lsl #16
Ltranslation_size:
    mov x10, x23
Ltranslation_root:
    at s1e1r, x10
    isb
    mrs x11, PAR_EL1
    tbnz x11, #0, Ltranslation_fail
    and x11, x11, #0xfffffffff000
    cmp x11, x23
    b.ne Ltranslation_fail
    add x12, x10, x9
    sub x13, x12, #1, lsl #12
    at s1e1r, x13
    isb
    mrs x11, PAR_EL1
    tbnz x11, #0, Ltranslation_fail
    and x11, x11, #0xfffffffff000
    add x13, x23, x9
    sub x13, x13, #1, lsl #12
    cmp x11, x13
    b.ne Ltranslation_fail
    at s1e1r, x12
    isb
    mrs x11, PAR_EL1
    tbz x11, #0, Ltranslation_fail
    sub x12, x10, #1, lsl #12
    at s1e1r, x12
    isb
    mrs x11, PAR_EL1
    tbz x11, #0, Ltranslation_fail
    cmp x10, x23
    b.ne Ltranslation_ready
    mov x10, x22
    b Ltranslation_root
Ltranslation_fail:
    wfe
    b Ltranslation_fail
.globl _denali_narrow_verified
_denali_narrow_verified:
Ltranslation_ready:
    nop
