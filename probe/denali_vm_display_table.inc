// Still MMU off. Pool pages 6-8: a display-only TTBR0 root, initially empty.
    ldr x3, [x20, #0x28]
    ldr x4, [x20, #0x38]
    cmp x14, #115
    b.eq Ldisplay_denali
    mov x5, #0x7c7a0000
    mov x6, #3200
    b Ldisplay_geometry
Ldisplay_denali:
    mov x5, #0xe4800000
    mov x6, #11520
Ldisplay_geometry:
    cmp x3, x5
    b.ne Lnarrow_stop
    cmp x4, x6
    b.ne Lnarrow_stop
    add x3, x3, x4, lsl #6
    lsr x4, x4, #6
    add x0, x25, #6, lsl #12
    add x1, x25, #7, lsl #12
    add x2, x25, #8, lsl #12
    orr x5, x1, #3
    str x5, [x0]
    orr x5, x2, #3
    str x5, [x1, #4000] // TTBR0 VA 0x3e800000, no normal RAM entries
    mov x5, #0x40f     // Device, MAIR AttrIndx 3, AF, L3 page
    orr x5, x5, #0x60000000000000
    orr x5, x5, x3
Ldisplay_pte:
    str x5, [x2], #8
    add x5, x5, #1, lsl #12
    subs x4, x4, #1
    b.ne Ldisplay_pte
    dsb sy
