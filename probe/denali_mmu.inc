// Diagnostic only. Both roots were checked with translation still disabled.
// Retain only full 2 MiB blocks 1..68 of the allocated head. Drop the first
// block (16 KiB before allocation), tail and all unrelated L1 entries.
.globl _denali_trim_tables
_denali_trim_tables:
    mov x0, x25
    mov x1, x23
    add x12, x25, #2, lsl #12
    add x13, x2, #0                 // KVA last L2, never dereference this value
Ltrim_root:
    ubfx x3, x1, #30, #8
    ldr x4, [x0, x3, lsl #3]
    and x4, x4, #0xfffffffff000
    cmp x4, x12
    b.ne Ldenali_park
    mov x5, #0
    ubfx x6, x1, #21, #9
    add x7, x6, #68
Ltrim_slot:
    cmp x5, x3
    b.eq Ltrim_block
    str xzr, [x0, x5, lsl #3]
Ltrim_block:
    cmp x5, x6
    b.ls Ltrim_zero
    cmp x5, x7
    b.ls Ltrim_next
Ltrim_zero:
    str xzr, [x4, x5, lsl #3]
Ltrim_next:
    add x5, x5, #1
    cmp x5, #512
    b.lo Ltrim_slot
    cmp x0, x25
    b.ne Ltrim_display
    add x0, x0, #1, lsl #12
    mov x1, x22
    // virt: one identity L2; Denali: six. KVA L2 begins immediately after.
    lsr x8, x24, #30
    cmp x8, #0
    csinc x8, x8, xzr, ne
    add x12, x12, x8, lsl #12
    b Ltrim_root
Ltrim_display:
    // Last pool page is unused. Point TTBR0 slot 500 at a device-only L3.
    add x0, x25, #15, lsl #12
    cmp x13, x0
    b.hs Ldenali_park
    add x1, x25, #2, lsl #12
    orr x2, x0, #3
    str x2, [x1, #4000]
    add x3, x27, x28, lsl #6       // physical row 64
    tst x3, #4095
    b.ne Ldenali_park
    lsr x4, x28, #6                // pages in exactly 64 rows
    mov x5, #0x40f                 // AF, AttrIndx=3 (MAIR byte 0), L3 page
    orr x5, x5, #0x60000000000000  // PXN and UXN
    orr x5, x5, x3
Ldisplay_pages:
    str x5, [x0], #8
    add x5, x5, #1, lsl #12
    subs x4, x4, #1
    b.ne Ldisplay_pages
    dsb sy
    // One white 32x32 pre-switch square, separate from the virtual-stage bars.
    add x3, x3, #256
    mov x4, #32
    mov w5, #-1
Lpre_row:
    mov x6, #32
Lpre_pixel:
    sub x6, x6, #1
    str w5, [x3, x6, lsl #2]
    cbnz x6, Lpre_pixel
    add x3, x3, x28
    subs x4, x4, #1
    b.ne Lpre_row
    dsb sy
    b common_start
