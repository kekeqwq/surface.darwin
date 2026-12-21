// Before enabling translation, reuse pool page 14 only AFTER discarding
// every other KVA L1 slot. It used to cover the end of the Denali window.
// x4 is the checked first KVA L2. No identity mapping for the header pages.
    add x14, x25, #14, lsl #12
    cmp x4, x14
    b.hs Ldenali_park
    mov x15, #512
Lclear_header_l3:
    sub x15, x15, #1
    str xzr, [x14, x15, lsl #3]
    cbnz x15, Lclear_header_l3
    // Read-only EL1 normal pages, AF, PXN + UXN. Map only the pages
    // containing the two Mach-O headers and their load commands.
    mov x15, #0x683
    orr x15, x15, #0x60000000000000
    orr x15, x15, x23
    add x16, x15, #1, lsl #12
    stp x15, x16, [x14, #32]          // slots 4,5 (no preceding 16 KiB)
    add x15, x15, #0x198, lsl #12
    add x16, x15, #1, lsl #12
    str x15, [x14, #3296]             // slots 412,413
    str x16, [x14, #3304]
    ubfx x15, x22, #21, #9
    orr x16, x14, #3
    str x16, [x4, x15, lsl #3]
