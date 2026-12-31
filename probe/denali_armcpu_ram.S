/* Single-core QEMU virt only. Code and the entire model are in guest RAM.
 * The two exercises are independent. Never call mapGic or touch a GIC. */
.text
.global _start
_start:
    msr daifset, #15
    mrs x9, CurrentEL
    cmp x9, #4
    b.ne .

    /* Version decision only. Each landing pad records the branch outcome.
     * The six instructions from mov w8,#0xffe8 through b.ne are original. */
    mov x19, #0
    mov x20, #0x42090000
    mov x21, #0x420a0000
    mov x22, #0xffe8
.Lversions:
    add x9, x20, x19, lsl #3
    ldr w9, [x9]
    str w9, [x21, x22]
    mov x0, x21
    bl version
    add x9, x20, x19, lsl #3
    str w0, [x9, #4]
    add x19, x19, #1
    cmp x19, #512
    b.ne .Lversions

    /* Each lane holds a register model and a separate minimal object with
     * the distributor base at offset 0xd8. Each call uses the complete body. */
    mov x19, #0
    mov x20, #0x42000000
.Lcall:
    add x0, x20, #0x400
    bl distributor
    str w0, [x20, #0x300]
    add x20, x20, #0x1000
    add x19, x19, #1
    cmp x19, #LANES
    b.ne .Lcall
    dsb sy
    mov x8, #0x420b0000
    mov w9, #0x6b31
    str w9, [x8]
    dsb sy
.Lpark:
    wfe
    b .Lpark

.org 0x200
distributor:
    .incbin "dist.bin"
.org 0x400
version:
    .incbin "version.bin"
.org 0x418
    mov w0, #1
    ret
.org 0x4a4
    mov w0, #0
    ret
.section .arena,"aw"
    .incbin "initial.bin"
