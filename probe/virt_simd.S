/* Diskless QEMU virt control, not a hardware or firmware payload. */
#include "simd_check.inc"

.text
.global _start
_start:
    mrs x0, CurrentEL
    cmp x0, #4
    b.ne fail
    msr daifset, #15
    adr x0, vectors
    msr vbar_el1, x0
    mrs x0, cpacr_el1
    bic x0, x0, #(3 << 20)
#ifndef TRAP_CONTROL
    orr x0, x0, #(3 << 20)
#endif
    msr cpacr_el1, x0
    isb
simd_first:
    simd_check fail
    adr x0, pass_msg
    b finish

.balign 2048
vectors:
.rept 16
    b exception
    .balign 128
.endr
exception:
    mrs x1, esr_el1
    ubfx x1, x1, #26, #6
    cmp x1, #7
    b.ne fail
    mrs x1, elr_el1
    adr x2, simd_first
    cmp x1, x2
    b.ne fail
    adr x0, trap_msg
    b finish
fail:
    adr x0, fail_msg
finish:
    mov x1, #0x09000000  // virt PL011; never used on hardware
1:  ldrb w2, [x0], #1
    cbz w2, 3f
2:  ldr w3, [x1, #0x18]
    tbnz w3, #5, 2b
    str w2, [x1]
    b 1b
3:  ldr w3, [x1, #0x18]
    tbnz w3, #3, 3b
    mov w0, #8
    movk w0, #0x8400, lsl #16  // PSCI SYSTEM_OFF, virt only
    hvc #0
4:  wfe
    b 4b
pass_msg: .asciz "SIMD PASS both lanes\n"
trap_msg: .asciz "SIMD TRAP EC=07 at first instruction\n"
fail_msg: .asciz "SIMD FAIL\n"
.ltorg
