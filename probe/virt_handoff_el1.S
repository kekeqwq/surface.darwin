/* AArch64 QEMU virt ELF only. No UEFI, storage or arguments. */
#ifndef HANDOFF_EL1_INDEX
#error missing diskless test selector
#endif
#if HANDOFF_EL1_INDEX < 0 || HANDOFF_EL1_INDEX > 34
#error unknown diskless test selector
#endif
.text
.global _start, handoff_selection, receiver_off
_start:
    msr daifset, #15
    mov x1, #0x44000000
    mov sp, x1
    bl handoff_entry
1:  wfi
    b 1b

/* Distinct PC from the original cycle_hvc. Receiver only; never reset here. */
receiver_off:
    movz w0, #8
    movk w0, #0x8400, lsl #16
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    hvc #0
    b 1b

.section .rodata
.p2align 2
handoff_selection:
    .word HANDOFF_EL1_INDEX
