/* Freestanding QEMU virt control, no XNU or Denali hardware assumptions. */
.macro psci_call
#ifdef PSCI_SMC
    smc #0
#else
    hvc #0
#endif
.endm

.text
.global _start
_start:
    mrs x0, mpidr_el1
    ldr x4, =0xff00ffffff
    tst x0, x4
    b.ne fail_primary
    /* Negative controls: neither Denali target affinity is a virt CPU. */
    ldr w0, =0xc4000003
    mov x1, #0x100
    adr x2, secondary
    mov x3, #0x1234
    psci_call
    cmn w0, #2
    b.ne fail_negative
    ldr w0, =0xc4000003
    mov x1, #0x10000
    adr x2, secondary
    mov x3, #0x1234
    psci_call
    cmn w0, #2
    b.ne fail_negative
    adr x0, invalid_ok
    bl puts

    ldr w0, =0xc4000003
    mov x1, #1
    adr x2, secondary
    mov x3, #0x5678
    psci_call
    cbnz w0, fail_on
    adr x0, accepted
    bl puts

    adr x5, observed
    mrs x6, cntpct_el0
    mrs x7, cntfrq_el0
    add x6, x6, x7
1:  ldar x0, [x5]
    cbnz x0, 2f
    mrs x7, cntpct_el0
    cmp x7, x6
    b.lo 1b
    adr x0, timeout
    b finish
2:  cmp x0, #1
    adr x0, observed_ok
    b.eq finish
    adr x0, bad_secondary
    b finish

secondary:
    /* Firmware gives CPU_ON's context ID to the secondary in x0. */
    mrs x1, mpidr_el1
    ldr x2, =0xff00ffffff
    and x1, x1, x2
    mov x2, #0x5678
    cmp x0, x2
    b.ne 3f
    cmp x1, #1
    b.ne 3f
    mov x0, #1
    b 4f
3:  mov x0, #2
4:  adr x1, observed
    stlr x0, [x1]
park:
    wfe
    b park

fail_primary:
    adr x0, bad_primary
    b finish
fail_negative:
    adr x0, bad_negative
    b finish
fail_on:
    adr x0, bad_on
finish:
    bl puts
    ldr w0, =0x84000008  /* PSCI SYSTEM_OFF; simulator only */
    psci_call
    b park

puts:
    mov x2, #0x9000000  /* PL011 UART0 */
5:  ldrb w1, [x0], #1
    cbz w1, 7f
6:  ldr w3, [x2, #0x18]
    tbnz w3, #5, 6b
    str w1, [x2]
    b 5b
7:  ret

invalid_ok:    .asciz "VIRT INVALID_AFFINITY REJECTED\n"
accepted:      .asciz "VIRT CPU_ON ACCEPTED\n"
observed_ok:   .asciz "VIRT SECONDARY MPIDR=1 CONTEXT=5678\n"
timeout:       .asciz "VIRT FAIL TIMEOUT\n"
bad_secondary: .asciz "VIRT FAIL SECONDARY\n"
bad_primary:   .asciz "VIRT FAIL PRIMARY\n"
bad_negative:  .asciz "VIRT FAIL NEGATIVE\n"
bad_on:        .asciz "VIRT FAIL CPU_ON\n"

.data
.balign 8
observed: .quad 0
