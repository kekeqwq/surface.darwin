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
#ifdef PSCI_IRQ
    /* This IRQ control deliberately runs at EL1 on the HVC fixture. */
    mrs x0, CurrentEL
    cmp x0, #4
    b.ne irq_fail
    mov x8, #0x08000000
    mov w9, #0x13
    str w9, [x8]  /* GICD_CTLR: group enables and affinity routing */
    dsb sy
    mov x8, #0x080a0000
    bl irq_init
#endif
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
    b.ne 8f
    adr x0, observed_ok
#ifdef PSCI_IRQ
    bl puts
    adr x5, timer_seen
    bl wait_irq
    adr x0, timer_ok
    bl puts
    adr x5, self_seen
    bl wait_irq
    adr x0, self_ok
    bl puts
    /* Do not send cross-core SGI until the earlier self-SGI is consumed. */
#ifndef SKIP_VIRT_REQUEST
    adr x5, request_armed
    mov x0, #1
    stlr x0, [x5]
    mov x0, #2
    dsb ishst
    msr ICC_SGI1R_EL1, x0
    isb
#endif
    adr x5, peer_seen
    bl wait_irq
    adr x0, request_ok
    bl puts
    adr x5, reply_seen
    bl wait_irq
    adr x0, reply_ok
#endif
    b finish
8:  adr x0, bad_secondary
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
#ifdef PSCI_IRQ
    cmp x0, #1
    b.ne park
    mrs x1, CurrentEL
    cmp x1, #4
    b.ne park
    mov x8, #0x080c0000
    bl irq_init
#ifndef SKIP_VIRT_TIMER
    mrs x0, cntfrq_el0
    lsr x0, x0, #7
    msr cntv_tval_el0, x0
    mov x0, #1
    msr cntv_ctl_el0, x0
    isb
#endif
#endif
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

#ifdef PSCI_IRQ
irq_init:
    adr x9, irq_vectors
    msr VBAR_EL1, x9
    ldr w9, [x8, #0x14]  /* GICR_WAKER */
    bic w9, w9, #2
    str w9, [x8, #0x14]
1:  ldr w9, [x8, #0x14]
    tbnz w9, #2, 1b
    add x8, x8, #0x10, lsl #12 /* SGI frame */
    mov w9, #-1
    str w9, [x8, #0x80]   /* GICR_IGROUPR0: Group 1 */
    mov w9, #0x80
    strb w9, [x8, #0x400]
    strb w9, [x8, #0x41b]
    mov w9, #1
    orr w9, w9, #0x08000000
    str w9, [x8, #0x100]  /* GICR_ISENABLER0: SGI0 and PPI27 */
    dsb sy
    mrs x9, ICC_SRE_EL1
    orr x9, x9, #1
    msr ICC_SRE_EL1, x9
    isb
    mov x9, #255
    msr ICC_PMR_EL1, x9
    mov x9, #1
    msr ICC_IGRPEN1_EL1, x9
    isb
    msr daifclr, #2
    ret

wait_irq:
    mrs x6, cntpct_el0
    mrs x7, cntfrq_el0
    add x6, x6, x7
1:  ldar x0, [x5]
    cmp x0, #1
    b.eq 2f
    mrs x7, cntpct_el0
    cmp x7, x6
    b.lo 1b
    adr x1, self_seen
    cmp x1, x5
    adr x0, self_failed
    b.eq finish
    adr x1, peer_seen
    cmp x1, x5
    adr x0, request_failed
    b.eq finish
    adr x1, reply_seen
    cmp x1, x5
    adr x0, reply_failed
    b.eq finish
irq_fail:
    adr x0, irq_failed
    b finish
2:  ret

/* Current EL IRQ, SP0 and SPx. No handler uses a stack or the foreground registers. */
.balign 2048
irq_vectors:
    b park
.balign 128
    b irq_handler
.balign 128
    b park
.balign 128
    b park
.balign 128
    b park
.balign 128
    b irq_handler
    .space 1404

irq_handler:
    mrs x12, ICC_IAR1_EL1
    mrs x13, mpidr_el1
    and x13, x13, #0xff
    cmp x12, #27
    b.ne 2f
    cmp x13, #1
    b.ne park
    mrs x14, cntv_ctl_el0
    tbz x14, #2, park
    msr cntv_ctl_el0, xzr
    isb
    msr ICC_EOIR1_EL1, x12
    adr x14, timer_seen
    mov x15, #1
    stlr x15, [x14]
#ifndef SKIP_VIRT_SELF_IPI
    /* The requester has not sent anything; first SGI0 on CPU1 is its own. */
    mov x16, #2
    dsb ishst
    msr ICC_SGI1R_EL1, x16
    isb
#endif
    eret
2:  cbnz x12, park
    msr ICC_EOIR1_EL1, x12
    mov x15, #1
    cbz x13, 3f
    cmp x13, #1
    b.ne park
    adr x14, timer_seen
    ldar x16, [x14]
    cbz x16, park
    adr x14, self_seen
    ldar x16, [x14]
    cbnz x16, 4f
    stlr x15, [x14]
    eret
4:  adr x14, request_armed
    ldar x16, [x14]
    cbz x16, park
    adr x14, peer_seen
    stlr x15, [x14]
#ifndef SKIP_VIRT_REPLY
    dsb ishst
    msr ICC_SGI1R_EL1, x15   /* reply to Aff0=0 */
    isb
#endif
    eret
3:  adr x14, peer_seen
    ldar x16, [x14]
    cbz x16, park
    adr x14, reply_seen
    stlr x15, [x14]
    eret

timer_ok:   .asciz "VIRT IRQ CPU=1 PPI=27\n"
self_ok:    .asciz "VIRT IRQ CPU=1 SELF SGI=0\n"
self_failed: .asciz "VIRT FAIL SELF SGI\n"
request_ok: .asciz "VIRT IRQ CPU=1 REQUEST SGI=0\n"
reply_ok:   .asciz "VIRT IRQ CPU=0 REPLY SGI=0\n"
irq_failed: .asciz "VIRT FAIL IRQ\n"
request_failed: .asciz "VIRT FAIL REQUEST SGI\n"
reply_failed:   .asciz "VIRT FAIL RETURN SGI\n"
#endif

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
#ifdef PSCI_IRQ
timer_seen: .quad 0
self_seen:  .quad 0
request_armed: .quad 0
peer_seen:  .quad 0
reply_seen: .quad 0
#endif
