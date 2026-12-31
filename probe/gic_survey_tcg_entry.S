/* Diskless virt wrapper: only synthesizes the OLED boot_args guard. */
.text
.global _start
_start:
  mrs x1, sctlr_el1
  orr x1, x1, #2 // test-only: make the misaligned load a synchronous data abort
  msr sctlr_el1, x1
  isb
#ifdef DENALI_TIMER_TC_ENTRY
  ldr x0, =0x080a0000
#ifndef DENALI_TIMER_TC_WAKER
  ldr w1, [x0, #0x14]
  bic w1, w1, #2
  str w1, [x0, #0x14]         // virtual fixture setup only
  dsb sy
  mov w2, #0x100000
1:
  ldr w1, [x0, #0x14]
  tbz w1, #2, 2f
  subs w2, w2, #1
  b.ne 1b
  b .
2:
#endif
#ifdef DENALI_TIMER_TC_GROUP
  // Diskless DWELL comparison only. Leave the distributor and PPI enables
  // off; witness the raw distributor view and group setup in the trace.
  mov x2, #0x08000000
  ldr w1, [x2]
  ldr w1, [x2, #4]
  mov x2, #0x080b0000
#if DENALI_TIMER_TC_GROUP == 1
  mov w1, #0xffff0000
#elif DENALI_TIMER_TC_GROUP == 0
  mov w1, #0
#else
#error Expected a single-state QEMU PPI group
#endif
  str w1, [x2, #0x80]
  dsb sy
  ldr w1, [x2, #0x80]
#endif
#if defined(DENALI_TIMER_TC_BUSY) || defined(DENALI_TIMER_TC_PENDING) || defined(DENALI_TIMER_TC_ACTIVE) || defined(DENALI_TIMER_TC_EDGE) || defined(DENALI_TIMER_TC_OTHER)
  add x0, x0, #0x10000        // one SGI/PPI frame, even for combined fixtures
#endif
#ifdef DENALI_TIMER_TC_BUSY
  mov w1, #(1 << 27)
  str w1, [x0, #0x100]        // ISENABLER0: PPI27 enabled
  dsb sy
#endif
#ifdef DENALI_TIMER_TC_PENDING
  mov w1, #(1 << 27)
  str w1, [x0, #0x200]        // ISPENDR0: PPI27 pending
  dsb sy
#endif
#ifdef DENALI_TIMER_TC_OTHER
  mov w1, #(1 << 28)
  str w1, [x0, #0x200]        // QEMU only: unrelated, persistent pending PPI28
  dsb sy
#endif
#ifdef DENALI_TIMER_TC_ACTIVE
  mov w1, #(1 << 27)
  str w1, [x0, #0x300]        // ISACTIVER0: PPI27 active
  dsb sy
#endif
#ifdef DENALI_TIMER_TC_EDGE
  mov w1, #(1 << 23)
  str w1, [x0, #0xc04]        // ICFGR1: PPI27 edge-triggered
  dsb sy
#endif
#ifdef DENALI_TIMER_TC_MATRIX
  // QEMU-only: four deliberately different masks, no CPU interface delivery.
  ldr x0, =0x080b0000
  mov w1, #0x89210000
  str w1, [x0, #0x80]
  mov w1, #0x40020000
  str w1, [x0, #0x100]
  mov w1, #0x20040000
  str w1, [x0, #0x200]
  mov w1, #0x10100000
  str w1, [x0, #0x300]
  dsb sy
#endif
#ifdef DENALI_TIMER_TC_ICC
  // Diskless fixture only. Set an asymmetric priority word so a wrong
  // PPI byte lane cannot pass. DAIF remains masked even in the HPPIR case.
  msr daifset, #15
  mov x0, #0x080b0000
  mov w1, #0x2010
  movk w1, #0x8040, lsl #16
  str w1, [x0, #0x418]
  mov w1, #(1 << 27)
  str w1, [x0, #0x80]
  dsb sy
  mov x1, #0xd0
  msr icc_pmr_el1, x1
  mov x1, #1
  msr icc_igrpen1_el1, x1
#ifdef DENALI_TIMER_TC_BPR
  // Separate diskless control only; the field page never writes an ICC register.
  mov x1, #6
  msr icc_bpr1_el1, x1
  isb
#elif defined(DENALI_TIMER_TC_ECHO)
  // Nonzero EOImode in a diskless fixture only, before marker entry.
  mov x1, #2
  msr icc_ctlr_el1, x1
  isb
#endif
#ifdef DENALI_TIMER_TC_FORWARD
  mov x0, #0x08000000
  mov w1, #0x52
  str w1, [x0]
  dsb sy
#endif
  isb
#endif
#ifdef DENALI_TIMER_TC_TWO_STATE
  // QEMU-only two-state virt: verify a nonzero Group 1NS mask at reset EL3,
  // then run the same marker as every other case at Non-secure EL1.
  msr daifset, #15
  mrs x1, CurrentEL
  cmp x1, #12
  b.ne .
  mov x0, #0x080b0000
  mov w1, #(1 << 27)
  str w1, [x0, #0x80]
  dsb sy
  ldr w2, [x0, #0x80]
  cmp w2, w1
  b.ne .
  ldr w2, [x0, #0x200]         // Secure PPI28 set by the OTHER fixture
  cmp w2, w1, lsl #1
  b.ne .
  mrs x1, scr_el3
  orr x1, x1, #(1 << 10)       // AArch64 EL1
  orr x1, x1, #1               // Non-secure
  msr scr_el3, x1
  mov x1, #0x3c5               // EL1h with DAIF masked
  msr spsr_el3, x1
  adr x1, .Lns_el1
  msr elr_el3, x1
  eret
.Lns_el1:
#endif
#ifdef DENALI_TIMER_TC_DUE
  mov x1, #0                   // QEMU fixture only: comparator already expired
  msr cntv_cval_el0, x1
#ifdef DENALI_TIMER_TC_MASKED
  mov x1, #3
#else
  mov x1, #1
#endif
#elif defined(DENALI_TIMER_TC_CNTV)
  ldr x1, =0x7fffffffffffffff
  msr cntv_cval_el0, x1        // far-future compare so enabling does not assert
  mov x1, #1
#else
  ldr x1, =0x12345678
  msr cntv_cval_el0, x1
  mov x1, #2
#endif
  msr cntv_ctl_el0, x1
  isb
#endif
  ldr x0, =0x41008000
  ldr w1, =0x00020002
  str w1, [x0]
  ldr x1, =0x41004000
  str x1, [x0, #0x10]
  ldr x1, =0x180000000
  str x1, [x0, #0x18]
  mov x1, #0x42000000
  str x1, [x0, #0x28]
  mov x1, #1
  str x1, [x0, #0x30]
  mov x1, #11520
  str x1, [x0, #0x38]
  mov x1, #2880
  str x1, [x0, #0x40]
  mov x1, #1920
  str x1, [x0, #0x48]
  mov x1, #32
  str x1, [x0, #0x50]
#ifdef DENALI_PAIR_TC_RECORD
  // Simulated handoff record, no timer, GIC or interrupt setup.
  msr daifset, #15
  adr x1, .Lpair_record
  sub x2, x0, #1, lsl #12
  .rept 4
    ldp x3, x4, [x1], #16
    stp x3, x4, [x2], #16
  .endr
  dsb sy
#endif
  ldr x1, =0x40080200
  br x1
#ifdef DENALI_PAIR_TC_RECORD
  .balign 8
.Lpair_record:
  .incbin "pair.bin"
#endif
