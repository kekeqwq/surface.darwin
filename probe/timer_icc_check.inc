/* ICC: post-EBS CPU0 readback, never an acknowledge. The existing ROUTE
 * prefix produced w26 (entry, CTLR, TYPER), w4[11] (group) and w6 (D.RWP).
 * No ICC write even if SRE is clear. Only the 6 guarded MRS instructions
 * below contribute to the completion count. Preserve x19..x21 and w26. */
#if !defined(DENALI_TIMER_ROUTE) || defined(DENALI_TIMER_MASK) || defined(DENALI_TIMER_CLEAR)
#error ICC requires the read-only ROUTE survey
#endif
#if !defined(DENALI_GIC_TC) && (defined(DENALI_ICC_ABORT) || defined(DENALI_ICC_NO_SRE) || defined(DENALI_ICC_NO_GIC))
#error Injected ICC outcomes are for the diskless test wrapper only
#endif
  tbz w26, #12, .Lprobe_context  // require observed affinity routing, CTLR[4]
  ubfx w4, w4, #11, #1
  lsl w4, w4, #24               // row 3: IGROUPR0[27]
  orr w4, w4, w6, lsl #25       //        GICD_CTLR.RWP
  ldr w2, [x0]                  // GICR_CTLR, not the SGI/PPI frame
  ubfx w2, w2, #3, #1
  orr w4, w4, w2, lsl #26       //        GICR_CTLR.RWP
  ldr w2, [x1, #0x418]          // IPRIORITYR6 for PPIs 24-27
  lsr w5, w2, #24               // row 2: priority byte for 27
  mrs x2, id_aa64pfr0_el1
  ubfx w2, w2, #24, #4
#ifdef DENALI_ICC_NO_GIC
  mov w2, #0
#endif
  orr w5, w5, w2, lsl #24
  mov w6, #0x20000000           // row 3 bits 29..31: completed ICC reads
  mov w0, #3                    // yellow: guard stopped without enabling anything
  cmp w2, #1
  ccmp w2, #3, #4, ne
  b.ne .Licc_done
  dsb sy
  isb
timer_icc_reads:
  mrs x2, icc_sre_el1
#ifdef DENALI_ICC_NO_SRE
  bic w2, w2, #1
#endif
  bfi w5, w2, #28, #3
  add w4, w4, w6
  tbz w2, #0, .Licc_done
  mrs x2, icc_pmr_el1
  bfi w5, w2, #8, #8
  add w4, w4, w6
#ifdef DENALI_ICC_ABORT
  ldur x17, [x1, #1]            // test-only synchronous fault after 2 reads
#endif
  mrs x2, icc_rpr_el1
  bfi w5, w2, #16, #8
  add w4, w4, w6
  mrs x2, icc_igrpen1_el1
  bfi w5, w2, #31, #1
  add w4, w4, w6
  mrs x2, icc_ctlr_el1
  bfi w4, w2, #27, #2           // CBPR, EOImode
  add w4, w4, w6
#ifdef DENALI_TIMER_BPR
#ifdef DENALI_TIMER_ECHO
  // Positive control at the BPR fault site. Only op2 changes. Keep the
  // first CTLR in x2 and display the repeat's low three bits separately.
  mrs x3, icc_ctlr_el1
#else
  // The SYNDROME boot faulted at HPPIR1. BPR1 is configuration, not
  // interrupt identity. Keep CTLR in x2; count only the six MRS slots.
  mrs x3, icc_bpr1_el1
#endif
  bfi w4, w3, #21, #3
  add w4, w4, w6
timer_icc_end:
  bfi w4, w2, #0, #21           // duplicate CTLR bits 0:1 for row validation
#else
  mrs x2, icc_hppir1_el1        // non-acknowledging, unlike ICC_IAR1_EL1
  bfi w4, w2, #0, #24
  add w4, w4, w6
timer_icc_end:
#endif
  mov w0, #0                    // green: complete register sequence only
.Licc_done:
