/* SYNDROME changes the two synchronous vector branches, not the ICC
 * instruction stream. Only an ELR within that stream gets the cyan layout.
 * No faulting memory read, instruction fetch via ELR, return or retry. */
#if !defined(DENALI_TIMER_ICC) || !defined(DENALI_TIMER_PROBE_MARKER)
#error SYNDROME requires the guarded ICC survey
#endif
timer_syndrome_sync:
  mrs x23, elr_el1
  adr x24, timer_icc_reads
  adr x25, timer_icc_end
  cmp x23, x24
  b.lo timer_probe_sync
  cmp x23, x25
  b.hs timer_probe_sync
  sub x23, x23, x24

  // w26 (entry/CTLR/TYPER) and w4[31:24] (count and flags) stay intact.
  // No HPPIR1 result is valid here, even if the fault followed its MRS.
  bfi w4, w23, #0, #8           // byte offset from timer_icc_reads
  lsr w24, w5, #8
  bfi w4, w24, #8, #8           // PMR, only valid after completion 2
  lsr w24, w5, #24
  bfi w4, w24, #16, #8          // GIC, SRE and IGRPEN1; respect count
  mrs x5, esr_el1               // replace second row with ESR[31:0]
  mov w0, #5
  b timer_probe_show
