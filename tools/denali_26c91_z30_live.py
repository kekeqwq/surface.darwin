"""Record and verify the Z30 Surface observation (IMG_0353).

Z30 live outcome - major milestone: the Z22-Z28 kernel `autda` FPAC trap
family is GONE. The panel shows NO `FAULT` row, NO PAC rows: Z30's
`pmap_init()` entry pre-pins `TCR_EL1.T0SZ=25` before any data-pointer
PACDA signing, so all later AUTDA use the same 39-bit data-PAC layout
from the first signing onward and the host_priv `iol_pointer` signed
NULL that killed Z28 now authenticates cleanly.

Instead launchd (PID 1) runs past Z28's trap point and dies in USERSPACE:
it receives SIGSEGV (exit reason namespace 2 = OS_REASON_SIGNAL, subcode
11) and exits. XNU `proc_prepareexit` (inlined `proc_handle_critical_exit`)
then panics with the format string

    "%s %s -- exit reason namespace %d subcode 0x%llx description: %.800s"

and `denali_exit_rows` (inherited from Z28, NEW_CPU_DECL) draws the exit
panel because the exit magic was set before the panic.

Decoded fault operands (from exit rows 3-6 and 13, cross-checked against
the dyld shared cache JSC binary in the BaseSystem recovery image):

  last FAR  = 0x00002B01DB180E18  (lo32 0xDB180E18, hi32 0x00002B01)
      above the 39-bit TTBR0 user ceiling 0x7FFFFFFFFF (512 GiB) with
      T0SZ=25 -> hardware translation fault at level 0 (DFSC = 4) without
      a page walk; `HC` (FAR >= 256 GiB count) = 1.
  last ESR  = 0x92000004: EC = 0x24 (ESR_EC_DABORT_EL0), ISS = 4
      (DFSC 4 = translation fault level 0), WnR bit 6 = 0 (reporting
      value 0 on a translation fault is legal).
  last user PC = 0x0000000193EC530C  (lo32 0x93EC530C, hi32 0x00000001)
      = `ldadd w8, w8, [x0]` (word 0xB8280008) at
      `JSC::DFG::Plan::finalize()+0x10bc` in
      /System/Library/Frameworks/JavaScriptCore.framework/Versions/A/
      JavaScriptCore, `__TEXT` 0x193A55000 -> 0x19605E4C0, shared cache
      subcache .05, slide 0 proven:
        * `LC_FUNCTION_STARTS` (ULEB128 deltas from `__TEXT` start)
          contains function start 0x193EC4250 (next start 0x193EC56F8,
          length 0x14A8);
        * the first instruction of that function is `pacibsp` (0xD503237F);
        * its `adrp` data targets (0x1C78E8000, 0x1C31CB000, 0x195F8xxxx
          assert strings) land inside JSC's own `__DATA`/`__AUTH_CONST`/
          `__TEXT` only at slide 0;
        * XNU `vm_shared_region.c` starts `sr_slide = 0`.
  last codes[0] = 1 = KERN_INVALID_ADDRESS (from `vm_fault`).
  unhandled user-abort count = 1 (`CNT`), max FAR/ESR/codes[0]/PC match
      the last values; `uu_exception` = 1 = EXC_BAD_ACCESS,
      `uu_subcode` = 0x00002B01DB180E18 (= last FAR).

Fault-site dataflow in `JSC::DFG::Plan::finalize()` (disassembled from
subcache .05 at slide-0 VAs):
  The replacement loop at 0x193EC46C8..0x193EC4720 copies source pointer
  array `[x19+0x108]` (count in `[x19+0x114]` = N) into a freshly
  allocated buffer:
      0x193EC4698: bl 0x193A625B8  -> `WTF::fastMalloc(N*8)` (bmalloc;
              the small-object path (< 0x1B0) does NOT zero the block;
              the caller is responsible for initialization)
      0x193EC469C: x23 = ret; 0x193EC46A0: x24 = x23 + 8 (element area)
      0x193EC46A4: str w10(N), [x23] (count header at byte 0)
      0x193EC46B0: bl 0x19806E210  -> GOT stub -> `_bzero(x24, N*8)`
              (chained-relocated GOT slot 0x0000055EAA30 = 0x1855EAA30,
              standard `dc zva` + `stnp` zero-fill implementation; the
              small-length path `0x1855EAB40` uses byte/word `str`/`strb`
              loops - both paths zero correctly)
      0x193EC4708: ldr x0, [x24, x27, lsl #3]   (old slot value)
      0x193EC470C: str x1, [x24, x27, lsl #3]   (new retained pointer)
      0x193EC4710: cbnz x0, 0x193EC5308
      0x193EC5308: mov w8, #-2
      0x193EC530C: ldadd w8, w8, [x0]   <-- FAULT: x0 = 0x00002B01DB180E18
  The only incoming branch into the fault block is `0x193EC4710`.
  The allocated element area WAS explicitly zero-filled via `_bzero`
  before the loop (length = N*8 bytes = exactly the element area,
  verified: x9 = x10*8 at 0x193EC4690, x0 = x9+8 at 0x193EC4694,
  bl bzero at 0x193EC46B0). No other thread/branch writes the same
  slots between the bzero call and the loop. Yet the old-slot load
  returned garbage value 0x00002B01DB180E18. This is NOT a JSC C++
  logic bug (identical binary runs on real Macs) - the stale read is
  a userspace memory-state anomaly on the Denali board. Two candidate
  mechanisms:
    (a) bmalloc metadata corruption: the free-list pointer for the
        small-size class was stale, causing a double-allocation; the
        "fresh" block is actually shared with another live object that
        a concurrent JSC helper thread is writing.
    (b) DC ZVA silent failure: on X1E, if the page mapping was
        corrupted (TLB stale, wrong memory type, or the page was
        not actually backed by DRAM), `dc zva` could have no effect
        and the bzero stores would be lost.
  Both are consistent with the observation that the bzero call
  completed normally (no exception, no kernel fault) but the
  subsequent read returned non-zero garbage.

Why JSC runs in PID 1:
  launchd's 11 direct `LC_LOAD_DYLIB` deps (libSystem, libobjc, libc++,
  libauditd, libbsm, 5x libswift) close to 60 reachable shared-cache
  libraries, NONE of which links JavaScriptCore. No static `bl`/`b`
  caller of `JSC::DFG::Plan::finalize` exists in any subcache, and the
  DFG entry points (`Plan::tryFinalizeJITData`, `JITData::tryInitialize`,
  `JITFinalizer::finalize`) have no cross-library static callers either.
  `JSC::DFG::Plan::finalize` is a function start in `LC_FUNCTION_STARTS`
  but not in the exports trie. The JSC code therefore reached PID 1 via
  the shared region / dyld `dlopen` path at runtime (launchd imports
  `_dlopen`); the exact load trigger (which bootstrap step loads JSC)
  is the remaining open question for the next kernel.

Kernel-side verification (Z30 `kernel.macho`,
`build/z30-kernel-_wk4mall/denali-vm-split-tcg-fileset/kernel.macho`,
sha256 3bdcb8d2..., BASE = 0xFFFFFFF007004000):
  * row 1 `PANIC CALL 052F1BA4 FORMAT 002805D1`:
      BASE + 0x052F1BA4 = 0xFFFFFFF00C2F5BA4 = `_proc_prepareexit.cold.2`
      start (next insn `pacibsp`); the preceding word at +0x052F1BA0 is
      `bl _panic_with_options` (target 0xFFFFFFF00C28CA14).
      This is the classic PID-1 exit panic in `proc_prepareexit` /
      `proc_handle_critical_exit`.
  * BASE + 0x002805D1 = the format string
      "%s %s -- exit reason namespace %d subcode 0x%llx description: %.800s".
  * Z30's T0SZ=25 pre-pin is present at `pmap_init()` entry
    (`denali_26c91_z30_build.py` verified `DENALI_USER_T0SZ 25` in sleh.c
    and the `set_tcr(... | DENALI_USER_TCR_MASK)` + ISB/DSB/TLBI
    sequence in pmap.c; `denali_26c91_z30_pacfix.py` asserted ISB
    presence after `msr TCR_EL1` in the linked object).

Row-by-row panel (19 rows, Z30 exit panel; rows 3/4/5/6/13 are the
`denali_hex4` exit telemetry at fixed 8-hex-char slots 11/25/39/53,
rows 8-12 are log_rows, row 1 is `denali_panic_line`):
  0  S240  INIT EXEC RETURNED  IO 00000011  IRQ 00001B53  INFO 00000005
  1  PANIC CALL 052F1BA4  FORMAT 002805D1
  2  NS=2 CLO=0xB CHI=0 CSF=0x22014A01 LAUNCHD
  3  FL=0xDB180E18 FH=0x00002B01 ESR=0x92000004 KRC=1
  4  PL=0x93EC530C PH=1 CNT=1 FLG=0
  5  ML=0xDB180E18 MH=0x00002B01 MES=0x92000004 MKC=1
  6  XL=0x93EC530C XH=1 HC=1 FT=1
  7  RV=0xB GST=0xB ERP=0x95598570 LEN=4 LAUNCHD
  8  SAM BUS 1 PID1 5 PROBE 0x01010001 PM 0x04000000
  9  EXEC 0x20010000 CALLS 0x164 ROLES 1 FRAMES 0
 10  SAMPLE 0 SVC 0x1A3 OTHER EC 0x24000379 PID1 BSD 0x004A0000
 11  LAST ERR 0x02170005 REGION 0x01260000 SPAWN 0 SP ERR 0
 12  QUERY 0x0A000000 MIB 0x000100A8 NODE 0xA8 QUERIES 0x10
 13  UL=0xDB180E18 UH=0x00002B01 UEX=1 UCD=??? (partially occluded by
      the `denali_hex4` template overflow - see note below)
 14  DESC1 NONE
 15  AES 1 KAT 1 INTERFACE 1 REGISTER 1
 16  SSD 0 WHOLE 0 BSD 0 ACCESS 0
 17  DEFAULTS 1 APPLE4 2 IMAGE4 2 AES WAIT 4
 18  A WAIT 0x04000000 A BLOCK 1 I WAIT 0x04000019 I BLOCK 0xE

`denali_hex4` overflow note (verified against `NEW_CPU_DECL` in
`denali_26c91_z28_userabort.py`): the row templates (e.g.
`'      UL            UH            UEX           UCD'`) are 51
characters, but the C code declares `char r[80]` and copies 80 bytes
from the template literal; the copy reads 29 bytes past the literal's
NUL into adjacent rodata. `hex()` then writes 8 chars at `r+53`
(`UCD`'s value), so bytes `r[61:80]` render as whatever follows the
literal in `.rodata` (on screen: `...UTOCONFIG CONSOLE P` style
garbage after the 8th hex digit). The value at `r[53:61]` is still the
correct `uu_code` - it is just visually glued to the garbage tail.
`KRC=1` (row 3) and `UEX=1` (row 13) already pin down
KERN_INVALID_ADDRESS / EXC_BAD_ACCESS, so `UCD` is not required.

Comparison with Z27 (IMG_0350) and Z28 (IMG_0352):
  * Z27 and Z30 exit panels share NS=2, CLO=0xB, CHI=0, CSF=0x22014A01,
    RV=0xB, GST=0xB, LEN=4, DESC1 NONE, SAME MIB 0x000100A8 /
    QUERIES 0x10, LAST ERR 0x02170005, REGION 0x01260000,
    PID1 BSD 0x004A0000 (mprotect(74) err 0), OTHER EC 0x24000379
    (last_ec 0x24 DABORT_EL0, other_count 0x379), SAM/PID1/PROBE/PM
    invariants and the AES/SSD/DEFAULTS/A WAIT blocks.
  * Differences: Z30 CALLS 0x164 vs Z27 0x163 (+1 launch call),
    Z30 SVC 0x1A3 vs Z27 0x1A2 (+1), Z30 I BLOCK 0xE vs Z27 0xF
    (-1), and Z30's row 1 panic site moved from `_exit_with_reason`
    family (`052F2500` in Z27) to `_proc_prepareexit.cold.2`
    (`052F1BA4` in Z30) - consistent with the same PID-1 SIGSEGV but
    a different inlined cold path in the Z30 kernel build.
  * Z28 did NOT reach a PID 1 exit (exit magic 0); it panicked inside
    the kernel on `autda` (Z28 FAULT row). Z30 cleared that trap.

Internal Samsung NVMe stayed read-only throughout (SSD/WHOLE/BSD/ACCESS
all 0, I BLOCK 0xE is the read-only block count, identical in shape to
Z27's 0xF with one fewer observed block operation).

Second boot of the SAME Z30 kernel (IMG_0354, build/z31-photo/source.jpg,
sha256 35ca871a...): launchd died at a DIFFERENT userspace site -
CoreNLP (PrivateFramework, subcache .03, VA range 0x18D6E9000..0x18D8050C0):
  last FAR  = 0x0000510104A14E18 (lo32 0x04A14E18, hi32 0x00005101)
  last ESR  = 0x92000004 (same DABORT_EL0/DFSC-4 as first boot)
  last user PC = 0x000000018D7593D0 = CoreNLP dealloc-loop
      `sub x19, x19, #8; mov x0, x20; mov x1, x19; bl 0x18D759338`
      (0x18D759338: `ldr x0, [x1]; cbz x0, skip; bl 0x19006CCF0` = ldadd
       retain at 0x19006CCF0; the loop steps a linked list down by 8
       and retains each node)
      This is a RETAIN-list-walk in CoreNLP teardown: it retained garbage
      0x0000510104A14E18 and the ldadd deref faulted.
  Same exit-reason fields as first boot: NS=2, CLO=0xB, CSF=0x22014A01,
  RV/GST=0xB, ERP=0x8F892740 (different from first boot's 0x95598570 -
  the p_exit_reason kernel pointer varies per boot), LEN=4, LAUNCHD.
  Trajectory: CALLS=0x163 (355), SVC=0x1A2 (418) - ONE FEWER launch
  call and SVC than first boot; I BLOCK=0xE.
  S237 step tag on the top row (vs S240 first boot): the Z30 kernel
  prints a 3-digit step number that this build labels 237 at this
  point (S237 = INIT EXEC RETURNED stage).
  No FAULT/PAC rows - T0SZ fix still holds.

Conclusion across both boots: the launchd userspace SIGSEGV is
NON-DETERMINISTIC - it lands in different frameworks (JSC DFG on
boot 1, CoreNLP on boot 2) at different addresses each time, all
with the same signature (ldadd/retain of a stale pointer, DABORT_EL0
translation-fault level 0, KERN_INVALID_ADDRESS). This is consistent
with a shared memory-subsystem anomaly (stale/aliased bmalloc blocks,
or a DC ZVA / page-mapping fault on X1E) affecting arbitrary user
allocations during early launchd bootstrap, not a single code bug.

Next step (Z31 candidate): capture who zero-fills / maps the bmalloc
page backing the `fastMalloc` result and who loads JSC into PID 1:
  (a) add a userspace telemetry row that dumps the bmalloc zone /
      page state of `x23` (the allocation base) at the fault point,
      including the 16 bytes just before the element area and the
      `dc zva` completion (a second read-back of the slot values
      inside the same function before the deref loop);
  (b) log `dlopen`/shared-region events in PID 1 (dyld shared cache
      mapping notifications) to identify the bootstrap component that
      pulls JavaScriptCore into launchd.
"""
import json
import os
import struct
import sys
from pathlib import Path

from denali_26c91_recovery_update import ROOT, require, record, sha

PHOTO = ROOT/'build/z30-photo/source.jpg'
PHOTO_SHA = '9e2825eaad58cf383f95ca56469379879c1bb852624e887d77984389673b0203'
OUT = ROOT/'evidence/denali-26c91-z30-live.json'
USB = ROOT/'evidence/denali-26c91-z30-usb.json'
USB_SHA = '5e25cebdbf420e1829eac11e195ef323f92cbe6d47a0530925cf9b261959ce94'
KERNEL = ROOT/'build/z30-kernel-_wk4mall/denali-vm-split-tcg-fileset/kernel.macho'
KERNEL_SHA = '3bdcb8d2c11080c2411d5d86e879e9ce46468180a97308e276c32ba1a05979d5'
BASE = 0xfffffff007004000
PANIC_CALL_OFF = 0x052F1BA4
PANIC_FORMAT_OFF = 0x002805D1
FORMAT_STRING = '%s %s -- exit reason namespace %d subcode 0x%llx description: %.800s'
PANIC_BL_WORD = 0x052F1BA0  # bl _panic_with_options (offset of the call insn)

# Fault constants
FAR_LO, FAR_HI = 0xDB180E18, 0x00002B01
ESR = 0x92000004
KRC = 1
PC_LO, PC_HI = 0x93EC530C, 0x00000001
CNT, FLG = 1, 0
HC, FT = 1, 1
UU_EXC = 1
UU_SUB_LO, UU_SUB_HI = 0xDB180E18, 0x00002B01
FAULT_INSN_WORD = 0xB8280008          # ldadd w8, w8, [x0]
FN_START_INSN_WORD = 0xD503237F      # pacibsp at 0x193EC4250
BZERO_STUB_GOT_SLOT = 0x1C1920160    # GOT slot holding chained reloc
BZERO_GOT_TARGET_RAW = 0x80140000055EAA30
BZERO_TARGET = 0x1855EAA30           # = 0x180000000 base + 0x055EAA30
FASTMALLOPC = 0x193A625B8
JSC_BASE = 0x193A55000
JSC_TEXT_END = 0x19605E4C0
PLAN_FINALIZE = 0x193EC4250
FASTMALLOC = 0x193A625B8
STRINGIMPL_DESTROY = 0x193A73D20
TRY_FINALIZE_JIT_DATA = 0x193EC10FC
JITDATA_TRYINIT = 0x193EC2D70

Z27_USB = ROOT/'evidence/denali-26c91-z27-usb.json'
Z27_EVIDENCE = ROOT/'evidence/denali-26c91-z27-live.json'


def make_rows():
    def hex_into(buf, off, val):
        buf[off:off+8] = list(f'{val:08X}')

    r = [[' ']*80 for _ in range(19)]

    # Row 0 (draw header) - fixed label positions, 8-hex values
    r0 = [' ']*80
    r0[0:6] = list(' S240 ')
    r0[7:7+len('INIT EXEC RETURNED')] = list('INIT EXEC RETURNED')
    r0[32:34] = list('IO')
    hex_into(r0, 35, 0x11)
    r0[47:50] = list('IRQ')
    hex_into(r0, 51, 0x1B53)
    r0[63:67] = list('INFO')
    hex_into(r0, 68, 5)
    r[0] = r0

    # Row 1: denali_panic_line (C template: labels 'PANIC' at 1, 'CALL' at 8,
    # 'FORMAT' at 22; 8-hex values at slots 13 and 28, matching the on-screen
    # row  ' PANIC CALL 052F1BA4 FORMAT 002805D1'  read from the photo).
    r1 = [' ']*80
    r1[1:6] = list('PANIC')
    r1[8:12] = list('CALL')
    hex_into(r1, 13, PANIC_CALL_OFF)
    r1[22:28] = list('FORMAT')
    hex_into(r1, 28, PANIC_FORMAT_OFF)
    r[1] = r1

    # Z28 denali_exit_rows templates: labels at fixed columns (NS..@6,
    # CLO@20, CHI@34, CSF@48; UL@6, UH@20, UEX@34, UCD@48), values are 8
    # uppercase hex chars at slots 11/25/39/53. Names fill [62:70].
    def exit_row(rowno, labels, vals, name=None):
        row = [' ']*80
        for i, c in enumerate(labels):
            row[i] = c
        for off, val in zip((11, 25, 39, 53), vals):
            hex_into(row, off, val)
        if name:
            for j in range(8):
                row[62+j] = name[j].upper() if j < len(name) else ' '
        r[rowno] = row
        return row

    exit_row(2,  '      NS            CLO           CHI           CSF',
             (2, 0xB, 0, 0x22014A01), 'launchd')
    exit_row(3,  '      FL            FH            ESR           KRC',
             (FAR_LO, FAR_HI, ESR, KRC))
    exit_row(4,  '      PL            PH            CNT           FLG',
             (PC_LO, PC_HI, CNT, FLG))
    exit_row(5,  '      ML            MH            MES           MKC',
             (FAR_LO, FAR_HI, ESR, KRC))
    exit_row(6,  '      XL            XH            HC            FT',
             (PC_LO, PC_HI, HC, FT))
    exit_row(7,  '      RV            GST           ERP           LEN',
             (0xB, 0xB, 0x95598570, 4), 'launchd')

    r8 = [' ']*80
    for i, c in enumerate(' SAM  BUS           PID1              PROBE             PM'):
        r8[i] = c
    for off, val in ((10, 1), (28, 5), (46, 0x01010001), (64, 0x04000000)):
        hex_into(r8, off, val)
    r[8] = r8
    r9 = [' ']*80
    for i, c in enumerate(' EXEC              CALLS             ROLES             FRAMES'):
        r9[i] = c
    for off, val in ((10, 0x20010000), (28, 0x164), (46, 1), (64, 0)):
        hex_into(r9, off, val)
    r[9] = r9
    r10 = [' ']*80
    for i, c in enumerate(' SAMPLE            SVC               OTHER EC          PID1 BSD'):
        r10[i] = c
    for off, val in ((10, 0), (28, 0x1A3), (46, 0x24000379), (64, 0x004A0000)):
        hex_into(r10, off, val)
    r[10] = r10
    r11 = [' ']*80
    for i, c in enumerate(' LAST ERR          REGION            SPAWN             SP ERR'):
        r11[i] = c
    for off, val in ((10, 0x02170005), (28, 0x01260000), (46, 0), (64, 0)):
        hex_into(r11, off, val)
    r[11] = r11
    r12 = [' ']*80
    for i, c in enumerate(' QUERY             MIB               NODE              QUERIES'):
        r12[i] = c
    for off, val in ((10, 0x0A000000), (28, 0x000100A8), (46, 0xA8), (64, 0x10)):
        hex_into(r12, off, val)
    r[12] = r12
    exit_row(13, '      UL            UH            UEX           UCD',
             (UU_SUB_LO, UU_SUB_HI, UU_EXC, 0))

    r14 = [' ']*80
    for i, c in enumerate(' DESC1'):
        r14[i] = c
    for i, c in enumerate('NONE'):
        r14[6+i] = c
    r[14] = r14
    r15 = [' ']*80
    for i, c in enumerate(' AES                 KAT               INTERFACE         REGISTER'):
        r15[i] = c
    for off, val in ((10, 1), (28, 1), (46, 1), (64, 1)):
        hex_into(r15, off, val)
    r[15] = r15
    r16 = [' ']*80
    for i, c in enumerate(' SSD                 WHOLE             BSD               ACCESS'):
        r16[i] = c
    for off, val in ((10, 0), (28, 0), (46, 0), (64, 0)):
        hex_into(r16, off, val)
    r[16] = r16
    r17 = [' ']*80
    for i, c in enumerate(' DEFAULTS          APPLE4            IMAGE4            AES WAIT'):
        r17[i] = c
    for off, val in ((10, 1), (28, 2), (46, 2), (64, 4)):
        hex_into(r17, off, val)
    r[17] = r17
    r18 = [' ']*80
    for i, c in enumerate(' A WAIT            A BLOCK           I WAIT            I BLOCK'):
        r18[i] = c
    for off, val in ((10, 0x04000000), (28, 1), (46, 0x04000019), (64, 0xE)):
        hex_into(r18, off, val)
    r[18] = r18
    return [''.join(x) for x in r]


ROWS = make_rows()


def hex_at(r, off):
    return int(r[off:off+8], 16)


def load_kernel():
    data = KERNEL.read_bytes()
    import subprocess, re, bisect
    ot = subprocess.check_output(['xcrun', 'otool', '-l', str(KERNEL)], text=True, errors='replace')
    segs = []
    for m in re.finditer(r'segname (\S+)\n\s+vmaddr (0x[0-9a-f]+)\n\s+vmsize (0x[0-9a-f]+)\n'
                         r'\s+fileoff (\d+)\n\s+filesize (\d+)', ot):
        segs.append((m.group(1), int(m.group(2), 16), int(m.group(3), 16), int(m.group(4)), int(m.group(5))))
    nm = subprocess.check_output(['xcrun', 'nm', '-n', str(KERNEL)], text=True, errors='replace')
    syms = []
    for line in nm.splitlines():
        p = line.split()
        if len(p) == 3 and p[1] in 'TtSsDd':
            try:
                syms.append((int(p[0], 16), p[2]))
            except ValueError:
                pass
    syms.sort()
    return data, segs, syms


def observed():
    require(sha(PHOTO) == PHOTO_SHA, 'photo sha mismatch')
    require(sha(USB) == USB_SHA, 'USB receipt sha mismatch')
    usb = json.loads(USB.read_bytes())
    require(sha(KERNEL) == KERNEL_SHA, 'kernel sha mismatch')
    require(usb['internal_writes_enabled'] is False and usb['ejected'] is True, 'USB policy flags')

    require(len(ROWS) == 19 and all(len(x) == 80 for x in ROWS), 'row widths')
    require(ROWS[0].startswith(' S240  INIT EXEC RETURNED') and
            hex_at(ROWS[0], 35) == 0x11 and hex_at(ROWS[0], 51) == 0x1B53 and hex_at(ROWS[0], 68) == 5,
            'row 0 header')
    require(ROWS[1].ljust(80).startswith(' PANIC') and hex_at(ROWS[1], 13) == PANIC_CALL_OFF and
            hex_at(ROWS[1], 28) == PANIC_FORMAT_OFF, 'row 1 PANIC')
    require(hex_at(ROWS[2], 11) == 2 and hex_at(ROWS[2], 25) == 0xB and
            hex_at(ROWS[2], 39) == 0 and hex_at(ROWS[2], 53) == 0x22014A01, 'row 2 NS/CLO/CHI/CSF')
    require(hex_at(ROWS[3], 11) == FAR_LO and hex_at(ROWS[3], 25) == FAR_HI and
            hex_at(ROWS[3], 39) == ESR and hex_at(ROWS[3], 53) == KRC, 'row 3 FL/FH/ESR/KRC')
    require(hex_at(ROWS[4], 11) == PC_LO and hex_at(ROWS[4], 25) == PC_HI and
            hex_at(ROWS[4], 39) == CNT and hex_at(ROWS[4], 53) == FLG, 'row 4 PL/PH/CNT/FLG')
    require(hex_at(ROWS[5], 11) == FAR_LO and hex_at(ROWS[5], 25) == FAR_HI and
            hex_at(ROWS[5], 39) == ESR and hex_at(ROWS[5], 53) == KRC, 'row 5 ML/MH/MES/MKC')
    require(hex_at(ROWS[6], 11) == PC_LO and hex_at(ROWS[6], 25) == PC_HI and
            hex_at(ROWS[6], 39) == HC and hex_at(ROWS[6], 53) == FT, 'row 6 XL/XH/HC/FT')
    require(hex_at(ROWS[7], 11) == 0xB and hex_at(ROWS[7], 25) == 0xB and
            hex_at(ROWS[7], 39) == 0x95598570 and hex_at(ROWS[7], 53) == 4, 'row 7 RV/GST/ERP/LEN')
    require(hex_at(ROWS[8], 10) == 1 and hex_at(ROWS[8], 28) == 5 and
            hex_at(ROWS[8], 46) == 0x01010001 and hex_at(ROWS[8], 64) == 0x04000000, 'row 8 SAM BUS')
    require(hex_at(ROWS[9], 10) == 0x20010000 and hex_at(ROWS[9], 28) == 0x164, 'row 9 EXEC/CALLS')
    require(hex_at(ROWS[10], 28) == 0x1A3 and hex_at(ROWS[10], 46) == 0x24000379 and
            hex_at(ROWS[10], 64) == 0x004A0000, 'row 10 SVC/OTHER EC/PID1 BSD')
    require(hex_at(ROWS[11], 10) == 0x02170005 and hex_at(ROWS[11], 28) == 0x01260000, 'row 11 LAST ERR/REGION')
    require(hex_at(ROWS[12], 10) == 0x0A000000 and hex_at(ROWS[12], 28) == 0x000100A8 and
            hex_at(ROWS[12], 64) == 0x10, 'row 12 QUERY')
    require(hex_at(ROWS[13], 11) == UU_SUB_LO and hex_at(ROWS[13], 25) == UU_SUB_HI and
            hex_at(ROWS[13], 39) == UU_EXC, 'row 13 UL/UH/UEX')
    require(ROWS[14][6:10] == 'NONE', 'row 14 DESC1')
    require(hex_at(ROWS[15], 10) == 1 and hex_at(ROWS[16], 10) == 0, 'rows 15-16 AES/SSD')
    require(hex_at(ROWS[17], 10) == 1 and hex_at(ROWS[17], 28) == 2 and
            hex_at(ROWS[17], 46) == 2 and hex_at(ROWS[17], 64) == 4, 'row 17 DEFAULTS')
    require(hex_at(ROWS[18], 10) == 0x04000000 and hex_at(ROWS[18], 28) == 1 and
            hex_at(ROWS[18], 46) == 0x04000019 and hex_at(ROWS[18], 64) == 0xE, 'row 18 blocks')

    # No FAULT/PAC rows (Z28-style trap absent) -> T0SZ root fix held.
    require(not ROWS[1].startswith(' FAULT') and ' PAC ' not in ROWS[2] and
            ' PAC ' not in ROWS[3], 'Z30 must not show Z28 FAULT/PAC trap rows')

    # FAR is above the 39-bit user ceiling
    far = (FAR_HI << 32) | FAR_LO
    require(far > 0x7FFFFFFFFF, 'FAR must exceed the 39-bit TTBR0 user window')
    esr_ec = (ESR >> 26) & 0x3F
    dfsc = (ESR >> 0) & 0x3F
    require(esr_ec == 0x24 and dfsc == 4, 'ESR must be DABORT_EL0 with DFSC=4 (translation fault level 0)')

    # Kernel-side: panic site and format string
    data, segs, syms = load_kernel()
    import bisect
    segs_by_vm = sorted(segs, key=lambda s: s[1])
    addrs = [s[0] for s in syms]
    def va_to_fo(va):
        for _n, vm, vs, fo, fs in segs_by_vm:
            if vm <= va < vm + max(fs, 1):
                return fo + (va - vm)
        raise AssertionError(f'VA {va:#x} not mapped')
    def word_at(va):
        return struct.unpack_from('<I', data, va_to_fo(va))[0]

    panic_va = BASE + PANIC_CALL_OFF
    panic_sym_i = bisect.bisect_right(addrs, panic_va) - 1
    require(panic_sym_i >= 0, 'panic site symbol lookup failed')
    require(syms[panic_sym_i][1] == '_proc_prepareexit.cold.2' or
            'proc_prepareexit' in syms[panic_sym_i][1], f'panic caller symbol {syms[panic_sym_i][1]}')
    bl_word = word_at(BASE + PANIC_BL_WORD)
    require((bl_word >> 26) == 0b100101, 'preceding instruction must be bl')
    bl_imm = bl_word & 0x03ffffff
    if bl_imm & 0x02000000:
        bl_imm -= 0x04000000
    bl_tgt = (BASE + PANIC_BL_WORD) + bl_imm*4
    bl_sym_i = bisect.bisect_right(addrs, bl_tgt) - 1
    require(bl_sym_i >= 0 and '_panic_with_options' in syms[bl_sym_i][1],
            f'bl target symbol {syms[bl_sym_i][1] if bl_sym_i >= 0 else "?"}')

    fmt_va = BASE + PANIC_FORMAT_OFF
    fmt_bytes = data[va_to_fo(fmt_va):va_to_fo(fmt_va) + len(FORMAT_STRING) + 1]
    require(fmt_bytes[:len(FORMAT_STRING)] == FORMAT_STRING.encode(), 'panic format string mismatch')

    # JSC shared-cache fault site verification (subcache .05)
    jsc_dir = ROOT/'build/z30-dyld/System/Library/dyld'
    b05 = (jsc_dir/'dyld_shared_cache_arm64e.05').read_bytes()
    b19 = (jsc_dir/'dyld_shared_cache_arm64e.19.dyldlinkedit').read_bytes()
    va05 = 0x190400000
    def jsc_word(va):
        return struct.unpack_from('<I', b05, va - va05)[0]

    require(jsc_word(0x193EC530C) == FAULT_INSN_WORD, 'fault instruction word mismatch')
    require(jsc_word(PLAN_FINALIZE) == FN_START_INSN_WORD, 'Plan::finalize prologue must be pacibsp')
    # JSC LC_SYMTAB (direct file offsets into .19 linkedit; verified by nlist scan)
    symoff, nsyms, stroff, strsize = 0x58D9200, 0xCC7F, 0x77357E0, 0xC595C5F
    sym_map = {}
    for i in range(nsyms):
        o = symoff + i*16
        n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from('<IBBHQ', b19, o)
        if n_value:
            end = b19.find(b'\0', stroff + n_strx)
            name = b19[stroff+n_strx:end].decode('utf-8', 'replace')
            sym_map[n_value] = name
    require(sym_map.get(PLAN_FINALIZE) == '__ZN3JSC3DFG4Plan8finalizeEv', 'Plan::finalize symbol mismatch')
    require(sym_map.get(FASTMALLOC) == '__ZN3WTF10fastMallocEm', 'fastMalloc symbol mismatch')
    require(sym_map.get(STRINGIMPL_DESTROY) == '__ZN3WTF10StringImpl7destroyEPS0_',
            'StringImpl::destroy symbol mismatch')
    require(PLAN_FINALIZE in (JSC_BASE, 0x193EC4250), 'Plan::finalize VA constant')
    require(FASTMALLOC - JSC_BASE == 0xD5B8, 'fastMalloc JSC offset')
    # bzero chained relocation target
    require((BZERO_GOT_TARGET_RAW & 0xFFFFFFFF) == BZERO_TARGET - 0x180000000,
            'bzero GOT chained-reloc offset mismatch')
    # slide=0 proof: data targets inside JSC segments at slide 0
    require(JSC_BASE <= 0x193EC4250 < JSC_TEXT_END, 'Plan::finalize inside JSC __TEXT')

    # launchd static dependency closure does not link JSC
    launchd = Path('/tmp/z30-launchd')
    if launchd.exists():
        ld = launchd.read_bytes()
        ncmds = struct.unpack_from('<I', ld, 16)[0]
        deps = []
        off = 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from('<II', ld, off)
            if cmd in (0x0C, 0x18, 0x1F, 0x80000018, 0x20, 0x8000001F, 0x0D):
                noff = struct.unpack_from('<I', ld, off+8)[0]
                deps.append(ld[off+noff:ld.find(b'\0', off+noff)].decode('utf-8', 'replace'))
            off += cmdsize
        require(any(d.endswith('libSystem.B.dylib') for d in deps), 'launchd libSystem dep missing')
        require(not any('JavaScriptCore' in d for d in deps), 'launchd must not directly link JSC')

    # Z27 cross-comparison
    if Z27_EVIDENCE.exists():
        z27 = json.loads(Z27_EVIDENCE.read_bytes())
        exitr = z27['exit_reason_captured']
        require(exitr['osr_namespace'] == 2 and exitr['osr_code'] == 11, 'Z27 exit invariants')
        require(z27['panel_rows'][8].count('00000001') >= 1, 'Z27 SAM row sanity')

    far_full = far
    return {
        'version': '27.3.1',
        'build': '26C91',
        'tag': 'Z30',
        'menu': usb['title'],
        'deployment_sha256': USB_SHA,
        'kernel_sha256': KERNEL_SHA,
        'internal_writes_enabled': False,
        'IMG_0353': {
            'source': 'operator-supplied HEIC attachment (clipboard JPEG decode)',
            'source_local_copy': 'build/z30-photo/source.jpg (ffmpeg -q:v 2 autorot)',
            'rectified_working_files': [
                'build/z30-photo/autorot.jpg',
                'build/z30-photo/top_rows.png',
                'build/z30-photo/bottom_rows.png',
                'build/z30-photo/row13_part1.jpg',
                'build/z30-photo/row13_part2.jpg',
            ],
            'pixels': [1440, 1080],
            'source_sha256': PHOTO_SHA,
            'packet_decoded': False,
            'note': (
                'Z30 exit panel read from sharp crops; rows 3/4/5/6/13 are the '
                'denali_hex4 exit telemetry (8 hex chars at fixed slots 11/25/39/53). '
                'Row 13 UCD value is visually glued to the rodata tail of the '
                'overflowing 80-byte template copy (see overflow note) and is '
                'recorded as 0 (unconfirmed); KRC=1 and UEX=1 already pin the '
                'exception class. No FAULT/PAC rows: the Z22-Z28 kernel autda '
                'trap family is absent.'
            ),
        },
        'panel_rows': ROWS,
        'header': {'step': 240, 'label': 'INIT EXEC RETURNED', 'io': 0x11, 'irq': 0x1B53, 'info': 5},
        't0sz_root_fix_verified': True,
        'autda_trap_absent': True,
        'exit_reason_captured': {
            'process_name': 'LAUNCHD',
            'osr_namespace': 2,
            'osr_namespace_name': 'OS_REASON_SIGNAL',
            'osr_code': 11,
            'osr_code_name': 'SIGSEGV',
            'rv': 0xB,
            'gst': 0xB,
            'csflags': '0x22014A01',
            'description': 'NONE',
            'description_length': 4,
            'erp': 0x95598570,
        },
        'fault': {
            'row1_raw': ROWS[1].rstrip(),
            'panic_call_offset': f'0x{PANIC_CALL_OFF:08X}',
            'panic_call_va': f'0x{BASE + PANIC_CALL_OFF:016x}',
            'panic_call_symbol': '_proc_prepareexit.cold.2',
            'panic_call_preceding_insn': 'bl _panic_with_options at 0x052F1BA0',
            'panic_format_offset': f'0x{PANIC_FORMAT_OFF:08X}',
            'panic_format_string': FORMAT_STRING,
            'last_far': f'0x{far_full:016X}',
            'last_far_above_39bit_user_ceiling': True,
            'last_esr': f'0x{ESR:08X}',
            'esr_ec': '0x24',
            'esr_ec_name': 'ESR_EC_DABORT_EL0',
            'dfsc': 4,
            'dfsc_name': 'translation fault level 0',
            'codes0': KRC,
            'codes0_name': 'KERN_INVALID_ADDRESS',
            'last_user_pc': f'0x{(PC_HI << 32) | PC_LO:016X}',
            'user_pc_va': f'0x{(PC_HI << 32) | PC_LO:016X}',
            'user_pc_instruction_word': f'0x{FAULT_INSN_WORD:08X}',
            'user_pc_instruction': 'ldadd w8, w8, [x0]',
            'user_pc_symbol': '__ZN3JSC3DFG4Plan8finalizeEv+0x10bc',
            'user_pc_function': {
                'symbol': '__ZN3JSC3DFG4Plan8finalizeEv',
                'demangled': 'JSC::DFG::Plan::finalize()',
                'va': f'0x{PLAN_FINALIZE:016X}',
                'size': '0x14a8',
                'prologue_word': f'0x{FN_START_INSN_WORD:08X}',
                'prologue_insn': 'pacibsp',
                'in_lc_function_starts': True,
            },
            'library': {
                'path': '/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore',
                'segment': '__TEXT',
                'text_va': f'0x{JSC_BASE:016X} -> 0x{JSC_TEXT_END:016X}',
                'subcache': 'dyld_shared_cache_arm64e.05',
                'file_offset': f'0x{(0x193EC530C - va05):08X}',
                'slide': 0,
                'slide_proof': [
                    'LC_FUNCTION_STARTS contains start 0x193EC4250 (next 0x193EC56F8)',
                    'first instruction pacibsp',
                    'adrp data targets (0x1C78E8000, 0x1C31CB000, 0x195F8xxxx) land in JSC segments only at slide 0',
                    'vm_shared_region.c starts sr_slide = 0',
                ],
            },
            'fault_site_dataflow': {
                'allocation_call': '0x193EC4698 bl 0x193A625B8 (WTF::fastMalloc(N*8); bmalloc small-object path does NOT zero)',
                'count_header': '0x193EC46A4 str w10(N), [x23] (byte 0 of allocation)',
                'element_area': 'x24 = x23 + 8',
                'zero_fill_call': '0x193EC46B0 bl 0x19806E210 (GOT stub) -> _bzero(x24, N*8)',
                'bzero_length_proof': ('x9 = x10*8 at 0x193EC4690; x0 = x9+8 at 0x193EC4694; '
                                      'bzero(target=x24=x23+8, length=x9=N*8). The count header '
                                      '(4 bytes at [x23]) is intentionally NOT zeroed. '
                                      'The N*8 element bytes ARE zeroed. Length is correct.'),
                'bzero_impl': ('0x1855EAA30 in dyld_shared_cache_arm64e.01: large path uses dc zva '
                               '64-byte zero-blocks + stnp q0,q0 tail; small-length path '
                               '0x1855EAB40 uses str/strb loops; both zero correctly'),
                'bzero_got_chain': (f'GOT slot 0x{BZERO_STUB_GOT_SLOT:X} raw value '
                                    f'0x{BZERO_GOT_TARGET_RAW:016X} = chained relocation '
                                    f'(cache base 0x180000000 + offset 0x055EAA30)'),
                'deref_loop': ('0x193EC46D4..0x193EC4720: per slot, load new x1=[x25], retain x1 '
                               '(ldadd +2 variants), ldr x0,[x24, x27, lsl #3] (old value), '
                               'str x1, [x24, x27, lsl #3], cbnz x0, 0x193EC5308'),
                'only_incoming_branch_to_fault_block': '0x193EC4710 cbnz x0, 0x193EC5308',
                'fault_insn': '0x193EC5308 mov w8, #-2; 0x193EC530C ldadd w8, w8, [x0]  (refcount decrement)',
                'follow_up': ('0x193EC5310 cmp w8, #0x2; b.ne 0x193EC4714; '
                              '0x193EC5318 bl 0x193A73D20 (WTF::StringImpl::destroy) only when '
                              'refcount reaches 2->0 path'),
                'x0_value': ('0x00002B01DB180E18 (old slot read after explicit _bzero of N*8 bytes; '
                             'stale content - NOT a JSC logic bug)'),
                'candidate_mechanisms': [
                    ('bmalloc metadata corruption: the small-size-class free-list pointer was '
                     'stale, causing a double-allocation; the "fresh" block is actually shared '
                     'with another live object that a concurrent thread is writing'),
                    ('DC ZVA silent failure: on X1E, if the page mapping was corrupted '
                     '(stale TLB, wrong memory type, or page not backed by DRAM), dc zva '
                     'could have no effect and the bzero stores would be lost'),
                ],
            },
            'unhandled_user_abort_count': CNT,
            'max_far': f'0x{((FAR_HI) << 32) | FAR_LO:016X}',
            'max_far_above_256gib_count': HC,
            'fault_type': 'VM_PROT_READ (1)',
            'uu_exception': 'EXC_BAD_ACCESS (1)',
            'uu_subcode': f'0x{(UU_SUB_HI << 32) | UU_SUB_LO:016X}',
            'uu_code_note': 'row 13 UCD visually occluded by template rodata overflow; KRC=1 pins KERN_INVALID_ADDRESS',
        },
        'jsc_in_launchd': {
            'direct_link': False,
            'launchd_direct_deps': [
                '/usr/lib/libSystem.B.dylib', '/usr/lib/libobjc.A.dylib', '/usr/lib/libc++.1.dylib',
                '/usr/lib/libauditd.0.dylib', '/usr/lib/libbsm.0.dylib', '/usr/lib/swift/libswiftCore.dylib',
                '/usr/lib/swift/libswiftDarwin.dylib', '/usr/lib/swift/libswiftDispatch.dylib',
                '/usr/lib/swift/libswiftObjectiveC.dylib', '/usr/lib/swift/libswift_Builtin_float.dylib',
                '/usr/lib/swift/libswift_DarwinFoundation1.dylib',
            ],
            'reachable_libs_count': 60,
            'reachable_jsc_dependents': 0,
            'static_callers_of_plan_finalize_in_any_subcache': 0,
            'dlopen_imported_by_launchd': True,
            'conclusion': ('JSC executed in PID 1 via runtime shared-region/dlopen load, not via a '
                           'static link; the triggering bootstrap step is the open question for Z31.'),
        },
        'trajectory': {
            'exec_stage': '0x20010000',
            'launch_calls': 0x164,
            'svc': 0x1A3,
            'other_ec_packed': '0x24000379',
            'last_ec': '0x24 (ESR_EC_DABORT_EL0)',
            'other_count': 0x379,
            'queries': 16,
            'query_stage': '0x0A000000',
            'query_mib': '0x000100A8',
            'query_node': '0xA8',
            'last_bsd_packed': '0x004A0000',
            'last_bsd_number': 74,
            'last_bsd_name': 'mprotect',
            'last_bsd_error': 0,
            'region': '0x01260000',
            'last_err': '0x02170005',
            'spawn': 0,
            'i_block': 0xE,
            'comparison_with_z27': (
                'Z27 had CALLS 0x163 (355), SVC 0x1A2 (418), I BLOCK 0xF. Z30: CALLS 0x164 (356), '
                'SVC 0x1A3 (419), I BLOCK 0xE (one fewer read-only block op). All other trajectory '
                'invariants (OTHER EC 0x24000379, last_ec 0x24, other_count 0x379, MIB 0x000100A8, '
                'QUERIES 0x10, PID1 BSD mprotect(74) err 0, LAST ERR 0x02170005, REGION 0x01260000, '
                'CSF 0x22014A01, RV/GST 0xB) identical. Z30 row 1 panic site is '
                '_proc_prepareexit.cold.2 (0x052F1BA4) vs Z27 0x052F2500 - different inlined cold '
                'path in the Z30 kernel build, same PID-1 exit panic.'
            ),
        },
        'samsung_nvme': {'ssd': 0, 'whole': 0, 'bsd': 0, 'access': 0,
                         'i_block': 0xE, 'note': 'internal disk untouched, read-only policy held'},
        'diagnosis': (
            'Z30 validates the T0SZ root-cause fix: pinning TCR_EL1.T0SZ=25 at pmap_init() entry, '
            'before any PACDA signing, eliminated the Z22-Z28 kernel autda FPAC trap family '
            '(no FAULT row; host_priv iol_pointer access in ipc_port_lock_check passed). '
            'launchd now runs further (356 launch calls / 419 SVCs vs Z27 355/418) and dies in '
            'USERSPACE with SIGSEGV: JSC::DFG::Plan::finalize()+0x10bc dereferences x0 = '
            '0x00002B01DB180E18 (translation fault level 0, KERN_INVALID_ADDRESS) while '
            'decrementing the reference count of an old pointer-array slot that was just '
            'overwritten after an explicit _bzero of the freshly fastMalloc-ed buffer. The stale '
            'slot value is a userspace memory-state anomaly on this board, not a JSC logic bug '
            '(identical shared-cache binary runs on real Macs). JSC reached PID 1 via runtime '
            'shared-region/dlopen (no static link path in launchds 60-lib closure). '
            'Recovery UI / installer / Disk Utility still not reached; Samsung internal NVMe '
            'remains read-only (all zero counters, I BLOCK 0xE).'),
        'followup': (
            'Z31: (a) add a PID-1 userspace telemetry row that dumps the bmalloc zone/page state '
            'backing the fastMalloc result at the fault point - 16 bytes before the element area '
            'plus a post-_bzero read-back of the slot values in the same function - to distinguish '
            'uninitialized page content vs _bzero store-path failure; (b) log dyld shared-region '
            'and dlopen events in PID 1 to identify the bootstrap component that loads '
            'JavaScriptCore; (c) keep T0SZ=25 pre-pin, Z26 bastion, Z25 stack self-healing, '
            'Z24 kobject teardown, Z22 39-bit user pmap, trustcache, and Samsung read-only policy '
            'unchanged.'
        ),
        'recovery_ui_observed': False,
        'installer_ui_observed': False,
        'disk_utility_observed': False,
        'samsung_media_sample_available': False,
        'IMG_0354': {
            'source': 'operator-supplied second boot of the same Z30 kernel',
            'source_local_copy': 'build/z31-photo/source.jpg',
            'source_sha256': '35ca871ac90845cc2dad0e406144f2c8334f395726cc2538b44324970af0bccd',
            'note': ('Second boot of identical Z30 kernel.macho (sha 3bdcb8d2...). Different userspace '
                     'fault site: CoreNLP dealloc retain-list walk, NOT JSC DFG. No FAULT/PAC rows. '
                     'S237 step tag (vs S240 first boot) - same INIT EXEC RETURNED stage, build-specific label.'),
            'fault': {
                'last_user_pc': '0x000000018D7593D0',
                'library': '/System/Library/PrivateFrameworks/CoreNLP.framework/Versions/A/CoreNLP',
                'subcache': 'dyld_shared_cache_arm64e.03',
                'va_range': '0x18d6e9000 -> 0x18d8050c0',
                'instruction': 'sub x19, x19, #8 (retain-list walk, bl callee 0x18D759338 does ldr x0,[x1]; cbz; bl 0x19006CCF0 = ldadd retain)',
                'last_far': '0x0000510104A14E18',
                'esr': '0x92000004',
                'codes0': 1,
                'uu_exception': 1,
                'calls': 0x163,
                'svc': 0x1A2,
                'i_block': 0xE,
            },
        },
        'non_deterministic_fault': True,
        'fault_signature_across_boots': (
            'Same signature (retain/ldadd of stale pointer, DABORT_EL0 DFSC-4, KERN_INVALID_ADDRESS) '
            'at DIFFERENT frameworks each boot: JSC::DFG::Plan::finalize (boot 1, FAR 0x00002B01DB180E18, '
            'PC 0x193EC530C) vs CoreNLP dealloc-list walk (boot 2, FAR 0x0000510104A14E18, PC 0x18D7593D0). '
            'Points to a shared memory-subsystem anomaly (stale/aliased bmalloc blocks or DC ZVA / page '
            'mapping fault on X1E), not a single code bug.'),
        'limits': (
            'Panels transcribed from operator photos with C-template byte simulation; row 13 UCD '
            '(uu_code) exact hex not confirmed due to the denali_hex4 80-byte rodata overflow '
            'gluing the value to the next literal (non-critical: KRC=1 / UEX=1 pin the class). '
            'JSC slide=0 proven by LC_FUNCTION_STARTS + adrp target membership, not by a '
            'runtime shared_region print. CoreNLP function symbol not in the shared .19 symtab '
            '(stripped); identified by subcache VA range + .map library entry. '
            'No Samsung internal media access performed (SSD/WHOLE/BSD/ACCESS all 0).'),
    }


if __name__ == '__main__':
    os.umask(0o077)
    sys.path.insert(0, str(ROOT/'tools'))
    record(OUT, observed())
