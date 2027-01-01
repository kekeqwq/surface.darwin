"""Z30: corrected Z29 T0SZ=25 pre-sign fix with real ISB/DSB emission (supersedes Z29).

Z29 was built and staged to SanDisk (denali-26c91-z29-usb.json), but machine-code
inspection of _pmap_init caught a toolchain pitfall BEFORE any Surface boot:
Apple clang's AArch64 inline assembler treats ';' as a line-comment delimiter, so
  __asm__ volatile("msr tcr_el1, %0; isb" ...)
emitted ONLY `msr TCR_EL1, x10` and silently dropped `isb` (and `dsb sy; isb` after
`; tlbi ...;`).  Without ISB between MSR TCR_EL1 and subsequent PACDA, TCR change
visibility to PAC field placement is not architecturally guaranteed, which would
corrupt the T0SZ=26 vs 25 self-test comparison.

Z30 replaces every ';' inline-asm separator in the Z29 hook blocks with newline+tab
("\\n\\t") separators (verified in machine code to emit msr; isb; ...; dsb sy; isb).
Z29 tag was never booted on Surface; Z30 uses a fresh menu entry and bundle folder.
All root-cause analysis, slots, flags, panel rows and inherited patches are identical
to denali_26c91_z29_pacfix (see that module docstring for the full derivation).
"""
import os
import subprocess
import sys

import denali_26c91_z29_pacfix as previous
from denali_26c91_image_services import one
from denali_26c91_yoga_aes import INITIAL, PROFILE, loader, require, rk, members, sha

EXIT_MAGIC_C = previous.EXIT_MAGIC_C
EXTRA = tuple(previous.EXTRA)
BASTION_PATCH = previous.BASTION_PATCH

PMAP_ANCHOR = previous.PMAP_ANCHOR
PMAP_HOOK = (previous.PMAP_HOOK
             .replace('msr tcr_el1, %0; isb', r'msr tcr_el1, %0\n\tisb\n\t')
             .replace('tlbi vmalle1; dsb sy; isb', r'tlbi vmalle1\n\tdsb sy\n\tisb\n\t'))
SLEH_KEY_HOOK = previous.SLEH_KEY_HOOK
NEW_FAULT_STATE = previous.NEW_FAULT_STATE.replace('msr tcr_el1, %0; isb', r'msr tcr_el1, %0\n\tisb\n\t')
FAULT_STATE_START = previous.FAULT_STATE_START
PANIC_MAP_ANCHOR = previous.PANIC_MAP_ANCHOR

OBJDUMP = '/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/objdump'


def sources(end):
    # Start from Z28 sources directly (bypassing Z29's ';' strings) and apply fixed Z30 blocks.
    out = previous.previous.sources(end)
    out['pmap.c'] = one(out['pmap.c'], PMAP_ANCHOR, PMAP_HOOK)
    out['sleh.c'] = one(out['sleh.c'], previous.previous.SLEH_REC_ANCHOR, SLEH_KEY_HOOK)
    cpu = out['ArmCpu.cpp']
    require(cpu.count(FAULT_STATE_START) == 1 and cpu.count(PANIC_MAP_ANCHOR) == 1,
            'Z30 fault_state replacement anchors not unique')
    i1 = cpu.index(FAULT_STATE_START)
    i2 = cpu.index(PANIC_MAP_ANCHOR, i1)
    out['ArmCpu.cpp'] = cpu[:i1] + NEW_FAULT_STATE + cpu[i2:]
    return out


def verify(work, *, generate=sources):
    report = previous.verify(work, generate=generate)
    d = work/PROFILE
    # Binary-level verification that ISB and DSB actually made it into pmap.o and fault_state object.
    import re
    txt = subprocess.check_output([OBJDUMP, '-d', str(d/'pmap.o')], text=True, timeout=60)
    i = txt.index('<_pmap_init>:')
    prologue = txt[i:i+2200]
    ops = re.findall(r'\b(pacda|isb|dsb|msr)\b', prologue)
    require(ops.count('msr') >= 2 and ops.count('isb') >= 3 and ops.count('dsb') >= 1 and
            ops.count('pacda') == 4, f'pmap_init machine code missing ISB/DSB/PACDA: {ops}')

    # Find the ArmCpu object in link.filelist to verify its fault_state MSRs are followed by ISB.
    inputs = (d/'link.filelist').read_text().splitlines()
    arm_objs = [p for p in inputs if p.endswith('ArmCpu.o')]
    if arm_objs and os.path.isfile(arm_objs[0]):
        at = subprocess.check_output([OBJDUMP, '-d', arm_objs[0]], text=True, timeout=60)
        j = at.index('<_denali_fault_state>:')
        # take next ~700 lines of disassembly for denali_fault_state
        body = at[j:j+45000]
        k = body.find('msr\tTCR_EL1')
        require(k >= 0, 'denali_fault_state missing msr TCR_EL1')
        after_msr = body[k:k+400]
        require('isb' in after_msr, 'denali_fault_state msr TCR_EL1 not followed by isb in machine code')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only build Z30')
    import denali_26c91_z30_pacfix as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=driver.EXTRA, tag='z30',
                    storage_inputs=members, denali_gop=True, denali_cover=True, denali_aes=True, image4_pair=True)
    previous.BASTION_PATCH(work)
    package = loader.package(work, driver.sources, 'Z30')
    print('Z30 packaged:', package.name, sha(package/'bundle.json'), flush=True)
