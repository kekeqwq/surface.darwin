"""Z26: non-trapping transient bastion profile lookup on top of Z25.

Z25 live (evidence/denali-26c91-z25-live.json, IMG_0347) proved Z25's per-CPU
stack-cache hardening works: a misaligned cache head 0xFFFFFFFA72F79000 (low 15
bits 0x1000 instead of 0x2000) was rejected before stack.next was read
(NXHI/NXLO = 0), the list was cleared and a fresh stack allocated.  The boot
advanced to init_stage 4 and into /sbin/launchd exec attempt 1 (S240
EXEC ATTEMPT, INFO 0x10010000, exec_stage row 9 = 0x10010000), where MAC
cred_label_update_execve -> Sandbox _sb_evaluate_internal called closed-source
_bastion_profile_retain_transient and trapped at +0x30 on `autda x16, x17`
(PC offset 0x045D61D4, ESR 0x72000002 ASDA).  x16 = *g where g = _bastion_globals
was 0x004B30C000000000 (KHI 0x004B30C0, KOBJ 0), whereas policy init initialized
that slot to a signed NULL via pacda(0, g|0x8DC8<<48).

_bastion_profile_retain_transient is closed source (not in the XNU source
tree), so Z26 keeps Z25's recompiled stack.c / ipc_kobject.c and adds:
  * stack.c defines an aligned diagnostic array
    `uint64_t denali_bastion_diag[8]` (globals: diag[0] raw slot 0, diag[1]
    device xpacd of raw slot 0, diag[2] g pointer, diag[3] call count);
  * a post-link 18-instruction (72-byte) patch inside
    _bastion_profile_retain_transient (from S+0x20, immediately after the
    original mutex lock call at S+0x1c, through S+0x64, padding NOPs) that:
      - reads g = _bastion_globals and raw = *g without any autda,
      - computes x11 = xpacd(raw) (non-trapping PAC strip, key A),
      - stores raw, stripped, g and increments the 32-bit call counter at
        diag[3] (all in denali_bastion_diag, normal writable __DATA),
      - branches to S+0x68 (original `mov x19, #0`) so the original epilogue
        unlocks the original mutex (`ldr x0, [x20, #672]`; x20 is untouched
        by the patch), restores x20/x19/x29/x30 and executes retab, returning
        NULL to the caller.
    Both direct callers handle NULL cleanly: _sb_evaluate_internal+0xFC does
    `cbz x0, #68` straight to its normal non-bastion path at 0x045A35D0, and the
    other call site tests `cbnz x0` with a separate zero branch.  Before any
    userland profile-registration syscall has run, slot 0 is supposed to be
    NULL anyway.  Returning NULL skips only the optional transient bastion
    profile overlay in MAC evaluation.

  Binary-patch provenance: kernel.macho has the same size and segment layout;
  kernel.macho.trustcache is unchanged (static Apple IPSW module trust caches,
  not a hash of kernel __TEXT_EXEC); mach.development.bcm2837 is unchanged; only
  verified.json's sha256 is updated to the patched kernel.macho hash, which is
  what dual_panel.verify / loader.pinned check.

  Panel rows: fault row 14 draws a `BSN` overlay after Z25's `STK HDHI` row
  (whose string literal and render call remain in ArmCpu.cpp so Z25's source
  checks still hold) showing BSN RHI (raw slot0 high32), RLO (raw slot0 low32),
  SHI (stripped slot0 high32), CNT (calls).  Fault row 13 remains CALL2 when
  frames > 7 (else STK EVT/CNT/OK/RST); normal row 14 remains STK EVT/CNT/OK/RST.
No driver, I/O, read-only Samsung policy or boot argument changes.
"""
import mmap
import os
import re
import struct
import subprocess
import sys

import denali_26c91_z25_stackcache as previous
from denali_26c91_image_services import one
from denali_26c91_yoga_aes import INITIAL, PROFILE, loader, require, rk, members, sha

XNU = previous.XNU
OBJ = previous.OBJ
EXTRA = tuple(previous.EXTRA)  # stack.c is already recompiled by Z25

BSN_TEMPLATE = ' BSN  RHI           RLO           SHI           CNT'
STACK_DIAG_DECL = '\nuint64_t denali_bastion_diag[8] __attribute__((aligned(64)));\n'

BASTION_EXTERN_ANCHOR = '    extern uint32_t denali_stack_events, denali_stack_count, denali_stack_ok, denali_stack_resets;\n'
BASTION_EXTERN_HOOK = BASTION_EXTERN_ANCHOR + '    extern uint64_t denali_bastion_diag[8];\n'

R14S_ANCHOR = '    render(base+14*width*4*rows,r14s,false);\n'
R14S_HOOK = (
    R14S_ANCHOR
    + '    char r14b[80]="' + BSN_TEMPLATE + '";\n'
    + '    const uint64_t braw=__atomic_load_n(&denali_bastion_diag[0],__ATOMIC_RELAXED);\n'
    + '    const uint64_t bstr=__atomic_load_n(&denali_bastion_diag[1],__ATOMIC_RELAXED);\n'
    + '    hex(r14b+11,unsigned(braw>>32));\n'
    + '    hex(r14b+25,unsigned(braw));\n'
    + '    hex(r14b+39,unsigned(bstr>>32));\n'
    + '    hex(r14b+53,unsigned(__atomic_load_n(&denali_bastion_diag[3],__ATOMIC_RELAXED)));\n'
    + '    render(base+14*width*4*rows,r14b,false);\n'
)


def sources(end):
    out = previous.sources(end)
    stack = out['stack.c'] + STACK_DIAG_DECL
    cpu = one(out['ArmCpu.cpp'], BASTION_EXTERN_ANCHOR, BASTION_EXTERN_HOOK)
    cpu = one(cpu, R14S_ANCHOR, R14S_HOOK)
    out['stack.c'] = stack
    out['ArmCpu.cpp'] = cpu
    return out


# --- Pure-Python arm64 instruction encoders (all verified via llvm-mc) ---

def adrp(rd, pc_va, target_va):
    imm = ((target_va & ~0xFFF) - (pc_va & ~0xFFF)) >> 12
    assert -(1 << 20) <= imm < (1 << 20)
    u = imm & ((1 << 21) - 1)
    return 0x90000000 | ((u & 3) << 29) | (((u >> 2) & 0x7FFFF) << 5) | rd


def movz_x(rd, imm):
    return 0xD2800000 | (imm << 5) | rd


def mov_x(rd, rn):
    return 0xAA0003E0 | (rn << 16) | rd


def xpacd(rn):
    return 0xDAC147E0 | rn


def ldr_x(rt, rn, off):
    assert off % 8 == 0 and 0 <= off < 32768
    return 0xF9400000 | ((off // 8) << 10) | (rn << 5) | rt


def str_x(rt, rn, off):
    assert off % 8 == 0 and 0 <= off < 32768
    return 0xF9000000 | ((off // 8) << 10) | (rn << 5) | rt


def ldr_w(rt, rn, off):
    assert off % 4 == 0 and 0 <= off < 16384
    return 0xB9400000 | ((off // 4) << 10) | (rn << 5) | rt


def str_w(rt, rn, off):
    assert off % 4 == 0 and 0 <= off < 16384
    return 0xB9000000 | ((off // 4) << 10) | (rn << 5) | rt


def add_x(rd, rn, off):
    assert 0 <= off < 4096
    return 0x91000000 | (off << 10) | (rn << 5) | rd


def add_w(rd, rn, imm):
    return 0x11000000 | (imm << 10) | (rn << 5) | rd


def cbz(rt, po, to):
    d = (to - po) // 4
    assert (to - po) % 4 == 0 and -(1 << 18) <= d < (1 << 18)
    return 0xB4000000 | ((d & 0x7FFFF) << 5) | rt


def b_imm(po, to):
    d = (to - po) // 4
    assert (to - po) % 4 == 0 and -(1 << 25) <= d < (1 << 25)
    return 0x14000000 | (d & 0x3FFFFFF)


NOP = 0xD503201F


def make_patch_words(func_va, bst_va, diag_va):
    pva = func_va + 0x20
    bst_off = bst_va - (bst_va & ~0xFFF)
    diag_off = diag_va - (diag_va & ~0xFFF)
    assert bst_off < 32768 and bst_off % 8 == 0 and diag_off < 4096
    return [
        movz_x(16, 0),                    # 00: mov x16, #0
        adrp(8, pva + 0x04, bst_va),      # 01: adrp x8, page(_bastion_globals)
        ldr_x(8, 8, bst_off),             # 02: ldr x8, [x8, #off]  (x8 = g)
        cbz(8, 0x0C, 0x14),               # 03: cbz x8, -> 05 (skip load if g==0)
        ldr_x(16, 8, 0),                  # 04: ldr x16, [x8]      (raw = *g)
        mov_x(11, 16),                    # 05: mov x11, x16
        xpacd(11),                        # 06: xpacd x11          (non-trapping strip)
        adrp(9, pva + 0x1C, diag_va),     # 07: adrp x9, page(denali_bastion_diag)
        add_x(9, 9, diag_off),            # 08: add x9, x9, #diag_off
        str_x(16, 9, 0),                  # 09: str x16, [x9]      diag[0] = raw
        str_x(11, 9, 8),                  # 10: str x11, [x9, #8]  diag[1] = stripped
        str_x(8, 9, 16),                  # 11: str x8, [x9, #16]  diag[2] = g
        ldr_w(10, 9, 24),                 # 12: ldr w10, [x9, #24]
        add_w(10, 10, 1),                 # 13: add w10, w10, #1
        str_w(10, 9, 24),                 # 14: str w10, [x9, #24] diag[3]++ (low 32)
        b_imm(0x3C, 0x48),                # 15: b func_va + 0x68 (mov x19, #0)
        NOP,                              # 16
        NOP,                              # 17
    ]


def kernel_layout(kernel):
    ot = subprocess.check_output(['xcrun', 'otool', '-l', str(kernel)], text=True, errors='replace')
    segs = []
    for m in re.finditer(r'segname (\S+)\n\s+vmaddr (0x[0-9a-f]+)\n\s+vmsize (0x[0-9a-f]+)\n'
                        r'\s+fileoff (\d+)\n\s+filesize (\d+)\n\s+maxprot (\S+)\n\s+initprot (\S+)', ot):
        segs.append({'name': m.group(1), 'vmaddr': int(m.group(2), 16), 'vmsize': int(m.group(3), 16),
                     'fileoff': int(m.group(4)), 'filesize': int(m.group(5)),
                     'initprot': int(m.group(7), 16)})
    syms = {}
    nm = subprocess.check_output(['xcrun', 'nm', '-m', str(kernel)], text=True, errors='replace')
    for line in nm.splitlines():
        m = re.match(r'^([0-9a-f]{16})\s+\(([^,]+),([^)]+)\)\s+\S+\s+(\S+)\s*$', line)
        if m:
            syms[m.group(4)] = (int(m.group(1), 16), m.group(2).strip(), m.group(3).strip())
    return segs, syms


def va_to_fileoff(segs, va):
    for s in segs:
        if s['vmaddr'] <= va < s['vmaddr'] + s['filesize']:
            return s['fileoff'] + (va - s['vmaddr'])
    raise AssertionError(f'VA {va:#x} not in any file-backed segment')


def expected_patch(kernel):
    segs, syms = kernel_layout(kernel)
    require('_bastion_profile_retain_transient' in syms and '_bastion_globals' in syms and
            '_denali_bastion_diag' in syms, 'missing bastion patch symbols')
    func_va, func_seg, _ = syms['_bastion_profile_retain_transient']
    bst_va, bst_seg, _ = syms['_bastion_globals']
    diag_va, diag_seg, _ = syms['_denali_bastion_diag']
    require(func_seg == '__TEXT_EXEC' and bst_seg.startswith('__DATA') and
            diag_seg.startswith('__DATA'), 'unexpected bastion symbol segments')
    # Verify diag array VA lies in a writable __DATA segment.
    seg_ok = any(s['name'] == '__DATA' and (s['initprot'] & 2) and
                 s['vmaddr'] <= diag_va and diag_va + 64 <= s['vmaddr'] + s['filesize']
                 for s in segs)
    require(seg_ok, 'denali_bastion_diag not in writable __DATA')
    words = make_patch_words(func_va, bst_va, diag_va)
    packed = b''.join(struct.pack('<I', w) for w in words)
    return func_va, bst_va, diag_va, segs, packed


def apply_bastion_patch(work):
    kernel = work/(PROFILE + '-fileset')/'kernel.macho'
    raw = kernel.read_bytes()
    func_va, bst_va, diag_va, segs, packed = expected_patch(kernel)
    fo = va_to_fileoff(segs, func_va + 0x20)
    require(fo + 72 <= len(raw), 'patch out of bounds')
    orig_words = struct.unpack_from('<18I', raw, fo)
    orig_end = struct.unpack_from('<I', raw, va_to_fileoff(segs, func_va + 0x68))[0]
    start_word = struct.unpack_from('<I', raw, va_to_fileoff(segs, func_va))[0]
    # Original post-lock sequence:
    #   S+0x20 adrp x8, ...            (w & 0x9f00001f) == 0x90000008
    #   S+0x24 ldr x17, [x8, #bst_off]
    #   S+0x28 ldr x16, [x17]          0xf9400230
    #   S+0x2c movk x17, #0x8dc8,lsl#48 0xf2f1b911
    #   S+0x30 autda x16, x17          0xdac11a30
    #   S+0x34 mov x17, x16            0xaa1003f1
    #   S+0x38 xpacd x17               0xdac147f1
    # and S+0x68 is `mov x19, #0` (0xd2800013).
    bst_off = bst_va - (bst_va & ~0xFFF)
    require(start_word == 0xD503245F and
            (orig_words[0] & 0x9F00001F) == 0x90000008 and
            orig_words[1] == ldr_x(17, 8, bst_off) and
            orig_words[2] == 0xF9400230 and orig_words[3] == 0xF2F1B911 and
            orig_words[4] == 0xDAC11A30 and orig_words[5] == 0xAA1003F1 and
            orig_words[6] == 0xDAC147F1 and orig_end == 0xD2800013,
            'unexpected _bastion_profile_retain_transient layout')
    before_sha = sha(kernel)
    buf = bytearray(raw)
    buf[fo:fo+len(packed)] = packed
    kernel.write_bytes(bytes(buf))
    report_path = kernel.with_name('verified.json')
    import json
    rep = json.loads(report_path.read_bytes())
    rep['sha256'] = sha(kernel)
    require(rep['bytes'] == len(buf) and sha(report_path.with_name('kernel.macho.trustcache')) ==
            rep['trust_sha256'], 'size or trustcache changed')
    report_path.write_text(json.dumps(rep, indent=2) + '\n')
    print('Z26 bastion patch:', hex(func_va), 'raw', hex(bst_va), 'diag', hex(diag_va),
          'sha', before_sha, '->', rep['sha256'], flush=True)
    return rep


def verify(work, *, generate=sources):
    report = previous.verify(work, generate=generate)
    d = work/PROFILE
    stack = (d/'stack.c').read_text()
    cpu = (d/'ArmCpu.cpp').read_text()
    require('uint64_t denali_bastion_diag[8] __attribute__((aligned(64)));' in stack and
            stack.count('denali_bastion_diag') == 1 and
            stack.count('ptrauth_auth_data') == 0,
            'missing Z26 bastion diagnostics global')
    require(cpu.count('extern uint64_t denali_bastion_diag[8];') == 1 and
            cpu.count('char r14b[80]="' + BSN_TEMPLATE + '";') == 1 and
            'hex(r14b+11,unsigned(braw>>32));' in cpu and
            'hex(r14b+25,unsigned(braw));' in cpu and
            'hex(r14b+39,unsigned(bstr>>32));' in cpu and
            'hex(r14b+53,unsigned(__atomic_load_n(&denali_bastion_diag[3],__ATOMIC_RELAXED)));' in cpu and
            cpu.count('render(base+14*width*4*rows,r14b,false);') == 1 and
            cpu.count(R14S_ANCHOR) == 1 and
            cpu.index(R14S_ANCHOR) < cpu.index('char r14b[80]="' + BSN_TEMPLATE + '";') <
            cpu.index('render(base+14*width*4*rows,r14b,false);'),
            'missing Z26 bastion panel row')
    kernel = work/(PROFILE + '-fileset')/'kernel.macho'
    func_va, bst_va, diag_va, segs, packed = expected_patch(kernel)
    fo = va_to_fileoff(segs, func_va + 0x20)
    raw = kernel.read_bytes()
    words = struct.unpack('<18I', raw[fo:fo+72])
    require(raw[fo:fo+72] == packed and 0xDAC11A30 not in words and
            struct.unpack_from('<I', raw, va_to_fileoff(segs, func_va + 0x68))[0] == 0xD2800013 and
            struct.unpack_from('<I', raw, va_to_fileoff(segs, func_va + 0x64))[0] == NOP,
            'Z26 bastion binary patch missing or altered')
    inputs = (d/'link.filelist').read_text().splitlines()
    require([p for p in inputs if p.endswith('/stack.o')] == [str(d/'stack.o')] and
            (d/'stack.o').is_file(), 'stack.o not recompiled for Z26')
    syms = set(subprocess.check_output(
        ['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'], text=True, timeout=30).splitlines())
    require('_denali_bastion_diag' in syms and '_denali_stack_bad_head' in syms,
            'Z26 diagnostic symbol missing from native kernel')
    with kernel.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        require(buf.find((BSN_TEMPLATE + '\0').encode()) >= 0 and
                buf.find((previous.STK_BAD + '\0').encode()) >= 0 and
                buf.find((previous.STK_SUMMARY + '\0').encode()) >= 0,
                'Z26/Z25 panel strings missing from kernel.macho')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only build Z26')
    import denali_26c91_z26_bastion as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=driver.EXTRA, tag='z26',
                    storage_inputs=members, denali_gop=True, denali_cover=True, denali_aes=True, image4_pair=True)
    driver.apply_bastion_patch(work)
    package = loader.package(work, driver.sources, 'Z26')
    print('Z26 packaged:', package.name, sha(package/'bundle.json'), flush=True)
