"""Record and verify the Z28 Surface observation (IMG_0352).

Z28 did NOT hit launchd exit (denali_exit_info[0] magic stayed 0). Instead, after
launchd ran 339 launch calls (0x153), 372 SVCs (0x174), completed 16 sysctl queries
(MIB 0x000100A8, QUERIES 0x10) and made BSD access(33) returning ENOENT
(last_bsd = PID1 BSD = 0x00210002, LAST ERR 0x00210002), a Mach trap reached
  _mach_syscall -> _ipc_port_copyout_send -> _ipc_object_copyout
  -> _ipc_port_lock_check_aligned (ipc_port.c:178, ip_label_get)
and executed `autda x16, x17` at _ipc_port_lock_check_aligned+0x54, which trapped
with ESR 0x72000002 (EC 0x1C = ESR_EC_PAC_FAIL, IL=1, key field 2 = DA key). FPAC is
enabled, so handle_pac_fail() panicked via panic_with_thread_kernel_state(), whose
Z23 hook called denali_abort_line() (row 1 FAULT + log_rows) and then
denali_fault_state() (rows 2-6, row 13 STK EVT because frame chain n=5 <= 7, and
row 14 whose final overwrite is BSN RHI).

Decoded fault operands:
  x16 (iol_pointer loaded by ldp x0,x16,[x19]) = 0x007BE440_00000000
       (row 5 KHI = x16>>32 = 0x007BE440; row 2 KOBJ = x16 low32 = 0; row 5 IOLP is
       the local `iolp` variable which stayed 0 because x0=0x219 is not a kernel VA).
  x0 low32 = label.io_bits = 0x00000219:
       io_type  = 0x19 = 25 = IKOT_HOST_PRIV (ipc_types.h)
       io_state = 2    = IO_STATE_IN_SPACE_IMMOVABLE (bits 10:8)
       io_label_lock byte = 0 in copied label (set to 1 in memory by this call)
       X8 = 0x000063D6 = 0x61BD + 0x219 (ptrauth_string_discriminator("ipc_object.iol_pointer") = 0x61BD).
  x17 (modifier) = bfi(x19=port, w8=0x63D6, #48, #16): low32 0xC995B060, so port
       bits [31:0] = 0xC995B060 and salt16 = 0x63D6.
  T1SZ_BOOT = 26 (38-bit kernel VA; PAC field is bits [63:38], 26 bits). Address
       bits [37:0] of x16 are all zero -> x16 is a PAC-signed NULL pointer whose
       26-bit PAC is 0x007BE440 >> 38 ... (bits [63:38] = 0x1EF91, odd -> bit 38 = 1).

Cross-run root-cause link (Z22-Z28 regression began with Z22 39-bit user pmap):
  Z25 recorded xpacd(0x004B30C000000000) == 0x0000004000000000: xpacd cleared bits
  [63:39] and kept ONLY bit 38 (0x40_00000000). That proves runtime PACDA/AUTDA/XPACD
  data-pointer field placement used a 39-bit address width (25-bit PAC in [63:39]),
  i.e. T0SZ = 25 after Z22's pmap_switch_user_ttb switched TCR_EL1.T0SZ from 26 to 25
  permanently (it never restores 26, even on kernel_pmap). Pointers signed BEFORE
  that T0SZ switch were signed by PACDA with T0SZ=26 (26-bit PAC in [63:38], bit 38 =
  PAC LSB); afterwards AUTDA on low-half/NULL pointers uses T0SZ=25 and treats bit 38
  as an address bit and reads 25-bit PAC from [63:39] -> authentication fails on
  previously signed NULL data pointers (Z23 iol_pointer 0x0012C540_00000000, Z24
  stack.next 0x000BA7C0_00000000, Z25 bastion slot 0x004B30C0_00000000, Z28 iol_pointer
  0x007BE440_00000000 - all four have low 38 address bits = 0 and bit 38 = 1!). IA-key
  instruction pointers (retab/paciasp) use T1SZ=26 (unchanged) and never failed.
"""
import bisect
import json
import os
import re
import struct
import subprocess
import sys
import tempfile

from denali_26c91_recovery_update import ROOT, require, sha, record

PHOTO = ROOT/'build/z28-photo/source.jpg'
PHOTO_SHA = '46cc5c12636068d8231f380f2fa0c9ab1832a686fe77cfb015c747b405bcfad3'
OUT = ROOT/'evidence/denali-26c91-z28-live.json'
USB = ROOT/'evidence/denali-26c91-z28-usb.json'
USB_SHA = '4c47e57f9f1e4586ae6d63a8f9bd1443fa3376b8b73a9d1cf3853e7def28471e'
BUILD = ROOT/'evidence/denali-26c91-z28-build.json'
BUILD_SHA = '6258379a1bc059951ca97dfd366ee5587db5980aff101e2511bc235f53edb3f1'
KERNEL = ROOT/'build/z28-kernel-utelwjna/denali-vm-split-tcg-fileset/kernel.macho'
KERNEL_SHA = '79e18f60f05e7036adb466a46e7ede8d7178bba0faf8db9db150354ad3b714f2'
BASE = 0xfffffff007004000

PC_OFF = 0x0495B118
LR_OFF = 0x0495B154
ESR = 0x72000002
CALL_OFFS = [0x04958790, 0x0495F824, 0x04B8D1A4, 0x052C9C88, 0x04B90874]
AUTDA_WORD = 0xDAC11A30  # autda x16, x17


def hex_into(buf, off, val):
    buf[off:off+8] = list(f'{val:08X}')


def make_rows():
    r = [[' ']*80 for _ in range(19)]

    idx = [1]

    def tmpl(s):
        row = list(s.ljust(80))
        r[idx[0]] = row
        idx[0] += 1
        return row

    # Row 0 from draw()
    r0 = [' ']*80
    r0[0:6] = list(' S240 ')
    r0[7:7+len('INIT EXEC RETURNED')] = list('INIT EXEC RETURNED')
    r0[32:34] = list('IO')
    hex_into(r0, 35, 0x11)
    r0[47:50] = list('IRQ')
    hex_into(r0, 51, 0x1C84)
    r0[63:67] = list('INFO')
    hex_into(r0, 68, 5)
    r[0] = r0

    # denali_abort_line
    r1 = tmpl(' FAULT   PC            LR            ESR')
    hex_into(r1, 12, PC_OFF); hex_into(r1, 26, LR_OFF); hex_into(r1, 41, ESR)

    # denali_fault_state (x0=0x219 so iob=0 and local iolp=0)
    r2 = tmpl(' PAC  PORT          TYPE          IOB           KOBJ')
    hex_into(r2, 11, 0x00000219); hex_into(r2, 25, 0x0C8C2F90); hex_into(r2, 39, 0); hex_into(r2, 53, 0)
    r3 = tmpl(' PAC  X17           X8            SCTL          CPSR')
    hex_into(r3, 11, 0xC995B060); hex_into(r3, 25, 0x63D6); hex_into(r3, 39, 0xFC547990); hex_into(r3, 53, 0x80400204)
    r4 = tmpl(' CALL')
    for i, c in enumerate(CALL_OFFS):
        hex_into(r4, 5+9*i, c)
    r5 = tmpl(' PAC  KHI           IOLP          X1            STG')
    hex_into(r5, 11, 0x007BE440); hex_into(r5, 25, 0); hex_into(r5, 39, 0x0000000A); hex_into(r5, 53, 5)
    r6 = tmpl(' PAC  SP            FP            X10           X3')
    hex_into(r6, 11, 0x0C02CCB0); hex_into(r6, 25, 0x0C02CC00); hex_into(r6, 39, 0x80000002); hex_into(r6, 53, 0x0C02CC60)

    # log_rows rows 7-12 (overwritten rows 2-6 were later replaced by fault_state above)
    r7 = tmpl(' GOP               STAGE             SURFACE           DT START')
    hex_into(r7, 10, 0); hex_into(r7, 28, 0xA); hex_into(r7, 46, 0); hex_into(r7, 64, 0x00010001)
    r8 = tmpl(' SAM BUS           PID1              PROBE             PM')
    hex_into(r8, 10, 1); hex_into(r8, 28, 5); hex_into(r8, 46, 0x01010001); hex_into(r8, 64, 0x04000000)
    r9 = tmpl(' EXEC              CALLS             ROLES             FRAMES')
    hex_into(r9, 10, 0x20010000); hex_into(r9, 28, 0x153); hex_into(r9, 46, 1); hex_into(r9, 64, 0)
    r10 = tmpl(' SAMPLE            SVC               OTHER EC          PID1 BSD')
    hex_into(r10, 10, 0); hex_into(r10, 28, 0x174); hex_into(r10, 46, 0x24000201); hex_into(r10, 64, 0x00210002)
    r11 = tmpl(' LAST ERR          REGION            SPAWN             SP ERR')
    hex_into(r11, 10, 0x00210002); hex_into(r11, 28, 0x01260000); hex_into(r11, 46, 0); hex_into(r11, 64, 0)
    r12 = tmpl(' QUERY             MIB               NODE              QUERIES')
    hex_into(r12, 10, 0x0A000000); hex_into(r12, 28, 0x000100A8); hex_into(r12, 46, 0xA8); hex_into(r12, 64, 0x10)

    r13 = tmpl(' STK  EVT 00000000  CNT 00000000  OK  00000000  RST 00000000')
    hex_into(r13, 10, 0x79); hex_into(r13, 24, 0); hex_into(r13, 38, 0); hex_into(r13, 52, 0)
    # row 14 drawn 3 times by fault_state: PAC PHI -> STK HDHI -> BSN RHI (last wins)
    r14 = tmpl(' BSN  RHI           RLO           SHI           CNT')
    hex_into(r14, 11, 0x0041B140); hex_into(r14, 25, 0); hex_into(r14, 39, 0x00000040); hex_into(r14, 53, 0x7B)
    r15 = tmpl(' AES               KAT               INTERFACE         REGISTER')
    hex_into(r15, 10, 1); hex_into(r15, 28, 1); hex_into(r15, 46, 1); hex_into(r15, 64, 1)
    r16 = tmpl(' SSD               WHOLE             BSD               ACCESS')
    hex_into(r16, 10, 0); hex_into(r16, 28, 0); hex_into(r16, 46, 0); hex_into(r16, 64, 0)
    r17 = tmpl(' DEFAULTS          APPLE4            IMAGE4            AES WAIT')
    hex_into(r17, 10, 1); hex_into(r17, 28, 2); hex_into(r17, 46, 2); hex_into(r17, 64, 4)
    r18 = tmpl(' A WAIT            A BLOCK           I WAIT            I BLOCK')
    hex_into(r18, 10, 0x04000000); hex_into(r18, 28, 1); hex_into(r18, 46, 0x04000019); hex_into(r18, 64, 0x0F)
    return [''.join(x) for x in r]


ROWS = make_rows()


def load_segments_and_symbols():
    data = KERNEL.read_bytes()
    ot = subprocess.check_output(['xcrun', 'otool', '-l', str(KERNEL)], text=True, errors='replace')
    segs = []
    for m in re.finditer(r'segname (\S+)\n\s+vmaddr (0x[0-9a-f]+)\n\s+vmsize (0x[0-9a-f]+)\n'
                         r'\s+fileoff (\d+)\n\s+filesize (\d+)', ot):
        segs.append((m.group(1), int(m.group(2), 16), int(m.group(3), 16), int(m.group(4)), int(m.group(5))))
    syms = []
    nm = subprocess.check_output(['xcrun', 'nm', '-n', str(KERNEL)], text=True, errors='replace')
    for line in nm.splitlines():
        p = line.split()
        if len(p) == 3 and p[1] in 'TtSsDd':
            try:
                syms.append((int(p[0], 16), p[2]))
            except ValueError:
                pass
    syms.sort()
    return data, segs, syms


DATA, SEGS, SYMS = load_segments_and_symbols()
SADDRS = [s[0] for s in SYMS]
SMAP = {n: v for v, n in SYMS}


def va_to_fo(va):
    for _n, vm, _vs, fo, fs in SEGS:
        if vm <= va < vm + fs:
            return fo + (va - vm)
    raise AssertionError(f'VA {va:#x} not mapped')


def word_at_va(va):
    return struct.unpack_from('<I', DATA, va_to_fo(va))[0]


def symbol_at(va):
    i = bisect.bisect_right(SADDRS, va) - 1
    require(i >= 0, 'symbol lookup failed')
    return {'symbol': SYMS[i][1], 'symbol_va': f'0x{SYMS[i][0]:016x}',
            'offset_in_symbol': f'0x{va - SYMS[i][0]:x}'}


def bl_target(va):
    w = word_at_va(va)
    if (w >> 26) != 0b100101:
        return None
    imm = w & 0x3FFFFFF
    if imm & 0x2000000:
        imm -= 0x4000000
    return va + imm * 4


def disasm_range(va_start, va_end):
    """Disassemble [va_start, va_end) from __TEXT_EXEC via minimal ELF64 wrapper."""
    b = DATA[va_to_fo(va_start):va_to_fo(va_end)]
    shstr = b'\x00.text\x00.shstrtab\x00'
    shstr_off = (64 + len(b) + 7) & ~7
    shoff = (shstr_off + len(shstr) + 7) & ~7
    hdr = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01\x00' + b'\x00'*8,
                      2, 183, 1, va_start, 64, shoff, 0, 64, 0, 0, 64, 3, 2)
    out = bytearray(hdr.ljust(64, b'\x00')) + bytearray(b)
    out += b'\x00' * (shstr_off - len(out)) + shstr
    out += b'\x00' * (shoff - len(out))
    # section 0 null, 1 .text, 2 .shstrtab
    out += struct.pack('<IIQQQQIIQQ', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    out += struct.pack('<IIQQQQIIQQ', 1, 1, 6, va_start, 64, len(b), 0, 0, 4, 0)
    out += struct.pack('<IIQQQQIIQQ', 7, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    objdump = '/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/objdump'
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, 'slice.elf')
        with open(p, 'wb') as f:
            f.write(out)
        txt = subprocess.check_output([objdump, '-d', '--no-show-raw-insn', p],
                                      text=True, errors='replace')
    lines = []
    for line in txt.splitlines():
        m = re.match(r'\s*([0-9a-f]+):\s+(.+)', line)
        if m:
            lines.append((int(m.group(1), 16), m.group(2).strip()))
    return lines


def hex_at(r, off):
    return int(r[off:off+8], 16)


def observed():
    require(sha(PHOTO) == PHOTO_SHA, 'photo sha mismatch')
    require(sha(USB) == USB_SHA, 'USB receipt sha mismatch')
    require(sha(BUILD) == BUILD_SHA, 'build receipt sha mismatch')
    usb = json.loads(USB.read_bytes())
    build = json.loads(BUILD.read_bytes())
    require(sha(KERNEL) == KERNEL_SHA and build['kernel_sha256'] == KERNEL_SHA, 'kernel sha mismatch')
    require(usb['internal_writes_enabled'] is False and usb['ejected'] is True, 'USB policy flags')

    require(len(ROWS) == 19 and all(len(r) == 80 for r in ROWS), 'row widths')
    require(ROWS[0].startswith(' S240  INIT EXEC RETURNED') and
            hex_at(ROWS[0], 35) == 0x11 and hex_at(ROWS[0], 51) == 0x1C84 and hex_at(ROWS[0], 68) == 5,
            'row 0 header')
    require(hex_at(ROWS[1], 12) == PC_OFF and hex_at(ROWS[1], 26) == LR_OFF and hex_at(ROWS[1], 41) == ESR,
            'row 1 FAULT PC/LR/ESR')
    require(hex_at(ROWS[2], 11) == 0x219 and hex_at(ROWS[2], 25) == 0x0C8C2F90 and
            hex_at(ROWS[2], 39) == 0 and hex_at(ROWS[2], 53) == 0, 'row 2 fields')
    require(hex_at(ROWS[3], 11) == 0xC995B060 and hex_at(ROWS[3], 25) == 0x63D6 and
            hex_at(ROWS[3], 39) == 0xFC547990 and hex_at(ROWS[3], 53) == 0x80400204, 'row 3 fields')
    require([hex_at(ROWS[4], 5+9*i) for i in range(5)] == CALL_OFFS, 'row 4 call chain')
    require(hex_at(ROWS[5], 11) == 0x007BE440 and hex_at(ROWS[5], 25) == 0 and
            hex_at(ROWS[5], 39) == 0xA and hex_at(ROWS[5], 53) == 5, 'row 5 fields')
    require(hex_at(ROWS[6], 11) == 0x0C02CCB0 and hex_at(ROWS[6], 25) == 0x0C02CC00 and
            hex_at(ROWS[6], 39) == 0x80000002 and hex_at(ROWS[6], 53) == 0x0C02CC60, 'row 6 fields')
    require(hex_at(ROWS[7], 10) == 0 and hex_at(ROWS[7], 28) == 0xA and
            hex_at(ROWS[7], 46) == 0 and hex_at(ROWS[7], 64) == 0x10001, 'row 7 GOP')
    require(hex_at(ROWS[8], 10) == 1 and hex_at(ROWS[8], 28) == 5 and
            hex_at(ROWS[8], 46) == 0x01010001 and hex_at(ROWS[8], 64) == 0x04000000, 'row 8 SAM BUS')
    require(hex_at(ROWS[9], 10) == 0x20010000 and hex_at(ROWS[9], 28) == 0x153 and
            hex_at(ROWS[9], 46) == 1 and hex_at(ROWS[9], 64) == 0, 'row 9 EXEC')
    require(hex_at(ROWS[10], 28) == 0x174 and hex_at(ROWS[10], 46) == 0x24000201 and
            hex_at(ROWS[10], 64) == 0x00210002, 'row 10 activity')
    require(hex_at(ROWS[11], 10) == 0x00210002 and hex_at(ROWS[11], 28) == 0x01260000, 'row 11')
    require(hex_at(ROWS[12], 10) == 0x0A000000 and hex_at(ROWS[12], 28) == 0x000100A8 and
            hex_at(ROWS[12], 46) == 0xA8 and hex_at(ROWS[12], 64) == 0x10, 'row 12 query')
    require(hex_at(ROWS[13], 10) == 0x79 and ROWS[13].startswith(' STK  EVT'), 'row 13 STK EVT')
    require(hex_at(ROWS[14], 11) == 0x0041B140 and hex_at(ROWS[14], 53) == 0x7B, 'row 14 BSN')
    require(hex_at(ROWS[15], 10) == 1 and hex_at(ROWS[17], 10) == 1 and hex_at(ROWS[17], 28) == 2 and
            hex_at(ROWS[17], 46) == 2 and hex_at(ROWS[17], 64) == 4 and
            hex_at(ROWS[18], 64) == 0x0F, 'rows 15-18')

    # Exit magic absent -> Z28 anti-overwrite exit path not taken.
    require(' NS ' not in ROWS[2] and ROWS[1].startswith(' FAULT'), 'not exit panic')

    # Fault site and surrounding function disassembly verification.
    pc_va = BASE + PC_OFF
    lr_va = BASE + LR_OFF
    require(word_at_va(pc_va) == AUTDA_WORD, 'fault instruction word is not autda x16, x17')
    pc_sym = symbol_at(pc_va)
    require(pc_sym['symbol'] == '_ipc_port_lock_check_aligned' and
            pc_sym['offset_in_symbol'] == '0x54', f'unexpected PC symbol {pc_sym}')
    fn_va = SMAP['_ipc_port_lock_check_aligned']
    fn_end = SMAP['_ipc_port_lock_try']
    ins = disasm_range(fn_va, fn_end)
    text_at = {a: t for a, t in ins}
    require('autda' in text_at[pc_va] and 'x16' in text_at[pc_va] and 'x17' in text_at[pc_va],
            f'disassembly mismatch at PC: {text_at.get(pc_va)}')
    bl_targets = {}
    for off in range(0, fn_end - fn_va, 4):
        t = bl_target(fn_va + off)
        if t is not None:
            bl_targets.setdefault(symbol_at(t)['symbol'], []).append(f'0x{fn_va + off - BASE:x}')
    require('_zone_id_require_aligned' in bl_targets and '_waitq_lock' in bl_targets and
            '_waitq_held' in bl_targets, f'missing expected bl callees: {bl_targets.keys()}')
    # Salt mov w8, #0x61bd and add w8, w0, w8 before bfi
    require((0x52800000 | (0x61BD << 5) | 8) in [word_at_va(fn_va+o) for o in range(0, fn_end-fn_va, 4)], 'mov w8, #0x61bd instruction missing')

    # Call chain symbol membership
    expected_call_syms = ['_ipc_object_copyout', '_ipc_port_copyout_send', '_mach_syscall',
                          '_sleh_synchronous']
    call_syms = []
    for c in CALL_OFFS:
        s = symbol_at(BASE + c)
        call_syms.append({'offset': f'0x{c:08X}', **s})
    for got, exp in zip(call_syms[:4], expected_call_syms):
        require(got['symbol'] == exp, f'call frame symbol mismatch: {got} != {exp}')

    # Bastion patch present in Z28 kernel.macho
    sys.path.insert(0, str(ROOT/'tools'))
    import denali_26c91_z26_bastion as z26b
    bst_func_va, _bva, _dva, _segs, packed_bst = z26b.expected_patch(KERNEL)
    fo_bst = z26b.va_to_fileoff(_segs, bst_func_va + 0x20)
    require(DATA[fo_bst:fo_bst+len(packed_bst)] == packed_bst, 'Z26 bastion patch missing in Z28 kernel')

    # Operand math
    x16 = 0x007BE44000000000
    t1sz_boot = 26
    va_bits = 64 - t1sz_boot  # 38
    addr_mask = (1 << va_bits) - 1
    assert (x16 & addr_mask) == 0
    pac26 = x16 >> va_bits
    io_bits = 0x219
    io_type = io_bits & 0xFF
    io_state = (io_bits >> 8) & 7
    salt16 = (io_bits + 0x61BD) & 0xFFFF
    require(io_type == 25 and io_state == 2 and salt16 == 0x63D6 and
            hex_at(ROWS[3], 25) == salt16, 'io_bits and salt cross-check')

    esr_ec = (ESR >> 26) & 0x3F
    require(esr_ec == 0x1C and (ESR & 3) == 2, 'ESR EC must be ESR_EC_PAC_FAIL (0x1C) key DA (2)')

    # BSD syscall 33 = access from syscalls.master
    from denali_26c91_native import field
    syscalls_master = field.TREE/'.cache/xnu-work/bsd/kern/syscalls.master'
    sys_text = syscalls_master.read_text() if syscalls_master.is_file() else ''
    if sys_text:
        require(re.search(r'^33\s+AUE_ACCESS\s+ALL\s+\{\s*int\s+access\(', sys_text, re.M) is not None,
                'syscalls.master syscall 33 access check failed')

    # Prior Z25 xpacd width evidence cross-check: raw 0x004B30C000000000 stripped to 0x0000004000000000
    z25_raw = 0x004B30C000000000
    z25_stripped = 0x0000004000000000
    require((z25_stripped & ((1 << 38) - 1)) == 0 and (z25_stripped >> 38) == 1, 'Z25 xpacd bit-38 signature invariant')
    z23_raw = 0x0012C54000000000
    z24_raw = 0x000BA7C000000000
    for raw in (z23_raw, z24_raw, z25_raw, x16):
        require((raw & addr_mask) == 0 and (raw & (1 << 38)) != 0,
                f'signed NULL with 26-bit PAC LSB in bit 38 expected: {raw:#x}')

    return {
        'version': '27.3.1',
        'build': '26C91',
        'tag': 'Z28',
        'menu': usb['title'],
        'deployment_sha256': USB_SHA,
        'kernel_sha256': KERNEL_SHA,
        'build_evidence_sha256': BUILD_SHA,
        'internal_writes_enabled': False,
        'IMG_0352': {
            'source': 'operator-supplied HEIC attachment decoded via ffmpeg default EXIF autorotation',
            'source_local_copy': 'build/z28-photo/source.jpg (upright JPEG, EXIF orientation applied once)',
            'rectified_working_files': ['build/z28-photo/rect2x.png', 'build/z28-photo/hi_rows16.png',
                                       'build/z28-photo/hi_rows912.png', 'build/z28-photo/row18_tall.png'],
            'pixels': [1440, 1080],
            'source_sha256': PHOTO_SHA,
            'packet_decoded': False,
            'note': ('Perspective-rectified at native 2x sampling and read from sharp crops; '
                     'cross-checked with C template byte simulation and register invariants '
                     '(x8 = 0x61BD + io_bits = 0x63D6, KHI/IOLP/KOBJ x16 fields, bl return sites).'),
        },
        'panel_rows': ROWS,
        'header': {'step': 240, 'label': 'INIT EXEC RETURNED', 'io': 0x11, 'irq': 0x1C84, 'info': 5},
        'launchd_exit_observed': False,
        'exit_magic_present': False,
        'fault': {
            'row1_raw': ROWS[1].rstrip(),
            'pc_offset': f'0x{PC_OFF:08X}',
            'pc_va': f'0x{pc_va:016x}',
            'instruction_word': f'0x{AUTDA_WORD:08x}',
            'instruction': 'autda x16, x17',
            'pc_symbol': pc_sym,
            'lr_offset': f'0x{LR_OFF:08X}',
            'lr_symbol': symbol_at(lr_va),
            'esr': f'0x{ESR:08X}',
            'esr_ec': f'0x{esr_ec:02X}',
            'esr_ec_name': 'ESR_EC_PAC_FAIL',
            'esr_key_field': 2,
            'esr_key_name': 'DA (ptrauth_key_process_independent_data / APDAKey)',
            'panic_path': ('handle_pac_fail() in sleh.c (PAC failure from kernel with DA key while authing x16, '
                           'FPAC enabled) -> panic_with_thread_kernel_state() (sleh.c:637) -> denali_abort_line() '
                           '+ denali_fault_state(); not proc_handle_critical_exit'),
            'function_bl_targets_from': {k: v for k, v in sorted(bl_targets.items())},
        },
        'operands': {
            'x0_full_note': 'ldp x0, x16, [x19] loaded io_bits (low32) and io_references (high32); only low32 printed on row 2 PORT',
            'x0_low32_io_bits': f'0x{io_bits:08X}',
            'io_type': io_type,
            'io_type_name': 'IKOT_HOST_PRIV',
            'io_state': io_state,
            'io_state_name': 'IO_STATE_IN_SPACE_IMMOVABLE',
            'io_filtered': 0,
            'label_io_label_lock_byte': 0,
            'x2_low32_type': '0x0C8C2F90',
            'x1_low32': '0x0000000A',
            'x8_salt': f'0x{salt16:08X}',
            'salt16_expected': '0x61BD (ptrauth_string_discriminator("ipc_object.iol_pointer")) + 0x219 = 0x63D6',
            'x16_iol_pointer_full': f'0x{x16:016X}',
            'x16_low38_address_bits': 0,
            'x16_pac26': f'0x{pac26:X}',
            'x16_interpretation': 'PAC-signed NULL pointer (38-bit kernel VA address bits [37:0] all zero, T1SZ_BOOT=26)',
            'x17_modifier_low32': '0xC995B060',
            'x17_modifier_note': 'x17 = bfi(port, 0x63D6, #48, #16) so x17 low32 = port bits [31:0] = 0xC995B060 and salt16 in [63:48] = 0x63D6',
            'sctlr_el1': '0xFC547990',
            'cpsr': '0x80400204 (EL1h kernel mode)',
            'sp_lo32': '0x0C02CCB0',
            'fp_lo32': '0x0C02CC00',
            'x10_lo32': '0x80000002',
            'x3_lo32': '0x0C02CC60',
            't1sz_boot': t1sz_boot,
            'kernel_va_bits': va_bits,
        },
        'call_chain': call_syms,
        'call_chain_source_path': (
            'EL0 Mach trap -> _sleh_synchronous (0x52C9C88) -> _mach_syscall (0x4B8D1A4) -> '
            '_ipc_port_copyout_send (0x495F824) -> _ipc_object_copyout (0x4958790, return after '
            'bl _ipc_port_lock_check_aligned) -> _ipc_port_lock_check_aligned+0x54 autda x16, x17 '
            'inside inlined ip_label_get / __io_label_validate (ipc_object.h:396)'),
        'trajectory': {
            'exec_stage': '0x20010000',
            'launch_calls': 0x153,
            'svc_count': 0x174,
            'other_ec_packed': '0x24000201',
            'last_ec': '0x24 (ESR_EC_DABORT_EL0)',
            'other_count': 0x201,
            'queries': 16,
            'query_stage': '0x0A000000',
            'query_mib': '0x000100A8',
            'query_node': '0xA8',
            'last_bsd_packed': '0x00210002',
            'last_bsd_number': 33,
            'last_bsd_name': 'access',
            'last_bsd_error': 2,
            'last_bsd_error_name': 'ENOENT',
            'region': '0x01260000',
            'spawn': 0,
            'comparison_with_z27': (
                'Z27 stopped after sysctl #16 with mprotect(74) err 0 and SIGSEGV (CALLS 0x163=355, SVC 0x1A2=418, '
                'other_count 0x379=889). Z28 ran fewer counted calls (CALLS 0x153=339, SVC 0x174=372, '
                'other_count 0x201=513), last BSD syscall was access(33) returning ENOENT(2), and then a Mach '
                'syscall triggered ipc_port_copyout_send -> ipc_object_copyout on the IKOT_HOST_PRIV (host_priv) '
                'port, faulting in ip_label_get on its signed-NULL iol_pointer before any PID 1 exit.'),
        },
        'pmap_t0sz_link': {
            'z22_switch_site': 'pmap_switch_user_ttb() in pmap.c: if T0SZ != 25 set T0SZ=25 and never restore 26 (even for kernel_pmap)',
            'kernel_t1sz_boot': 26,
            'kernel_t1sz_unchanged': True,
            'user_t0sz_after_switch': 25,
            'z25_xpacd_evidence': ('Z25 fault_state xpacd(0x004B30C000000000) = 0x0000004000000000: bits [63:39] '
                                   'cleared, bit 38 kept -> runtime data-pointer PAC width was 25 bits '
                                   '(39-bit address field [38:0]) after T0SZ became 25.'),
            'four_signed_nulls_with_bit38_one': [
                'Z23 iol_pointer = 0x0012C54000000000',
                'Z24 stack.next = 0x000BA7C000000000',
                'Z25 bastion_globals[0] = 0x004B30C000000000',
                'Z28 iol_pointer = 0x007BE44000000000',
            ],
            'mechanism': (
                'Data pointer PAC instructions (PACDA/AUTDA/XPACD) place PAC in the field determined by T0SZ for '
                'low-half/NULL pointers (XPACD empirically used 39-bit width = T0SZ 25). Pointers signed by PACDA '
                'BEFORE Z22 switched T0SZ 26 -> 25 carry a 26-bit PAC in bits [63:38] with 38-bit address in [37:0]; '
                'for all four observed signed NULLs the PAC LSB (bit 38) happened to be 1. Once T0SZ=25 is active, '
                'AUTDA reads a 25-bit PAC from [63:39] and treats bit 38 as part of the address -> PAC mismatch '
                '(ESR 0x72000002, DA key) on previously signed NULL data pointers, while newly signed pointers '
                'after the switch and IA-key code pointers (T1SZ=26 unchanged) keep working.'),
        },
        'bastion_patch': {
            'present_in_kernel_macho': True,
            'cnt_observed': 0x7B,
            'rhi': '0x0041B140',
            'shi': '0x00000040',
        },
        'diagnosis': (
            'Z28 launchd survived exec and ran further into Mach IPC than Z27 (no PID 1 exit reason, exit magic 0). '
            'The kernel panicked on a DA-key FPAC authentication failure in ip_label_get() for the IKOT_HOST_PRIV '
            '(host_priv) port: its stored iol_pointer (0x007BE440_00000000) is a PAC-signed NULL label pointer '
            '(low 38 address bits all zero). Five earlier/later kernel PAC traps across unrelated subsystems '
            '(Z22 ip_kobject, Z23 iol_pointer, Z24 stack.next, Z25 bastion_globals[0], Z28 iol_pointer) all '
            'regressed immediately after Z22 changed TCR_EL1.T0SZ from 26 to 25 at first user pmap activation. '
            'The four captured failing slots all hold a signed NULL whose 26-bit PAC LSB sits in bit 38, and '
            'Z25 xpacd proved runtime data-pointer PAC field placement uses the 39-bit layout (25-bit PAC in '
            '[63:39], address bits [38:0]). Switching T0SZ from 26 to 25 AFTER early boot pointers were signed '
            'therefore invalidates previously signed NULL (low-half TTBR0-regime) DA pointers. Root fix for Z29: '
            'set TCR_EL1.T0SZ=25 once at pmap_init() BEFORE any zones, IPC ports/labels, stack caches or policy '
            'globals are initialized, so every PACDA and every later AUTDA use the same 39-bit data PAC layout '
            'from the first signing onward (steady-state TCR_EL1 identical to Z22-Z28).'),
        'followup': (
            'Z29: (1) pmap.c pmap_init() entry runs a safe non-trapping PACDA self-test (sign 0 and a fixed word '
            'with modifier 0xDEADBEEF under T0SZ=26 vs T0SZ=25, restoring and leaving T0SZ=25 permanently, '
            'flushing TLB, storing raw values into denali_exit_info[96..104]) to prove T0SZ sensitivity on '
            'hardware; (2) keeps Z28 user-abort capture in sleh.c plus APDAKeyLo_EL1 change monitoring into '
            'denali_exit_info[88..92]; (3) extends ArmCpu.cpp denali_fault_state with a once-only guard and '
            'prints X16 full64, current-key re-signed NULL pacda(NULL, x17) full64, X17 full64, pacda(NULL, x17) '
            'under T0SZ=26, MFLG flags (matches current / matches T0SZ26 / brute-force salt16 found / self-test '
            'ran / pacda differs by T0SZ / match count / APDAKeyLo matches native_pac_keys[4]), brute-forced '
            'matching salt16 values over all 65536 candidates with pacda, TCR_EL1 low32 before/after fix, '
            'self-test V26/V25 high words and APDAKey/native_pac_keys low32, plus launchd user-abort '
            'UAL/UAH/UPL/UPH on row 13 and UES/KRC/UCN/UHC on row 14. If launchd instead exits, Z28 exit rows '
            'still render its FL/FH/ESR/KRC and PL/PH. Bastion Z26 patch, Z25 stack self-healing, Z24 kobject '
            'soft teardown, Z22 39-bit user pmap tables, trustcache and Samsung read-only policy unchanged.'),
        'recovery_ui_observed': False,
        'installer_ui_observed': False,
        'disk_utility_observed': False,
        'samsung_media_sample_available': False,
        'limits': (
            'Panel transcribed from operator photo after perspective rectification and cross-checked with '
            'kernel binary templates; x0 high32 (io_references), x17 high32 (modifier top 32 bits) and full port '
            'pointer were not printed by Z28 and are covered by Z29 full64 rows. No Samsung internal media '
            'access performed (SSD/WHOLE/BSD/ACCESS all 0).'),
    }


if __name__ == '__main__':
    os.umask(0o077)
    sys.path.insert(0, str(ROOT/'tools'))
    record(OUT, observed())
