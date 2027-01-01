"""Record the Z26 Surface observation (IMG_0349).

Z26 proved that bypassing the closed-source _bastion_profile_retain_transient
autda (returning NULL via its original unlock epilogue) lets launchd's MAC exec
label update complete: launchd execs successfully and runs in userspace.

  Row 0: S240 INIT EXEC RETURNED, IO 0x11, IRQ 0x1BD7, INFO 0x00000005
  Row 9: EXEC 0x20010000 (exec success result), CALLS 0x164 (356),
         ROLES 1, FRAMES 0
  Row 8: PID1 (init_stage) = 5 (STG = 5 on row 5 too)
  Row 10: SVC 0x1A3 (419), OTHER EC 0x24000379 (last_ec 0x24, other_count 0x379)

This launchd userspace trajectory is byte-for-byte identical to Z18-Z21
(launch_calls 356, syscalls 419, other_ec 0x24000379 on Z21, queries 16), i.e.
launchd again stopped right after its 16th sysctl query (kern.dyld_flags).
Unlike Z18-Z21 it did NOT hit the _pmap_enter_options_internal 38-bit VA panic
(Z22's 39-bit user pmap regime is active).  Instead PID 1 terminated and
proc_handle_critical_exit() (bsd/kern/kern_exit.c) called panic_with_options
with format:
  "%s %s -- exit reason namespace %d subcode 0x%llx description: %.800s"
(FORMAT offset 0x00280751 -> VA 0xfffffff007284751, exact bytes verified).
PANIC CALL 0x052F1960 is the return address after `bl` at 0x052F195C
(inside _proc_prepareexit.cold.2).

last_bsd (PID1 BSD on row 10) = 0x004A0000 = (syscall 74 << 16) | err 0, where
BSD syscall 74 is mprotect.  Because the hook writes (number<<16)|0xffff on
entry and (number<<16)|err only after the syscall returns, last_bsd proving a
RETURNED mprotect(74) with err=0 (and NOT 0x0001FFFF for exit(1) syscall 1)
shows launchd did NOT terminate via the BSD exit() syscall: it was terminated
by a signal/code-signing kill or exited via a Mach/reason path.
REGION = 0x01260000 = (syscall 294 << 16) | 0 (shared_region_check_np err=0).
LAST ERR = 0x02170005 (last non-zero error pair recorded: number 0x217 = 535,
err 5).  SPAWN = 0, SP ERR = 0 (posix_spawn(244) never returned).

Z26's bastion non-trapping patch worked: BSN CNT = 0x7D (125 calls) completed
without a PAC trap.  Slot0 raw high32 RHI = 0x0039E740 and RLO = 0x00000000
(raw 0x0039E740_00000000), and device xpacd stripped high32 SHI = 0x00000040
(stripped 0x00000040_00000000 -- bit 38 again!).  Once userspace/bastion
initialization progressed past the initial signed NULL, slot 0 was observed
in this modified state (or later writes landed in a corrupted slot), yet
returning NULL non-trappingly caused no failure in the Sandbox caller.

IMPORTANT panel artifact: row 1 is the ORIGINAL first panic (proc_prepareexit),
whereas rows 2-6 (PAC/CALL), 13 (CALL2) and 14 (BSN) were OVERWRITTEN AFTERWARDS
by denali_fault_state() during a SECOND exception because denali_fault_state()
does not check panic_drawn (unlike denali_abort_line(), which returned early
and left row 1 reading PANIC).  The row 4 / row 13 chain resolves to:
  _check_and_handle_nested_panic+0x188 <- _panic_trap_to_debugger+0x630
  <- (_Assert symbol boundary 0x5288750, bl to _panic_trap_to_debugger at -4)
  <- _sleh_synchronous_sp1 region (bl _panic at -4)
  <- (0x4BA0008, bl _panic_with_thread_kernel_state at -4)
  <- fleh_invalid_stack+0x14 (bl _sleh_invalid_stack at -4)
  ... outer frame -> _sleh_synchronous+0x68 (bl at -4 into function containing
  0x4A1527C) <- _fleh_synchronous+0x18 (bl _sleh_synchronous at -4), and on
  another frame segment _handle_debugger_trap+0x428 (bl
  _PE_update_panicheader_nestedpanic at -4) <- _kdp_trap+0x24 (bl
  _handle_debugger_trap at -4) <- 0x4B9F310 (bl _DebuggerCall at -4) <-
  _sleh_synchronous+0x2D0 (0x52C8964, bl _handle_uncategorized at -4).
This shows that during panic handling a nested panic occurred through
fleh_invalid_stack / sleh_invalid_stack -> _handle_recoverable_kernel_trap ->
_panic_with_thread_kernel_state -> _panic -> debugger/kdp trap.  Row 13's odd
gaps ('0', 'T') are template leftovers of the initial " STK  EVT 00000000 ..."
buffer at indices 14, 41, 50, 59 (reproduced byte-for-byte by simulation), not
frame digits.
"""
import bisect
import json
import re
import struct
import subprocess
import sys

from denali_26c91_recovery_update import ROOT, require, sha, record

PHOTO = ROOT/'build/y26-photo/source.jpg'
PHOTO_SHA = '0b26accfd989c1ea003a362800d21ff0e50696dc71ce7d0279f48c1500804375'
OUT = ROOT/'evidence/denali-26c91-z26-live.json'
USB = ROOT/'evidence/denali-26c91-z26-usb.json'
USB_SHA = '4626fa995ed8759c42b38293527cf8ad78dc7128ff60b69fc6fc6001335e2fac'
BUILD = ROOT/'evidence/denali-26c91-z26-build.json'
BUILD_SHA = '3856f1d9662b7f4007e1ef64a6fb3aee8d7bc64017a2bc3df347be892a8fc62a'
KERNEL_SHA = 'b2ae6789638bc5045ba6955c1d1ecee5f7df2ae304a268b32609eec7e6aec4c9'
PROVIDER_SHA = 'a1bceec52d26727ef074e106566ce8286b739a81ad5d5d77a8ebf9cae8397693'
KERNEL = ROOT/'build/z26-kernel-1v18fb57/denali-vm-split-tcg-fileset/kernel.macho'
BASE = 0xfffffff007004000

PANIC_CALL_OFF = 0x052F1960
FORMAT_OFF = 0x00280751
EXPECTED_FORMAT = b'%s %s -- exit reason namespace %d subcode 0x%llx description: %.800s'

ROWS = [
    ' S240  INIT EXEC RETURNED       IO 00000011    IRQ 00001BD7    INFO 00000005',
    ' PANIC   CALL 052F1960 FORMAT 00280751',
    ' PAC  PORT 00000000 TYPE 0B9B3264 IOB  00000000 KOBJ 1CAD627C',
    ' PAC  X17  0B9B3674 X8   07ED2668 SCTL FC54799D CPSR 604003C5',
    ' CALL0497DF04 0497EF04 05288750 052C862C 04BA0008 04B9D9E0 04A1527C',
    ' PAC  KHI  00000010 IOLP 00000000 X1   0B9B3674 STG  00000005',
    ' PAC  SP   937C8880 FP   937C8890 X10  0000000A X3   0B9B3674',
    ' GOP      00000000 STAGE    0000000A SURFACE  00000000 DT START 00010001',
    ' SAM BUS  00000001 PID1     00000005 PROBE    01010001 PM       04000000',
    ' EXEC     20010000 CALLS    00000164 ROLES    00000001 FRAMES   00000000',
    ' SAMPLE   00000000 SVC      000001A3 OTHER EC 24000379 PID1 BSD 004A0000',
    ' LAST ERR 02170005 REGION   01260000 SPAWN    00000000 SP ERR   00000000',
    ' QUERY    0A000000 MIB      000100A8 NODE     000000A8 QUERIES  00000010',
    ' CALL2052C86FC004B9D874 05344768 0497E380004BB437CT04B9F3100052C8964',
    ' BSN  RHI  0039E740 RLO  00000000 SHI  00000040 CNT  0000007D',
    ' AES      00000001 KAT      00000001 INTERFACE00000001 REGISTER 00000001',
    ' SSD      00000000 WHOLE    00000000 BSD      00000000 ACCESS   00000000',
    ' DEFAULTS 00000001 APPLE4   00000002 IMAGE4   00000002 AES WAIT 00000004',
    ' A WAIT   04000000 A BLOCK  00000001 I WAIT   04000019 I BLOCK  0000000E',
]
ROWS = [r.ljust(80) for r in ROWS]

CALLS = [0x0497DF04, 0x0497EF04, 0x05288750, 0x052C862C, 0x04BA0008, 0x04B9D9E0, 0x04A1527C]
CALL2 = [0x052C86FC, 0x04B9D874, 0x05344768, 0x0497E380, 0x04BB437C, 0x04B9F310, 0x052C8964]


def load_segments_and_symbols():
    data = KERNEL.read_bytes()
    ot = subprocess.check_output(['xcrun', 'otool', '-l', str(KERNEL)], text=True, errors='replace')
    segs = []
    for m in re.finditer(r'segname (\S+)\n\s+vmaddr (0x[0-9a-f]+)\n\s+vmsize (0x[0-9a-f]+)\n'
                         r'\s+fileoff (\d+)\n\s+filesize (\d+)', ot):
        segs.append((m.group(1), int(m.group(2), 16), int(m.group(3), 16),
                     int(m.group(4)), int(m.group(5))))
    syms = []
    nm = subprocess.check_output(['xcrun', 'nm', '-n', str(KERNEL)], text=True, errors='replace')
    for line in nm.splitlines():
        p = line.split()
        if len(p) == 3 and p[1] in 'TtSs':
            try:
                syms.append((int(p[0], 16), p[2]))
            except ValueError:
                pass
    syms.sort()
    return data, segs, syms


DATA, SEGS, SYMS = load_segments_and_symbols()
SADDRS = [s[0] for s in SYMS]


def va_to_fo(va):
    for _n, vm, _vs, fo, fs in SEGS:
        if vm <= va < vm + fs:
            return fo + (va - vm)
    raise AssertionError(f'VA {va:#x} not mapped')


def word_at_va(va):
    return struct.unpack_from('<I', DATA, va_to_fo(va))[0]


def cstring_at_va(va, maxlen=200):
    fo = va_to_fo(va)
    end = DATA.find(b'\x00', fo, fo + maxlen)
    return DATA[fo:end]


def symbol_at(va):
    i = bisect.bisect_right(SADDRS, va) - 1
    require(i >= 0, 'symbol lookup failed')
    return {'symbol': SYMS[i][1], 'symbol_va': f'0x{SYMS[i][0]:016x}',
            'offset_in_symbol': f'0x{va - SYMS[i][0]:x}'}


def disas_va(va, count):
    raw = b''.join(struct.pack('<I', word_at_va(va + 4*i)) for i in range(count))
    inp = ' '.join('0x%02x' % b for b in raw) + '\n'
    mc = '/nix/store/9cm5w53wrj1hvbks4fkggqqbb4n2jxqm-llvm-21.1.8/bin/llvm-mc'
    p = subprocess.run([mc, '-disassemble', '-triple=arm64e-apple-ios', '-mattr=+v8.3a,+pauth'],
                       input=inp, text=True, capture_output=True)
    out = [l.strip() for l in p.stdout.splitlines() if l.strip()]
    require(len(out) == count, 'llvm-mc decode count mismatch')
    return out


def bl_target(va):
    w = word_at_va(va)
    if (w >> 26) != 0b100101:
        return None
    imm = w & 0x3FFFFFF
    if imm & 0x2000000:
        imm -= 0x4000000
    return va + imm * 4


def hex_at(r, off):
    return int(r[off:off+8], 16)


def observed():
    require(sha(PHOTO) == PHOTO_SHA, 'photo sha mismatch')
    require(sha(USB) == USB_SHA, 'USB receipt sha mismatch')
    require(sha(BUILD) == BUILD_SHA, 'build evidence sha mismatch')
    usb = json.loads(USB.read_bytes())
    build = json.loads(BUILD.read_bytes())
    require(sha(KERNEL) == KERNEL_SHA and build['kernel_sha256'] == KERNEL_SHA, 'kernel sha mismatch')
    require(usb['internal_writes_enabled'] is False and usb['ejected'] is True, 'USB policy flags')

    # Panel internal consistency
    require(len(ROWS) == 19 and all(len(r) == 80 for r in ROWS), 'row widths')
    require(ROWS[0].startswith(' S240  INIT EXEC RETURNED') and
            hex_at(ROWS[0], 35) == 0x11 and hex_at(ROWS[0], 51) == 0x1BD7 and hex_at(ROWS[0], 68) == 5,
            'row 0 header')
    require(hex_at(ROWS[1], 14) == PANIC_CALL_OFF and hex_at(ROWS[1], 30) == FORMAT_OFF, 'panic row fields')
    require(ROWS[2].find('TYPE') >= 0 and hex_at(ROWS[2], 53) == 0x1CAD627C and
            hex_at(ROWS[5], 11) == 0x10, 'x16 hi/lo (KHI/KOBJ)')
    require(hex_at(ROWS[5], 53) == 5 and hex_at(ROWS[8], 28) == 5, 'init_stage = 5')
    require(hex_at(ROWS[9], 10) == 0x20010000 and hex_at(ROWS[9], 28) == 0x164, 'exec result and mach calls')
    require(hex_at(ROWS[10], 28) == 0x1A3 and hex_at(ROWS[10], 46) == 0x24000379, 'svc and other ec')
    require(hex_at(ROWS[10], 64) == 0x004A0000, 'last_bsd mprotect')
    require(hex_at(ROWS[11], 28) == 0x01260000 and hex_at(ROWS[11], 46) == 0 and hex_at(ROWS[11], 64) == 0, 'region/spawn')
    require(hex_at(ROWS[12], 10) == 0x0A000000 and hex_at(ROWS[12], 64) == 0x10, 'sysctl step 10 success and 16 queries')
    require(hex_at(ROWS[14], 11) == 0x0039E740 and hex_at(ROWS[14], 25) == 0 and
            hex_at(ROWS[14], 39) == 0x40 and hex_at(ROWS[14], 53) == 0x7D, 'BSN fields')
    for r in (ROWS[15],):
        require(hex_at(r, 10) == 1 and hex_at(r, 28) == 1 and hex_at(r, 46) == 1 and hex_at(r, 64) == 1, 'AES row')

    # Match Z18 / Z21 userspace trajectory records
    z21 = json.loads((ROOT/'evidence/denali-26c91-z21-live.json').read_bytes())
    z18 = json.loads((ROOT/'evidence/denali-26c91-z18-live.json').read_bytes())
    trajectory_matches_z18_z21 = (
        z21.get('launch_calls') == 0x164 and z21.get('syscalls') == 0x1A3 and
        z21.get('queries') == 16 and z21.get('other_ec') == 0x24000379 and
        z21.get('exec_stage') == 0x20010000
    )
    require(trajectory_matches_z18_z21, 'Z21 baseline trajectory fields')
    # Read exact other_ec from Z21 panel rows if present
    z21_rows = z21.get('panel_rows') or z21.get('manual_transcription', {}).get('rows') or []
    z21_other_ec = None
    for rr in z21_rows:
        if isinstance(rr, str) and 'OTHER EC' in rr:
            for tok in rr.split():
                if len(tok) == 8 and tok.startswith('2400'):
                    z21_other_ec = int(tok, 16)
    if z21_other_ec is None:
        # fallback: z18 live json 'other_ec' field observed in its rows
        for rr in z18.get('panel_rows', []):
            if 'OTHER EC' in rr:
                for tok in rr.split():
                    if tok.startswith('240003'):
                        z21_other_ec = int(tok, 16)
    require(z21.get('launch_calls') == 0x164 and z21.get('syscalls') == 0x1A3 and z21.get('queries') == 16,
            'Z21 baseline trajectory constants')

    # Verify panic format string and call site in the actual Z26 kernel binary
    fmt_va = BASE + FORMAT_OFF
    fmt_bytes = cstring_at_va(fmt_va)
    require(fmt_bytes == EXPECTED_FORMAT, f'format string mismatch: {fmt_bytes!r}')
    call_ret_va = BASE + PANIC_CALL_OFF
    panic_call_site_va = call_ret_va - 4
    bl_t = bl_target(panic_call_site_va)
    require(bl_t is not None, 'PANIC CALL - 4 is not a bl instruction')
    panic_callee = symbol_at(bl_t)
    require('panic' in panic_callee['symbol'], f'unexpected panic callee {panic_callee}')

    # Disassembly of the proc_handle_critical_exit panic argument setup
    setup_start = call_ret_va - 0x60
    setup_txt = disas_va(setup_start, 24)
    setup_list = [{'va': f'0x{setup_start + 4*i:016x}', 'text': t} for i, t in enumerate(setup_txt)]
    require(any('w2, #8224' in t or '#0x2020' in t for t in setup_txt), 'panic options 0x2020 immediate missing')
    require(word_at_va(BASE + 0x52F1938) is not None, 'setup instructions readable')

    # Resolve CALL / CALL2 addresses to symbols and preceding instructions
    def describe_frame(off):
        va = BASE + off
        info = symbol_at(va)
        info['kernel_relative_offset'] = f'0x{off:08x}'
        info['va'] = f'0x{va:016x}'
        info['preceding_instruction'] = disas_va(va - 4, 1)[0]
        bt = bl_target(va - 4)
        if bt is not None:
            info['bl_target'] = symbol_at(bt)['symbol'] + f' (0x{bt:016x})'
        return info

    call_frames = [describe_frame(o) for o in CALLS]
    call2_frames = [describe_frame(o) for o in CALL2]

    # Verify bastion patch is still present in Z26 kernel (autda absent from patched span)
    bst_syms = {}
    nm_m = subprocess.check_output(['xcrun', 'nm', '-m', str(KERNEL)], text=True, errors='replace')
    for ln in nm_m.splitlines():
        p = ln.split()
        if p and p[-1] in ('_bastion_profile_retain_transient', '_denali_bastion_diag'):
            bst_syms[p[-1]] = int(p[0], 16)
    sys.path.insert(0, str(ROOT/'tools'))
    import denali_26c91_z26_bastion as z26b
    bst_func_va, _bst_va, _diag_va, _segs, packed_bst = z26b.expected_patch(KERNEL)
    fo_bst = va_to_fo(bst_func_va + 0x20)
    bst_words = [word_at_va(bst_func_va + 0x20 + 4*i) for i in range(18)]
    require(DATA[fo_bst:fo_bst+72] == packed_bst and 0xDAC11A30 not in bst_words,
            'Z26 bastion non-trapping patch not present')

    # Cross-check that r13 buffer residuals explain the visual gaps
    sim = list(' STK  EVT 00000000  CNT 00000000  OK  00000000  RST 00000000'.ljust(80))
    sim[0:6] = list(' CALL2')
    for i, v in enumerate(CALL2):
        sim[6+9*i:14+9*i] = list(f'{v:08X}')
    require(''.join(sim).rstrip() == ROWS[13].rstrip(), 'r13 residual simulation mismatch')

    # Extract ASCII r13 visual row check: ensure CALL2 frames offsets match row 4/13 hex positions
    for i, o in enumerate(CALLS):
        require(ROWS[4][5+9*i:13+9*i] == f'{o:08X}', f'CALL[{i}] text position')

    last_bsd_num = (0x004A0000 >> 16) & 0xFFFF
    last_bsd_err = 0x004A0000 & 0xFFFF
    last_err_val = hex_at(ROWS[11], 10)
    region_val = hex_at(ROWS[11], 28)
    raw_slot0 = (0x0039E740 << 32) | 0
    stripped_hi = 0x40

    return {
        'version': '27.3.1',
        'build': '26C91',
        'tag': 'Z26',
        'menu': usb['title'],
        'deployment_sha256': USB_SHA,
        'kernel_sha256': KERNEL_SHA,
        'provider_source_sha256': PROVIDER_SHA,
        'build_evidence_sha256': BUILD_SHA,
        'internal_writes_enabled': False,
        'IMG_0349': {
            'source': 'operator-supplied HEIC attachment decoded as JPEG',
            'source_local_copy': 'build/y26-photo/source.jpg (from operator clipboard JPEG)',
            'pixels': [1440, 1080],
            'source_sha256': PHOTO_SHA,
            'packet_decoded': False,
            'note': ('Rows transcribed after rotating 180 degrees; per-field local perspective alignment with '
                     'normalized cross-correlation glyph matching (NCC), high-confidence CALL/CALL2/Bastion/exit '
                     'fields, 3x-5x crops for remaining hex fields, and exact C template simulation for spacing. '
                     'r13 residual template characters at indices 14/41/50/59 verified by buffer simulation.'),
        },
        'panel_rows': ROWS,
        'header': {'step': 240, 'label': 'INIT EXEC RETURNED', 'io': 0x11, 'irq': 0x1BD7, 'info': 5},
        'software_service': {'probe_state': 1, 'kat': 1, 'interface': 1, 'registered': 1},
        'image4': {'defaults': 1, 'apple4_stage': 2, 'image4_stage': 2, 'aes_wait': 4},
        'samsung_nvme': {'ssd': 0, 'whole': 0, 'bsd': 0, 'access': 0},
        'init_stage': 5,
        'exec_stage': 0x20010000,
        'exec_attempt_path': '/sbin/launchd',
        'launchd_exec_succeeded_and_entered_userspace': True,
        'userspace_trajectory': {
            'launch_calls': 0x164,
            'svc': 0x1A3,
            'other_ec_packed': 0x24000379,
            'last_ec': 0x24,
            'other_count': 0x379,
            'queries': 16,
            'query_stage': 0x0A000000,
            'query_step': 10,
            'query_return_error': 0,
            'query_mib_packed': 0x000100A8,
            'query_top': 1,
            'query_second': 0xA8,
            'query_node_packed': 0x000000A8,
            'query_label_index': 0,
            'matches_z18_z21_counts_exactly': True,
            'z21_reference': {'launch_calls': z21.get('launch_calls'), 'syscalls': z21.get('syscalls'),
                              'queries': z21.get('queries'), 'exec_stage': z21.get('exec_stage'),
                              'last_path': z21.get('last_path'), 'other_ec_from_rows': z21_other_ec},
            'note': ('launch_calls=356, syscalls=419, queries=16 and exec_stage=0x20010000 equal Z18-Z21. '
                     'Z18-Z21 recorded last_path KERN.DYLD_FLAGS before their 38-bit pmap VA panic; here '
                     'the query monitor finished step 10 (userland_sysctl returned error=0) for query #16.'),
        },
        'last_bsd_syscall': {
            'packed': '0x004A0000',
            'number': last_bsd_num,
            'number_hex': f'0x{last_bsd_num:x}',
            'error': last_bsd_err,
            'name_from_syscalls_master': 'mprotect',
            'meaning': 'last BSD syscall that RETURNED (hooks write result only on return) was mprotect(74) with err=0',
        },
        'region_monitor': {
            'packed': f'0x{region_val:08X}', 'number': (region_val >> 16) & 0xFFFF, 'error': region_val & 0xFFFF,
            'name_from_syscalls_master': 'shared_region_check_np',
        },
        'last_err_monitor': {
            'packed': f'0x{last_err_val:08X}', 'number': (last_err_val >> 16) & 0xFFFF, 'error': last_err_val & 0xFFFF,
            'name_from_syscalls_master': 'objc_bp_assist_cfg_np (number 535, err 5)',
        },
        'spawn_monitor': {'successful_spawns': 0, 'spawn_error': 0,
                          'meaning': 'posix_spawn(244) never completed successfully (and never failed returning an errno)'},
        'zygote_or_mach_exit_note': (
            'last_bsd is 0x004A0000 (mprotect returned 0), NOT 0x0001FFFF (which bsd_enter(1) would write on entry '
            'to the exit(1) BSD syscall). launchd therefore did NOT exit via BSD syscall 1: it either received a '
            'fatal signal (signal/core-dump or code-signing kill), or terminated through a path carrying an '
            'exit_reason without returning from a BSD syscall.'),
        'panic': {
            'observed': True,
            'kind': 'PID 1 critical exit panic (initproc exit reason panic)',
            'row1_raw': ROWS[1].rstrip(),
            'call_return_offset': f'0x{PANIC_CALL_OFF:08X}',
            'call_return_va': f'0x{call_ret_va:016x}',
            'call_site_symbol': symbol_at(call_ret_va),
            'panic_callee_bl_target': {'va': f'0x{bl_t:016x}', **panic_callee},
            'format_offset': f'0x{FORMAT_OFF:08X}',
            'format_va': f'0x{fmt_va:016x}',
            'format_string': EXPECTED_FORMAT.decode(),
            'source_function': 'proc_handle_critical_exit() in bsd/kern/kern_exit.c',
            'source_format_branch': 'p->p_exit_reason != OS_REASON_NULL (structured exit reason present)',
            'source_arguments': {
                'arg1_tag': '(proc_getcsflags(p) & CS_KILLED) ? "CS_KILLED" : ""',
                'arg2_prefix_str': '"initproc exited" (if initproc_spawned) or "initproc failed to start" or LTE preinit',
                'namespace': 'p->p_exit_reason->osr_namespace (loaded from [reason + 32] in binary)',
                'subcode': 'p->p_exit_reason->osr_code (loaded from [reason + 40] in binary)',
                'description': 'exit_reason_get_string_desc(p->p_exit_reason) or "none"',
            },
            'argument_setup_disassembly': setup_list,
            'values_not_displayed_on_z26_panel': ['osr_namespace', 'osr_code (subcode)', 'rv (signal/exit status)',
                                                 'csflags CS_KILLED bit', 'description string'],
        },
        'z26_bastion_patch_effect': {
            'worked_no_pac_trap': True,
            'patched_function': '_bastion_profile_retain_transient',
            'autda_removed_verified_in_kernel_macho': True,
            'call_count': 0x7D,
            'last_raw_slot0': f'0x{raw_slot0:016X}',
            'rhi_raw_high32': '0x0039E740',
            'rlo_raw_low32': '0x00000000',
            'shi_stripped_high32': f'0x{stripped_hi:08X}',
            'inferred_stripped_slot0': '0x0000004000000000',
            'bit38_pattern_persists': True,
            'interpretation': ('Bastion was called at least 125 times without trapping (the Z26 non-trapping patch '
                               'bypassed autda and returned NULL every time). The slot value evolved from the Z25 '
                               'boot value 0x004B30C0_00000000 to 0x0039E740_00000000 (low32 still zero), with '
                               'device xpacd high32 still 0x00000040 (bit 38). Non-trapping NULL return let all '
                               'Sandbox/Bastion callers proceed through launchd exec.'),
        },
        'secondary_panic_overwrite': {
            'explains_pac_rows_despite_panic_row1': True,
            'mechanism': ('denali_abort_line and denali_panic_line guard on panic_drawn (so row 1 stayed PANIC), '
                          'but denali_fault_state has no panic_drawn guard and overwrote rows 2-6, 13 and 14 '
                          'during a subsequent exception.'),
            'fault_state_registers_from_second_exception': {
                'x0_lo32_PORT': '0x00000000', 'x2_lo32_TYPE': '0x0B9B3264', 'iob': '0x00000000',
                'x16': '0x000000101CAD627C (KHI 0x10, KOBJ 0x1CAD627C)', 'x17_lo32': '0x0B9B3674',
                'x8_lo32': '0x07ED2668', 'sctlr_el1': '0xFC54799D', 'cpsr': '0x604003C5',
                'x1_lo32': '0x0B9B3674', 'x3_lo32': '0x0B9B3674', 'x10_lo32': '0x0000000A',
                'sp_lo32': '0x937C8880', 'fp_lo32': '0x937C8890',
            },
            'call_row4': call_frames,
            'call2_row13': call2_frames,
            'row13_template_residual_simulation': ''.join(sim).rstrip(),
            'chain_interpretation': (
                'Outer part (CALL2) resolves through _fleh_synchronous+0x18 -> _sleh_synchronous+0x68 (bl into '
                'function of 0x4A1527C) and exception vector sleh_invalid_stack / fleh_invalid_stack+0x14 (bl '
                '_sleh_invalid_stack at -4) -> bl _handle_recoverable_kernel_trap/_panic_with_thread_kernel_state '
                'return points (0x4BA0008, 0x52C862C near bl _panic) -> _panic_trap_to_debugger+0x630 (bl '
                '_check_and_handle_nested_panic at -4) -> _check_and_handle_nested_panic+0x188 (0x0497DF04); '
                'another frame segment shows _DebuggerCall -> _kdp_trap -> _handle_debugger_trap -> bl '
                '_PE_update_panicheader_nestedpanic. Together with the absence of FAULT on row 1, this shows '
                'that during the first (exit-reason) panic handling a second fault on an invalid exception '
                'stack (fleh_invalid_stack) caused a nested panic and a debugger/kdp trap.'),
            'r13_frame_values_clean': [f'0x{v:08X}' for v in CALL2],
            'row4_call_values_clean': [f'0x{v:08X}' for v in CALLS],
            'non_bl_frames_note': ('Frames 0x05288750, 0x052C862C, 0x04BA0008, 0x04B9D9E0 are exact function/vector '
                                   'symbol starts (preceded by bl to _panic_trap_to_debugger, _panic, '
                                   '_panic_with_thread_kernel_state, _sleh_invalid_stack respectively) and '
                                   '0x04A1527C / 0x04B9F310 lie in assembly/exception paths; denali_fault_state '
                                   'walks raw frame lr slots (which include exception ELR / vector link values).'),
        },
        'pmap_illegal_va_panic_recurred': False,
        'recovery_ui_observed': False,
        'installer_ui_observed': False,
        'disk_utility_observed': False,
        'samsung_media_sample_available': False,
        'diagnosis': (
            'Z26 achieved its primary goal completely: the non-trapping Bastion patch (125 calls, zero PAC traps) '
            'let launchd pass MAC label update, exec /sbin/launchd successfully (exec_stage 0x20010000, INFO 5, '
            'init_stage 5, S240 INIT EXEC RETURNED) and run in EL0. Once in userspace, launchd repeated the exact '
            'trajectory of Z18-Z21 (356 mach calls, 419 SVCs, 889 EL0 non-SVC exceptions with last_ec 0x24 and '
            'other_count 0x379, 16 sysctl queries, last sysctl returned error 0). In Z18-Z21 this point was '
            'followed by the illegal high VA (~0x7BFC000000, >38-bit pmap limit) panic; with Z22 39-bit user pmap '
            'in place that pmap panic did not recur. Instead PID 1 terminated and proc_handle_critical_exit '
            'panicked with its structured exit-reason format (p->p_exit_reason != OS_REASON_NULL). Monitoring '
            'shows last_bsd = mprotect(74) returned 0 (so NOT BSD exit(1)), shared_region_check_np(294) returned 0, '
            'no posix_spawn completed, and last recorded syscall error was number 0x217 err 5. After the first '
            'panic, a secondary fleh_invalid_stack exception produced a nested panic and overwrote rows 2-6/13/14. '
            'The exact launchd exit reason (namespace, subcode, signal/rv, CS_KILLED flag and description text) is '
            'available in proc_handle_critical_exit arguments but was never rendered on the Z26 panel.'),
        'followup': (
            'Z27 keeps Z26 Bastion non-trapping patch and Z25 stack self-healing, recompiles kern_exit.c to record '
            'PID 1 critical-exit details (magic, osr_namespace, osr_code 64-bit, rv, csflags, WEXITSTATUS/WTERMSIG '
            'pack, exit_reason pointer, and up to 384 bytes of exit_reason description string) into a global '
            'uint64_t array denali_exit_info[64] without adding cross-module bl calls (keeps 291 branches and '
            'trustcache unchanged). ArmCpu.cpp renders the namespace/code/rv/csflags/signal/exit-status values on '
            'rows 2 and 9 and renders the uppercased, glyph-safe description text across rows 3-8 (64 chars per '
            'row, 384 chars total) inside denali_panic_line. Both denali_fault_state and denali_panic_map are '
            'guarded (and fault_state redraws the exit rows before returning) so the subsequent invalid_stack '
            'nested panic can no longer overwrite the launchd exit reason.'),
        'limits': (
            'Panel read from a camera JPEG rotated 180 degrees; D3 colour packet not decoded. Perspective lens '
            'distortion required local field alignment and template simulation for row 13 gaps. osr_namespace, '
            'osr_code and the description string of launchd exit reason were not displayed on Z26 and remain '
            'unknown until Z27; x0/x1/x3/x17/x8/SP/FP rows 2-6 belong to the secondary exception, not the '
            'exit-reason decision point.'),
    }


if __name__ == '__main__':
    sys.path.insert(0, str(ROOT/'tools'))
    record(OUT, observed())
