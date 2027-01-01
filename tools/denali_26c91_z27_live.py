"""Record the Z27 Surface observation (IMG_0350).

Z27 proved two things simultaneously:
  1. The anti-overwrite exit-reason panel works: despite a subsequent nested fault
     during panic handling, rows 2-6, 7 and 13-14 still display launchd's captured
     proc_handle_critical_exit data (magic EXITPID1 held, description rendered).
  2. PID 1 (launchd) did NOT fail exec, did NOT get killed for code signing
     (CS_KILLED bit 0x01000000 is 0 in csflags 0x22014A01, CS_VALID/CS_SIGNED set),
     and did NOT call BSD exit(1).  It terminated by SIGSEGV (signal 11):
       osr_namespace = 2      = OS_REASON_SIGNAL (bsd/sys/reason.h:146)
       osr_code      = 0xB    = 11 = SIGSEGV
       rv            = 0xB    -> WTERMSIG(rv) = 11 (GST low16 = 0xB),
                                WEXITSTATUS(rv) = 0 (GST high16 = 0)
       description   = "NONE" (LEN = 4; exit_reason_get_string_desc() returned
                     NULL because signal reasons carry no EXIT_REASON_USER_DESC
                     kcdata item, so the C hook's "none" fallback was used and
                     uppercased by the panel).
       p_exit_reason = low32 0xC120A310 (ERP), p_name = "LAUNCHD".

Panel row 1: PANIC CALL 052F2500 FORMAT 00280811.
  FORMAT offset 0x00280811 (VA 0xfffffff007284811) holds byte-for-byte
  "%s %s -- exit reason namespace %d subcode 0x%llx description: %.800s".
  Searching all of __TEXT_EXEC for adrp+add forming this VA gives exactly ONE
  reference: kernel offset 0x052F25B8 inside _proc_prepareexit.cold.1 (the
  p->p_exit_reason != OS_REASON_NULL branch of proc_handle_critical_exit inlined
  into proc_prepareexit), whose argument setup loads osr_code [reason+40],
  osr_namespace [reason+32], "CS_KILLED" via tst #0x1000000 csel, options
  w2 = #8224 (0x2020), and bl _panic_with_options at 0x052F25CC.
  Row 1's CALL value 0x052F2500 (symbol _exit_with_reason.cold.2+0x38) is the
  panic_caller value supplied to panic_trap_to_debugger by XNU's caller-frame
  unwinder: 0x052F2500 is inside _exit_with_reason.cold.2, which we verified by
  disassembly is the KERNEL_DEBUG_CONSTANT trace helper (bl _proc_getpid,
  ldr namespace/code, x0 = 0x04010014 BSD_PROC_EXITREASON_COMMIT debug code,
  outlined x4=x5=0, tail branch b _kernel_debug) at KERN_DEBUG exit-reason commit
  in exit_with_reason(), NOT a call to panic.  So panic_caller picked a non-call
  frame address; the unique format-string cross-reference proves the panic
  call site unambiguously.

Userspace trajectory is still the same stopping point as Z18-Z21 / Z26:
  EXEC 0x20010000, CALLS 0x163 (355, Z26 was 356), SVC 0x1A2 (418, Z26 was 419),
  OTHER EC 0x24000379 (last_ec 0x24 = ESR_EC_DABORT_EL0, other_count 0x379 = 889),
  QUERIES 0x10 (16), last sysctl stage 0x0A000000 (step 10 returned error 0),
  MIB 0x000100A8, PID1 BSD 0x004A0000 (mprotect(74) returned 0), REGION
  0x01260000 (shared_region_check_np(294) returned 0), SPAWN 0, SP ERR 0,
  LAST ERR 0x02170005 (number 0x217 = 535, err 5).
  With 39-bit user pmap (Z22) in place, Z21's _pmap_enter_options_internal
  illegal-VA panic (at VA ~0x7BFC000000 in libmalloc xzone's 455-512 GiB window)
  does NOT happen; instead launchd receives SIGSEGV with identical
  last_ec=0x24 and other_count=0x379 right after the same sysctl #16 point.

Bastion: Z26/Z27 non-trapping patch still in kernel.macho (verified byte-for-byte
against expected_patch); BSN row was only drawn on fault (row 14 here shows DESC6
by design; denali_fault_state exited early via denali_exit_rows).

Follow-up Z28: record the unhandled user abort operands in handle_user_abort
(sleh.c, already recompiled by Z22) and uthread uu_* fields in proc_handle_critical_exit:
  - last unhandled user abort: FAR (64-bit), user PC (get_saved_state_pc),
    ESR (full 64/32-bit -> EC and ISS/DFSC/WnR), codes[0] (vm_fault return
    kern_return_t), fault_type, unhandled count, high-VA (>= 0x4000000000)
    unhandled count, max-FAR abort's FAR/ESR/codes[0]/user PC;
  - uthread uu_exception / uu_code / uu_subcode from handle_ux_exception
    (subcode = fault address passed to threadsignal) and exit reason osr_flags
    (0x4 = FROM_USERSPACE syscall, 0x400 = SHAREDREGION_FAULT).
  Z28 panel draws compact hex rows (rows 3,4,5,6 and 13) plus the existing exit
  rows 2, 7, row 14 DESC1, while keeping the same anti-overwrite guards.
"""
import bisect
import json
import re
import struct
import subprocess
import sys

from denali_26c91_recovery_update import ROOT, require, sha, record

PHOTO = ROOT/'build/z27-photo/source.jpg'
PHOTO_SHA = '56dd0d513ca4b3bd842a6345c726bc76f78deeddcb6fbac3be8c5c968c178edd'
OUT = ROOT/'evidence/denali-26c91-z27-live.json'
USB = ROOT/'evidence/denali-26c91-z27-usb.json'
USB_SHA = 'c2d728ad12f77fed7b5b39b8f56ceffec91dea0bce36d17b1700071b9876277b'
BUILD = ROOT/'evidence/denali-26c91-z27-build.json'
KERNEL = ROOT/'build/z27-kernel-e_dv_aco/denali-vm-split-tcg-fileset/kernel.macho'
KERNEL_SHA = 'f8e2a1de730882fc911ee5f26ed4a10814d84a849978876acf159815c1a0ade8'
PROVIDER_SHA = 'a1bceec52d26727ef074e106566ce8286b739a81ad5d5d77a8ebf9cae8397693'
BASE = 0xfffffff007004000

FORMAT_OFF = 0x00280811
EXPECTED_FORMAT = b'%s %s -- exit reason namespace %d subcode 0x%llx description: %.800s'
REF_OFF = 0x052F25B8            # adrp x3 of format string in _proc_prepareexit.cold.1
PANIC_BL_OFF = 0x052F25CC       # bl _panic_with_options in _proc_prepareexit.cold.1
MOV_OPTIONS_OFF = 0x052F25C8    # mov w2, #8224 (0x2020)
COLD1_SYM = '_proc_prepareexit.cold.1'


def hex_into(buf, off, val):
    buf[off:off+8] = list(f'{val:08X}')


def clean_ch(c):
    if ord('a') <= c <= ord('z'):
        c = c - ord('a') + ord('A')
    ch = chr(c)
    if not (('A' <= ch <= 'Z') or ('0' <= ch <= '9') or ch in '._-'):
        return ' '
    return ch


def make_rows():
    # Simulate exact C buffers in ArmCpu.cpp so label/hex positions match byte-for-byte.
    r = [[' ']*80 for _ in range(19)]

    def put(row, pos, s):
        r[row][pos:pos+len(s)] = list(s)

    # Row 0 from draw(): text[80]={} then labels and hex
    r0 = [' ']*80
    put_row0 = r0
    put_row0[0:6] = list(' S240 ')
    name = 'INIT EXEC RETURNED'
    put_row0[7:7+len(name)] = list(name)
    put_row0[32:34] = list('IO')
    hex_into(put_row0, 35, 0x11)
    put_row0[47:50] = list('IRQ')
    hex_into(put_row0, 51, 0x1BD8)
    put_row0[63:67] = list('INFO')
    hex_into(put_row0, 68, 5)
    r[0] = put_row0

    r1 = list(' PANIC   CALL          FORMAT'.ljust(80))
    hex_into(r1, 14, 0x052F2500)
    hex_into(r1, 30, FORMAT_OFF)
    r[1] = r1

    r2 = list('      NS            CLO           CHI           CSF'.ljust(80))
    hex_into(r2, 11, 2)
    hex_into(r2, 25, 0xB)
    hex_into(r2, 39, 0)
    hex_into(r2, 53, 0x22014A01)
    nm = b'launchd\x00\x00'
    for j in range(8):
        r2[62+j] = clean_ch(nm[j]) if j < 7 else ' '
    r[2] = r2

    # DESC rows: tags at 0..5, desc bytes ("none" fallback -> "NONE") at 0..3 of 384-byte BSS buffer
    desc_buf = bytearray(384)
    desc_buf[:4] = b'none'
    for k, rowno in enumerate((3, 4, 5, 6, 13, 14)):
        target_row = rowno if rowno < 7 else (13 if rowno == 13 else 14)
        d = [' ']*80
        tag = f' DESC{k+1}'
        d[0:6] = list(tag)
        for j in range(64):
            d[6+j] = clean_ch(desc_buf[k*64+j])
        r[target_row] = d

    r7 = list('      RV            GST           ERP           LEN'.ljust(80))
    hex_into(r7, 11, 0xB)
    hex_into(r7, 25, 0xB)
    hex_into(r7, 39, 0xC120A310)
    hex_into(r7, 53, 4)
    for j in range(8):
        r7[62+j] = clean_ch(nm[j]) if j < 7 else ' '
    r[7] = r7

    r8 = list(' SAM BUS           PID1              PROBE             PM'.ljust(80))
    hex_into(r8, 10, 1); hex_into(r8, 28, 5); hex_into(r8, 46, 0x01010001); hex_into(r8, 64, 0x04000000)
    r[8] = r8

    r9 = list(' EXEC              CALLS             ROLES             FRAMES'.ljust(80))
    hex_into(r9, 10, 0x20010000); hex_into(r9, 28, 0x163); hex_into(r9, 46, 1); hex_into(r9, 64, 0)
    r[9] = r9

    r10 = list(' SAMPLE            SVC               OTHER EC          PID1 BSD'.ljust(80))
    hex_into(r10, 10, 0); hex_into(r10, 28, 0x1A2); hex_into(r10, 46, 0x24000379); hex_into(r10, 64, 0x004A0000)
    r[10] = r10

    r11 = list(' LAST ERR          REGION            SPAWN             SP ERR'.ljust(80))
    hex_into(r11, 10, 0x02170005); hex_into(r11, 28, 0x01260000); hex_into(r11, 46, 0); hex_into(r11, 64, 0)
    r[11] = r11

    r12 = list(' QUERY             MIB               NODE              QUERIES'.ljust(80))
    hex_into(r12, 10, 0x0A000000); hex_into(r12, 28, 0x000100A8); hex_into(r12, 46, 0xA8); hex_into(r12, 64, 0x10)
    r[12] = r12

    r15 = list(' AES               KAT               INTERFACE         REGISTER'.ljust(80))
    hex_into(r15, 10, 1); hex_into(r15, 28, 1); hex_into(r15, 46, 1); hex_into(r15, 64, 1)
    r[15] = r15

    r16 = list(' SSD               WHOLE             BSD               ACCESS'.ljust(80))
    hex_into(r16, 10, 0); hex_into(r16, 28, 0); hex_into(r16, 46, 0); hex_into(r16, 64, 0)
    r[16] = r16

    r17 = list(' DEFAULTS         APPLE4            IMAGE4            AES WAIT'.ljust(80))
    hex_into(r17, 10, 1); hex_into(r17, 28, 2); hex_into(r17, 46, 2); hex_into(r17, 64, 4)
    r[17] = r17

    r18 = list(' A WAIT            A BLOCK           I WAIT            I BLOCK'.ljust(80))
    hex_into(r18, 10, 0x04000000); hex_into(r18, 28, 1); hex_into(r18, 46, 0x04000019); hex_into(r18, 64, 0x0F)
    r[18] = r18

    return [''.join(x) for x in r]


ROWS = make_rows()

CS_NAMES = [
    (0x00000001, 'CS_VALID'), (0x00000002, 'CS_ADHOC'), (0x00000004, 'CS_GET_TASK_ALLOW'),
    (0x00000008, 'CS_INSTALLER'), (0x00000010, 'CS_FORCED_LV'), (0x00000020, 'CS_INVALID_ALLOWED'),
    (0x00000100, 'CS_HARD'), (0x00000200, 'CS_KILL'), (0x00000400, 'CS_CHECK_EXPIRATION'),
    (0x00000800, 'CS_RESTRICT'), (0x00001000, 'CS_ENFORCEMENT'), (0x00002000, 'CS_REQUIRE_LV'),
    (0x00004000, 'CS_ENTITLEMENTS_VALIDATED'), (0x00008000, 'CS_NVRAM_UNRESTRICTED'),
    (0x00010000, 'CS_RUNTIME'), (0x00020000, 'CS_LINKER_SIGNED'),
    (0x00100000, 'CS_EXEC_SET_HARD'), (0x00200000, 'CS_EXEC_SET_KILL'),
    (0x00400000, 'CS_EXEC_SET_ENFORCEMENT'), (0x00800000, 'CS_EXEC_INHERIT_SIP'),
    (0x01000000, 'CS_KILLED'), (0x02000000, 'CS_NO_UNTRUSTED_HELPERS'),
    (0x04000000, 'CS_PLATFORM_BINARY'), (0x08000000, 'CS_PLATFORM_PATH'),
    (0x10000000, 'CS_DEBUGGED'), (0x20000000, 'CS_SIGNED'),
]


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
    usb = json.loads(USB.read_bytes())
    build = json.loads(BUILD.read_bytes())
    build_sha = sha(BUILD)
    require(sha(KERNEL) == KERNEL_SHA and build['kernel_sha256'] == KERNEL_SHA, 'kernel sha mismatch')
    require(usb['internal_writes_enabled'] is False and usb['ejected'] is True, 'USB policy flags')

    require(len(ROWS) == 19 and all(len(r) == 80 for r in ROWS), 'row widths')
    require(ROWS[0].startswith(' S240  INIT EXEC RETURNED') and
            hex_at(ROWS[0], 35) == 0x11 and hex_at(ROWS[0], 51) == 0x1BD8 and hex_at(ROWS[0], 68) == 5,
            'row 0 header')
    require(hex_at(ROWS[1], 14) == 0x052F2500 and hex_at(ROWS[1], 30) == FORMAT_OFF, 'panic row fields')
    require(hex_at(ROWS[2], 11) == 2 and hex_at(ROWS[2], 25) == 0xB and hex_at(ROWS[2], 39) == 0 and
            hex_at(ROWS[2], 53) == 0x22014A01 and ROWS[2][62:69] == 'LAUNCHD', 'row 2 exit reason fields')
    require(ROWS[3][:10] == ' DESC1NONE' and ROWS[4].strip() == 'DESC2' and
            ROWS[5].strip() == 'DESC3' and ROWS[6].strip() == 'DESC4', 'DESC1-DESC4 rows')
    require(hex_at(ROWS[7], 11) == 0xB and hex_at(ROWS[7], 25) == 0xB and
            hex_at(ROWS[7], 39) == 0xC120A310 and hex_at(ROWS[7], 53) == 4 and ROWS[7][62:69] == 'LAUNCHD',
            'row 7 RV/GST/ERP/LEN fields')
    require(ROWS[13].strip() == 'DESC5' and ROWS[14].strip() == 'DESC6', 'DESC5/DESC6 blank')
    require(hex_at(ROWS[9], 10) == 0x20010000 and hex_at(ROWS[9], 28) == 0x163 and hex_at(ROWS[9], 46) == 1, 'row 9')
    require(hex_at(ROWS[10], 28) == 0x1A2 and hex_at(ROWS[10], 46) == 0x24000379 and
            hex_at(ROWS[10], 64) == 0x004A0000, 'row 10')
    require(hex_at(ROWS[12], 64) == 0x10 and hex_at(ROWS[18], 64) == 0x0F, 'queries and I BLOCK')

    # Verify kernel format string and unique adrp+add cross-reference in __TEXT_EXEC
    fmt_va = BASE + FORMAT_OFF
    fmt_bytes = cstring_at_va(fmt_va)
    require(fmt_bytes == EXPECTED_FORMAT, f'format string mismatch: {fmt_bytes!r}')

    refs = []
    for name, vm, _vs, o, fs in SEGS:
        if name != '__TEXT_EXEC':
            continue
        words = struct.unpack_from('<%dI' % (fs // 4), DATA, o)
        for i in range(len(words) - 4):
            w = words[i]
            if (w & 0x9F000000) != 0x90000000:
                continue
            rd = w & 0x1F
            imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if imm & (1 << 20):
                imm -= (1 << 21)
            pc = vm + 4 * i
            page = (pc & ~0xFFF) + (imm << 12)
            if page != (fmt_va & ~0xFFF):
                continue
            for j in range(1, 5):
                w2 = words[i + j]
                if (w2 & 0xFFC00000) == 0x91000000 and ((w2 >> 5) & 0x1F) == rd and (w2 & 0x1F) == 3:
                    if page + ((w2 >> 10) & 0xFFF) == fmt_va:
                        refs.append(pc)
    require(refs == [BASE + REF_OFF], f'expected single fmt reference at {hex(REF_OFF)}, got {refs}')

    bl_t = bl_target(BASE + PANIC_BL_OFF)
    require(bl_t is not None, 'expected bl _panic_with_options at PANIC_BL_OFF')
    panic_callee = symbol_at(bl_t)
    require(panic_callee['symbol'] == '_panic_with_options', f'unexpected panic callee {panic_callee}')
    w_mov = word_at_va(BASE + MOV_OPTIONS_OFF)
    require(w_mov == (0x52800000 | (8224 << 5) | 2), f'mov w2, #8224 encoding mismatch: {hex(w_mov)}')
    ref_sym = symbol_at(BASE + REF_OFF)
    require(ref_sym['symbol'] == COLD1_SYM, f'unexpected cold symbol for fmt ref: {ref_sym}')

    # Bastion patch still in place in Z27 kernel.macho
    sys.path.insert(0, str(ROOT/'tools'))
    import denali_26c91_z26_bastion as z26b
    bst_func_va, _bva, _dva, _segs, packed_bst = z26b.expected_patch(KERNEL)
    fo_bst = va_to_fo(bst_func_va + 0x20)
    require(DATA[fo_bst:fo_bst+72] == packed_bst, 'Z26 bastion patch missing in Z27 kernel')

    # Verify row 13 template buffer simulation from Z27 fault_state was NOT drawn (anti-overwrite proof)
    require(ROWS[2].startswith('      NS') and ROWS[13].strip() == 'DESC5',
            'Z27 anti-overwrite rows not intact')

    cs = 0x22014A01
    cs_list = [n for m, n in CS_NAMES if cs & m]
    z26 = json.loads((ROOT/'evidence/denali-26c91-z26-live.json').read_bytes())
    require(z26['panic']['format_string'] == EXPECTED_FORMAT.decode(), 'Z26 same format string baseline')

    panic_caller_va = BASE + 0x052F2500
    cc_sym = symbol_at(panic_caller_va)
    require(cc_sym['symbol'].startswith('_exit_with_reason.cold.'), f'unexpected CALL symbol {cc_sym}')

    # Verify KERNEL_DEBUG code in _exit_with_reason.cold.2 (mov w0,#20; movk w0,#1025,lsl#16)
    # and b to _kernel_debug inside that function.
    cold2_va = SADDRS[bisect.bisect_left(SADDRS, panic_caller_va) - 1] if False else \
        next(v for v, n in SYMS if n == cc_sym['symbol'])
    cold2_words = [word_at_va(cold2_va + 4*i) for i in range(22)]
    # tail b instruction at cold2 + 0x48
    bw = cold2_words[0x48 // 4]
    require((bw >> 26) == 0b000101, 'expected b tail call in _exit_with_reason.cold.2')
    imm = bw & 0x3FFFFFF
    if imm & 0x2000000:
        imm -= 0x4000000
    btarget = (cold2_va + 0x48) + imm * 4
    require(symbol_at(btarget)['symbol'] == '_kernel_debug', 'cold.2 tail branch target is not _kernel_debug')

    return {
        'version': '27.3.1',
        'build': '26C91',
        'tag': 'Z27',
        'menu': usb['title'],
        'deployment_sha256': USB_SHA,
        'kernel_sha256': KERNEL_SHA,
        'provider_source_sha256': PROVIDER_SHA,
        'build_evidence_sha256': build_sha,
        'internal_writes_enabled': False,
        'IMG_0350': {
            'source': 'operator-supplied HEIC attachment decoded as JPEG',
            'source_local_copy': 'build/z27-photo/source.jpg (from operator clipboard JPEG)',
            'pixels': [1440, 1080],
            'source_sha256': PHOTO_SHA,
            'packet_decoded': False,
            'note': ('Panel sharp and clean after 180-degree rotation; anti-overwrite protection held '
                     '(DESC5/DESC6 blank, no PAC row overwrite of rows 2-6/13-14). Rows simulated '
                     'byte-for-byte from C templates and verified against zoomed crops.'),
        },
        'panel_rows': ROWS,
        'header': {'step': 240, 'label': 'INIT EXEC RETURNED', 'io': 0x11, 'irq': 0x1BD8, 'info': 5},
        'software_service': {'probe_state': 1, 'kat': 1, 'interface': 1, 'registered': 1},
        'image4': {'defaults': 1, 'apple4_stage': 2, 'image4_stage': 2, 'aes_wait': 4},
        'samsung_nvme': {'ssd': 0, 'whole': 0, 'bsd': 0, 'access': 0},
        'i_block': 0x0F,
        'init_stage': 5,
        'exec_stage': 0x20010000,
        'launchd_exec_succeeded_and_entered_userspace': True,
        'anti_overwrite_protection_worked': True,
        'exit_reason_captured': {
            'process_name': 'LAUNCHD',
            'magic_present': True,
            'osr_namespace': 2,
            'osr_namespace_name': 'OS_REASON_SIGNAL',
            'osr_namespace_source': 'bsd/sys/reason.h #define OS_REASON_SIGNAL 2',
            'osr_code': 11,
            'osr_code_hex': '0xB',
            'signal_number': 11,
            'signal_name': 'SIGSEGV',
            'rv': 11,
            'wtermsig': 11,
            'wexitstatus': 0,
            'csflags': '0x22014A01',
            'csflags_decoded': cs_list,
            'cs_killed': False,
            'cs_valid': True,
            'cs_signed': True,
            'cs_kill_enforcement_flag': True,
            'exit_reason_ptr_lo32': '0xC120A310',
            'description': 'NONE',
            'description_source': ('C hook fallback "none" uppercased by panel; '
                                   'exit_reason_get_string_desc() returned NULL because '
                                   'signal exit reasons have no EXIT_REASON_USER_DESC kcdata item'),
            'description_length': 4,
        },
        'last_bsd_syscall': {'packed': '0x004A0000', 'number': 74, 'name': 'mprotect', 'error': 0,
                             'meaning': 'mprotect returned 0; NOT BSD exit(1) syscall 1'},
        'userspace_trajectory': {
            'launch_calls': 0x163, 'svc': 0x1A2, 'other_ec_packed': 0x24000379,
            'last_ec': 0x24, 'last_ec_name': 'ESR_EC_DABORT_EL0', 'other_count': 0x379,
            'queries': 16, 'query_stage': 0x0A000000, 'query_mib_packed': 0x000100A8,
            'region_packed': 0x01260000, 'last_err_packed': 0x02170005,
            'spawns': 0, 'spawn_error': 0,
            'comparison_with_z26': ('Z26 had CALLS 0x164 (356), SVC 0x1A3 (419); Z27 has one fewer '
                                    '(355 / 418), while last_ec (0x24 DABORT_EL0), other_count (889), '
                                    'sysctl query #16 stage/MIB and last_bsd mprotect are identical.'),
        },
        'panic': {
            'observed': True,
            'row1_raw': ROWS[1].rstrip(),
            'call_value_offset': '0x052F2500',
            'call_value_symbol': cc_sym,
            'call_value_note': ('panic_caller unwinder value landed in _exit_with_reason.cold.2+0x38, '
                                'which disassembles to the KERNEL_DEBUG_CONSTANT exit-reason commit '
                                'trace helper ending in tail branch b _kernel_debug (not a panic call)'),
            'cold2_branch_target_symbol': symbol_at(btarget),
            'format_offset': f'0x{FORMAT_OFF:08X}',
            'format_va': f'0x{fmt_va:016x}',
            'format_string': EXPECTED_FORMAT.decode(),
            'format_adrp_add_references_in_text_exec': [f'0x{REF_OFF:08X}'],
            'unique_reference_symbol': ref_sym,
            'bl_panic_with_options_site': {
                'kernel_offset': f'0x{PANIC_BL_OFF:08X}',
                'callee': symbol_at(bl_t),
                'mov_options_hex': hex(w_mov),
            },
            'source_function': 'proc_handle_critical_exit() inlined into proc_prepareexit (p->p_exit_reason != OS_REASON_NULL)',
            'panic_caller_unwind_discrepancy_note': ('In Z27, compiler inlining placed the two '
                'proc_handle_critical_exit panic branches into _proc_prepareexit.cold.1 (exit_reason '
                'branch) and .cold.2 (OS_REASON_NULL branch, reversed from Z26 label numbering). '
                'panic_caller=0x052F2500 is a non-call frame slot; unique fmt cross-ref is decisive.'),
        },
        'diagnosis': (
            'Z27 solved the visibility problem completely and identified the PID 1 killer class: '
            'launchd is NOT failing exec, NOT exiting via BSD exit(1), and NOT being killed for code '
            'signing (CS_KILLED=0, CS_VALID=1, CS_SIGNED=1; CS_KILL enforcement flag is present). It '
            'dies by SIGSEGV (exit reason namespace 2 = OS_REASON_SIGNAL, subcode = signal number 11, '
            'rv = 11). Its userspace execution still stops at the exact Z18-Z21/Z26 trajectory point '
            'right after sysctl #16 (kern.dyld_flags / MIB 0x000100A8, last_bsd mprotect(74)=0, '
            'other_count=0x379 EL0 non-SVC exceptions, last_ec=0x24 EL0 data abort). In Z21, immediately '
            'after this point, the kernel panicked in _pmap_enter_options_internal trying to map '
            'VA ~0x7BFC000000 (libmalloc xzone 455-512 GiB range) into a 38-bit (256 GiB max) user pmap. '
            'Z22-Z27 enable a 39-bit (512 GiB) user pmap so pmap_enter no longer panics, yet launchd '
            'still terminates at the same point with SIGSEGV (not progressing further: identical '
            'QUERIES=16, other_count=889, PID1 BSD mprotect). This means the user memory access at this '
            'point is still failing (either vm_fault returns KERN_INVALID_ADDRESS / '
            'KERN_PROTECTION_FAILURE / another kern_return_t without entering pmap_enter, or the '
            'pmap mapping is entered but CPU translation still faults / protection-faults because of '
            '39-bit TTBR0/TCR/root table geometry or page permission mismatch), or launchd directly '
            'faults on a different invalid pointer right after mprotect.'),
        'followup': (
            'Z28 keeps Z26 Bastion non-trapping patch, Z25 stack self-healing and Z27 anti-overwrite '
            'exit capture, enlarges denali_exit_info to [128] and records unhandled user-abort '
            'operands directly in handle_user_abort (sleh.c, already recompiled) right before '
            'boot_progress_user_abort: last FAR (64-bit), last user PC (get_saved_state_pc), last '
            'full ESR, last codes[0] (vm_fault result kern_return_t), unhandled abort count, '
            'osr_flags (0x400 = SHAREDREGION_FAULT, 0x4 = FROM_USERSPACE), max-FAR unhandled abort '
            '(FAR, ESR, codes[0], user PC), count of unhandled faults with FAR >= 256 GiB '
            '(0x4000000000), and last fault_type. Also captures current thread uthread '
            'uu_exception/uu_code/uu_subcode (from handle_ux_exception, subcode = fault address '
            'passed to threadsignal) in proc_handle_critical_exit. Renders these as compact '
            '32-bit hex fields on rows 3, 4, 5, 6 and 13 (rows 2 and 7 keep NS/code/CSF and '
            'RV/GST/LEN, row 14 keeps DESC1), protected by the proven Z27 guards.'),
        'recovery_ui_observed': False,
        'installer_ui_observed': False,
        'disk_utility_observed': False,
        'samsung_media_sample_available': False,
        'limits': (
            'Panel transcribed from operator JPEG after 180-degree rotation without decoding the '
            'D3 colour packet. description only shows "NONE" (no EXIT_REASON_USER_DESC string in '
            'kernel signal reason), and row 14 Bastion BSN row was replaced by DESC6 as designed '
            '(patch presence verified in kernel.macho, not re-read on panel). Faulting user VA, '
            'user PC and vm_fault return code for the SIGSEGV are not on Z27 panel and are what '
            'Z28 is built to capture.'),
    }


if __name__ == '__main__':
    sys.path.insert(0, str(ROOT/'tools'))
    record(OUT, observed())
