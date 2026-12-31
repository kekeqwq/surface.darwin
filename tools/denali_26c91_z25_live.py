"""Record the Z25 Surface observation: the stack-cache hardening worked and
the boot advanced into launchd exec, where the closed-source bastion profile
lookup trapped on a corrupt bastion_globals[0] pointer.

The operator photo (IMG_0347, JPEG) was rotated 180 degrees and transcribed
field by field; every CALL/CALL2 offset and the fault PC were independently
confirmed against the Z25 kernel disassembly and call graph:

  FAULT   PC 045D61D4   LR FFFFFFFF   ESR 72000002

PC offset 0x045D61D4 (VA 0xfffffff00b5da1d4) is _bastion_profile_retain_transient+0x30,
`autda x16, x17` (word 0xdac11a30):

  ldr  x17, [x8, #664]   ; x8 = adrp page 0xfffffff008a7f000 (X8 lo32 0x08A7F000),
                         ; [x8,#664] = _bastion_globals -> g (X17 lo32 0x0C7C72D0)
  ldr  x16, [x17]        ; x16 = bastion_globals[0] raw slot value
  movk x17, #0x8DC8, lsl #48
  autda x16, x17         ; data key A (ASDA), context (g, 0x8DC8)

x16 on the panel is 0x004B30C000000000 (KHI 0x004B30C0, KOBJ 0).  Policy init
(_hook_policy_init+0x5a8 region, kalloc_type view _bastion_init.kalloc_type_view_417)
stored g into _bastion_globals and initialized bastion_globals[0] to a signed
NULL via `mov x17, #0; pacda x17, x16(g|0x8DC8<<48); str x17, [x8]`.  No userland
syscall has run yet (we are inside load_init_program for launchd), so slot 0 is
expected to still be NULL.  Returning NULL is a normal, handled path for the
caller: _sb_evaluate_internal+0xfc does `cbz x0, #68` straight past the profile
invocation to 0x045A35D0.

Z25's stack hardening also left direct evidence on row 14: STK HDHI FFFFFFFA
HDLO 72F79000 (denali_stack_bad_head = 0xFFFFFFFA72F79000) and NXHI/NXLO = 0
(denali_stack_bad_next = 0).  The per-CPU cache head had low 15 bits 0x1000
instead of the required 0x2000 (off by one 4 KiB page from a 0x...A000 base),
was rejected before dereferencing stack.next, the cache was cleared and the
allocator fell back to a fresh stack.  init_stage reached 4 (STG/PID1 = 4) and
row 0 is S240 EXEC ATTEMPT INFO 0x10010000 (exec_stage row 9 = 0x10010000:
attempt 1 of init_programs, /sbin/launchd, after attempt 0
/usr/appleinternal/sbin/launchd.development was not used/returned).

All three PAC failures on stored pointer slots share one exact bit pattern:
  Z23 iol_pointer   x16 = 0x0012C54000000000
  Z24 stack.next    x16 = 0x000BA7C000000000
  Z25 bastion[0]    x16 = 0x004B30C000000000
Low 32 bits are zero and the lowest set bit is always bit 38 (byte 4 low 7 bits
0x40 after device xpacd, i.e. stripped value 0x0000004000000000 on device).
These are multiples of 0x40_00000000 (2^38) -- structured corruption, not
random bit rot and not a mis-signed canonical kernel pointer.
"""
import bisect
import json
import re
import struct
import subprocess
import sys

from denali_26c91_recovery_update import ROOT, require, sha, record

PHOTO = ROOT/'build/y25-photo/source.jpg'
PHOTO_SHA = '9e3c147802f5f0652693c6936b448e909365347a1236b83a0df8044f25e3ee67'
OUT = ROOT/'evidence/denali-26c91-z25-live.json'
USB = ROOT/'evidence/denali-26c91-z25-usb.json'
USB_SHA = '2c7590fbeb673b9118b688305dd410b9c60402d9c83932d1c05473aef26e50d9'
BUILD = ROOT/'evidence/denali-26c91-z25-build.json'
BUILD_SHA = 'f3bcefdb919d121fdc5c95a618df8f052ad1f500453e2081564c76b5db9d1034'
KERNEL_SHA = '109d4a9fed4981ee4e32e515c9d22930be76540a86ff1a29bdcee809a6c1ae2f'
PROVIDER_SHA = 'a1bceec52d26727ef074e106566ce8286b739a81ad5d5d77a8ebf9cae8397693'
KERNEL = ROOT/'build/z25-kernel-315st8k5/denali-vm-split-tcg-fileset/kernel.macho'
BASE = 0xfffffff007004000

BASTION_GLOBALS_VA = 0xfffffff008a7f298
BASTION_DISC = 0x8DC8
STRIPPED_ON_DEVICE = 0x0000004000000000


def hexat(row, offset, value):
    row = list(row.ljust(80))
    row[offset:offset+8] = f'{value & 0xFFFFFFFF:08X}'
    return ''.join(row)


def row0(step, label, io, irq, info):
    text = [' '] * 80
    text[1:5] = 'S%03u' % step
    text[7:7+len(label)] = label
    text[32:34] = 'IO'
    text[35:43] = '%08X' % io
    text[47:50] = 'IRQ'
    text[51:59] = '%08X' % irq
    text[63:67] = 'INFO'
    text[68:76] = '%08X' % info
    return ''.join(text)


def pac_row(template, fields):
    row = template.ljust(80)
    for offset, value in fields:
        row = hexat(row, offset, value)
    return row


def calls_row(prefix, offset, values):
    row = prefix.ljust(80)
    for i, value in enumerate(values):
        row = hexat(row, offset + 9*i, value)
    return row


PC_OFF = 0x045D61D4
CALLS = [
    0x045A358C, 0x045B2450, 0x0520B068, 0x04ECDC20, 0x04ECD104, 0x04ECDBB4, 0x04EF71A4,
]
CALL2S = [
    0x04EF0398, 0x04EF471C, 0x04EF5B28, 0x04EF637C, 0x04EF615C, 0x04EBBA68, 0x04F1BC18,
]

ROWS = [
    row0(240, 'EXEC ATTEMPT', 0x00000011, 0x00001096, 0x10010000),
    ' FAULT   PC 045D61D4   LR FFFFFFFF   ESR 72000002'.ljust(80),
    pac_row(' PAC  PORT          TYPE          IOB           KOBJ',
            [(11, 0x00000000), (25, 0x00000018), (39, 0x00000000), (53, 0x00000000)]),
    pac_row(' PAC  X17           X8            SCTL          CPSR',
            [(11, 0x0C7C72D0), (25, 0x08A7F000), (39, 0xFC54799D), (53, 0x00400204)]),
    calls_row(' CALL', 5, CALLS),
    pac_row(' PAC  KHI           IOLP          X1            STG',
            [(11, 0x004B30C0), (25, 0x00000000), (39, 0x00000000), (53, 0x00000004)]),
    pac_row(' PAC  SP            FP            X10           X3',
            [(11, 0x38DFC1C0), (25, 0x38DFC1D0), (39, 0x00000002), (53, 0x38DFC140)]),
    ' GOP      00000000 STAGE    0000000A SURFACE  00000000 DT START 00010001',
    ' SAM BUS  00000001 PID1     00000004 PROBE    01010001 PM       04000000',
    ' EXEC     10010000 CALLS    00000000 ROLES    00000000 FRAMES   00000000',
    ' SAMPLE   00000000 SVC      00000000 OTHER EC 00000000 PID1 BSD 00000000',
    ' LAST ERR 00000000 REGION   00000000 SPAWN    00000000 SP ERR   00000000',
    ' QUERY    00000000 MIB      00000000 NODE     00000000 QUERIES  00000000',
    calls_row(' CALL2', 6, CALL2S),
    pac_row(' STK  HDHI          HDLO          NXHI          NXLO',
            [(11, 0xFFFFFFFA), (25, 0x72F79000), (39, 0x00000000), (53, 0x00000000)]),
    ' AES      00000001 KAT      00000001 INTERFACE00000001 REGISTER 00000001',
    ' SSD      00000000 WHOLE    00000000 BSD      00000000 ACCESS   00000000',
    ' DEFAULTS 00000001 APPLE4   00000002 IMAGE4   00000002 AES WAIT 00000004',
    ' A WAIT   04000000 A BLOCK  00000001 I WAIT   04000019 I BLOCK  0000000E',
]
ROWS = [row.ljust(80) for row in ROWS]

CHAIN = [PC_OFF] + CALLS + CALL2S
EXPECTED = [
    ('_bastion_profile_retain_transient', 0x30),
    ('_sb_evaluate_internal', 0xFC), ('_hook_cred_label_update_execve', 0x5B4),
    ('_mac_cred_label_update_execve', 0x10C),
    ('___kauth_proc_label_update_execve_block_invoke', 0x60),
    ('_kauth_cred_proc_update', 0xC8), ('_kauth_proc_label_update_execve', 0x90),
    ('_exec_handle_sugid', 0x158), ('_exec_mach_imgact', 0x7D4),
    ('_exec_activate_image', 0x5EC), ('___mac_execve', 0x180),
    ('_load_init_program_at_path', 0x15C), ('_load_init_program', 0x1C4),
    ('_bsdinit_task', 0x94), ('_bsd_ast', 0x334),
]
ESR = 0x72000002
BAD_HEAD = 0xFFFFFFFA72F79000
BAD_NEXT = 0x0000000000000000
X16_RAW = 0x004B30C000000000
X17_LO = 0x0C7C72D0
X8_LO = 0x08A7F000
STACK_LO = 0x38DFC1C0
FP_LO = 0x38DFC1D0
KSTACK_MASK = 0x7FFF
GUARD = 0x2000
SP_LO15 = STACK_LO & KSTACK_MASK


def fields(row):
    return tuple(int(v, 16) for v in row.split()
                 if len(v) == 8 and all(c in '0123456789ABCDEF' for c in v))


def symbols_and_words():
    require(KERNEL.exists(), 'Z24/Z25 kernel not built: %s' % KERNEL)
    out = subprocess.run(['xcrun', 'nm', '-n', str(KERNEL)], capture_output=True, text=True).stdout
    syms = []
    for line in out.splitlines():
        p = line.split()
        if len(p) == 3 and len(p[0]) == 16 and p[1] in 'TtSs':
            syms.append((int(p[0], 16), p[2]))
    syms.sort()
    ot = subprocess.check_output(['xcrun', 'otool', '-l', str(KERNEL)], text=True, errors='replace')
    segs = []
    for m in re.finditer(r'segname (\S+)\n\s+vmaddr (0x[0-9a-f]+)\n\s+vmsize (0x[0-9a-f]+)\n'
                        r'\s+fileoff (\d+)\n\s+filesize (\d+)', ot):
        segs.append((m.group(1), int(m.group(2), 16), int(m.group(4)), int(m.group(5))))
    data = KERNEL.read_bytes()

    def word_at_va(va):
        for _name, vm, fo, fs in segs:
            if vm <= va < vm + fs:
                return struct.unpack_from('<I', data, fo + (va - vm))[0]
        raise AssertionError('VA outside segments: %#x' % va)

    def entry(va):
        addrs = [a for a, _ in syms]
        i = bisect.bisect_right(addrs, va) - 1
        return {'va_int': va, 'va': f'0x{va:016x}', 'symbol': syms[i][1],
                'symbol_va_int': syms[i][0], 'symbol_va': f'0x{syms[i][0]:016x}',
                'symbol_offset_int': va - syms[i][0], 'symbol_offset': f'0x{va - syms[i][0]:X}'}

    return entry, word_at_va


def observed():
    require(sha(PHOTO) == PHOTO_SHA and sha(USB) == USB_SHA and sha(BUILD) == BUILD_SHA,
            'unexpected Z25 photo or receipts')
    usb = json.loads(USB.read_bytes())
    build = json.loads(BUILD.read_bytes())
    require(usb['files_sha256']['EFI/UniXNU/Payloads/Z25Kernel.macho'] == KERNEL_SHA == build['kernel_sha256'] and
            build['provider_source_sha256'] == PROVIDER_SHA and
            usb['title'] == 'Z25 - macOS 27.3.1 Recovery - internal NVMe read only' and
            not usb['internal_writes_enabled'] and not usb['surface_boot_observed'], 'Z25 deployment mismatch')
    ec = (ESR >> 26) & 0x3F
    il = (ESR >> 25) & 1
    iss = ESR & 0x1FFFFFF
    require(ec == 0x1C and il == 1 and (iss & 3) == 2, 'unexpected Z25 ESR')
    require(len(ROWS) == 19 and all(len(row) == 80 and '?' not in row for row in ROWS) and
            ROWS[0] == row0(240, 'EXEC ATTEMPT', 0x11, 0x1096, 0x10010000) and
            ROWS[1] == ' FAULT   PC 045D61D4   LR FFFFFFFF   ESR 72000002'.ljust(80) and
            fields(ROWS[2]) == (0, 0x18, 0, 0) and
            fields(ROWS[3]) == (0x0C7C72D0, X8_LO, 0xFC54799D, 0x00400204) and
            ROWS[4].split() == ['CALL045A358C', '045B2450', '0520B068', '04ECDC20', '04ECD104', '04ECDBB4', '04EF71A4'] and
            fields(ROWS[5]) == (0x004B30C0, 0, 0, 4) and
            fields(ROWS[6]) == (0x38DFC1C0, 0x38DFC1D0, 2, 0x38DFC140) and
            fields(ROWS[7]) == (0, 0x0A, 0, 0x00010001) and
            fields(ROWS[8]) == (1, 4, 0x01010001, 0x04000000) and
            fields(ROWS[9]) == (0x10010000, 0, 0, 0) and
            fields(ROWS[10]) == (0, 0, 0, 0) and fields(ROWS[11]) == (0, 0, 0, 0) and
            fields(ROWS[12]) == (0, 0, 0, 0) and
            ROWS[13].split() == ['CALL204EF0398', '04EF471C', '04EF5B28', '04EF637C', '04EF615C', '04EBBA68', '04F1BC18'] and
            fields(ROWS[14]) == (0xFFFFFFFA, 0x72F79000, 0, 0) and
            ROWS[15].split() == ['AES', '00000001', 'KAT', '00000001',
                                 'INTERFACE00000001', 'REGISTER', '00000001'] and
            fields(ROWS[16]) == (0, 0, 0, 0) and
            fields(ROWS[17]) == (1, 2, 2, 4) and
            fields(ROWS[18]) == (0x04000000, 1, 0x04000019, 0xE), 'different Z25 panel')

    # Panel-level consistency.
    require(((X16_RAW >> 32) << 32) == X16_RAW and (X16_RAW & 0xFFFFFFFF) == 0 and
            (BAD_HEAD & KSTACK_MASK) == 0x1000 and (BAD_HEAD & KSTACK_MASK) != GUARD and
            BAD_NEXT == 0 and
            (X8_LO | 0x298) == (BASTION_GLOBALS_VA & 0xFFFFFFFF) and
            (X17_LO & 0xF) == 0 and
            GUARD <= SP_LO15 < GUARD + 0x4000 and (FP_LO & ~KSTACK_MASK) == (STACK_LO & ~KSTACK_MASK),
            'Z25 PAC/STK rows inconsistent')

    entry, word_at_va = symbols_and_words()
    chain = [entry(BASE + off) for off in CHAIN]
    require([(c['symbol'], c['symbol_offset_int']) for c in chain] == EXPECTED and
            CHAIN == [0x045D61D4, 0x045A358C, 0x045B2450, 0x0520B068, 0x04ECDC20,
                      0x04ECD104, 0x04ECDBB4, 0x04EF71A4, 0x04EF0398, 0x04EF471C,
                      0x04EF5B28, 0x04EF637C, 0x04EF615C, 0x04EBBA68, 0x04F1BC18],
            'Z25 fault addresses do not resolve as expected')
    prev_start_va = chain[0]['symbol_va_int']
    prev_sym = chain[0]['symbol']
    for c in chain:
        for k in ('symbol_va_int', 'symbol_offset_int', 'va_int'):
            c.pop(k)

    # Call-site verification: PC is autda x16,x17; each CALL return address is
    # preceded by bl to the exact containing function start of the previous
    # frame, or by blraa (MAC policy hook / block callback).
    require(word_at_va(BASE + PC_OFF) == 0xDAC11A30, 'PC is not autda x16, x17')
    links = []
    for i in range(1, len(CHAIN)):
        ret_va = BASE + CHAIN[i]
        w = word_at_va(ret_va - 4)
        if (w >> 26) == 0b100101:
            imm = w & 0x3FFFFFF
            if imm & 0x2000000:
                imm -= 0x4000000
            target = ret_va - 4 + imm * 4
            require(target == prev_start_va, f'direct bl target mismatch at CALL[{i-1}]')
            links.append(f'bl {prev_sym} @ {w:08X}')
        else:
            require(w in (0xD73F0B31, 0xD73F091B), f'unexpected indirect call word {w:08X}')
            links.append(f'blraa indirect @ {w:08X}')
        prev_start_va = int(chain[i]['symbol_va'], 16)
        prev_sym = chain[i]['symbol']
    links_text = ['pc: autda x16, x17 (0xDAC11A30)'] + [
        f'CALL[{i}] preceded by {links[i]}' for i in range(len(links))
    ]

    # Disassembly words around the fault site (verified against llvm-mc).
    site = [0x45D61C4, 0x45D61C8, 0x45D61CC, 0x45D61D0, 0x45D61D4, 0x45D61D8,
            0x45D61DC, 0x45D61E0, 0x45D61E4, 0x45D61E8, 0x45D61EC]
    site_words = [f'0x{word_at_va(BASE + o):08x}' for o in site]
    require(site_words == ['0xb0fea528', '0xf9414d11', '0xf9400230', '0xf2f1b911',
                           '0xdac11a30', '0xaa1003f1', '0xdac147f1', '0xeb11021f',
                           '0x54000040', '0xd4388e40', '0xb4000110'],
            'fault site instruction words changed')

    stripped_low39 = X16_RAW & 0x0000007FFFFFFFFF
    return {
        'version': '27.3.1', 'build': '26C91',
        'menu': 'Z25 - macOS 27.3.1 Recovery - internal NVMe read only',
        'deployment_sha256': USB_SHA, 'kernel_sha256': KERNEL_SHA,
        'provider_source_sha256': PROVIDER_SHA, 'build_evidence_sha256': BUILD_SHA,
        'internal_writes_enabled': False,
        'IMG_0347': {
            'source': 'operator-supplied JPEG', 'pixels': [1440, 1080],
            'source_sha256': PHOTO_SHA, 'packet_decoded': False,
            'note': 'Rows transcribed from the photo after rotating it 180 degrees; PC and all '
                    '14 CALL/CALL2 return addresses independently confirmed by disassembly and '
                    'call-site verification. D3 colour packet not decoded.',
        },
        'panel_rows': ROWS,
        'header': {'step': 240, 'label': 'EXEC ATTEMPT', 'io': 0x00000011,
                   'irq': 0x00001096, 'info': 0x10010000},
        'software_service': {'probe_state': 1, 'kat': 1, 'interface': 1, 'registered': 1},
        'image4': {'defaults': 1, 'apple4_stage': 2, 'image4_stage': 2, 'aes_wait': 4},
        'init_stage': 4, 'exec_stage': 0x10010000, 'exec_attempt': 1,
        'exec_attempt_path': '/sbin/launchd',
        'previous_attempt_path': '/usr/appleinternal/sbin/launchd.development',
        'launch_calls': 0, 'user_roles': 0,
        'graphics_frames': 0, 'syscalls': 0, 'other_ec': 0, 'last_path': None, 'queries': 0,
        'pmap_illegal_va_panic_recurred': False,
        'z25_stack_hardening': {
            'worked': True,
            'bad_head_rejected': f'0x{BAD_HEAD:016X}',
            'bad_next_slot_read': False,
            'bad_next': f'0x{BAD_NEXT:016X}',
            'bad_head_low15': f'0x{BAD_HEAD & KSTACK_MASK:X}',
            'valid_stack_base_low15': f'0x{GUARD:X}',
            'misalignment': 'head is 0x1000 mod 0x8000, exactly one 4 KiB page below a valid '
                            '0x...A000 base (same 0x1000 low-15 signature as Z24)',
            'panel_stk_counters_visible': False,
            'panel_stk_counters_note': 'row 13 showed CALL2 because n=14 frames > 7; fault row 14 '
                                       'was STK HDHI/HDLO/NXHI/NXLO (HDHI/HDLO = bad_head, NXHI/NXLO = bad_next)',
            'current_thread_sp_low32': f'0x{STACK_LO:08X}',
            'current_thread_fp_low32': f'0x{FP_LO:08X}',
            'consequence': 'avoided the Z24 _stack_alloc_try+0x4C autda trap; cache cleared and '
                           'fresh stack allocated; bsdinit_task advanced from init_stage 1 to 4',
        },
        'fault': {
            'observed': True, 'kind': 'kernel PAC authentication failure',
            'pc_offset': f'0x{PC_OFF:08X}', 'pc_va': f'{BASE + PC_OFF:#018x}',
            'lr_offset': '0xFFFFFFFF', 'esr': f'0x{ESR:08X}', 'ec': f'0x{ec:02X}',
            'ec_name': 'ESR_EC_PAC_FAIL', 'il': il, 'iss': iss, 'key': iss & 3,
            'key_name': 'ASDA / ptrauth_key_process_independent_data',
            'fault_site': f'{chain[0]["symbol"]}+{chain[0]["symbol_offset"]}',
            'fault_instruction': 'autda x16, x17', 'fault_instruction_word': '0xdac11a30',
            'lr_note': '0xFFFFFFFF is stale (out of range), same as Z24',
            'fault_site_sequence': {
                'address_offsets': [f'0x{o:08x}' for o in site],
                'words': site_words,
                'assembly': [
                    'adrp x8, 0xfffffff008a7f000',
                    'ldr x17, [x8, #664]    ; x17 = _bastion_globals (g)',
                    'ldr x16, [x17]         ; x16 = bastion_globals[0] raw',
                    'movk x17, #0x8DC8, lsl #48',
                    'autda x16, x17',
                    'mov x17, x16',
                    'xpacd x17',
                    'cmp x16, x17',
                    'b.eq +8',
                    'brk #0xc472',
                    'cbz x16, +32  ; NULL slot path returns NULL cleanly',
                ],
            },
            'bastion_globals_symbol_va': f'0x{BASTION_GLOBALS_VA:016x}',
            'bastion_globals_symbol_offset': '0x1A7B298',
            'bastion_globals_init': {
                'allocator_view': '_bastion_init.kalloc_type_view_417',
                'policy_init_store_g': '0x0459A404 str x0, [x20, #664] (global _bastion_globals)',
                'slot0_initialization': '0x0459A438..0x0459A44C: ldr x8, [x20, #664]; mov x16, x8; '
                                        'movk x16, #36296 (0x8DC8), lsl #48; mov x17, #0; pacda x17, x16; str x17, [x8]',
                'expected_value_at_launchd_exec': 'signed NULL (slot 0 initialized to pacda(NULL, (g,0x8DC8)); '
                                                  'no userland bastion profile registration syscall has run yet)',
            },
            'discriminator': f'0x{BASTION_DISC:04X} blended with g in x17',
            'discriminator_hex': f'0x{BASTION_DISC:04X}',
            'operands': {
                'x0_port_lo32': '0x00000000', 'x2_type_lo32': '0x00000018',
                'x8_low32': f'0x{X8_LO:08X}', 'x8_matches_adrp_page': True,
                'x17_low32_g': f'0x{X17_LO:08X}',
                'x16_raw': f'0x{X16_RAW:016X}', 'x16_high32_khi': '0x004B30C0',
                'x16_low32_kobj': '0x00000000',
                'x16_stripped_on_device': f'0x{stripped_low39:016X}',
                'x10': '0x00000002', 'x3_low32': '0x38DFC140',
                'sctlr_el1': '0xFC54799D', 'cpsr': '0x00400204',
                'sp_low32': f'0x{STACK_LO:08X}', 'fp_low32': f'0x{FP_LO:08X}',
                'init_stage_stg': 4,
            },
            'call_site_verification': links_text,
            'chain': chain,
            'chain_text': [f"{c['symbol']}+{c['symbol_offset']}" for c in chain],
            'chain_explanation': (
                'bsd_ast+0x334 -> bsdinit_task+0x94 -> load_init_program+0x1C4 -> '
                'load_init_program_at_path+0x15C -> __mac_execve+0x180 -> exec_activate_image+0x5EC -> '
                'exec_mach_imgact+0x7D4 -> _exec_handle_sugid+0x158 -> '
                '_kauth_proc_label_update_execve+0x90 -> _kauth_cred_proc_update+0xC8 (blraa block '
                'invoke) -> ___kauth_proc_label_update_execve_block_invoke+0x60 -> '
                '_mac_cred_label_update_execve+0x10C (blraa x25,x17 MAC policy hook, discriminator '
                '0xEC79) -> _hook_cred_label_update_execve+0x5B4 (Sandbox hook) -> '
                '_sb_evaluate_internal+0xFC -> _bastion_profile_retain_transient+0x30 (autda x16,x17)'),
        },
        'low32_zero_pattern': [
            {'version': 'Z23', 'slot': 'ipc port label iol_pointer',
             'raw': '0x0012C54000000000', 'high32': '0x0012C540'},
            {'version': 'Z24', 'slot': 'per-CPU stack cache head stack.next',
             'raw': '0x000BA7C000000000', 'high32': '0x000BA7C0'},
            {'version': 'Z25', 'slot': 'bastion_globals[0]',
             'raw': '0x004B30C000000000', 'high32': '0x004B30C0'},
        ],
        'recovery_ui_observed': False, 'installer_ui_observed': False,
        'disk_utility_observed': False, 'samsung_media_sample_available': False,
        'diagnosis': (
            'Z25 achieved its goal: the non-trapping, self-healing per-CPU stack cache rejected a '
            'second misaligned stack-cache head (0xFFFFFFFA72F79000, low 15 bits 0x1000 instead of '
            '0x2000, NXHI/NXLO=0 proving stack.next was never dereferenced), cleared the cache and '
            'allocated a fresh stack instead of trapping in _stack_alloc_try. The boot advanced '
            'from init_stage 1 to init_stage 4 and attempted launchd (row 0 EXEC ATTEMPT, INFO '
            '0x10010000, exec_stage 0x10010000: attempt 1, /sbin/launchd). It then hit a new ASDA '
            'PAC trap (ESR 0x72000002) in closed-source Sandbox/bastion code at '
            '_bastion_profile_retain_transient+0x30 (autda x16, x17), called from '
            '_sb_evaluate_internal during MAC cred_label_update_execve for launchd. The slot '
            'bastion_globals[0] (g low 32 = 0x0C7C72D0) held 0x004B30C000000000 instead of the '
            'signed NULL it was initialized with in policy init. Stripped on device it is '
            '0x0000004000000000 -- non-canonical, not NULL. This is the third stored pointer slot '
            'across three unrelated subsystems (I/O port label, stack free-list link, bastion '
            'kalloc_type heap slot) whose 64-bit value has low 32 bits zero and only bit 38 set in '
            'the low 39 bits, i.e. an integer multiple of 0x40_00000000 (2^38) -- structured '
            'pointer-slot corruption persisting under the Z22 39-bit TCR/pmap regime, not a bug '
            'in any single subsystem. Because no bastion profile can be registered by userland '
            'before PID 1 execs, _bastion_profile_retain_transient is expected to return NULL here '
            '(its cbz x16 branch returns NULL and unlocks), and its caller _sb_evaluate_internal+0xFC '
            'explicitly handles x0 == NULL via cbz x0, #68 (jump to 0x045A35D0).'),
        'followup': (
            'Z26 keeps Z25 stack-cache self-healing and patches _bastion_profile_retain_transient '
            'post-link in kernel.macho (verified bytes, same size, kernel.macho.trustcache and '
            'verified native_sha256 untouched; verified.json sha256 updated) so that after '
            'acquiring its original mutex it non-trappingly records bastion_globals[0] raw value, '
            'device xpacd strip, g pointer and a call counter into a new exported global array '
            'denali_bastion_diag[8] (defined in recompiled stack.c) and then branches to the '
            'original mov x19,#0 unlock-and-return-NULL epilogue instead of executing autda. '
            'Fault row 14 overlays Z25 STK HDHI row with BSN RHI/RLO/SHI/CNT showing raw slot0 '
            'high/low 32, stripped slot0 high 32 and call count; row 13 keeps CALL2 (or STK '
            'counters when n<=7) and normal row 14 keeps STK EVT/CNT/OK/RST. This tests whether '
            'skipping only the optional transient bastion profile lets launchd exec complete '
            'toward the Recovery UI, while capturing whether the 0x004B30C0_00000000 corruption '
            'reproduces deterministically.'),
        'limits': (
            'Panel rows were read from an operator JPEG rotated 180 degrees without decoding the '
            'D3 colour packet. Only low 32 bits of x8/x17/SP/FP and high/low 32 of x16 are shown '
            'on the panel; the full 64-bit g pointer and full SP high bits are inferred only where '
            'noted. STK EVT/CNT/OK/RST counters and stack_free_list events beyond the last rejected '
            'head were not visible because row 13 displayed CALL2. No recovery UI, Disk Utility '
            'or internal install was observed.'),
    }


if __name__ == '__main__':
    sys.path.insert(0, str(ROOT/'tools'))
    record(OUT, observed())
