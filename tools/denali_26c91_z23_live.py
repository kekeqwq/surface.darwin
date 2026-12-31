"""Record the Z23 Surface observation: failed launchd exec cleanup hits a PAC failure.

The operator photo (IMG_0345) was supplied as a HEIC; its D3 packet was not
decoded. Panel rows were transcribed from the photo (rotated 180 degrees,
read upright) and checked against the Z23 build and USB receipts.

Row 0 shows S240 EXEC ATTEMPT, INFO 0x10010000: load_init_program() is in
attempt index 1 of init_programs[] (DEVELOPMENT build:
{"/usr/appleinternal/sbin/launchd.development", "/sbin/launchd"}). Attempt 0
returned and its cleanup finished (the stage advanced), so attempt 1 is
/sbin/launchd. Row 1 is a kernel-mode PAC authentication failure:

  FAULT   PC 049887A8   LR 0498887C   ESR 72000002

PC 0x049887A8 resolves to _ipc_kobject_disable_locked+0x38, the `autda x16, x17`
of the inlined io_label_get(port) that authenticates port->ip_object.iol_pointer
with ptrauth_blend_discriminator(port, io_bits + 0x61BD). The saved-frame chain
is the __mac_execve() error path:

  bsdinit_task -> load_init_program -> load_init_program_at_path -> __mac_execve
  -> task_terminate_internal -> ipc_task_disable -> ipc_kobject_disable
  -> ipc_kobject_disable_locked

so the exec of /sbin/launchd failed and terminating the exec-copy task's
control port (IKOT_TASK_CONTROL = 0x11) faulted. The PAC rows show a
TASK_CONTROL port whose io_bits is 0x00000211 (type 0x11, io_state 2
IN_SPACE_IMMOVABLE) with io_label_lock set by this very call, and an
iol_pointer whose low 32 bits are zero (raw x16 = 0x0012C54000000000).
"""
import bisect
import json
import subprocess
import sys

from denali_26c91_recovery_update import ROOT, require, sha, record

PHOTO = ROOT/'build/y23-photo/source.jpg'
PHOTO_SHA = 'b05d459eccd9067c4a5be2b54213d67a191a9e96c4e97d5ab1b5ac853297afbc'
OUT = ROOT/'evidence/denali-26c91-z23-live.json'
USB = ROOT/'evidence/denali-26c91-z23-usb.json'
USB_SHA = 'd37875fcfe32b351a1f08813c573d0055c246c91f36df8b77e5804a524f8a257'
BUILD = ROOT/'evidence/denali-26c91-z23-build.json'
BUILD_SHA = '57d7e0834372258f2df92262e2567ca4c090edbcdd99c293bc290ad1386cfe22'
KERNEL_SHA = 'f31ca81bbfd0050b7f3491207a87b2e992a00b45236b223dc3112de73f10dae7'
PROVIDER_SHA = 'a1bceec52d26727ef074e106566ce8286b739a81ad5d5d77a8ebf9cae8397693'
KERNEL = ROOT/'build/z23-kernel-49131cpq/denali-vm-split-tcg-fileset/kernel.macho'
BASE = 0xfffffff007004000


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


ROWS = [
    row0(240, 'EXEC ATTEMPT', 0x00000011, 0x00000F30, 0x10010000),
    ' FAULT   PC 049887A8   LR 0498887C   ESR 72000002'.ljust(80),
    pac_row(' PAC  PORT          TYPE          IOB           KOBJ',
            [(11, 0x742EEF60), (25, 0x00000018), (39, 0x00010211), (53, 0x00000000)]),
    pac_row(' PAC  X17           X8            SCTL          CPSR',
            [(11, 0x742EEF60), (25, 0x000063CE), (39, 0xFC54799D), (53, 0x80400204)]),
    calls_row(' CALL', 5, [0x0498890C, 0x0498A7FC, 0x049D4AA8, 0x04EF4CC4,
                          0x04EF537C, 0x04EF515C, 0x04EBAA68]),
    pac_row(' PAC  KHI           IOLP          X1            STG',
            [(11, 0x0012C540), (25, 0x00000000), (39, 0x00000011), (53, 0x00000004)]),
    pac_row(' PAC  SP            FP            X10           X3',
            [(11, 0x75804A70), (25, 0x75804A90), (39, 0x00000211), (53, 0x75804A20)]),
    ' GOP      00000000 STAGE    0000000A SURFACE  00000000 DT START 00010001',
    ' SAM BUS  00000001 PID1     00000004 PROBE    01010001 PM       04000000',
    ' EXEC     10010000 CALLS    00000000 ROLES    00000000 FRAMES   00000000',
    ' SAMPLE   00000000 SVC      00000000 OTHER EC 00000000 PID1 BSD 00000000',
    ' LAST ERR 00000000 REGION   00000000 SPAWN    00000000 SP ERR   00000000',
    ' QUERY    00000000 MIB      00000000 NODE     00000000 QUERIES  00000000',
    calls_row(' CALL2', 6, [0x04F1AC28, 0x0497139C, 0x04B9CD88, 0x04B9CB1C, 0x04BA2870]),
    ' COPY     00000000 MATCH    00000000 BLOCK    00000000 BLOCKS   00000000',
    ' AES      00000001 KAT      00000001 INTERFACE00000001 REGISTER 00000001',
    ' SSD      00000000 WHOLE    00000000 BSD      00000000 ACCESS   00000000',
    ' DEFAULTS 00000001 APPLE4   00000002 IMAGE4   00000002 AES WAIT 00000004',
    ' A WAIT   04000000 A BLOCK  00000001 I WAIT   04000019 I BLOCK  0000000E',
]
ROWS = [row.ljust(80) for row in ROWS]

# PC, LR, CALL[0..6], CALL2[0..4] (rows 1, 4 and 13)
CHAIN = [0x049887A8, 0x0498887C,
         0x0498890C, 0x0498A7FC, 0x049D4AA8, 0x04EF4CC4, 0x04EF537C, 0x04EF515C, 0x04EBAA68,
         0x04F1AC28, 0x0497139C, 0x04B9CD88, 0x04B9CB1C, 0x04BA2870]
EXPECTED = [
    ('_ipc_kobject_disable_locked', 0x38), ('_ipc_kobject_disable_locked', 0x10C),
    ('_ipc_kobject_disable', 0x28), ('_ipc_task_disable', 0x58),
    ('_task_terminate_internal', 0xF0), ('___mac_execve', 0x31C),
    ('_load_init_program_at_path', 0x15C), ('_load_init_program', 0x1C4),
    ('_bsdinit_task', 0x94),
    ('_bsd_ast', 0x334), ('_ast_taken_user', 0x130), ('user_take_ast', 0xC),
    ('_thread_bootstrap_return', 0x4), ('_Call_continuation', 0x70),
]
ESR = 0x72000002
IO_BITS = 0x00010211
IO_TYPE = IO_BITS & 0xFF
IO_STATE = (IO_BITS >> 8) & 0x7
IO_LABEL_LOCK = (IO_BITS >> 16) & 0xFF
KOBJ_HI = 0x0012C540
KOBJ_LO = 0x00000000
KOBJ_RAW = (KOBJ_HI << 32) | KOBJ_LO
IOL_STRING_DISC = 0x61BD
SALT = (IO_BITS & 0xFFFF) + IOL_STRING_DISC


def fields(row):
    return tuple(int(v, 16) for v in row.split()
                 if len(v) == 8 and all(c in '0123456789ABCDEF' for c in v))


def resolve(offsets):
    require(KERNEL.exists(), 'Z23 kernel not built')
    out = subprocess.run(['xcrun', 'nm', '-n', str(KERNEL)], capture_output=True, text=True).stdout
    syms = []
    for line in out.splitlines():
        p = line.split()
        if len(p) == 3 and len(p[0]) == 16:
            try:
                a = int(p[0], 16)
            except ValueError:
                continue
            if p[1] in 'TtSs':
                syms.append((a, p[2]))
    syms.sort()
    addrs = [a for a, _ in syms]
    chain = []
    for off in offsets:
        va = BASE + off
        i = bisect.bisect_right(addrs, va) - 1
        chain.append({'offset': f'0x{off:08X}', 'va': f'0x{va:016x}',
                      'symbol': syms[i][1], 'symbol_offset': f'0x{va - syms[i][0]:X}',
                      'symbol_va': f'0x{syms[i][0]:016x}'})
    return chain


def observed():
    require(sha(PHOTO) == PHOTO_SHA and sha(USB) == USB_SHA and sha(BUILD) == BUILD_SHA,
            'unexpected Z23 photo or receipts')
    usb = json.loads(USB.read_bytes())
    build = json.loads(BUILD.read_bytes())
    require(usb['files_sha256']['EFI/UniXNU/Payloads/Z23Kernel.macho'] == KERNEL_SHA == build['kernel_sha256'] and
            build['provider_source_sha256'] == PROVIDER_SHA and
            usb['title'] == 'Z23 - macOS 27.3.1 Recovery - internal NVMe read only' and
            not usb['internal_writes_enabled'] and not usb['surface_boot_observed'], 'Z23 deployment mismatch')
    ec = (ESR >> 26) & 0x3F
    il = (ESR >> 25) & 1
    iss = ESR & 0x1FFFFFF
    require(ec == 0x1C and il == 1 and (iss & 3) == 2, 'unexpected Z23 ESR')
    require(len(ROWS) == 19 and all(len(row) == 80 and '?' not in row for row in ROWS) and
            ROWS[0] == row0(240, 'EXEC ATTEMPT', 0x11, 0xF30, 0x10010000) and
            ROWS[1] == ' FAULT   PC 049887A8   LR 0498887C   ESR 72000002'.ljust(80) and
            ROWS[2].split() == ['PAC', 'PORT', '742EEF60', 'TYPE', '00000018', 'IOB', '00010211',
                                'KOBJ', '00000000'] and
            ROWS[3].split() == ['PAC', 'X17', '742EEF60', 'X8', '000063CE', 'SCTL', 'FC54799D',
                                'CPSR', '80400204'] and
            ROWS[4].split() == ['CALL0498890C', '0498A7FC', '049D4AA8', '04EF4CC4', '04EF537C',
                                '04EF515C', '04EBAA68'] and
            ROWS[5].split() == ['PAC', 'KHI', '0012C540', 'IOLP', '00000000', 'X1', '00000011',
                                'STG', '00000004'] and
            ROWS[6].split() == ['PAC', 'SP', '75804A70', 'FP', '75804A90', 'X10', '00000211',
                                'X3', '75804A20'] and
            fields(ROWS[7]) == (0, 0x0A, 0, 0x00010001) and
            fields(ROWS[8]) == (1, 4, 0x01010001, 0x04000000) and
            fields(ROWS[9]) == (0x10010000, 0, 0, 0) and
            fields(ROWS[10]) == (0, 0, 0, 0) and fields(ROWS[11]) == (0, 0, 0, 0) and
            fields(ROWS[12]) == (0, 0, 0, 0) and
            ROWS[13].split() == ['CALL204F1AC28', '0497139C', '04B9CD88', '04B9CB1C', '04BA2870'] and
            fields(ROWS[14]) == (0, 0, 0, 0) and
            ROWS[15].split() == ['AES', '00000001', 'KAT', '00000001',
                                 'INTERFACE00000001', 'REGISTER', '00000001'] and
            fields(ROWS[16]) == (0, 0, 0, 0) and
            fields(ROWS[17]) == (1, 2, 2, 4) and
            fields(ROWS[18]) == (0x04000000, 1, 0x04000019, 0xE), 'different Z23 panel')
    require(IO_TYPE == 0x11 and IO_STATE == 2 and IO_LABEL_LOCK == 1 and SALT == 0x63CE and
            (KOBJ_RAW >> 32) == KOBJ_HI and (KOBJ_RAW & 0xFFFFFFFF) == KOBJ_LO, 'PAC rows inconsistent')
    chain = resolve(CHAIN)
    require([(c['symbol'], int(c['symbol_offset'], 16)) for c in chain] == EXPECTED,
            'Z23 fault addresses do not resolve as expected')
    return {
        'version': '27.3.1', 'build': '26C91',
        'menu': 'Z23 - macOS 27.3.1 Recovery - internal NVMe read only',
        'deployment_sha256': USB_SHA, 'kernel_sha256': KERNEL_SHA,
        'provider_source_sha256': PROVIDER_SHA, 'build_evidence_sha256': BUILD_SHA,
        'internal_writes_enabled': False,
        'IMG_0345': {
            'source': 'operator-supplied HEIC (converted to JPEG)', 'pixels': [1440, 1080],
            'source_sha256': PHOTO_SHA, 'packet_decoded': False,
            'note': 'Rows transcribed from the photo after rotating it 180 degrees; the D3 colour '
                    'packet was not decoded.',
        },
        'panel_rows': ROWS,
        'header': {'step': 240, 'label': 'EXEC ATTEMPT', 'io': 0x00000011,
                   'irq': 0x00000F30, 'info': 0x10010000},
        'software_service': {'probe_state': 1, 'kat': 1, 'interface': 1, 'registered': 1},
        'image4': {'defaults': 1, 'apple4_stage': 2, 'image4_stage': 2, 'aes_wait': 4},
        'init_programs': ['/usr/appleinternal/sbin/launchd.development', '/sbin/launchd'],
        'exec_attempt': {'index': 1, 'path': '/sbin/launchd', 'result_recorded': False,
                         'attempt_0_cleanup': 'completed; the stage advanced to attempt 1'},
        'init_stage': 4, 'exec_stage': 0x10010000, 'launch_calls': 0, 'user_roles': 0,
        'graphics_frames': 0, 'syscalls': 0, 'other_ec': 0, 'last_path': None, 'queries': 0,
        'pmap_illegal_va_panic_recurred': False,
        'pac_fault': {
            'observed': True, 'kind': 'kernel PAC authentication failure',
            'pc_offset': '0x049887A8', 'lr_offset': '0x0498887C',
            'esr': f'0x{ESR:08X}', 'ec': f'0x{ec:02X}', 'ec_name': 'ESR_EC_PAC_FAIL',
            'il': il, 'iss': iss, 'key': iss & 3,
            'key_name': 'ASDA / ptrauth_key_process_independent_data',
            'fault_site_va': chain[0]['va'],
            'fault_site': f"{chain[0]['symbol']}+{chain[0]['symbol_offset']}",
            'lr_site_va': chain[1]['va'],
            'lr_site': f"{chain[1]['symbol']}+{chain[1]['symbol_offset']}",
            'lr_role': 'ptrauth trap landing block of the same function',
            'fault_instruction': 'autda x16, x17',
            'inlined_callee': 'io_label_get(port) -> __io_label_validate(port, *port, lock=true)',
            'signed_pointer': 'port->ip_object.iol_pointer (port+0x08)',
            'discriminator': 'ptrauth_blend_discriminator(port, io_bits + 0x61BD)',
            'discriminator_string': 'ipc_object.iol_pointer',
            'operands': {
                'port_low32': '0x742EEF60', 'port_high32': None,
                'x1_kotype': '0x00000011', 'x2': '0x00000018',
                'io_bits': '0x00010211', 'io_bits_before_lock': '0x00000211',
                'io_type': '0x11', 'io_type_name': 'IKOT_TASK_CONTROL',
                'io_state': 2, 'io_state_name': 'IO_STATE_IN_SPACE_IMMOVABLE',
                'io_label_lock': IO_LABEL_LOCK,
                'x8_salt': '0x000063CE', 'x17_discriminator_low32': '0x742EEF60',
                'x16_iol_pointer_raw': f'0x{KOBJ_RAW:016X}',
                'x16_low32': f'0x{KOBJ_LO:08X}', 'x16_high32': f'0x{KOBJ_HI:08X}',
                'x10_io_bits_word': '0x00000211', 'sctlr_el1': '0xFC54799D',
                'sctlr_pac_trap_bits': '31/30/27 (EnIA/EnIB/EnDA) set',
                'cpsr': '0x80400204', 'sp': '0x75804A70', 'fp': '0x75804A90',
                'x3': '0x75804A20', 'init_stage_stg': 4,
            },
            'caller_context': 'task_terminate_internal -> ipc_task_disable -> ipc_kobject_disable'
                              '(kport, IKOT_TASK_CONTROL) -> ipc_kobject_disable_locked',
            'chain': chain,
            'chain_text': [f"{c['symbol']}+{c['symbol_offset']}" for c in chain],
        },
        'recovery_ui_observed': False, 'installer_ui_observed': False,
        'disk_utility_observed': False, 'samsung_media_sample_available': False,
        'diagnosis': (
            'Z23 reproduced the kernel-mode PAC failure with the faulting operands and frame '
            'chain. bsd_init() had returned (S237), init_stage reached 4, and load_init_program '
            'was in exec attempt 1 (INFO 0x10010000, /sbin/launchd); attempt 0 '
            '(/usr/appleinternal/sbin/launchd.development) had already failed and its cleanup '
            'completed. The fault is _ipc_kobject_disable_locked+0x38, autda x16, x17: the '
            'inlined io_label_get() authenticating port->ip_object.iol_pointer (port+8) with '
            'discriminator blend(port, io_bits + 0x61BD). The port is a task control port: '
            'x1 = kotype 0x11 = IKOT_TASK_CONTROL, io_bits = 0x00000211 (type 0x11, io_state 2 '
            'IN_SPACE_IMMOVABLE; io_label_lock byte 0x01 was set by this call), salt x8 = '
            '0x63CE = 0x211 + 0x61BD, x17 low 32 bits equal the port low 32 bits. The raw '
            'stored pointer x16 = 0x0012C54000000000 has its low 32 bits zero. The call chain '
            'is bsdinit_task -> load_init_program -> load_init_program_at_path -> __mac_execve '
            '(+0x31C, the exit_with_error task_terminate_internal(new_task) call for an '
            'exec-copy) -> task_terminate_internal -> ipc_task_disable -> ipc_kobject_disable '
            '-> ipc_kobject_disable_locked. So the exec of /sbin/launchd returned an error and '
            'the error path faulted while disabling the exec-copy task control port; the exec '
            'error code itself was not recorded because the panic happened inside '
            '__mac_execve before load_init_program_at_path returned. Z22 and Z23 both fail '
            'PAC authentication inside IPC port label/kobject handling at the PID 1 launch '
            'phase, at two different sites and ports (Z22: ip_kobject in '
            'ipc_kobject_dealloc_port_and_unlock; Z23: iol_pointer in '
            'ipc_kobject_disable_locked), while Z20/Z21 executed launchd successfully, so the '
            'regression appeared with the Z22 39-bit user pmap change and is not deterministic.'),
        'followup': (
            'Z24 must (1) record the __mac_execve error code at exit_with_error before '
            'task_terminate_internal so the panel shows why /sbin/launchd exec failed, '
            '(2) make the ipc_kobject_disable path non-trapping (strip the PAC instead of '
            'authenticating the label and kobject pointers in ipc_kobject_disable_locked / '
            'ipc_kobject_disable_internal) so a mismatched label cannot abort the boot in the '
            'cleanup path, and (3) print the port high 32 bits to complete the port address. '
            'If the exec error is environmental, the next init path or a clearer failure will '
            'show; if the label mismatch is benign, launchd will start.'),
        'limits': ('Driver counters are aggregate. Rows were read from an operator photo without '
                   'packet decoding. Only the low 32 bits of the port address and of the stored '
                   'iol_pointer were captured on the panel; the exec errno was not recorded. '
                   'No recovery UI, Disk Utility or internal install was observed.'),
    }


if __name__ == '__main__':
    sys.path.insert(0, str(ROOT/'tools'))
    record(OUT, observed())
