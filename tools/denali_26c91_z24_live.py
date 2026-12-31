"""Record the Z24 Surface observation: kobject teardown no longer traps, but
the scheduler's stack cache hands out a corrupt stack.

The operator photo (IMG_0346) was supplied as a JPEG; the panel rows were
transcribed from the photo after rotating it 180 degrees and checked against
the Z24 build and USB receipts.

Row 0 shows S240 PID 1 THREAD, INFO 0x00000001: bsdinit_task() has started
(denali_init_stage(1) is its first statement) and has not reached stage 2 yet.
Row 1 is again a kernel-mode PAC authentication failure:

  FAULT   PC 049CC9F8   LR FFFFFFFF   ESR 72000002

PC 0x049CC9F8 resolves to _stack_alloc_try+0x4C, the `autda x16, x17` of the
inlined stack_get_next(stack) that authenticates the free-list next pointer at
stack + kernel_stack_size - 8 with
ptrauth_blend_discriminator(stack, ptrauth_string_discriminator("stack.next"))
(0xCC48, matching the movk #0xCC48, lsl #48 in the disassembly).  The frame
chain is the scheduler context switch:

  _Call_continuation+0x60 -> _ml_set_interrupts_enabled_with_debug+0xE0
  -> _thread_preempted_in_kernel+0x1C -> _thread_block_reason+0x188
  -> _thread_invoke+0x1DC -> _stack_alloc_try+0x4C

_thread_invoke+0x1D8 calls stack_alloc_try(thread) for the next thread when
thread->kernel_stack == 0, i.e. the first dispatch of a thread whose stack is
popped from the per-CPU stack_cache.  LR 0xFFFFFFFF is a stale link register
(out of range), not a caller.

Operands: x0 = 0 (the return value of _current_percpu_base(), CPU0 base 0),
x8 low 32 = 0x0C8D8F00 = low 32 of _percpu_slot_stack_cache, x1 = cache->free
low 32 0xF9599000, x17 low 32 = 0xF9599000 (stack with 0xCC48 in bits 63..48),
x16 = 0x000BA7C000000000 (KHI 0x000BA7C0, KOBJ 0), the raw stored next pointer.
The cached head is itself implausible: kernel stacks come from a 0x8000-aligned
allocation plus two guard pages (kernel_stack_size 0x4000, stack_addr_mask
0x7fff), so a stack base is 0x2000 mod 0x8000; the current thread's SP
0x????F940CDD0 fits a base 0x????F940A000, while 0x????F9599000 is 0x1000 mod
0x8000.  The stored next pointer has its low 32 bits zero, the same pattern as
Z23's stored iol_pointer (0x0012C54000000000): neither is a signed NULL nor a
canonical kernel pointer.
"""
import bisect
import json
import subprocess
import sys

from denali_26c91_recovery_update import ROOT, require, sha, record

PHOTO = ROOT/'build/y24-photo/source.jpg'
PHOTO_SHA = 'b7928c584c22eae57bca0dabd87c0dbeacf154101da19cb61c4e91b7ac44ae60'
OUT = ROOT/'evidence/denali-26c91-z24-live.json'
USB = ROOT/'evidence/denali-26c91-z24-usb.json'
USB_SHA = '0efa30d493e5a96732aeb50a3f9655ce0a35f2a77cb399429e8c13ec46cbcad3'
BUILD = ROOT/'evidence/denali-26c91-z24-build.json'
BUILD_SHA = 'e13a422327a92a65f1900c8b2f906467a1f9779127ee8dd785763f446f5ba3e5'
KERNEL_SHA = 'b4b9e94f7dedc2bbb70874f380fe8b91b2f8f05335e02f7cdd52e1a7d5f52358'
PROVIDER_SHA = 'a1bceec52d26727ef074e106566ce8286b739a81ad5d5d77a8ebf9cae8397693'
KERNEL = ROOT/'build/z24-kernel-6e2sak6i/denali-vm-split-tcg-fileset/kernel.macho'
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
    row0(240, 'PID 1 THREAD', 0x00000011, 0x000006D7, 0x00000001),
    ' FAULT   PC 049CC9F8   LR FFFFFFFF   ESR 72000002'.ljust(80),
    pac_row(' PAC  PORT          TYPE          IOB           KOBJ',
            [(11, 0x00000000), (25, 0x12AEAC10), (39, 0x00000000), (53, 0x00000000)]),
    pac_row(' PAC  X17           X8            SCTL          CPSR',
            [(11, 0xF9599000), (25, 0x0C8D8F00), (39, 0xFC54799D), (53, 0x204003C4)]),
    calls_row(' CALL', 5, [0x049BEB5C, 0x049BDAE4, 0x0497124C, 0x04BA4070, 0x04BA2860]),
    pac_row(' PAC  KHI           IOLP          X1            STG',
            [(11, 0x000BA7C0), (25, 0x00000000), (39, 0xF9599000), (53, 0x00000001)]),
    pac_row(' PAC  SP            FP            X10           X3',
            [(11, 0xF940CDD0), (25, 0xF940CE00), (39, 0x00000C10), (53, 0xF940CD90)]),
    ' GOP      00000000 STAGE    0000000A SURFACE  00000000 DT START 00010001',
    ' SAM BUS  00000001 PID1     00000001 PROBE    01010001 PM       04000000',
    ' EXEC     00000000 CALLS    00000000 ROLES    00000000 FRAMES   00000000',
    ' SAMPLE   00000000 SVC      00000000 OTHER EC 00000000 PID1 BSD 00000000',
    ' LAST ERR 00000000 REGION   00000000 SPAWN    00000000 SP ERR   00000000',
    ' QUERY    00000000 MIB      00000000 NODE     00000000 QUERIES  00000000',
    ' CALL2'.ljust(80),
    pac_row(' PAC  PHI           PLO           SLH           SLL',
            [(11, 0x00000000), (25, 0x00000000), (39, 0x00000040), (53, 0x00000000)]),
    ' AES      00000001 KAT      00000001 INTERFACE00000001 REGISTER 00000001',
    ' SSD      00000000 WHOLE    00000000 BSD      00000000 ACCESS   00000000',
    ' DEFAULTS 00000001 APPLE4   00000002 IMAGE4   00000002 AES WAIT 00000004',
    ' A WAIT   04000000 A BLOCK  00000001 I WAIT   04000019 I BLOCK  0000000E',
]
ROWS = [row.ljust(80) for row in ROWS]

# PC and CALL[0..4] (rows 1 and 4); LR 0xFFFFFFFF is stale and not resolved.
CHAIN = [0x049CC9F8,
         0x049BEB5C, 0x049BDAE4, 0x0497124C, 0x04BA4070, 0x04BA2860]
EXPECTED = [
    ('_stack_alloc_try', 0x4C),
    ('_thread_invoke', 0x1DC), ('_thread_block_reason', 0x188),
    ('_thread_preempted_in_kernel', 0x1C), ('_ml_set_interrupts_enabled_with_debug', 0xE0),
    ('_Call_continuation', 0x60),
]
ESR = 0x72000002
STACK_LO = 0xF9599000
CACHE_LO = 0x0C8D8F00
NEXT_HI = 0x000BA7C0
NEXT_LO = 0x00000000
NEXT_RAW = (NEXT_HI << 32) | NEXT_LO
STACK_NEXT_DISC = 0xCC48
SP_LO = 0xF940CDD0
FP_LO = 0xF940CE00
KSTACK_SIZE = 0x4000
KSTACK_MASK = 0x7FFF
GUARD = 0x2000


def fields(row):
    return tuple(int(v, 16) for v in row.split()
                 if len(v) == 8 and all(c in '0123456789ABCDEF' for c in v))


def resolve(offsets):
    require(KERNEL.exists(), 'Z24 kernel not built')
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
            'unexpected Z24 photo or receipts')
    usb = json.loads(USB.read_bytes())
    build = json.loads(BUILD.read_bytes())
    require(usb['files_sha256']['EFI/UniXNU/Payloads/Z24Kernel.macho'] == KERNEL_SHA == build['kernel_sha256'] and
            build['provider_source_sha256'] == PROVIDER_SHA and
            usb['title'] == 'Z24 - macOS 27.3.1 Recovery - internal NVMe read only' and
            not usb['internal_writes_enabled'] and not usb['surface_boot_observed'], 'Z24 deployment mismatch')
    ec = (ESR >> 26) & 0x3F
    il = (ESR >> 25) & 1
    iss = ESR & 0x1FFFFFF
    require(ec == 0x1C and il == 1 and (iss & 3) == 2, 'unexpected Z24 ESR')
    require(len(ROWS) == 19 and all(len(row) == 80 and '?' not in row for row in ROWS) and
            ROWS[0] == row0(240, 'PID 1 THREAD', 0x11, 0x6D7, 1) and
            ROWS[1] == ' FAULT   PC 049CC9F8   LR FFFFFFFF   ESR 72000002'.ljust(80) and
            ROWS[2].split() == ['PAC', 'PORT', '00000000', 'TYPE', '12AEAC10', 'IOB', '00000000',
                                'KOBJ', '00000000'] and
            ROWS[3].split() == ['PAC', 'X17', 'F9599000', 'X8', '0C8D8F00', 'SCTL', 'FC54799D',
                                'CPSR', '204003C4'] and
            ROWS[4].split() == ['CALL049BEB5C', '049BDAE4', '0497124C', '04BA4070', '04BA2860'] and
            ROWS[5].split() == ['PAC', 'KHI', '000BA7C0', 'IOLP', '00000000', 'X1', 'F9599000',
                                'STG', '00000001'] and
            ROWS[6].split() == ['PAC', 'SP', 'F940CDD0', 'FP', 'F940CE00', 'X10', '00000C10',
                                'X3', 'F940CD90'] and
            fields(ROWS[7]) == (0, 0x0A, 0, 0x00010001) and
            fields(ROWS[8]) == (1, 1, 0x01010001, 0x04000000) and
            fields(ROWS[9]) == (0, 0, 0, 0) and
            fields(ROWS[10]) == (0, 0, 0, 0) and fields(ROWS[11]) == (0, 0, 0, 0) and
            fields(ROWS[12]) == (0, 0, 0, 0) and
            ROWS[13].split() == ['CALL2'] and
            ROWS[14].split() == ['PAC', 'PHI', '00000000', 'PLO', '00000000', 'SLH', '00000040',
                                 'SLL', '00000000'] and
            ROWS[15].split() == ['AES', '00000001', 'KAT', '00000001',
                                 'INTERFACE00000001', 'REGISTER', '00000001'] and
            fields(ROWS[16]) == (0, 0, 0, 0) and
            fields(ROWS[17]) == (1, 2, 2, 4) and
            fields(ROWS[18]) == (0x04000000, 1, 0x04000019, 0xE), 'different Z24 panel')
    sp_base = (SP_LO & ~KSTACK_MASK) | GUARD
    require((NEXT_RAW >> 32) == NEXT_HI and (NEXT_RAW & 0xFFFFFFFF) == NEXT_LO and
            (STACK_LO & KSTACK_MASK) != GUARD and
            sp_base <= SP_LO < sp_base + KSTACK_SIZE and
            (FP_LO & ~KSTACK_MASK) == (SP_LO & ~KSTACK_MASK),
            'PAC rows inconsistent')
    chain = resolve(CHAIN)
    require([(c['symbol'], int(c['symbol_offset'], 16)) for c in chain] == EXPECTED,
            'Z24 fault addresses do not resolve as expected')
    return {
        'version': '27.3.1', 'build': '26C91',
        'menu': 'Z24 - macOS 27.3.1 Recovery - internal NVMe read only',
        'deployment_sha256': USB_SHA, 'kernel_sha256': KERNEL_SHA,
        'provider_source_sha256': PROVIDER_SHA, 'build_evidence_sha256': BUILD_SHA,
        'internal_writes_enabled': False,
        'IMG_0346': {
            'source': 'operator-supplied JPEG', 'pixels': [1440, 1080],
            'source_sha256': PHOTO_SHA, 'packet_decoded': False,
            'note': 'Rows transcribed from the photo after rotating it 180 degrees; the D3 colour '
                    'packet was not decoded.',
        },
        'panel_rows': ROWS,
        'header': {'step': 240, 'label': 'PID 1 THREAD', 'io': 0x00000011,
                   'irq': 0x000006D7, 'info': 0x00000001},
        'software_service': {'probe_state': 1, 'kat': 1, 'interface': 1, 'registered': 1},
        'image4': {'defaults': 1, 'apple4_stage': 2, 'image4_stage': 2, 'aes_wait': 4},
        'init_stage': 1, 'exec_stage': 0, 'launch_calls': 0, 'user_roles': 0,
        'graphics_frames': 0, 'syscalls': 0, 'other_ec': 0, 'last_path': None, 'queries': 0,
        'pmap_illegal_va_panic_recurred': False,
        'stack_cache_fault': {
            'observed': True, 'kind': 'kernel PAC authentication failure',
            'pc_offset': '0x049CC9F8', 'lr_offset': '0xFFFFFFFF',
            'esr': f'0x{ESR:08X}', 'ec': f'0x{ec:02X}', 'ec_name': 'ESR_EC_PAC_FAIL',
            'il': il, 'iss': iss, 'key': iss & 3,
            'key_name': 'ASDA / ptrauth_key_process_independent_data',
            'fault_site_va': chain[0]['va'],
            'fault_site': f"{chain[0]['symbol']}+{chain[0]['symbol_offset']}",
            'lr_note': '0xFFFFFFFF is stale (out of range); no caller recorded in LR',
            'fault_instruction': 'autda x16, x17',
            'inlined_callee': 'stack_get_next(stack) in stack_alloc_try()',
            'signed_pointer': 'stack.next at stack + kernel_stack_size - 8',
            'discriminator': 'ptrauth_blend_discriminator(stack, 0xCC48)',
            'discriminator_string': 'stack.next',
            'discriminator_value': f'0x{STACK_NEXT_DISC:04X}',
            'operands': {
                'x0_percpu_base': '0x0000000000000000',
                'x8_cache_va_low32': f'0x{CACHE_LO:08X}',
                'x8_cache_symbol': '_percpu_slot_stack_cache',
                'x1_cache_free_low32': f'0x{STACK_LO:08X}',
                'x17_low32': f'0x{STACK_LO:08X}',
                'x16_next_raw': f'0x{NEXT_RAW:016X}',
                'x16_high32_khi': f'0x{NEXT_HI:08X}', 'x16_low32_kobj': f'0x{NEXT_LO:08X}',
                'x16_strip_high32_slh': '0x00000040', 'x16_strip_low32_sll': '0x00000000',
                'x10': '0x00000C10', 'x2_type': '0x12AEAC10', 'x3': '0x????F940CD90',
                'sctlr_el1': '0xFC54799D', 'cpsr': '0x204003C4',
                'sp': '0x????F940CDD0', 'fp': '0x????F940CE00', 'init_stage_stg': 1,
                'port_type_iob_iolp': '0x00000000 (x0 is 0, not a port)',
            },
            'kernel_stack': {
                'kernel_stack_size': f'0x{KSTACK_SIZE:X}', 'stack_addr_mask': f'0x{KSTACK_MASK:X}',
                'guard_pages_offset': f'0x{GUARD:X}',
                'cached_head_low15': f'0x{STACK_LO & KSTACK_MASK:X}',
                'valid_base_low15': f'0x{GUARD:X}',
                'sp_low15': f'0x{SP_LO & KSTACK_MASK:X}',
                'sp_inferred_base_low32': f'0x{sp_base:08X}',
                'sp_used': f'0x{SP_LO - sp_base:X}',
                'head_alignment_ok': False,
                'sp_alignment_ok': True,
            },
            'caller_context': '_thread_invoke+0x1D8 -> stack_alloc_try(thread) for a thread with '
                              'thread->kernel_stack == 0 (first dispatch); the per-CPU stack_cache '
                              'head and its stack.next slot are both implausible',
            'chain': chain,
            'chain_text': [f"{c['symbol']}+{c['symbol_offset']}" for c in chain],
        },
        'recovery_ui_observed': False, 'installer_ui_observed': False,
        'disk_utility_observed': False, 'samsung_media_sample_available': False,
        'diagnosis': (
            'Z24 removed the Z22/Z23 IPC port PAC traps: the non-trapping kobject teardown and the '
            'exec errno hook did not fire, and the boot reached bsdinit_task() (S240 PID 1 THREAD, '
            'init_stage 1, exec_stage 0). It then took a new kernel PAC failure earlier, in the '
            'scheduler: _stack_alloc_try+0x4C autda x16, x17 while thread_invoke+0x1D8 was '
            'allocating a kernel stack for a thread with no kernel_stack, i.e. the first dispatch '
            'of the PID 1 thread. The per-CPU stack cache (x8 low 32 = 0x0C8D8F00 = '
            '_percpu_slot_stack_cache, CPU0 base 0) returned head x1 low 32 0xF9599000; the slot '
            'at head + 0x4000 - 8 held x16 = 0x000BA7C000000000 (low 32 bits zero), which is '
            'neither a signed NULL nor a canonical kernel pointer. The head itself is implausible: '
            'stack bases come from a 0x8000-aligned allocation plus two guard pages, so a base is '
            '0x2000 mod 0x8000 (the current thread SP 0x????F940CDD0 fits base 0x????F940A000), '
            'while 0x????F9599000 is 0x1000 mod 0x8000. The stored next pointer repeats the '
            'low-32-zero pattern of Z23 iol_pointer (0x0012C54000000000): stored kernel pointers '
            'are being corrupted, not mis-signed. Z22, Z23 and Z24 each fail at a different '
            'pointer-bearing structure during PID 1 startup/exec, so the regression that appeared '
            'with the Z22 39-bit user pmap change is not a single site.'),
        'followup': (
            'Z25 must make the per-CPU stack cache non-trapping and self-healing: recompile stack.c '
            'so stack_get_next() strips the PAC instead of authenticating and validates the '
            'resulting stack base (kernel range and (base & stack_addr_mask) == ptoa(2)); reject '
            'and clear an implausible cache->free / stack_free_list head and fall back to '
            'thread->reserved_stack or let thread_invoke enqueue the thread for stack_alloc() '
            '(thread_stack_queue_invoke) so the slow path allocates a fresh stack. Record the bad '
            'head (full 64 bits), the raw next pointer, the cache count and an event counter and '
            'show them on row 14 so the photo proves whether the corruption recurs, and whether '
            'the boot then reaches launchd userland under the 39-bit user pmap.'),
        'limits': ('Driver counters are aggregate. Rows were read from an operator photo without '
                   'packet decoding. Only the low 32 bits of the stack, cache, SP, FP and X3 were '
                   'captured on the panel; the cache count and the thread pointer were not. SLH/SLL '
                   'show the device xpacd of the corrupted x16 as 0x0000004000000000; a host '
                   'arm64e xpacd of the same value yields 0x000027C000000000, so the device strip '
                   'keeps fewer bits of the corrupted high half. No recovery UI, Disk Utility or '
                   'internal install was observed.'),
    }


if __name__ == '__main__':
    sys.path.insert(0, str(ROOT/'tools'))
    record(OUT, observed())
