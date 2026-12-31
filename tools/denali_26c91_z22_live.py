"""Record the Z22 Surface observation: 39-bit user pmap fix held; kernel PAC failure.

The operator photo (IMG_0344) was supplied as a HEIC; its D3 packet was not
decoded. Panel rows were transcribed from the photo and checked against the
Z22 build and USB receipts. Row 0 shows S237 BSD INIT COMPLETE (bsd_init()
returned) and the Z19-Z21 illegal-VA pmap panic did not recur, so the 39-bit
user pmap fix worked. Row 1 is a kernel-mode pointer-authentication failure:

  FAULT   PC 049885D0   LR 04988664   ESR 72000002

ESR 0x72000002: EC = 0x1C (ESR_EC_PAC_FAIL), IL = 1, ISS key field = 2
(ASDA, ptrauth_key_process_independent_data). PC 0x049885D0 resolves to
_ipc_kobject_dealloc_port_and_unlock+0xd0, the `autda x16, x17` inside the
inlined ipc_kobject_get_raw(port, type) that authenticates port->ip_kobject
with discriminator ptrauth_blend_discriminator(&port->ip_kobject, type ^ 0x5A).
LR 0x04988664 is the ptrauth trap landing block of the same function (+0x164).
The earlier io_label_get autda (+0x50) on iol_pointer succeeded; the failure is
on the port's kobject pointer while it is being disabled and cleared.
"""
import bisect
import json
import subprocess
import sys

from denali_26c91_recovery_update import ROOT, require, sha, record

PHOTO = ROOT/'build/y22-photo-cad8f33b/source.jpg'
PHOTO_SHA = '336aa8a141ac2f5a34388c9438576771ecf297917934889500c9c2896f8dfcca'
OUT = ROOT/'evidence/denali-26c91-z22-live.json'
USB = ROOT/'evidence/denali-26c91-z22-usb.json'
USB_SHA = 'cb32ee569a05eaf4949ec2bd41ed57912b0064402e6170996ce9884796e7804e'
BUILD = ROOT/'evidence/denali-26c91-z22-build.json'
BUILD_SHA = '7e3e8a66b29aa4147ccefaa98e5ad33a9a704d03f33a17469b2d2bbe8f7eac05'
KERNEL_SHA = 'a138a960919cc4667bceb9b0e696cfc22f5d2552cc353390029a67b197cc146b'
PROVIDER_SHA = 'a1bceec52d26727ef074e106566ce8286b739a81ad5d5d77a8ebf9cae8397693'
KERNEL = ROOT/'build/z22-kernel-1dmdh21n/denali-vm-split-tcg-fileset/kernel.macho'
BASE = 0xfffffff007004000
ROWS = [
    ' S237 BSD INIT COMPLETE         IO 00000011    IRQ 00000692    INFO 00000000',
    ' FAULT   PC 049885D0   LR 04988664   ESR 72000002',
    ' APFS    SEEN 000000FF  FOUND 000000FF COUNT 0000005D   MEDIA 001CFC61',
    ' LOG   0005E456  0005E564  00047823  00027FD9  0003C09B  0003B991  0003BBA5',
    ' LOG   00045F91  0003D0E5  0003DBDF  00014B6B  00045F91  0003C09B  0003B991',
    ' BASE     00000001 DEFAULT  FFFFFFFF NAMED    FFFFFFFF FLAGS    04101001',
    ' LBA MISS FFFFFFFF SECTORS  00000000 FIRST    0003B932 SECOND   0003B967',
    ' GOP      00000000 STAGE    0000000A SURFACE  00000000 DT START 00010001',
    ' SAM BUS  00000001 PID1     00000001 PROBE    01010001 PM       04000000',
    ' EXEC     00000000 CALLS    00000000 ROLES    00000000 FRAMES   00000000',
    ' SAMPLE   00000000 SVC      00000000 OTHER EC 00000000 PID1 BSD 00000000',
    ' LAST ERR 00000000 REGION   00000000 SPAWN    00000000 SP ERR   00000000',
    ' QUERY    00000000 MIB      00000000 NODE     00000000 QUERIES  00000000',
    ' PATH',
    ' COPY     00000000 MATCH    00000000 BLOCK    00000000 BLOCKS   00000000',
    ' AES      00000001 KAT      00000001 INTERFACE00000001 REGISTER 00000001',
    ' SSD      00000000 WHOLE    00000000 BSD      00000000 ACCESS   00000000',
    ' DEFAULTS 00000001 APPLE4   00000002 IMAGE4   00000002 AES WAIT 00000004',
    ' A WAIT   04000000 A BLOCK  00000001 I WAIT   04000019 I BLOCK  0000000E',
]
ROWS = [row.ljust(80) for row in ROWS]
CHAIN = [0x049885D0, 0x04988664]
EXPECTED = [
    ('_ipc_kobject_dealloc_port_and_unlock', 0xD0),
    ('_ipc_kobject_dealloc_port_and_unlock', 0x164),
]
ESR = 0x72000002


def fields(row):
    return tuple(int(v, 16) for v in row.split()
                 if len(v) == 8 and all(c in '0123456789ABCDEF' for c in v))


def resolve(offsets):
    require(KERNEL.exists(), 'Z22 kernel not built')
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
            'unexpected Z22 photo or receipts')
    usb = json.loads(USB.read_bytes())
    build = json.loads(BUILD.read_bytes())
    require(usb['files_sha256']['EFI/UniXNU/Payloads/Z22Kernel.macho'] == KERNEL_SHA == build['kernel_sha256'] and
            build['provider_source_sha256'] == PROVIDER_SHA and
            usb['title'] == 'Z22 - macOS 27.3.1 Recovery - internal NVMe read only' and
            not usb['internal_writes_enabled'] and not usb['surface_boot_observed'], 'Z22 deployment mismatch')
    ec = (ESR >> 26) & 0x3F
    il = (ESR >> 25) & 1
    iss = ESR & 0x1FFFFFF
    require(ec == 0x1C and il == 1 and (iss & 3) == 2, 'unexpected Z22 ESR')
    require(len(ROWS) == 19 and all(len(row) == 80 and '?' not in row for row in ROWS) and
            ROWS[0].split()[:4] == ['S237', 'BSD', 'INIT', 'COMPLETE'] and
            ROWS[1] == ' FAULT   PC 049885D0   LR 04988664   ESR 72000002'.ljust(80) and
            ROWS[2] == ' APFS    SEEN 000000FF  FOUND 000000FF COUNT 0000005D   MEDIA 001CFC61'.ljust(80) and
            fields(ROWS[2]) == (0xFF, 0xFF, 0x5D, 0x001CFC61) and
            fields(ROWS[3]) == (0x0005E456, 0x0005E564, 0x00047823, 0x00027FD9,
                                0x0003C09B, 0x0003B991, 0x0003BBA5) and
            fields(ROWS[4]) == (0x00045F91, 0x0003D0E5, 0x0003DBDF, 0x00014B6B,
                                0x00045F91, 0x0003C09B, 0x0003B991) and
            fields(ROWS[8]) == (1, 1, 0x01010001, 0x04000000) and
            fields(ROWS[9]) == (0, 0, 0, 0) and
            ROWS[15].split() == ['AES', '00000001', 'KAT', '00000001',
                                 'INTERFACE00000001', 'REGISTER', '00000001'] and
            fields(ROWS[17]) == (1, 2, 2, 4) and
            fields(ROWS[18]) == (0x04000000, 1, 0x04000019, 0xE), 'different Z22 panel')
    chain = resolve(CHAIN)
    require([(c['symbol'], int(c['symbol_offset'], 16)) for c in chain] == EXPECTED,
            'Z22 fault addresses do not resolve as expected')
    return {
        'version': '27.3.1', 'build': '26C91',
        'menu': 'Z22 - macOS 27.3.1 Recovery - internal NVMe read only',
        'deployment_sha256': USB_SHA, 'kernel_sha256': KERNEL_SHA,
        'provider_source_sha256': PROVIDER_SHA, 'build_evidence_sha256': BUILD_SHA,
        'internal_writes_enabled': False,
        'IMG_0344': {
            'source': 'operator-supplied HEIC (converted to JPEG)', 'pixels': [1440, 1080],
            'source_sha256': PHOTO_SHA, 'packet_decoded': False,
            'note': 'Rows transcribed from the photo; the D3 colour packet was not decoded.',
        },
        'panel_rows': ROWS,
        'software_service': {
            'probe_state': 1, 'kat': 1, 'interface': 1, 'registered': 1,
        },
        'image4': {'defaults': 1, 'apple4_stage': 2, 'image4_stage': 2, 'aes_wait': 4},
        'apfs': {'seen': 0xFF, 'found': 0xFF, 'count': 0x5D, 'media': 0x001CFC61},
        'userspace_stage': 'S237 BSD INIT COMPLETE', 'init_stage': 1,
        'exec_stage': 0, 'launch_calls': 0, 'user_roles': 0, 'graphics_frames': 0,
        'syscalls': 0, 'other_ec': 0, 'last_path': None, 'queries': 0,
        'pmap_illegal_va_panic_recurred': False,
        'panic': {
            'observed': True, 'kind': 'kernel PAC authentication failure',
            'pc_offset': '0x049885D0', 'lr_offset': '0x04988664',
            'esr': f'0x{ESR:08X}', 'ec': f'0x{ec:02X}', 'ec_name': 'ESR_EC_PAC_FAIL',
            'il': il, 'iss': iss, 'key': (iss & 3),
            'key_name': 'ASDA / ptrauth_key_process_independent_data',
            'fault_site_va': chain[0]['va'],
            'fault_site': f"{chain[0]['symbol']}+{chain[0]['symbol_offset']}",
            'lr_site_va': chain[1]['va'],
            'lr_site': f"{chain[1]['symbol']}+{chain[1]['symbol_offset']}",
            'lr_role': 'ptrauth trap landing block of the same function',
            'fault_instruction': 'autda x16, x17',
            'inlined_callee': 'ipc_kobject_get_raw(port, type)',
            'signed_pointer': 'port->ip_kobject (port+0x50)',
            'discriminator': 'ptrauth_blend_discriminator(&port->ip_kobject, type ^ 0x5A)',
            'discriminator_string': 'ipc_port.ip_kobject',
            'caller_context': 'ipc_kobject_dealloc_port_and_unlock -> ipc_kobject_disable_internal -> '
                              'ipc_kobject_get_raw -> ipc_kobject_set_raw(IKO_NULL)',
            'earlier_auth': 'io_label_get iol_pointer autda at +0x50 succeeded',
            'chain': chain,
            'chain_text': [f"{c['symbol']}+{c['symbol_offset']}" for c in chain],
        },
        'recovery_ui_observed': False, 'installer_ui_observed': False,
        'disk_utility_observed': False, 'samsung_media_sample_available': False,
        'diagnosis': ('Z22 booted past the Z19-Z21 blocker: no pmap illegal-VA panic, bsd_init() '
                      'returned (S237 BSD INIT COMPLETE), APFS saw/found all 0xFF entries with '
                      'COUNT 0x5D and MEDIA 0x001CFC61, and init_stage reached 1 (bsdinit_task '
                      'stage 1). It then took a kernel-mode PAC authentication failure: ESR '
                      '0x72000002 = EC 0x1C (ESR_EC_PAC_FAIL), IL=1, key ASDA. The faulting '
                      'instruction is autda x16, x17 at _ipc_kobject_dealloc_port_and_unlock+0xd0, '
                      'the inlined ipc_kobject_get_raw(port, type) authenticating port->ip_kobject '
                      'with ptrauth_blend_discriminator(&port->ip_kobject, type ^ 0x5A). The LR '
                      '0x04988664 is the function\'s ptrauth trap landing block. handle_pac_fail '
                      'saw a kernel-mode PSR and called panic_with_thread_kernel_state, whose hook '
                      'drew the FAULT row (panic_drawn=1), so the panic-line rows were suppressed. '
                      'launchd never started (EXEC 0, CALLS 0, SVC 0, PID1 BSD 0).'),
        'followup': ('Z23 must record the PAC failure operands before the panic path: the port '
                     'pointer (x0), the kotype argument (x2), the raw ip_kobject (x16), the '
                     'computed discriminator (x17), ip_type(port) (io_type byte), SCTLR_EL1 and '
                     'the trap instruction word, plus which caller invoked '
                     'ipc_kobject_dealloc_port_and_unlock, so we can tell a type/discriminator '
                     'mismatch from a PAC key-enable or key-register mismatch (native PAC vs '
                     'arm64e signed kernel).'),
        'limits': ('Driver counters are aggregate. Rows were read from an operator photo without '
                   'packet decoding. Register values at the fault were not captured on the Z22 '
                   'panel. No recovery UI, Disk Utility or internal install was observed.'),
    }


if __name__ == '__main__':
    sys.path.insert(0, str(ROOT/'tools'))
    record(OUT, observed())
