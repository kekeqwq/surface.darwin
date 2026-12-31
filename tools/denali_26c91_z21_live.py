"""Record the Z21 Surface observation: PAC-stripped caller chain captured.

The operator photo (IMG_0342) was supplied as a JPEG; its D3 packet was not
decoded. Panel rows were transcribed from the photo and checked against the
Z21 build and USB receipts. Row 1 is the same pmap illegal-VA panic (CALL
0x04B7BFAC = _pmap_enter_options_internal+0xa58 in the Z21 kernel, FORMAT
0x0022D714), row 2 reads
  MAP VA 0000007BFC000000 PMAP FFFFFFF6B5B6E9A8 U MAX 0000004000000000 HIGH
so again a user pmap with a 256 GiB (38-bit) limit and an illegal VA above it.
Z21's __builtin_ptrauth_strip worked: rows 3-4 hold a ten-entry chain:

  05286664  _panic+0x3c (return site of the hook's caller)
  04B7BFAC  _pmap_enter_options_internal+0xa58   (bl _panic)
  04B7D4F0  _pmap_enter_options_addr+0x94
  04A7DDA4  _pmap_enter_options_check+0xe8
  04A80018  _vm_fault_pmap_enter_with_object_lock+0x250
  04A82BFC  _vm_fault_internal+0x2a9c
  04A84030  _vm_fault$XNU_INTERNAL+0x48
  04B9D424  _handle_user_abort+0x138
  052C6C7C  _sleh_synchronous+0x4e8
  04B9C874  _fleh_synchronous+0x18

The fault is an EL0 synchronous data abort handled through vm_fault: a
userspace access to VA 0x7BFC000000 (about 496 GiB) in a process whose pmap
ends at 256 GiB. 0x7BFC000000 falls inside 455-512 GiB, the macOS userspace
range where libmalloc's xzone maps its 24 GiB range groups (VM_FLAGS_FIXED)
above the GPU carveout. The Z21 kernel exports MACH_VM_MAX_ADDRESS_RAW
0x7FFFFE000000 for macOS (47-bit) so the vm_map accepts that address, but
the user pmap is built from T0SZ_BOOT=26 (38-bit): the two disagree.
"""
import bisect
import json
import subprocess
import sys

from denali_26c91_recovery_update import ROOT, require, sha, record

PHOTO = ROOT/'build/y21-photo-L3WRNJzm/source.jpg'
PHOTO_SHA = '661a9bd9d13a530d74cbc13a211d6fc38b55f8b8bba955d8fc91630ef0618315'
OUT = ROOT/'evidence/denali-26c91-z21-live.json'
USB = ROOT/'evidence/denali-26c91-z21-usb.json'
USB_SHA = 'a34e1251c4122a75e999b5c6b9ce902050427fa91ffdba7f5eee862f58705a7f'
BUILD = ROOT/'evidence/denali-26c91-z21-build.json'
BUILD_SHA = '310f8686a57c7479b1866663b466086eb97f58b726a26bab4f0857bd6de959c8'
KERNEL_SHA = '625ce058229d1c42ca816286ca8f126485ee2c82d5814d5295c7ba61549bb598'
PROVIDER_SHA = 'a1bceec52d26727ef074e106566ce8286b739a81ad5d5d77a8ebf9cae8397693'
KERNEL = ROOT/'build/z21-kernel-wljkzh4g/denali-vm-split-tcg-fileset/kernel.macho'
BASE = 0xfffffff007004000
ROWS = [
    ' S240  INIT EXEC RETURNED       IO 00000011    IRQ 00001968    INFO 00000005',
    ' PANIC   CALL 04B7BFAC FORMAT 0022D714',
    ' MAP VA 0000007BFC000000 PMAP FFFFFFF6B5B6E9A8 U MAX 0000004000000000 HIGH',
    ' CHAIN 05286664 04B7BFAC 04B7D4F0 04A7DDA4 04A80018 04A82BFC 04A84030 04B9D424',
    ' CHAIN2 052C6C7C 04B9C874',
    ' BASE     00000001 DEFAULT  FFFFFFFF NAMED    FFFFFFFF FLAGS    04101001',
    ' LBA MISS FFFFFFFF SECTORS  00000000 FIRST    0003B932 SECOND   0003B967',
    ' GOP      00000000 STAGE    0000000A SURFACE  00000000 DT START 00010001',
    ' SAM BUS  00000001 PID1     00000005 PROBE    01010001 PM       04000000',
    ' EXEC     20010000 CALLS    00000164 ROLES    00000001 FRAMES   00000000',
    ' SAMPLE   00000000 SVC      000001A3 OTHER EC 24000379 PID1 BSD 004A0000',
    ' LAST ERR 02170005 REGION   01260000 SPAWN    00000000 SP ERR   00000000',
    ' QUERY    0A000000 MIB      000100A8 NODE     000000A8 QUERIES  00000010',
    ' PATH    KERN.DYLD_FLAGS',
    ' COPY     00000001 MATCH    00000000 BLOCK    00000000 BLOCKS   00000000',
    ' AES      00000001 KAT      00000001 INTERFACE00000001 REGISTER 00000001',
    ' SSD      00000000 WHOLE    00000000 BSD      00000000 ACCESS   00000000',
    ' DEFAULTS 00000001 APPLE4   00000002 IMAGE4   00000002 AES WAIT 00000004',
    ' A WAIT   04000000 A BLOCK  00000001 I WAIT   04000019 I BLOCK  00000000',
]
CHAIN = [0x05286664, 0x04B7BFAC, 0x04B7D4F0, 0x04A7DDA4, 0x04A80018,
         0x04A82BFC, 0x04A84030, 0x04B9D424, 0x052C6C7C, 0x04B9C874]
EXPECTED = [
    ('_Assert', 0x0), ('_pmap_enter_options_internal', 0xA58),
    ('_pmap_enter_options_addr', 0x94), ('_pmap_enter_options_check', 0xE8),
    ('_vm_fault_pmap_enter_with_object_lock', 0x250), ('_vm_fault_internal', 0x2A9C),
    ('_vm_fault$XNU_INTERNAL', 0x48), ('_handle_user_abort', 0x138),
    ('_sleh_synchronous', 0x4E8), ('_fleh_synchronous', 0x18),
]


def fields(row):
    return tuple(int(v, 16) for v in row.split()
                 if len(v) == 8 and all(c in '0123456789ABCDEF' for c in v))


def resolve(offsets):
    require(KERNEL.exists(), 'Z21 kernel not built')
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
            'unexpected Z21 photo or receipts')
    usb = json.loads(USB.read_bytes())
    build = json.loads(BUILD.read_bytes())
    require(usb['files_sha256']['EFI/UniXNU/Payloads/Z21Kernel.macho'] == KERNEL_SHA == build['kernel_sha256'] and
            build['provider_source_sha256'] == PROVIDER_SHA and
            usb['title'] == 'Z21 - macOS 27.3.1 Recovery - internal NVMe read only' and
            not usb['internal_writes_enabled'] and not usb['surface_boot_observed'], 'Z21 deployment mismatch')
    require(len(ROWS) == 19 and all('?' not in row for row in ROWS) and
            ROWS[0].split()[:4] == ['S240', 'INIT', 'EXEC', 'RETURNED'] and
            ROWS[1] == ' PANIC   CALL 04B7BFAC FORMAT 0022D714' and
            ROWS[2] == ' MAP VA 0000007BFC000000 PMAP FFFFFFF6B5B6E9A8 U MAX 0000004000000000 HIGH' and
            ROWS[3] == ' CHAIN 05286664 04B7BFAC 04B7D4F0 04A7DDA4 04A80018 04A82BFC 04A84030 04B9D424' and
            ROWS[4] == ' CHAIN2 052C6C7C 04B9C874' and
            fields(ROWS[3]) == tuple(CHAIN[:8]) and fields(ROWS[4]) == tuple(CHAIN[8:]) and
            ROWS[15].split() == ['AES', '00000001', 'KAT', '00000001',
                                 'INTERFACE00000001', 'REGISTER', '00000001'] and
            fields(ROWS[9]) == (0x20010000, 0x164, 1, 0) and
            fields(ROWS[17]) == (1, 2, 2, 4) and
            fields(ROWS[18]) == (0x04000000, 1, 0x04000019, 0), 'different Z21 panel')
    chain = resolve(CHAIN)
    require([(c['symbol'], int(c['symbol_offset'], 16)) for c in chain] == EXPECTED,
            'Z21 chain does not resolve as expected')
    return {
        'version': '27.3.1', 'build': '26C91',
        'menu': 'Z21 - macOS 27.3.1 Recovery - internal NVMe read only',
        'deployment_sha256': USB_SHA, 'kernel_sha256': KERNEL_SHA,
        'provider_source_sha256': PROVIDER_SHA, 'build_evidence_sha256': BUILD_SHA,
        'internal_writes_enabled': False,
        'IMG_0342': {
            'source': 'operator-supplied JPEG (clipboard)', 'pixels': [1440, 1080],
            'source_sha256': PHOTO_SHA, 'packet_decoded': False,
            'note': 'Rows transcribed from the photo; the D3 colour packet was not decoded.',
        },
        'panel_rows': ROWS,
        'software_service': {
            'probe_state': 1, 'kat': 1, 'interface': 1, 'registered': 1,
        },
        'image4': {'defaults': 1, 'apple4_stage': 2, 'image4_stage': 2, 'aes_wait': 4},
        'userspace_stage': 'S240 INIT EXEC RETURNED', 'exec_stage': 0x20010000,
        'launch_calls': 0x164, 'user_roles': 1, 'graphics_frames': 0,
        'syscalls': 0x1A3, 'other_ec': 0x24000379, 'last_path': 'KERN.DYLD_FLAGS',
        'queries': 0x10,
        'panic': {
            'observed': True, 'call_offset': 0x04B7BFAC, 'format_offset': 0x0022D714,
            'site_va': '0xfffffff00bb7bfac', 'symbol': '_pmap_enter_options_internal+0xa58',
            'format': '%s: attempt to map illegal VA 0x%llx in pmap %p @%s:%d',
            'source': 'pmap.c:6300', 'arguments_on_panel': True,
            'check': 'v < pmap->min || v >= pmap->max || v < pt_attr_pagezero_size',
        },
        'map_arguments': {
            'va': '0x0000007BFC000000', 'va_page_aligned': True,
            'va_bytes': 0x7BFC000000, 'va_gib': 495.9375,
            'pmap': '0xfffffff6b5b6e9a8', 'pmap_is_kernel_pmap': False,
            'pmap_kind': 'user', 'pmap_max': '0x0000004000000000',
            'pmap_max_bytes': 0x4000000000, 'pmap_max_gib': 256,
            'range_check': 'HIGH', 'chain_entries': len(CHAIN),
            'chain': chain,
            'chain_text': [f"{c['symbol']}+{c['symbol_offset']}" for c in chain],
            'fault_class': 'EL0 synchronous data abort -> vm_fault -> pmap_enter_options',
        },
        'recovery_ui_observed': False, 'installer_ui_observed': False,
        'disk_utility_observed': False, 'samsung_media_sample_available': False,
        'diagnosis': ('Z21 captured the full ten-entry chain: the illegal-VA panic is reached from '
                      '_fleh_synchronous -> _sleh_synchronous -> _handle_user_abort -> _vm_fault$XNU_INTERNAL -> '
                      '_vm_fault_internal -> _vm_fault_pmap_enter_with_object_lock -> _pmap_enter_options_check -> '
                      '_pmap_enter_options_addr -> _pmap_enter_options_internal, i.e. an ordinary userspace page '
                      'fault on VA 0x7BFC000000 (about 496 GiB). That address is inside 455-512 GiB, the macOS '
                      'userspace range where libmalloc xzone maps its 24 GiB range groups, and below the 47-bit '
                      'MACH_VM_MAX_ADDRESS the kernel exports for macOS, so the vm_map accepts it; but the user '
                      'pmap is still built from T0SZ_BOOT=26 (38-bit, max 0x4000000000 = 256 GiB), so pmap_enter '
                      'rejects the fault as HIGH. Z19 and Z20 faulted at 0x73FA000000 and 0x7AD2000000, other '
                      'addresses in the same 455-512 GiB window (ASLR slide).'),
        'followup': ('Z22 gives user pmaps the 47-bit TTBR0 range macOS userspace expects (T0SZ_USER = 17, '
                     'pmap->max = 0x800000000000, user page-table root level 0, TCR_EL1_USER in EL0) so the '
                     'xzone range groups can be mapped, while the kernel side keeps its 38-bit T1SZ layout.'),
        'limits': ('Driver counters are aggregate. Rows were read from an operator photo without packet '
                   'decoding. The faulting userspace instruction and process were not captured. No recovery '
                   'UI, Disk Utility or internal install was observed.'),
    }


if __name__ == '__main__':
    sys.path.insert(0, str(ROOT/'tools'))
    record(OUT, observed())
