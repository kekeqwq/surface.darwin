"""Record the Z20 Surface observation: pmap->max shown, chain still empty.

The operator photo (IMG_0341) was supplied as a JPEG; its D3 packet was not
decoded. Panel rows were transcribed from the photo and checked against the
Z20 build and USB receipts. Row 2 reads
  MAP VA 0000007AD2000000 PMAP FFFFFFF771C52B78 U MAX 0000004000000000 HIGH
so the pmap is a genuine user pmap with a 256 GiB (38-bit) VA limit and the
illegal VA 0x7AD2000000 is far above pmap->max. The Z20 stack-bound fix
worked: row 3 is the fallback "CHAIN FP FFFFFFF2865AC710 NEXT
FFFFFFF2865AC730 LR 0000E6F00C28A664". FP and NEXT are valid kernel stack
addresses, but LR was only masked to 48 bits; arm64e signs LR with pacibsp
and the PAC field sits inside bits 47..40, so the real return address
0xfffffff00c28a664 (_panic+0x3c, the call site of panic_trap_to_debugger)
appeared as 0x0000E6F00C28A664 and failed the kernel-text range check.
Z21 strips PAC with __builtin_ptrauth_strip(ptr, 0) (XPACI) before the check.
"""
import json
import sys

from denali_26c91_recovery_update import ROOT, require, sha, record

PHOTO = ROOT/'build/y20-photo-4m8p2q7c/source.jpg'
PHOTO_SHA = '5168b68f238693a0e6e3b16f1adb02993ce503d53611cd6f14b4c60a8d2e824e'
OUT = ROOT/'evidence/denali-26c91-z20-live.json'
USB = ROOT/'evidence/denali-26c91-z20-usb.json'
USB_SHA = 'b51c3060a06d0cadce1b38a0257d69ee70eea03fffdbe5cfbb911a18ec104cf2'
BUILD = ROOT/'evidence/denali-26c91-z20-build.json'
BUILD_SHA = '9b02395a598c7998e296b029f31609df87bf506cfb7690ac96dbf5ddfb69b692'
KERNEL_SHA = '7a01b955c70dd33f8515a16dbf67bd6275dc1242eaf59380b9907671e2863026'
PROVIDER_SHA = 'a1bceec52d26727ef074e106566ce8286b739a81ad5d5d77a8ebf9cae8397693'
ROWS = [
    ' S240  INIT EXEC RETURNED       IO 00000011    IRQ 000018D1    INFO 00000005',
    ' PANIC   CALL 04B7BFB0 FORMAT 0022D714',
    ' MAP VA 0000007AD2000000 PMAP FFFFFFF771C52B78 U MAX 0000004000000000 HIGH',
    ' CHAIN FP FFFFFFF2865AC710 NEXT FFFFFFF2865AC730 LR 0000E6F00C28A664',
    ' CHAIN2',
    ' BASE     00000001 DEFAULT  FFFFFFFF NAMED    FFFFFFFF FLAGS    04101001',
    ' LBA MISS FFFFFFFF SECTORS  00000000 FIRST    0003B932 SECOND   0003B967',
    ' GOP      00000000 STAGE    0000000A SURFACE  00000000 DT START 00010001',
    ' SAM BUS  00000001 PID1     00000005 PROBE    01010001 PM       04000000',
    ' EXEC     20010000 CALLS    00000164 ROLES    00000001 FRAMES   00000000',
    ' SAMPLE   00000000 SVC      000001A3 OTHER EC 24000376 PID1 BSD 004A0000',
    ' LAST ERR 02170005 REGION   01260000 SPAWN    00000000 SP ERR   00000000',
    ' QUERY    0A000000 MIB      000100A8 NODE     000000A8 QUERIES  00000010',
    ' PATH    KERN.DYLD_FLAGS',
    ' COPY     00000001 MATCH    00000000 BLOCK    00000000 BLOCKS   00000000',
    ' AES      00000001 KAT      00000001 INTERFACE00000001 REGISTER 00000001',
    ' SSD      00000000 WHOLE    00000000 BSD      00000000 ACCESS   00000000',
    ' DEFAULTS 00000001 APPLE4   00000002 IMAGE4   00000002 AES WAIT 00000004',
    ' A WAIT   04000000 A BLOCK  00000001 I WAIT   04000019 I BLOCK  0000000F',
]


def fields(row):
    return tuple(int(v, 16) for v in row.split()
                 if len(v) == 8 and all(c in '0123456789ABCDEF' for c in v))


def observed():
    require(sha(PHOTO) == PHOTO_SHA and sha(USB) == USB_SHA and sha(BUILD) == BUILD_SHA,
            'unexpected Z20 photo or receipts')
    usb = json.loads(USB.read_bytes())
    build = json.loads(BUILD.read_bytes())
    require(usb['files_sha256']['EFI/UniXNU/Payloads/Z20Kernel.macho'] == KERNEL_SHA == build['kernel_sha256'] and
            build['provider_source_sha256'] == PROVIDER_SHA and
            usb['title'] == 'Z20 - macOS 27.3.1 Recovery - internal NVMe read only' and
            not usb['internal_writes_enabled'] and not usb['surface_boot_observed'], 'Z20 deployment mismatch')
    require(len(ROWS) == 19 and all('?' not in row for row in ROWS) and
            ROWS[0].split()[:4] == ['S240', 'INIT', 'EXEC', 'RETURNED'] and
            ROWS[1] == ' PANIC   CALL 04B7BFB0 FORMAT 0022D714' and
            ROWS[2] == ' MAP VA 0000007AD2000000 PMAP FFFFFFF771C52B78 U MAX 0000004000000000 HIGH' and
            ROWS[3] == ' CHAIN FP FFFFFFF2865AC710 NEXT FFFFFFF2865AC730 LR 0000E6F00C28A664' and
            ROWS[4].strip() == 'CHAIN2' and
            ROWS[15].split() == ['AES', '00000001', 'KAT', '00000001',
                                 'INTERFACE00000001', 'REGISTER', '00000001'] and
            fields(ROWS[9]) == (0x20010000, 0x164, 1, 0) and
            fields(ROWS[17]) == (1, 2, 2, 4) and
            fields(ROWS[18]) == (0x04000000, 1, 0x04000019, 0x0F), 'different Z20 panel')
    return {
        'version': '27.3.1', 'build': '26C91',
        'menu': 'Z20 - macOS 27.3.1 Recovery - internal NVMe read only',
        'deployment_sha256': USB_SHA, 'kernel_sha256': KERNEL_SHA,
        'provider_source_sha256': PROVIDER_SHA, 'build_evidence_sha256': BUILD_SHA,
        'internal_writes_enabled': False,
        'IMG_0341': {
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
        'syscalls': 0x1A3, 'other_ec': 0x24000376, 'last_path': 'KERN.DYLD_FLAGS',
        'queries': 0x10,
        'panic': {
            'observed': True, 'call_offset': 0x04B7BFB0, 'format_offset': 0x0022D714,
            'site_va': '0xfffffff00bb7ffb0', 'symbol': '_pmap_enter_options_internal+0xa58',
            'format': '%s: attempt to map illegal VA 0x%llx in pmap %p @%s:%d',
            'source': 'pmap.c:6300', 'arguments_on_panel': True,
            'check': 'v < pmap->min || v >= pmap->max || v < pt_attr_pagezero_size',
        },
        'map_arguments': {
            'va': '0x0000007AD2000000', 'va_page_aligned': True,
            'pmap': '0xfffffff771c52b78', 'pmap_is_kernel_pmap': False,
            'pmap_kind': 'user', 'pmap_max': '0x0000004000000000',
            'pmap_max_bytes': 0x4000000000, 'range_check': 'HIGH', 'chain_entries': 0,
            'chain_fallback': {
                'fp': '0xfffffff2865ac710', 'next': '0xfffffff2865ac730',
                'lr_masked_48': '0x0000e6f00c28a664', 'lr_stripped': '0xfffffff00c28a664',
                'lr_symbol': '_panic+0x3c', 'lr_is_panic_trap_caller': True,
            },
        },
        'recovery_ui_observed': False, 'installer_ui_observed': False,
        'disk_utility_observed': False, 'samsung_media_sample_available': False,
        'diagnosis': ('Z20 shows a genuine user pmap with pmap->max = 0x4000000000 (256 GiB, 38-bit VA): '
                      'the kernel tried to map VA 0x7AD2000000 far above that limit (HIGH). The corrected '
                      'stack bound worked (FP/NEXT are kernel stack addresses), but the saved LR was only '
                      'masked to 48 bits; arm64e pacibsp left PAC bits in bits 47..40, so the real return '
                      'address 0xfffffff00c28a664 (_panic+0x3c) read as 0x0000E6F00C28A664 and failed the '
                      'kernel-text range check. CHAIN stayed empty.'),
        'followup': ('Z21 strips PAC from every saved LR with __builtin_ptrauth_strip(ptr, 0) (XPACI) before '
                     'the kernel-text range check so rows 3-4 record the caller chain offsets.'),
        'limits': ('Driver counters are aggregate. Rows were read from an operator photo without packet '
                   'decoding. The caller chain was not captured by Z20. No recovery UI, Disk Utility or '
                   'internal install was observed.'),
    }


if __name__ == '__main__':
    sys.path.insert(0, str(ROOT/'tools'))
    record(OUT, observed())
