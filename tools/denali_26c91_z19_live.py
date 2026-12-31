"""Record the Z19 Surface observation: the pmap panic arguments, chain empty.

The operator photo (IMG_0340) was supplied as a JPEG; its D3 packet was not
decoded. Panel rows were transcribed from the photo and checked against the
Z19 build and USB receipts. The Z19 display hook fired: row 1 is the same
pmap illegal-VA panic as Z18 (CALL 0x04B7BF68 = _pmap_enter_options_internal
+0xa58 in the Z19 kernel, FORMAT 0x0022D714), row 2 reads
"MAP VA 00000073FA000000 PMAP FFFFFFF4D7AC06A0 U HIGH". The illegal VA is
page aligned and the pmap is a user pmap (not kernel_pmap); the failed check
is HIGH (VA >= pmap->max). CHAIN and CHAIN2 are empty: the Z19 frame-pointer
walk required a stack address >= 0xfffffff000000000, but kernel stacks are
allocated from kernel_map which starts at 0xffffffe000000000 on arm64, so
the very first frame was rejected. Z20 corrects the stack bound, shows
pmap->max on row 2 and prints raw frame diagnostics when the chain is empty.
"""
import json
import sys

from denali_26c91_recovery_update import ROOT, require, sha, record

PHOTO = ROOT/'build/y19-photo-7k2m9x4a/source.jpg'
PHOTO_SHA = 'c078edc53098bf7acebdb7b826a6189e2b7acd8b41faa14e5d1198b16adcef00'
OUT = ROOT/'evidence/denali-26c91-z19-live.json'
USB = ROOT/'evidence/denali-26c91-z19-usb.json'
USB_SHA = '53c1cd1db403b022fe458298313d35962c045df50e93f69c7798720b7af2a5af'
BUILD = ROOT/'evidence/denali-26c91-z19-build.json'
BUILD_SHA = 'e790132dd256347a03ae19b0ab12bc2f57cbf234d90dd8a5b7912cb6d09090b8'
KERNEL_SHA = '29657210053dd5e3cf6e9c02052778eceec6ddbe5c35fc72b5f44f3b08617571'
PROVIDER_SHA = 'a1bceec52d26727ef074e106566ce8286b739a81ad5d5d77a8ebf9cae8397693'
ROWS = [
    ' S240  INIT EXEC RETURNED       IO 00000011    IRQ 000018CF    INFO 00000005',
    ' PANIC   CALL 04B7BF68 FORMAT 0022D714',
    ' MAP VA 00000073FA000000 PMAP FFFFFFF4D7AC06A0 U HIGH',
    ' CHAIN',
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
    ' A WAIT   04000000 A BLOCK  00000001 I WAIT   04000019 I BLOCK  0000000E',
]


def fields(row):
    return tuple(int(v, 16) for v in row.split()
                 if len(v) == 8 and all(c in '0123456789ABCDEF' for c in v))


def observed():
    require(sha(PHOTO) == PHOTO_SHA and sha(USB) == USB_SHA and sha(BUILD) == BUILD_SHA,
            'unexpected Z19 photo or receipts')
    usb = json.loads(USB.read_bytes())
    build = json.loads(BUILD.read_bytes())
    require(usb['files_sha256']['EFI/UniXNU/Payloads/Z19Kernel.macho'] == KERNEL_SHA == build['kernel_sha256'] and
            build['provider_source_sha256'] == PROVIDER_SHA and
            usb['title'] == 'Z19 - macOS 27.3.1 Recovery - internal NVMe read only' and
            not usb['internal_writes_enabled'] and not usb['surface_boot_observed'], 'Z19 deployment mismatch')
    require(len(ROWS) == 19 and all('?' not in row for row in ROWS) and
            ROWS[0].split()[:4] == ['S240', 'INIT', 'EXEC', 'RETURNED'] and
            ROWS[1] == ' PANIC   CALL 04B7BF68 FORMAT 0022D714' and
            ROWS[2] == ' MAP VA 00000073FA000000 PMAP FFFFFFF4D7AC06A0 U HIGH' and
            ROWS[3].strip() == 'CHAIN' and ROWS[4].strip() == 'CHAIN2' and
            ROWS[15].split() == ['AES', '00000001', 'KAT', '00000001',
                                 'INTERFACE00000001', 'REGISTER', '00000001'] and
            fields(ROWS[9]) == (0x20010000, 0x164, 1, 0) and
            fields(ROWS[17]) == (1, 2, 2, 4) and
            fields(ROWS[18]) == (0x04000000, 1, 0x04000019, 0x0E), 'different Z19 panel')
    return {
        'version': '27.3.1', 'build': '26C91',
        'menu': 'Z19 - macOS 27.3.1 Recovery - internal NVMe read only',
        'deployment_sha256': USB_SHA, 'kernel_sha256': KERNEL_SHA,
        'provider_source_sha256': PROVIDER_SHA, 'build_evidence_sha256': BUILD_SHA,
        'internal_writes_enabled': False,
        'IMG_0340': {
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
            'observed': True, 'call_offset': 0x04B7BF68, 'format_offset': 0x0022D714,
            'site_va': '0xfffffff00bb7ff68', 'symbol': '_pmap_enter_options_internal+0xa58',
            'format': '%s: attempt to map illegal VA 0x%llx in pmap %p @%s:%d',
            'source': 'pmap.c:6300', 'arguments_on_panel': True,
            'check': 'v < pmap->min || v >= pmap->max || v < pt_attr_pagezero_size',
        },
        'map_arguments': {
            'va': '0x00000073FA000000', 'va_page_aligned': True,
            'pmap': '0xfffffff4d7ac06a0', 'pmap_is_kernel_pmap': False,
            'pmap_kind': 'user', 'range_check': 'HIGH', 'chain_entries': 0,
        },
        'recovery_ui_observed': False, 'installer_ui_observed': False,
        'disk_utility_observed': False, 'samsung_media_sample_available': False,
        'diagnosis': ('The Z19 display hook fired on the same pmap illegal-VA panic: the kernel tried to '
                      'map VA 0x73FA000000 (page aligned) into the user pmap 0xfffffff4d7ac06a0 and the '
                      'HIGH check failed (VA >= pmap->max). CHAIN and CHAIN2 are empty because the Z19 '
                      'frame-pointer walk rejected kernel stack addresses below 0xfffffff000000000, '
                      'while arm64 kernel stacks live in kernel_map from 0xffffffe000000000.'),
        'followup': ('Z20 accepts kernel stack frames from 0xffffff8000000000, shows pmap->max on row 2, '
                     'and prints the raw frame pointer and first frame words on row 3 if the chain is '
                     'still empty.'),
        'limits': ('Driver counters are aggregate. Rows were read from an operator photo without packet '
                   'decoding. The caller chain was not captured by Z19. No recovery UI, Disk Utility or '
                   'internal install was observed.'),
    }


if __name__ == '__main__':
    sys.path.insert(0, str(ROOT/'tools'))
    record(OUT, observed())
