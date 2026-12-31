"""Record the Z18 Surface observation: software AES registered, then a pmap panic.

The operator photo (IMG_0339) was supplied as a JPEG; its D3 packet was not
decoded. The panel rows below were transcribed from that photo and checked
against the Z18 build and USB receipts. The Z17 self-test fix worked: the
AES row reads 1/1/1/1, so NativeAES registered and AppleImage4/Image4 moved
to stage 2. Userspace (launchd/dyld) ran sysctl queries (last name
kern.dyld_flags) and then panicked in pmap_enter_options_internal: CALL
0x04B7BE5C is that function's illegal-VA panic site (format 0x0022D6F6,
"%s: attempt to map illegal VA 0x%llx in pmap %p @%s:%d", pmap.c:6300).
The panic arguments are not on the panel; Z19 records them.
"""
import json
import sys

from denali_26c91_recovery_update import ROOT, require, sha, record

PHOTO = ROOT/'build/y18-photo-7v3xq2ma/source.jpg'
PHOTO_SHA = '63f481de268c5618883787c4b4beeae4cd6ae268fdcdac3a710560e12b49db66'
OUT = ROOT/'evidence/denali-26c91-z18-live.json'
USB = ROOT/'evidence/denali-26c91-z18-usb.json'
USB_SHA = '90c7eb887ffeba790be5d6eb6d767dd68b0ac65fa48384c2be3b5e97bc43f0f3'
BUILD = ROOT/'evidence/denali-26c91-z18-build.json'
BUILD_SHA = 'c0b6128000e9a6280b4a799f7667da0617a6883d0f94d64e6406b4d9ab6674a9'
KERNEL_SHA = '7132c739cd34ad8bff91fd6dbe1f5d879d3c7d5b07b33c089e43bd21c8a7cc93'
PROVIDER_SHA = 'a1bceec52d26727ef074e106566ce8286b739a81ad5d5d77a8ebf9cae8397693'
ROWS = [
    ' S240  INIT EXEC RETURNED       IO 00000011    IRQ 000018C4    INFO 00000005',
    ' PANIC   CALL 04B7BE5C FORMAT 0022D6F6',
    ' APFS    SEEN 000000FF  FOUND 000000FF COUNT 0000005D   MEDIA 001DFC61',
    ' LOG   0005E456  0005E564  00047823  00027FD9  0003C09B  0003B991  0003BBA5',
    ' LOG   00045F91  000300E5  00030BDF  00014B6B  00045F91  0003C09B  0003B991',
    ' BASE     00000001 DEFAULT  FFFFFFFF NAMED    FFFFFFFF FLAGS    04101001',
    ' LBA MISS FFFFFFFF SECTORS  00000000 FIRST    0003B932 SECOND   0003B967',
    ' GOP      00000000 STAGE    0000000A SURFACE  00000000 DT START 00010001',
    ' SAM BUS  00000001 PID1     00000005 PROBE    01010001 PM       04000000',
    ' EXEC     20010000 CALLS    00000164 ROLES    00000001 FRAMES   00000000',
    ' SAMPLE   00000000 SVC      000001A3 OTHER EC 24000378 PID1 BSD 004A0000',
    ' LAST ERR 02170005 REGION   01260000 SPAWN    00000000 SP ERR   00000000',
    ' QUERY    0A000000 MIB      000100A8 NODE     000000A8 QUERIES  00000010',
    ' PATH    KERN.DYLD_FLAGS',
    ' COPY     00000001 MATCH    00000000 BLOCK    00000000 BLOCKS   00000000',
    ' AES      00000001 KAT      00000001 INTERFACE00000001 REGISTER 00000001',
    ' SSD      00000000 WHOLE    00000000 BSD      00000000 ACCESS   00000000',
    ' DEFAULTS 00000001 APPLE4   00000002 IMAGE4   00000002 AES WAIT 00000004',
    ' A WAIT   04000000 A BLOCK  00000002 I WAIT   04000019 I BLOCK  0000000E',
]


def fields(row):
    return tuple(int(v, 16) for v in row.split()
                 if len(v) == 8 and all(c in '0123456789ABCDEF' for c in v))


def observed():
    require(sha(PHOTO) == PHOTO_SHA and sha(USB) == USB_SHA and sha(BUILD) == BUILD_SHA,
            'unexpected Z18 photo or receipts')
    usb = json.loads(USB.read_bytes())
    build = json.loads(BUILD.read_bytes())
    require(usb['files_sha256']['EFI/UniXNU/Payloads/Z18Kernel.macho'] == KERNEL_SHA == build['kernel_sha256'] and
            build['provider_source_sha256'] == PROVIDER_SHA and
            usb['title'] == 'Z18 - macOS 27.3.1 Recovery - internal NVMe read only' and
            not usb['internal_writes_enabled'] and not usb['surface_boot_observed'], 'Z18 deployment mismatch')
    require(len(ROWS) == 19 and all('?' not in row for row in ROWS) and
            ROWS[0].split()[:4] == ['S240', 'INIT', 'EXEC', 'RETURNED'] and
            ROWS[1] == ' PANIC   CALL 04B7BE5C FORMAT 0022D6F6' and
            ROWS[15].split() == ['AES', '00000001', 'KAT', '00000001',
                                 'INTERFACE00000001', 'REGISTER', '00000001'] and
            fields(ROWS[9]) == (0x20010000, 0x164, 1, 0) and
            fields(ROWS[17]) == (1, 2, 2, 4) and
            fields(ROWS[18]) == (0x04000000, 2, 0x04000019, 0x0E), 'different Z18 panel')
    return {
        'version': '27.3.1', 'build': '26C91',
        'menu': 'Z18 - macOS 27.3.1 Recovery - internal NVMe read only',
        'deployment_sha256': USB_SHA, 'kernel_sha256': KERNEL_SHA,
        'provider_source_sha256': PROVIDER_SHA, 'build_evidence_sha256': BUILD_SHA,
        'internal_writes_enabled': False,
        'IMG_0339': {
            'source': 'operator-supplied JPEG (clipboard)', 'pixels': [1440, 1080],
            'source_sha256': PHOTO_SHA, 'packet_decoded': False,
            'note': 'Rows transcribed from the photo; the D3 colour packet was not decoded.',
        },
        'panel_rows': ROWS,
        'software_service': {
            'probe_state': 1, 'kat': 1, 'interface': 1, 'registered': 1,
            'interface_test_ran': True,
            'expected_self_test_done': 5, 'expected_self_test_denied': 1,
        },
        'image4': {'defaults': 1, 'apple4_stage': 2, 'image4_stage': 2, 'aes_wait': 4},
        'userspace_stage': 'S240 INIT EXEC RETURNED', 'exec_stage': 0x20010000,
        'launch_calls': 0x164, 'user_roles': 1, 'graphics_frames': 0,
        'syscalls': 0x1A3, 'other_ec': 0x24000378, 'last_path': 'KERN.DYLD_FLAGS',
        'queries': 0x10,
        'panic': {
            'observed': True, 'call_offset': 0x04B7BE5C, 'format_offset': 0x0022D6F6,
            'site_va': '0xfffffff00bb7fe5c', 'symbol': '_pmap_enter_options_internal+0xa58',
            'format': '%s: attempt to map illegal VA 0x%llx in pmap %p @%s:%d',
            'source': 'pmap.c:6300', 'arguments_on_panel': False,
            'check': 'v < pmap->min || v >= pmap->max || v < pt_attr_pagezero_size',
        },
        'recovery_ui_observed': False, 'installer_ui_observed': False,
        'disk_utility_observed': False, 'samsung_media_sample_available': False,
        'diagnosis': ('The Z17 self-test fix worked: KAT and interface self-tests passed, '
                      'NativeAES registered (AES 1/1/1/1) and AppleImage4/Image4 advanced to stage 2. '
                      'Userspace ran sysctl queries (last name kern.dyld_flags) and then panicked in '
                      'pmap_enter_options_internal while mapping an illegal VA. The panel shows the '
                      'panic site and format only; the VA, pmap and caller are not visible.'),
        'followup': ('Z19 records the illegal VA, the pmap, which range check failed, and the '
                     'frame-pointer caller chain on panel rows 2-4 when this panic fires.'),
        'limits': ('Driver counters are aggregate. Rows were read from an operator photo without packet '
                   'decoding. Panic arguments are not displayed by the Z18 kernel. No recovery UI, '
                   'Disk Utility or internal install was observed.'),
    }


if __name__ == '__main__':
    sys.path.insert(0, str(ROOT/'tools'))
    record(OUT, observed())
