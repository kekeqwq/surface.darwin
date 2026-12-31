"""Record the Z17 Surface observation: NativeAES self-test failed before registration.

The operator photo (IMG_0338) was supplied as a JPEG; its D3 packet was not
decoded. The panel rows below were transcribed from that photo and checked
against the Z17 build and USB receipts. The driver counters show the Yoga
baseline provider ran its block-mode KAT, then failed the descriptor
interface self-test (INTERFACE 2), so NativeAES::start returned false and the
software probe recorded -6. No IOAESAccelerator service registered; AppleImage4
entered start and waited without a limit (AES WAIT 3).
"""
import json
import sys

from denali_26c91_recovery_update import ROOT, require, sha, record

PHOTO = ROOT/'build/y17-photo-08c84844/source.jpg'
PHOTO_SHA = '6949d837ac75e93c87ce8a0f37d87b7ab61a26a2e1cf58287be8531a4a4a9fbb'
OUT = ROOT/'evidence/denali-26c91-z17-live.json'
USB = ROOT/'evidence/denali-26c91-z17-usb.json'
USB_SHA = '38f4a970789e85c6aeb1e8cd9c9602407b27c6d3293f262bf480148bd35d182d'
BUILD = ROOT/'evidence/denali-26c91-z17-build.json'
BUILD_SHA = '9f7def31a12c6a50d7df8236ee8e05f582f14c5bc8cc289a3486007ad445fa7b'
KERNEL_SHA = 'deeac2fc18aef87fdf705920c11c5fc380f211b39baa24f485244244123c39b7'
PROVIDER_SHA = '03a1c27848560b85430e3eaceec7636063f674380f455a62c99b8e5eb408327f'
ROWS = [
    ' S240  USER STARTUP SAMPLE        IO 00000011    IRQ 00004F98    INFO 5000001E',
    ' APPS    SEEN 000000FF  FOUND 000000FF COUNT 0000005D   MEDIA 001DFC61',
    ' LOG   0005E456  0005E564  00047823  00027FD9  0003C09B  0003B991  0003BBA5',
    ' LOG   00045F91  0003D0E5  0003DBDF  00014B6B  00045F91  0003C09B  0003B991',
    ' BASE     00000001 DEFAULT  FFFFFFFF NAMED    FFFFFFFF FLAGS    04101001',
    ' LBA MISS FFFFFFFF SECTORS  00000000 FIRST    0003B932 SECOND   0003B967',
    ' GOP      00000000 STAGE    0000000A SURFACE  00000000 DT START 00010001',
    ' SAM BUS  00000001 PID1     00000005 PROBE    01010001 PM       04000000',
    ' EXEC     20010000 CALLS    00000028 ROLES    00000001 FRAMES   00000000',
    ' SAMPLE   0000001E SVC      00000034 OTHER EC 2000007C PID1 BSD 00CAFFFF',
    ' LAST ERR 01E30001 REGION   0125000C SPAWN    00000000 SP ERR   00000000',
    ' QUERY    08000000 MIB      00640064 NODE     00000064 QUERIES  00000006',
    ' PATH    SECURITY.MAC.IMG4.IGNITION_BLOB',
    ' COPY     00000000 MATCH    00000000 BLOCK    01000000 BLOCKS   00000001',
    ' AES      FFFFFFFA KAT      00000002 INTERFACE00000002 REGISTER 00000000',
    ' SSD      00000007 WHOLE    00000007 BSD      00000007 ACCESS   00000001',
    ' DEFAULTS 00000001 APPLE4   00000001 IMAGE4   00000000 AES WAIT 00000003',
    ' A WAIT   03000019 A BLOCK  00000001 I WAIT   00000000 I BLOCK  00000000',
]


def fields(row):
    parts = row.split()
    return tuple(int(v, 16) for v in parts if len(v) == 8 and all(c in '0123456789ABCDEF' for c in v))


def observed():
    require(sha(PHOTO) == PHOTO_SHA and sha(USB) == USB_SHA and sha(BUILD) == BUILD_SHA,
            'unexpected Z17 photo or receipts')
    usb = json.loads(USB.read_bytes())
    build = json.loads(BUILD.read_bytes())
    require(usb['files_sha256']['EFI/UniXNU/Payloads/Z17Kernel.macho'] == KERNEL_SHA == build['kernel_sha256'] and
            build['provider_source_sha256'] == PROVIDER_SHA and
            usb['title'] == 'Z17 - macOS 27.3.1 Recovery - internal NVMe read only' and
            not usb['internal_writes_enabled'] and not usb['surface_boot_observed'], 'Z17 deployment mismatch')
    require(len(ROWS) == 18 and all('?' not in row for row in ROWS) and
            ROWS[0].split()[:4] == ['S240', 'USER', 'STARTUP', 'SAMPLE'] and
            ROWS[14].split() == ['AES', 'FFFFFFFA', 'KAT', '00000002', 'INTERFACE00000002', 'REGISTER', '00000000'] and
            fields(ROWS[16]) == (1, 1, 0, 3) and
            fields(ROWS[17]) == (0x03000019, 1, 0, 0), 'different Z17 panel')
    return {
        'version': '27.3.1', 'build': '26C91',
        'menu': 'Z17 - macOS 27.3.1 Recovery - internal NVMe read only',
        'deployment_sha256': USB_SHA, 'kernel_sha256': KERNEL_SHA,
        'provider_source_sha256': PROVIDER_SHA, 'build_evidence_sha256': BUILD_SHA,
        'internal_writes_enabled': False,
        'IMG_0338': {
            'source': 'operator-supplied JPEG (clipboard)', 'pixels': [1440, 1080],
            'source_sha256': PHOTO_SHA, 'packet_decoded': False,
            'note': 'Rows transcribed from the photo; the D3 colour packet was not decoded.',
        },
        'panel_rows': ROWS,
        'software_service': {
            'probe_state': -6, 'probe_failure': 'NativeAES::start returned false (probe step 6)',
            'kat': 2, 'interface': 2, 'registered': 0,
            'interface_test_ran': True,
            'expected_self_test_done': 5, 'expected_self_test_denied': 1,
        },
        'image4': {'defaults': 1, 'apple4_stage': 1, 'image4_stage': 0, 'aes_wait': 3},
        'userspace_stage': 'S240 USER STARTUP SAMPLE', 'pid1_bsd_calls': 5, 'graphics_frames': 0,
        'panic_observed': False, 'recovery_ui_observed': False, 'installer_ui_observed': False,
        'disk_utility_observed': False, 'samsung_media_sample_available': False,
        'diagnosis': ('The block-mode KAT passed (interface self-test ran and set INTERFACE 2) and the '
                      'interface self-test failed, so NativeAES::start returned false and no '
                      'IOAESAccelerator service registered. AppleImage4 entered start and waited '
                      'without a limit (AES WAIT 3).'),
        'followup': ('Host reproduction showed the interface self-test decrypted the source plaintext '
                     'instead of the ECB ciphertext; Z18 writes the ciphertext back before decrypting.'),
        'limits': ('Driver counters are aggregate. Rows were read from an operator photo without packet '
                   'decoding. No recovery UI, Disk Utility or internal install was observed.'),
    }


if __name__ == '__main__':
    sys.path.insert(0, str(ROOT/'tools'))
    record(OUT, observed())
