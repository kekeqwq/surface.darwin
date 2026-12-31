"""Bind the verified Y91 menu to the first two Surface Recovery photos."""
import json
from pathlib import Path

import denali_26c91_recovery_photo as decoder
import denali_26c91_recovery_usb as y91
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

OUTPUT = ROOT/'evidence/denali-26c91-y91-live.json'
LEFT = ROOT/'build/y91-photo-t9SOz7GV/source.HEIC'
FULL = ROOT/'build/y91-photo-yd8cXh9Y/source.HEIC'
USB = '191337ba17a086851978391d8a26c66d8e89c7ab5c7a5a9443b02b40bc595f91'


def observation():
    require(sha(LEFT) == '3cf86d5e89e7e66600dd244e75b9cb60300c64a6ba6e51a3cc6382c9aa7fc736' and
            sha(FULL) == 'e7c76b698df86cb26df671d3a0c96fde3dc9098f2c391b9c627de7349eb57754' and
            sha(y91.REPORT) == USB, 'other photos or menu')
    spec = json.loads(y91.REPORT.read_bytes())
    require(sha(y91.RESULT) == spec['readback_sha256'] and spec['ejected'] and spec['title'] == y91.TITLE
            and not spec['internal_writes_enabled'], 'different build')
    frame = decoder.photo(FULL)
    require(frame['words'] == ['d3800044', '00000000', 'ffe2325b'] and frame['step'] == 226 and
            frame['timer_interrupt_seen'] and frame['completions_mod_8388608'] == 68, 'other D3 result')
    return {'scope': 'Surface after EFI handoff. S226 precedes bsd_autoconf and covers several subsequent calls.',
            'version': '27.3.1', 'build': '26C91', 'menu': spec['title'], 'deployment_sha256': USB,
            'kernel_sha256': spec['files_sha256'][y91.PAYLOAD+y91.STEM],
            'decoder_sha256': sha(Path(decoder.__file__)), 'IMG_0310': frame,
            'manual_transcription': {'IMG_0309_sha256': sha(LEFT), 'complete_mib': 1762,
                                     'BaseSystem_verified': True, 'root_argument': 'rd=md0',
                                     'both_photos': 'S226 BSD AUTOCONFIG',
                                     'IMG_0310': 'IO 00000044 IRQ 00000043 INFO 00000000'},
            'prior_test_file_bytes_verified_on_later_boot': 65536, 'power_loss_independently_proven': False,
            'storage_start_returned': True, 'bsd_autoconf_return_observed': False,
            'root_selection_observed': False, 'root_mount_observed': False,
            'disk_utility_observed': False, 'installer_ui_observed': False, 'internal_media_write': False}


if __name__ == '__main__':
    record(OUTPUT, observation())
