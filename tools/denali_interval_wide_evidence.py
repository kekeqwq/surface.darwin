"""Rebuild the public diskless wide-window comparison from fixed private captures. No device or new VM."""
import contextlib
import json
import os
import sys

import denali_interval_wide_tcg as t
from r0 import require, sha
from sources import ROOT

GRAPHICS = t.WORK/'ledger-wide-graphics-qq6s5ibr'
TEXT = t.WORK/'ledger-wide-text-_jpgwqdb'
PINS = {GRAPHICS: '43aaccb5fbcba5b87a7f382a3e3bfd1de7214f9990d179eeecee7291ff1f4fc0',
        TEXT: '61dc6c4ee067af4d2e335049b520fdc6efa29047bf9611b14334020aa0dce937'}
PILOT_LOGS = {'run.json': t.PILOT_RUN, 'cpu.log': '735711a4ec25b0533032d5b35f1720a3ad650e07601954c81885ff80b3dc4fab',
              'banks.bin': '724a11551a4dd7eaddb9149ed1a0bbb5726143afe60d5228b06c4d94816d6919',
              'serial.log': '7a98c24104b965d6513dd0ebecccaef8e0e2b7d4466b8ff45d44f8b988e18b84',
              'qemu.log': 'd157242475b2ea012aa3dfc9852aaf6349ac4e5fbf570f68436306ea306c1189'}
PREVIOUS = ROOT/'evidence/denali-interval-tcg.json'
PREVIOUS_PIN = 'ae06204dc212b9558cbdd262a4825e9fbf7dc025c25f5712f93509638741de92'
TOOLS = tuple('tools/denali_interval_'+k+'.py' for k in ('wide', 'wide_tcg', 'console', 'stream', 'pixels', 'photo',
                                                       'wide_evidence')) + ('probe/denali_interval_wide.inc',)
FAILED = (('bulo1m1e', 'wide-console-1bg8ha26', 'TimeoutError: no stop after S049',
           '13b1f8ba0980afc5a642dd9ef05e976a449f232af6fc4d19084c808ea608d102',
           '9e1dbefe5da86efd7932b3d640ec2a8d6ad11497e080b2ead3c205d3fa4b7c40'),
          ('f5y0cxmk', 'wide-text-control-apc9f5zy', 'ValueError: guest exited or exceeded budget',
           'd9e0f5db99c1e47ec1db2c915e4c14878084d64dbc6b18a6138f3ca5767c0910',
           'e88ec9b56204add70be738a2ca19f4ad3cfb67fa178fc073e6f8758b58c60d69'))


def failures():
    reports = []
    for i, (suffix, folder, error, cpu, log) in enumerate(FAILED):
        d = t.WORK/('ledger-wide-text-'+suffix)
        source = ROOT/'build'/folder/'run.log'
        require(t.cal.private(d) and {p.name for p in d.iterdir()} == {'cpu.log', 'serial.log', 'qemu.log'} and
                sha(source) == log and source.read_text().splitlines()[-1] == error and sha(d/'cpu.log') == cpu and
                sha(d/'serial.log') == PILOT_LOGS['serial.log'], 'other incomplete capture')
        size = (d/'cpu.log').stat().st_size
        require((size >= t.stream.MAX_FILE) == bool(i), 'wrong raw log budget observation')
        reports.append({'error': error, 'run_log_sha256': log, 'cpu_sha256': cpu, 'cpu_bytes': size,
                        'complete_frame': False, 'accepted': False})
    return reports


def compare(pilot, graphics, text):
    require(len({r['qemu_pid'] for r in (pilot, graphics, text)}) == 3 and
            [r['console'] for r in (pilot, graphics, text)] == ['pilot', 'graphics', 'text'] and
            [r['complete_display'] for r in (pilot, graphics, text)] == [False, True, False], 'mixed controls')
    require(pilot['frames'] == graphics['frames'] == text['frames'] and
            pilot['capture']['banks.bin'] == text['capture']['banks.bin'] != graphics['capture']['banks.bin'] and
            pilot['old_centers_bgrx'] == text['old_centers_bgrx'] != graphics['old_centers_bgrx'], 'different observations')
    require(pilot['normalized_efi'] == text['normalized_efi'] ==
            graphics['normalized_efi'] | {t.CONFIG: text['normalized_efi'][t.CONFIG]} and
            graphics['normalized_efi'][t.CONFIG] == t.GRAPHICS_PIN != text['normalized_efi'][t.CONFIG], 'guest inputs')
    require(graphics['console_trace'] == {'paint_calls': 0} and text['console_trace']['paint_calls'] > 0 and
            text['console_trace']['unexplained_pixels'] == 0 and
            graphics['terminal_pixels'] == text['terminal_pixels']+text['console_trace']['old_pixels_examined'] == 118784,
            'incomplete console comparison')


def evidence():
    ref = t.qualify()
    require(sha(PREVIOUS) == PREVIOUS_PIN and json.loads(PREVIOUS.read_bytes())['window']['result'] == ref,
            'other narrow evidence')
    require(all(sha(d/'verified.json') == pin for d, pin in PINS.items()) and
            {p.name: sha(p) for p in t.PILOT.iterdir()} == PILOT_LOGS, 'other private capture')
    pilot = t.review(t.PILOT, ref)
    g, x = (t.verify(d, ref, replay=True) for d in (GRAPHICS, TEXT))
    compare(pilot, g, x)
    a, b = (json.loads((d/'run.json').read_bytes()) for d in (GRAPHICS, TEXT))
    require(a['argv'] == b['argv'] and a['symbols'] == b['symbols'] and len(a['symbols']) == 110 and
            (GRAPHICS/'serial.log').read_bytes() == (TEXT/'serial.log').read_bytes().replace(b'vc-text=1', b'vc-text=0'),
            'not a one-byte paired control')
    shared = {k: val for k, val in g.items() if x[k] == val}
    results = {r['console']: {'verified_sha256': PINS[d], 'result': {k: v for k, v in r.items() if k not in shared}}
               for d, r in ((GRAPHICS, g), (TEXT, x))}
    return {'scope': 'TCG only: logical 2880x64 window inside a real 800x600 virt ramfb; no 2880 GOP or Surface test.',
            'prior_evidence_sha256': PREVIOUS_PIN, 'tools_sha256': {name: sha(ROOT/name) for name in TOOLS},
            'source_sha256': {p.name: pin for p, pin in t.SOURCE_PINS.items()}, 'map_sha256': list(t.MAPS.values()),
            'member_count': 1090, 'ordered_members_sha256': t.MEMBERS, 'replaced_objects_sha256': t.OBJECTS,
            'native_sha256': t.KERNEL, 'fileset_report_sha256': t.REPORT_PIN, 'entry_va': hex(t.wide.ENTRY),
            'ramfb_base': hex(t.SCREEN.FB), 'logical_geometry': [2880, 64, 11520], 'filters_including_entry': 111,
            'guest_difference': 'vc-text=0 vs vc-text=1; one menu byte, same kernel, normalized ADT, trust, argv and PC filters.',
            'physmap': {'projection_index': 34, 'caller': t.SLIDE, 'return_offset': '0x240',
                        'narrow_wide_return_kc_offsets': list(map(hex, t.SLIDE_LR)), 'length': t.SLACK,
                        'original_kc_offset': hex(t.TOP_OFFSET), 'aligned_offset_limits': list(map(hex, t.slide_bounds())),
                        'alignment': t.TWIG, 'other_exact_x0_to_x3': 25, 'same_x4_to_x6': 26},
            'trace_note': 'Merge common with each result before canonical JSON hashing. No pixels are merged between boots.',
            'common': shared, **results,
            'text_note': 'Negative control. Old slots S042-045 and 80-87, in order. Compare actual RAM to the last '
                         'differential glyph write after each slot returned; do not repair the display.',
            'pilot': {'capture': pilot['capture'], 'qemu_pid': pilot['qemu_pid'], 'complete_display': False,
                      'accepted': False, 'initial_error': 'ValueError: different protection',
                      'finding': 'Independent text run without console filters. Same terminal bytes as the traced text '
                                 'control; the first verifier also required identical randomized physmap addresses.'},
            'incomplete_text_captures': failures(), 'surface_executed': False, 'usb_staged': False,
            'internal_media_modified': False, 'install_ready': False, 'erase_authorized': False}


if __name__ == '__main__':
    os.umask(0o077)
    with contextlib.redirect_stdout(sys.stderr):
        report = evidence()
    print(json.dumps(report, indent=2, sort_keys=True))
