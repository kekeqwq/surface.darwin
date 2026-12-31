"""Replay the candidate's pinned parser and 67 comparisons in host memory, without a firmware handoff."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_root_loop_evidence as release
from denali_c2_layout import CFLAGS, check, probe, shadow, slice_once
from denali_protection_evidence import record
from denali_root_loop_evidence import CANDIDATE, MANIFEST, WORK, bundle, display, tcg
from r0 import require, sha
from sources import ROOT

OUTPUT = ROOT/'evidence/denali-root-loop-loader.json'
PIN = '4a20acc4697637552776ab46df48b04f3a92bf651549211f7c1cedc636870e67'
HARNESS = ROOT/'tests/denali_root_loop_loader.c'
PINS = {HARNESS: '7e2a04b685d2ce76ce65468f22f99eca7f8da40c8b4500f950b188c31f3adb99',
        ROOT/'tests/denali_parser_host.h': 'adcbbce5877b361c2f3a76fd647bd4a0e0491b982895340aa9199b681833409d',
        ROOT/'probe/denali_head_attrs.h': 'cf1916d958cb357736d1895b4ba40b5fb32c5c401ff1ad6b2d646060ba82fc47'}
SNIPPETS = {
    'field-entry': ('STATIC CONST UINT8 FirstCpuCode[] = {', '#include "BootVideo.h"'),
    'field-layout': ('  if (ImageSize != 0x8804000', '  Status = ReadBootVideo (Video, &ShadowGop);'),
    'field-copy': ('  if (Used != 143097856', '  Args = (DARWIN_BOOT_ARGS *)(UINTN)ArgsAddress;'),
    'field-compare': ('    HeadAttrs = denali_head_query (gBS, Address, HeadSize);',
                      '    CONST struct marker_request Live = {')}


def source(d):
    pinned = check('DarwinBoot')/'DarwinBootPkg/Driver'
    require(sha(pinned/'DarwinBoot.c') == shadow.SOURCE_SHA and sha(WORK/'DarwinBoot.c') == bundle.LOADER,
            'loader source drift')
    ref = (pinned/'DarwinBoot.c').read_text()
    src = (WORK/'DarwinBoot.c').read_text()
    require(src == bundle.source()[0], 'private loader differs from qualified build')
    pieces = [slice_once(src, a, b) for a, b in (
        ('#define WINDOW_SIZE  SIZE_256MB', 'STATIC EFI_HANDLE  mImage;'),
        ('STATIC\nEFI_STATUS\nParseKernelHeader (', 'STATIC\nEFI_STATUS\nGetMap ('),
        ('STATIC\nVOID\nPlaceImage (', '// The table for free memory outside the window'))]
    require(all(ref.count(p) == 1 and 'gBS' not in p for p in pieces), 'unexpected native parser')
    reserve, = [line for line in (pinned/'MemoryWindow.h').read_text().splitlines()
                if line.startswith('#define DARWIN_WINDOW_RESERVE(')]
    (d/'pinned-parser.inc').write_text(reserve+'\n'+''.join(pieces))
    for name, (start, stop) in SNIPPETS.items():
        require(src.count(start) == src.count(stop) == 1, 'ambiguous block '+name)
        piece = src[src.index(start):src.index(stop, src.index(start))]
        require('ExitBootServices' not in piece and 'denali_marker_dispatch' not in piece and
                'gBS->' not in piece and 'DarwinEnter' not in piece, 'unexpected handoff')
        (d/(name+'.inc')).write_text(piece)
    return pinned


def visits(checks):
    # Compare absolute attribute callback order against the map, including
    # overlapping checks, the second page of a pair and the final head page.
    pages = [0, 243761152-4096, 0x4b94000, 0x4b96000, *range(0xdd7000, 0xde7000, 4096), 0x4b9b000, 0x4b9c000]
    for off, n, _ in checks:
        for p in range(off & -4096, (off+n+4095) & -4096, 4096):
            pages.extend((p, p+4096))
    return pages


def verify():
    require(os.geteuid() and tcg.cal.private(WORK) and sha(WORK/'verified.json') == MANIFEST and
            sha(CANDIDATE) == PIN and all(sha(p) == v for p, v in PINS.items()), 'unexpected local inputs')
    candidate = json.loads(CANDIDATE.read_bytes())
    require(candidate['manifest'] == json.loads((WORK/'verified.json').read_bytes()) and
            candidate['inputs'] == {k: sha(ROOT/k) for k in release.PATHS}, 'candidate inputs drift')
    bundle.check_files(WORK, candidate['manifest']['files'])
    path = WORK/'overlay'/bundle.PAYLOAD
    actual = [path/(bundle.STEM+ext) for ext in ('', '.trustcache', '.adt')]
    others = [tcg.layout.fileset(w) for w in (tcg.parent.FIELD, tcg.WINDOW, display.wide.WORK)]
    require([sha(p) for p in others] == [tcg.parent.IMAGE, tcg.WIN_IMAGE, display.wide.IMAGE],
            'unknown pre-match or guest-only inputs')
    mapped = tcg.symbols(tcg.FIELD, bundle.linked.NAMES)
    checks = bundle.linked.bodies(actual[0].read_bytes(), mapped)
    require(len(checks) == 67 and '-DNDEBUG' not in CFLAGS and '-fsanitize=address,undefined' in CFLAGS, 'other harness')
    with tempfile.TemporaryDirectory(dir=ROOT/'build') as tmp:
        d = Path(tmp)
        pinned = source(d)
        (d/'offsets.inc').write_text(','.join(hex(off) for off, _, _ in checks)+'\n')
        mu = check('edk2')/'MdePkg/Include'
        exe = d/'check'
        subprocess.run([probe.CC, *CFLAGS, '-fshort-wchar', '-isystem', mu, '-isystem', mu/'AArch64',
                        '-isystem', pinned, '-I', d, '-I', ROOT/'probe', HARNESS, '-o', exe],
                       check=True, timeout=40, cwd=d)
        result = subprocess.run([exe, *actual, *others], check=False, capture_output=True, timeout=40, cwd=d)
        require(result.returncode == 0 and not result.stderr, 'host replay: '+result.stderr.decode(errors='replace')[:500])
        lookups, count, *pages = map(int, result.stdout.split())
        require(count == len(pages) == 2*lookups and pages == visits(checks), 'callback order differs from code map')
        headers = {p.name: sha(p) for p in sorted(d.glob('*.inc'))}
    bundle.check_files(WORK, candidate['manifest']['files'])
    return {'scope': 'Host byte and layout checks only. Attribute callbacks are simulated. No physical mapping or handoff.',
            'inputs': {str(k.relative_to(ROOT)): sha(k) for k in (*PINS, Path(__file__).resolve())},
            'candidate_sha256': PIN, 'compiled_fragments': headers, 'loader_source_sha256': bundle.LOADER,
            'segments': 10, 'fileset_bytes': 0x8804000, 'copied_bytes': 136986624, 'head_bytes': 243761152,
            'projected_entry': '0x884b98488', 'projected_boot_args': '0x888808000',
            'attribute_queries': lookups, 'attribute_reads': count, 'unique_pages': len(set(pages)),
            'incompatible_inputs_rejected': ['S137 field', 'narrow TCG', 'wide TCG'],
            'truncated_inputs_rejected': ['fileset', 'ADT', 'trustcache'],
            'changed_body_controls_rejected': len(checks), 'read_protected_page_controls_rejected': len(set(pages)),
            'address_and_undefined_sanitizers': True, 'firmware_verified': False, 'usb_access': False}


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'fixed host checks only')
    record(OUTPUT, verify())
