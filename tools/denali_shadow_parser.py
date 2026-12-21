"""Run the original pinned DarwinBoot parsers on both private shadow-layout inputs.

Only the parser type and function bodies are extracted, unchanged; the host shim
implements byte primitives and never exposes UEFI protocols, memory maps or handoff.
"""
import os
import subprocess
import tempfile
from pathlib import Path

import denali_handoff_marker as marker
import denali_shadow
import denali_shadow_stage as stage
import lease
import tcg_shadow
from host import CFLAGS
from r0 import require, sha
from sources import ROOT, check

import probe


def slice_once(source, start, stop):
    require(source.count(start) == source.count(stop) == 1, 'unexpected pinned parser source anchor')
    a = source.index(start)
    b = source.index(stop, a)
    require(a < b and b-a < 32 << 10, 'unexpected parser bounds')
    return source[a:b]


def main():
    require(os.geteuid() != 0, 'not root')
    os.umask(0o077)
    pinned = check('DarwinBoot')/'DarwinBootPkg/Driver'
    path = pinned/'DarwinBoot.c'
    require(sha(path) == denali_shadow.SOURCE_SHA, 'changed DarwinBoot parser source')
    source = path.read_text()
    types = slice_once(source, '#define WINDOW_SIZE  SIZE_256MB', '// Where the parts of the loaded image go,')
    parsers = slice_once(source, 'STATIC\nEFI_STATUS\nParseKernelHeader (', 'STATIC\nBOOLEAN\nValidTrustCaches (')
    require('ExitBootServices' not in parsers and 'gBS' not in parsers, 'parser extraction not pure')
    mu = check('edk2')/'MdePkg/Include'
    prefix = 'EFI/UniXNU/Payloads/inert-shadow.macho'
    tcg = tcg_shadow.fixtures()
    with tempfile.TemporaryDirectory(prefix='denali-shadow-parser-') as d:
        work = Path(d).resolve()
        (work/'pinned-parser.inc').write_text(types+parsers)
        (work/'fixture.macho').write_bytes(tcg[prefix])
        (work/'tcg.adt').write_bytes(tcg[prefix+'.adt'])
        lease.private(stage.OUT)
        a = stage.OUT/'private-tree'/prefix
        require(lease.checked(a, 4096) == tcg[prefix], 'staged inert input changed')
        (work/'denali.adt').write_bytes(lease.checked(Path(str(a)+'.adt'), 16 << 10))
        exe = work/'host'
        includes = ['-fshort-wchar', '-isystem', mu, '-isystem', mu/'AArch64', '-isystem', pinned, '-I', work]
        subprocess.run([probe.CC, *CFLAGS, *includes, ROOT/'tests/denali_shadow_parser.c', '-o', exe], cwd=work,
                       check=True, timeout=20)
        marker_path = work/'marker.macho'
        marker_path.write_bytes(marker.assemble(work))
        done = subprocess.run([str(exe), str(work/'fixture.macho'), str(work/'denali.adt'), str(work/'tcg.adt'), str(marker_path)],
                              check=False, cwd=work, capture_output=True, text=True, timeout=10)
        result = done.stdout.strip()
        require(done.returncode == 0 and not done.stderr, 'host parser test failed: '+done.stderr)
        require(result == 'PASS: original DarwinBoot parses inert Mach-O plus both independent ADTs; all negative controls rejected',
                'missing original parser test result')
        print(result)
        print('PASS: original DarwinBoot parses the separate Denali OLED marker and rejects a truncated copy')


if __name__ == '__main__':
    main()
