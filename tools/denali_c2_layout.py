"""Cross-check real C2 with a Denali single-core ADT. Host only, no media or EFI execution."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import adt
import c2
import denali_handoff as hw
import denali_shadow as shadow
import denali_shadow_stage as stage
import denali_single
from denali_shadow_parser import slice_once
from host import CFLAGS
import lease
import probe
from r0 import require, sha
from sources import ROOT, check
import span_image as span

BASE = hw.BANK + hw.OFFSET


def template(blob):
    require(span.digest(blob) == '7a58e1e6234b3bfc3d8e038fecef7e355c48dafd32a33c063927f66a96bb5b52',
            'not the observed single-core template')
    nodes = adt.decode(blob)
    nodes['/chosen/memory-map']['TrustCache'] = bytes(16)
    result = stage.encode(nodes)
    require(adt.decode(result) == nodes and len(result) == len(blob)+52, 'unexpected trust slot delta')
    return result


def branch(pc, insn):
    require(insn >> 26 == 5, 'expected direct B at __start')
    return pc + (((insn & 0x3ffffff) ^ 0x2000000)-0x2000000)*4


def parser(tmp, image, cache, tree):
    pinned = check('DarwinBoot')/'DarwinBootPkg/Driver'
    require(sha(pinned/'DarwinBoot.c') == shadow.SOURCE_SHA, 'DarwinBoot drift')
    src = (pinned/'DarwinBoot.c').read_text()
    types = slice_once(src, '#define WINDOW_SIZE  SIZE_256MB', 'STATIC EFI_HANDLE  mImage;')
    funcs = slice_once(src, 'STATIC\nEFI_STATUS\nParseKernelHeader (', 'STATIC\nEFI_STATUS\nGetMap (')
    place = slice_once(src, 'STATIC\nVOID\nPlaceImage (', '// The table for free memory outside the window')
    reserve, = [line for line in (pinned/'MemoryWindow.h').read_text().splitlines()
                if line.startswith('#define DARWIN_WINDOW_RESERVE(')]
    require('gBS' not in funcs+place, 'unexpected firmware call')
    (tmp/'pinned-parser.inc').write_text(reserve+'\n'+types+funcs+place)
    (tmp/'single.adt').write_bytes(tree)
    mu = check('edk2')/'MdePkg/Include'
    exe = tmp/'host'
    subprocess.run([probe.CC, *CFLAGS, '-fshort-wchar', '-isystem', mu, '-isystem', mu/'AArch64',
                    '-isystem', pinned, '-I', tmp, ROOT/'tests/denali_c2_layout.c', '-o', exe], check=True, timeout=30)
    result = subprocess.run([exe, image, cache, tmp/'single.adt'], check=True, capture_output=True, timeout=30)
    require(not result.stderr, 'host parser diagnostics')
    return tuple(map(int, result.stdout.split()))


def audit(out, tmp):
    files = out/'c2-fileset'
    image, cache = files/'kernel.macho', files/'kernel.macho.trustcache'
    loaded, copied = span.loaded(image)
    require(cache.stat().st_size == span.TRUST_SIZE and lease.digest(cache) == span.CACHE, 'wrong TrustCache')
    span.addresses(out)
    delta = json.loads((files/'verified.json').read_text())['text_delta']
    symbols = c2.addresses(out/'c2/mach.development.bcm2837', delta, ('_start_first_cpu',))
    entry = symbols['__start']-span.VA
    require(entry == span.ENTRY-span.PA, 'entry drift')
    with image.open('rb') as f:
        f.seek(entry)
        word, = struct.unpack('<I', f.read(4))
    require(branch(symbols['__start'], word) == symbols['_start_first_cpu'], 'unexpected physical trampoline')
    _, blob = denali_single.projection(tmp)
    tree = template(stage.projection(blob))
    args = BASE+span.KERNEL
    dt = args+hw.PAGE
    tc = (dt+len(tree)+4095) & -4096
    used = ((tc+span.TRUST_SIZE+16383) & -16384)-BASE
    head = used+hw.RESERVE
    slot = span.property_offset(tree, 'TrustCache', 16)
    require(head < hw.SIZE and BASE+hw.SIZE <= hw.END and
            parser(tmp, image, cache, tree) == (BASE+entry, args, dt, tc, used, head, slot), 'placement mismatch')
    return dict(scope='host only; hypothetical base, no allocation, jump, root authorization or hardware qualification',
                fileset_sha256=span.FILESET, loaded_sha256=loaded, copied_bytes=copied, trustcache_sha256=span.CACHE,
                adt_sha256=span.digest(tree), adt_bytes=len(tree), trust_slot_offset=slot,
                base=hex(BASE), entry=hex(BASE+entry), first_cpu=hex(BASE+symbols['_start_first_cpu']-span.VA),
                entry_word=hex(word), arm_init_virtual=hex(symbols['_arm_init']), args=hex(args), tree=hex(dt),
                trustcache=hex(tc), used_bytes=used, head_bytes=head, head_pages=head//hw.PAGE)


if __name__ == '__main__':
    require(os.geteuid() != 0 and len(sys.argv) == 2, 'non-root: denali_c2_layout.py WORKSPACE')
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(audit(Path(sys.argv[1]).resolve()/'out', Path(tmp).resolve()), indent=2, sort_keys=True))
