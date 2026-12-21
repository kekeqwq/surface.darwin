"""Build the one-shot, guarded triad publisher and reproduce the queue's full single-session CID bound."""
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import apfs
import bootstrap
import collection
import guard
import pair_build
import restore_member
import runtime
import triad_fixture as fixture
from apfs import hash_bytes, substitute
from r0 import require, sha
from sources import ROOT
from triad_fixture import PROFILE

ARCHIVE = 'libDenaliVirtTriad.a'
PROBES = ('triad_transport.inc', 'triad_stop.inc', 'nvme_ro.h', 'nvme_ro.c', 'nvme_window.h', 'virt_nvme.cpp',
          'apfs_nostore.cpp', 'recovery_guard.inc', 'panic_park.inc')
GUARDS = (guard.OBJECT, 'debug.o')


def transport():
    probe = ROOT/'probe'
    h = substitute((probe/'nvme_window.h').read_text(), 'ROOT_PAGES 4096u', 'ROOT_PAGES 4297728u')
    h = substitute(h, 'ROOT_SECTORS 131072u', 'ROOT_SECTORS 34447360u')
    src = substitute((probe/'nvme_ro.c').read_text(), 'C2Synthetic'.ljust(20), fixture.SERIAL.ljust(20))
    src = substitute(src, 'Exactly one 16 MiB synthetic partition', 'Exactly one 16788 MiB synthetic partition')
    src = substitute(src, '{[14] = 3, [15] = 231}', '{[14] = 5, [15] = 120}')
    src = substitute(src, "[15] = 107, [31] = 7, [33] = 0x80, [40] = 0xff, [41] = 0xff,\n"
                     "        [56] = 'C', [58] = '2', [60] = 'R', [62] = 'o', [64] = 'o', [66] = 't'",
                     "[14] = 5, [15] = 121, [30] = 5, [31] = 122, [33] = 0x80,\n"
                     "        [40] = 0xff, [41] = 0x1f, [42] = 0x0d, [43] = 2,\n"
                     "        [56] = 'C', [58] = '2', [60] = 'T', [62] = 'r', [64] = 'i', [66] = 'a', [68] = 'd'")
    virt = (probe/'virt_nvme.cpp').read_text()
    site = 'extern "C" void denali_tcg_close(void) {'
    virt = substitute(virt, site, 'extern "C" void denali_triad_event(uint64_t, uint64_t, uint64_t, uint64_t);\n'+site)
    site = '    denali_window_close(&device.window);\n    release(device, device.window.probe);'
    virt = substitute(virt, site, '    unsigned rc = '+site.lstrip()+'\n    denali_triad_event(17, rc, '
                      'device.window.probe.reads, device.window.probe.quiesced);')
    return {'nvme_window.h': h, 'nvme_ro.c': src, 'virt_nvme.cpp': virt}


def bsd(out):
    original = pair_build.bsd_source(out).replace('denali_pair_event', 'denali_triad_event')
    site = '"apfs")) << 1);\n'
    after = '\t\t\t\textern void denali_triad_stop(void);\n\t\t\t\tdenali_triad_stop();\n'
    text = substitute(original, site, site+after)
    site = '#if CONFIG_NETBOOT\n\tif (netboot) {\n\t\tint err;'
    limit = ('#if !DEVELOPMENT || !DENALI_TCG_TRIAD || !XNU_OWNER_ROOT_AUDIT || XNU_OWNER_ROOT_TRUST\n'
             '#error guarded audit only\n#endif\n\textern void denali_triad_limit(void);\n\tdenali_triad_limit();\n')
    text = substitute(text, site, limit+site)
    require(text.replace(limit, '').replace(after, '') == original and
            text.index('FSIOC_KERNEL_ROOTAUTH') < text.index('denali_triad_stop();') <
            text.index('if (autherr && !owner_authorized)') < text.index('panic("rootvp not authenticated after mounting");') <
            text.index('denali_triad_limit();') < text.index('\t\tdevfs_kernel_mount(mounthere);'),
            'root authentication or user boundary')
    return text


def sources(out):
    pub = pair_build.publisher(out).replace('denali_pair_event', 'denali_triad_event')
    pub = substitute(pub, '#include "pair_transport.inc"', '#include "triad_transport.inc"')
    failure = '    denali_triad_event(5, unsigned(result.phase), result.index, gRootDiagnostic.verify);'
    pub = substitute(pub, failure, failure+'\n    denali_triad_stop();')
    require('denali_pair_' not in pub and 'return configureCachedTable (manifest, hashBytes);' in pub,
            'triad publisher source')
    layout = 'static const uint8_t triadLayout[32] = {'+','.join(map(str, bytes.fromhex(fixture.LAYOUT)))+'};\n'
    # Quoted nvme_window.h must resolve relative to this derivative, not to the smaller HFS probe.
    return {**transport(), 'triad_transport.inc': (ROOT/'probe/triad_transport.inc').read_text(),
            'NativeUfs.cpp': pub+'\n#include "triad_stop.inc"\n', 'triad_layout.inc': layout, 'bsd_init.c': bsd(out)}


def members(out):
    src = out/'storage-runtime/build/sheng-source-storage'
    return [*(src/n for n in pair_build.REUSE), out/PROFILE/'NativeUfs.late.o', src/'RootAnchor.o',
            *(out/PROFILE/n for n in ('apfs_nostore.o', 'nvme_ro.o', 'virt_nvme.o'))]


def guards(out):
    # Reuse only the audited IOKit selector and terminal panic objects, not the pair kernel, archive, BSD or synthetic keys.
    baseline = json.loads((ROOT/'evidence/guard-tcg.json').read_text())
    actual = guard.audit(out, baseline)
    require(all(baseline[k] == v for k, v in actual.items()), 'recovery control drift')
    return {name: sha(out/guard.PROFILE/name) for name in GUARDS}


def provenance(out):
    dest = out/PROFILE
    result = bootstrap.verify_kernel(dest/'mach.development.bcm2837', PROFILE)
    return dict(result, archive=sha(dest/ARCHIVE), probe={s: sha(ROOT/'probe'/s) for s in PROBES},
                guard_objects={name: sha(dest/name) for name in GUARDS}, patch=pair_build.PATCH)


def build(out):
    dest = out/PROFILE
    restore_member.room(out, 768 << 20)
    require(os.getuid() and not dest.is_symlink() and not (out/(PROFILE+'-fileset')).is_symlink(), 'isolated triad workspace')
    dest.mkdir(exist_ok=True)
    old = guards(out)
    files = apfs.compile_probe(out, dest, sources(out), pair_build.publisher_commands(out, PROFILE), bsd_members=('bsd_init.o',))
    for name in GUARDS:
        target = dest/name
        require(not target.is_symlink() and (not target.exists() or target.stat().st_nlink == 1), 'redirected guard object')
        shutil.copyfile(out/guard.PROFILE/name, target)
        require(old[name] == sha(target), 'guard object drift')
    base = out/'tree'/bootstrap.OBJ
    subs = {base/'bsd/DEVELOPMENT/bsd_init.o': dest/'bsd_init.o', base/'iokit/DEVELOPMENT'/guard.OBJECT: dest/guard.OBJECT,
            base/'osfmk/DEVELOPMENT/debug.o': dest/'debug.o'}
    (dest/'link.filelist').write_text(''.join(f'{subs.get(p,p)}\n' for p in files))
    pair_build.link_publisher(out, PROFILE, files, members(out), provenance)


def audit(out):
    native = provenance(out)
    require(guards(out) == native['guard_objects'], 'unverified selector or panic stop')
    result = pair_build.audit_publisher(out, PROFILE, native, sources(out), members(out))
    report = collection.verify(out, PROFILE, out/(PROFILE+'-fileset'), collection.inputs(False)[0])
    anchor = (runtime.POLICIES/'OS/trusted-key.bin').read_bytes()
    expected = json.loads((ROOT/'evidence/storage-runtime.json').read_text())['archive']['reference_anchor_sha256']
    require(len(anchor) == 395 and hash_bytes(anchor) == expected and
            all((runtime.POLICIES/name/'trusted-key.bin').read_bytes() == anchor for name in fixture.LABELS) and
            (out/(PROFILE+'-fileset')/'kernel.macho').read_bytes().count(anchor) == 1 and
            report == json.loads((out/(PROFILE+'-fileset')/'verified.json').read_text()), 'triad anchor or prelink drift')
    return dict(result, guard_objects=native['guard_objects'], fileset=report['sha256'], reference_anchor_sha256=expected)


def host():
    """Against the actual derivative, consume the last CID, then refuse the next read without ringing the doorbell."""
    mock = ROOT/'tests/nvme_ro.c'
    text = substitute(mock.read_text(), '"C2Synthetic", 11', '"C2TriadOnly", 11')
    site = '    assert(m.reads == 64);'
    text = substitute(text, site, site+'''
    if (fault == NONE) {
        while (m.reads < 0xae00u) {
            uint32_t page = ROOT_PAGES - 1 - m.reads;
            assert(denali_window_read(&w, page, data) == RO_OK && data[0] == (uint8_t)page);
        }
        unsigned issued = m.doors;
        memset(data, 0x31, RO_PAGE);
        assert(denali_window_read(&w, 0, data) == RO_ARGUMENT);
        assert(!w.online && !m.ready && w.probe.quiesced && m.doors == issued && w.probe.reads == 0xae00u);
        for (unsigned i = 0; i < RO_PAGE; ++i) assert(data[i] == 0x31);
        assert(denali_window_open(&w, &bus) == RO_BUSY);
        return;
    }''')
    gpt = fixture.geometry()
    with tempfile.TemporaryDirectory(prefix='denali-triad-host-') as w:
        tmp = Path(w).resolve()
        for name, source in transport().items():
            (tmp/name).write_text(source)
        (tmp/'mock.c').write_text(text)
        subprocess.run(['xcrun', '--sdk', 'macosx', 'clang', '-std=c11', '-O1', '-g', '-UNDEBUG', '-DDENALI_TCG_ROOT=1',
                        '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-I', ROOT/'probe', 'mock.c', 'nvme_ro.c',
                        '-o', 'mock'], cwd=tmp, check=True, timeout=60)
        subprocess.run([tmp/'mock', '512', str(fixture.SECTORS), '0', '1'], input=gpt.primary+gpt.backup, cwd=tmp,
                       check=True, timeout=60)
    print('PASS: synthetic triad queue, 44544 reads through CID 65535; next command refused, stopped')
    return {'mock': sha(mock), 'derived': hash_bytes(text.encode()), 'sanitizers': ['address', 'undefined'],
            'last_cid': 65535, 'read_limit': 0xae00, 'initial_reads': 11+sum(fixture.TABLES)}
