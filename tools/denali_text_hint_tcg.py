"""Validate the one-word change separately in the field pair. Only an early VM probe uses this field binary."""
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

import denali_hint_walk_verify as review
import denali_text_hint as source
from denali_protection_bundle import loader
from denali_text_hint import BASE, PROFILE, build, layout, live, local, prior
from r0 import require, sha
from sources import ROOT

FIELDS = tuple(ROOT/'build'/('text-hint-field-'+item) for item in ('ihox6_ch', '_pdykyu5'))
FIELD = FIELDS[0]
IMAGE = '7f3e2c65b4cc76492564c5135b64aad55eed2882b2233ef2c9a7639f2793f9f5'
NATIVE = '204a0f259498184d13f105893cb504c00b0cda1dd258e045721f8ab5abf9d90b'
MEMBERS = 'e456175d45024ffd242d4b1ddf93eeb2414ed0808cc10ff161d5d9698648e94f'
WALK = 'cba9ee07bc6bc2cbac5b8727cea3f6b362638fee9bbf5ae852c1aeb5a4b6bb8d'
INIT = (0x4b88c38, 1844, '611a887c1568a8a08e73e0fd4fa046588a271d1750b62b2afae58378632f9af4')
CODE = 0x4b89024
CHECKS = (*prior.CHECKS, INIT)
LOGS = prior.LOGS[BASE]


def compare(original, data, symbol, protect):
    require((symbol[0]+0x4648000, symbol[1]) == INIT[:2] and INIT[0] < CODE < INIT[0]+INIT[1]-8,
            'wrong initialization site')
    outer, inner = layout.segments(data, 0, 12), layout.segments(data, 0x198000, 2)
    local.nested(outer, inner)
    require(outer == layout.segments(original, 0, 12) and inner == layout.segments(original, 0x198000, 2),
            'other geometry')
    lo, length = inner['__TEXT_EXEC']
    require(lo < CODE < lo+length-8 and original[lo:CODE] == data[lo:CODE] and
            original[CODE+4:lo+length] == data[CODE+4:lo+length] and
            original[CODE:CODE+4] == bytes.fromhex('66008052') and data[CODE:CODE+4] == bytes.fromhex('26008052'),
            'other inner executable delta')
    layout.branch(data, CODE+4, protect[0]+0x4648000)
    require(loader.bodies(data, CHECKS)[:-1] == loader.bodies(original, prior.CHECKS), 'other observed code')
    require(live.boundaries(data) == live.boundaries(original), 'S049 stop changed')


def qualify():
    source.verified_frame()
    prior.qualify()
    require(sha(review.EVIDENCE) == WALK and all(sha(ROOT/k) == v for k, v in
            json.loads(review.EVIDENCE.read_bytes())['inputs'].items()), 'changed sibling evidence')
    expected = source.source()
    rows = (BASE/PROFILE/'link.filelist').read_text().splitlines()
    reference = prior.addresses(BASE)
    for work in FIELDS:
        f = work/PROFILE
        paths = (f/'link.filelist').read_text().splitlines()
        image = layout.fileset(work)
        report = json.loads(image.with_name('verified.json').read_bytes())
        require(prior.cal.private(work) and report['sha256'] == sha(image) == IMAGE != review.walk.IMAGE and
                report['native_sha256'] == sha(f/'mach.development.bcm2837') == NATIVE and
                report['trust_sha256'] == sha(image.with_name('kernel.macho.trustcache')) == layout.STOCK and
                report['entry'] == '0xfffffff00bb97488' and report['members'] == 80 and report['text_delta'] == 0x4648000
                and report['bytes'] == 0x8804000 and report['missing'] == report['stubbed'] == report['branches'] == 0,
                'wrong field fileset')
        require(paths == [str(f/'arm_vm_init.o') if k == str(BASE/PROFILE/'arm_vm_init.o') else k for k in rows] and
                len(paths) == 1090 and build.members(paths) == MEMBERS and sha(f/'arm_vm_init.o') == review.walk.OBJECT
                and (f/'arm_vm_init.c').read_text() == expected and prior.addresses(work) == reference and
                b'_denali_window_stop' not in (f/'mach.development.map').read_bytes(), 'different field closure')
    syms = layout.symbols(layout.FIELDS[0], {'_arm_vm_prot_init', prior.PROTECT})
    compare(layout.fileset(BASE).read_bytes(), layout.fileset(FIELD).read_bytes(),
            syms['_arm_vm_prot_init'], syms[prior.PROTECT])
    return {'field': IMAGE, 'native': NATIVE, 'object': review.walk.OBJECT, 'members': MEMBERS,
            'baseline_field': prior.IMAGE, 'map_rows': len(reference), 'unchanged_efi_bodies': len(prior.CHECKS),
            'added_efi_body': [hex(INIT[0]), INIT[1], INIT[2]], 'only_inner_text_exec_word_at': hex(CODE),
            'sibling_tcg': WALK, 'hint_off_observation': source.LIVE}


def stage(d):
    rec = prior.stage(d, BASE)
    dst = d/'synthetic/EFI'/prior.KEY
    require(sha(dst) == prior.IMAGE and sha(layout.fileset(FIELD)) == IMAGE, 'wrong image')
    dst.unlink()
    shutil.copyfile(layout.fileset(FIELD), dst)
    dst.chmod(0o400)
    require(sha(dst) == IMAGE, 'field copy mismatch')
    rec['files'][prior.KEY] = IMAGE
    return rec


def create():
    require(os.geteuid() and shutil.disk_usage(FIELD).free > 12 << 30, 'non-root and free space')
    ledger = Path(tempfile.mkdtemp(prefix='ledger-text-hint-', dir=FIELD))
    print('ledger:', ledger, flush=True)
    with tempfile.TemporaryDirectory(dir=FIELD) as tmp:
        d = Path(tmp)
        rec = stage(d)
        prior.old.check_files(d, rec)
        rec['qemu_pid'] = prior.first_cpu(d, rec)
        prior.old.check_files(d, rec)
        require(not os.path.lexists(d/'anon.ram'), 'temporary RAM retained')
        for name in LOGS:
            (d/name).rename(ledger/name)
    with (ledger/'run.json').open('x') as f:
        json.dump(rec, f, indent=2)
        f.write('\n')
    return ledger


def verify(d, *, replay):
    require(d.parent == FIELD and d.name.startswith('ledger-text-hint-') and prior.cal.private(d), 'other ledger')
    files = (*LOGS, 'run.json')
    require(all((d/k).resolve(strict=True) == d/k and (d/k).is_file() and (d/k).stat().st_uid == os.getuid() and
            (d/k).stat().st_nlink == 1 and (d/k).stat().st_mode & 0o777 == 0o600 and 0 < (d/k).stat().st_size < 12 << 20
            for k in files), 'wrong log shape')
    rec = json.loads((d/'run.json').read_bytes())
    pid = rec.pop('qemu_pid')
    with tempfile.TemporaryDirectory(dir=FIELD) as folder:
        require(type(pid) is int and pid > 0 and rec == stage(Path(folder)), 'other TCG recipe')
    require(re.fullmatch(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \([^\n]*\)\n',
                         (d/'qemu.log').read_text()), 'other termination')
    require(prior.early_trace((d/'trace.log').read_bytes()) == prior.pins.PCS and
            b'window head=0xA878000' in (d/'serial.log').read_bytes(), 'early VM mismatch')
    result = {'image': rec['files'][prior.KEY], 'qemu_pid': pid, 'normalized_efi': rec['files'],
              'capture': {k: sha(d/k) for k in files}, 'filtered_pcs': list(map(hex, prior.pins.PCS)),
              'tile_rgb_sha256': prior.early.pixels((d/'frame.ppm').read_bytes(), split=True)}
    output = d/'verified.json'
    raw = json.dumps(result, sort_keys=True, indent=2)+'\n'
    if replay:
        require(not output.is_symlink() and output.read_text() == raw, 'raw replay mismatch')
    else:
        with output.open('x') as f:
            f.write(raw)
    print('verified:', sha(output), flush=True)
    return result


if __name__ == '__main__':
    os.umask(0o077)
    require(len(sys.argv) == 1, 'fixed field pair')
    qualify()
    verify(create(), replay=False)
