"""Host exercise of a fixed XNU NVMe probe derivative on the composite image.

The queue engine is the stock C transport, but its bus is a memory-backed mock.
The original source files are not changed; no kernel/EFI image or device opened.
"""
import argparse
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

import install_gpt as gpt
import install_gpt_plan as plan
from r0 import require, sha
from sources import ROOT

RECORD = ROOT/'evidence/denali-install-nvme-group-tcg.json'
NXSB_SHA = '310df00199f900e87ea8004334057d48cf3071b0c592bc69d10d7bbc5a113ec6'


def derive(source):
    def swap(old, new):
        nonlocal source
        require(source.count(old) == 1, 'stock read-only transport source drift: '+old)
        source = source.replace(old, new)
    swap('#include "nvme_ro.h"', '#include "nvme_composite.h"\n'
         '#ifdef DENALI_TCG_ROOT\n#error "Composite probe cannot publish a root window"\n#endif')
    swap('low = 2 + RO_TABLE / e->block, high = end - RO_TABLE / e->block - 1;',
         'low = COMPOSITE_FIRST, high = COMPOSITE_LAST;')
    swap('table = backup ? high + 1 : 2;', 'table = backup ? end - RO_TABLE/e->block : 2;')
    swap('#ifdef DENALI_TCG_ROOT\n    if (!equal(id+4, (const uint8_t *)"C2Synthetic         ", 20)) return RO_IDENTIFY;\n#endif',
         '    if (!equal(id+4, (const uint8_t *)"C2Composite         ", 20)) return RO_IDENTIFY;')
    swap('    enum ro_status result = begin(s, b, e);\n'
         '    if (result == RO_ARGUMENT || result == RO_BUSY || s->quiesced) return result;\n'
         '    return stop(s, b, result);', '''    if (!e || e->lbas != COMPOSITE_LBAS || e->block != 512) return RO_ARGUMENT;
    const struct ro_expect pinned = {"QEMU NVMe Ctrl", COMPOSITE_LBAS, 512};
    enum ro_status result = begin(s, b, &pinned);
    if (result == RO_ARGUMENT || result == RO_BUSY || s->quiesced) return result;
    if (result == RO_OK) {
        if (s->parts != 2 || !equal(s->guid, denali_composite_guid, 16) ||
            !equal(s->table, denali_composite_entries, sizeof(denali_composite_entries)) ||
            !zero(s->table+sizeof(denali_composite_entries), RO_TABLE-sizeof(denali_composite_entries))) {
            result = RO_ENTRY;
        } else {
            /* Only this partition's fixed first page, never an arbitrary LBA. */
            result = issue(s, b, 1, 2, 1, DATA, (uint32_t)COMPOSITE_APFS_LBA, 0, 7);
            if (result == RO_OK && !equal(b->arena+DATA, denali_composite_nxsb, RO_PAGE)) result = RO_LABEL;
        }
        if (result != RO_OK) s->parts = 0;
    }
    return stop(s, b, result);''')
    return source


def fixture():
    doc = json.loads(RECORD.read_text())
    directory = ROOT/doc['build']
    require(directory.parent == ROOT/'build' and directory.resolve(strict=True) == directory, 'fixture path drift')
    disk = directory/'DenaliSyntheticGroup.img'
    require(disk.stat().st_mode & 0o777 == 0o400, 'source not frozen')
    layout = plan.plan(plan.DENALI_SECTORS)
    def obtain(capture, read):
        gpt.match(capture, layout)
        page = read(layout.partitions[1].first, 4096)
        require(page[32:36] == b'NXSB' and hashlib.sha256(page).hexdigest() == NXSB_SHA,
                'reviewed APFS label bytes changed')
        return capture, page
    capture, page = gpt.audit_image(disk, obtain)
    return layout, capture, page


def definitions(layout, page):
    _, raw_table = plan.header(False, layout)
    require(not any(raw_table[256:]), 'fixture no longer has exactly two entries')
    def literal(name, value):
        rows = ['  '+','.join(str(b) for b in value[i:i+16])+',' for i in range(0, len(value), 16)]
        return f'const uint8_t {name}[{len(value)}] = {{\n'+'\n'.join(rows)+'\n};\n'
    return ('#include "nvme_composite.h"\n'+literal('denali_composite_guid', layout.disk_guid)+
            literal('denali_composite_entries', raw_table[:256])+literal('denali_composite_nxsb', page))


def window_source(source):
    plain = derive(source)
    signature = 'enum ro_status denali_ro_scan(struct ro_probe *s, const struct ro_bus *b, const struct ro_expect *e) {'
    end = '    return stop(s, b, result);\n}\n#else'
    require(plain.count(signature) == plain.count(end) == 1, 'keep-open transport anchors drift')
    return (plain.replace(signature, signature.replace('enum ro_status denali_ro_scan', 'static enum ro_status open_checked'))
            .replace(end, '    return result == RO_OK ? RO_OK : stop(s, b, result);\n}\n#else')+
            '\n#include "nvme_composite_window.inc"\n')


def prepare(work, layout, page, *, window=False):
    probe = ROOT/'probe'
    source = probe/'nvme_ro.c'
    (work/'nvme_ro.c').write_text((window_source if window else derive)(source.read_text()))
    if window:
        for name in ('nvme_composite_window.h', 'nvme_composite_window.inc'):
            (work/name).write_bytes((probe/name).read_bytes())
    header = (probe/'nvme_ro.h').read_text()
    require(header.count('RO_ENTRY, RO_QUARANTINE') == 1, 'stock probe status drift')
    (work/'nvme_ro.h').write_text(header.replace('RO_ENTRY, RO_QUARANTINE', 'RO_ENTRY, RO_QUARANTINE, RO_LABEL'))
    (work/'nvme_composite.h').write_bytes((probe/'nvme_composite.h').read_bytes())
    (work/'fixture.c').write_text(definitions(layout, page))


def compile_arm64e(work, *, window=False):
    commands = ['/usr/bin/xcrun', '--sdk', 'iphoneos', 'clang', '--target=arm64e-apple-ios27.0.0', '-mkernel',
                '-ffreestanding', '-fno-builtin', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-c']
    outputs = []
    for name in ('nvme_ro', 'fixture'):
        obj = work/(name+'.o')
        subprocess.run([*commands, work/(name+'.c'), '-o', obj], check=True, timeout=20)
        outputs.append(obj)
    code, data = outputs
    def names(flag, obj):
        return set(subprocess.check_output(['/usr/bin/xcrun', 'nm', flag, obj], text=True, timeout=10).splitlines())
    bindings = {'_denali_composite_guid', '_denali_composite_entries', '_denali_composite_nxsb'}
    api = {'_denali_composite_'+fn for fn in ('open', 'close', 'read')} if window else {'_denali_ro_scan'}
    require(names('-gjU', code) == api and names('-gjU', data) == bindings and
            names('-uj', code) == bindings | {'___stack_chk_fail', '___stack_chk_guard'} and
            not names('-uj', data), 'unexpected standalone ARM64e probe ABI')
    return {p.name: sha(p) for p in outputs}


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument('--window', action='store_true', help='test the bounded partition window instead of one-shot scan')
    args = cli.parse_args()
    require(os.geteuid() != 0, 'non-root host probe, no input devices or paths')
    os.umask(0o077)
    layout, cap, page = fixture()
    work = Path(tempfile.mkdtemp(prefix='nvme-composite-probe-', dir=ROOT/'build'))
    print(work, flush=True)
    prepare(work, layout, page, window=args.window)
    exe = work/'probe'
    subprocess.run(['/usr/bin/xcrun', 'clang', '-std=c11', '-Wall', '-Wextra', '-Werror',
                    '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-DDENALI_TCG_COMPOSITE=1',
                    *(['-DDENALI_TCG_COMPOSITE_WINDOW=1'] if args.window else []),
                    '-I', work, ROOT/'tests/nvme_ro.c', work/'nvme_ro.c', work/'fixture.c', '-o', exe],
                   check=True, timeout=25)
    baseline = cap.primary_header+cap.primary_table+cap.backup_table+cap.backup_header
    foreign = replace(layout, disk_guid=bytes([layout.disk_guid[0]^1])+layout.disk_guid[1:])
    moved = replace(layout, partitions=(layout.partitions[0],
                                         replace(layout.partitions[1], first=layout.partitions[1].first+8)))
    def consistent_gpt(other):
        first, table = plan.header(False, other)
        backup, _ = plan.header(True, other)
        return first.ljust(512, b'\0')+table+table+backup.ljust(512, b'\0')
    damaged_backup = cap.backup_header[:16]+bytes([cap.backup_header[16]^1])+cap.backup_header[17:]
    cases = (
        ('valid', baseline+page, 0, 11),
        ('foreign_serial', baseline+page, 7, 0),
        ('bad_backup', baseline[:-512]+damaged_backup+page, 8, 6),
        ('foreign_guid_valid_crc', consistent_gpt(foreign)+page, 10, 10),
        ('moved_apfs_valid_crc', consistent_gpt(moved)+page, 10, 10),
        ('wrong_apfs_page', baseline+page[:-1]+bytes([page[-1]^1]), 12, 11),
    )
    rows = {}
    for kind, media, status, reads in cases:
        line = subprocess.check_output([exe, '512', str(layout.disk_sectors), str(status), str(reads)],
                                       input=media, timeout=10).decode().strip()
        require(line == f'status={status} reads={reads} quiesced=1', 'unexpected mocked queue result')
        rows[kind] = {'status': status, 'reads': reads, 'write_flush_commands': 0}
    report = {'scope': 'Host only, real composite GPT and first APFS page served by a mocked NVMe bus',
              'nxsb_page_sha256': NXSB_SHA, 'derived_probe_sha256': sha(work/'nvme_ro.c'), 'cases': rows,
              'bounded_partition_window': args.window, 'unlinked_arm64e_objects': compile_arm64e(work, window=args.window),
              'xnu_started': False, 'install_ready': False, 'erase_authorized': False}
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
