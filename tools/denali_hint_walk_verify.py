"""Replay the three stopped, diskless TCG ledgers including their guest page table words."""
import hashlib
import json
import os
import re
import struct
import sys
import tempfile
from pathlib import Path

import denali_hint_verify as audit
import denali_hint_walk as walk
from denali_hint_walk import CASES, MASK, PHYS, RANGES, TWINS, guest, prior, span
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

EVIDENCE = ROOT/'evidence/denali-hint-walk-tcg.json'
LEDGERS = {
    'local': ('6xe7hown', 'b5526cc729e945c2d52f7deb88ea14a4bfba53f1e78137b05b36f157ea081897'),
    'global': ('m1dxktcf', 'e853ab5f5988d27dad5af0d3e9f9b68d789d3ffb8e51f885e69e34bee341aab2'),
    'explicit': ('kh7xvbdw', '42d04245d701aa28e103b95d3a660ae33cd84fa8361a66394cdbee18e9b0501f'),
}
FILES = ('cpu.log', 'serial.log', 'banks.bin', 'qemu.log', 'run.json', 'walk.json')
ROOT_PA = 0x5087d000
HINT = 1 << 52


def ledger(case):
    return TWINS[0]/('ledger-walk-'+case+'-'+LEDGERS[case][0])


def translate(words, va):
    l1 = words[ROOT_PA+8*((va >> 30) & 255)]
    require(l1 & ~MASK == 0x2000000000000003, 'wrong L1 table')
    l2 = words[(l1 & MASK)+8*((va >> 21) & 511)]
    if l2 & 3 == 3:
        require(l2 & ~MASK == 3, 'changed L2 table attributes')
        pte = words[(l2 & MASK)+8*((va >> 12) & 511)]
        require(pte & 3 == 3, 'invalid page')
        return pte & MASK, pte & ~MASK, 3
    require(l2 & 3 == 1 and not (l2 & MASK) % (1 << 21), 'invalid block')
    return (l2 & MASK)+(va & 0x1fffff), l2 & ~MASK, 2


def verify_map(raw, enabled):
    require(type(enabled) is bool and set(raw) == {'globals', 'words'} and
            raw['globals'] == {'_gPhysBase': PHYS, '_gVirtBase': span.VA, '_kva_active': 1,
                               '_use_contiguous_hint': int(enabled), '_cpu_ttep': ROOT_PA}, 'wrong guest globals')
    pairs = raw['words']
    require(len(pairs) == 2253 and all(len(pair) == 2 and all(type(i) is int and 0 <= i < 1 << 64 for i in pair)
            for pair in pairs), 'wrong word count or encoding')
    words = dict(pairs)
    require(len(words) == len(pairs) and pairs == [[k, v] for k, v in sorted(words.items())] and
            walk.entries(words.__getitem__, ROOT_PA) == words, 'duplicate, unordered or extra descriptors')
    summary = {}
    digest = hashlib.sha256()
    for name, (start, end) in RANGES.items():
        hits = set()
        blocks = pages = 0
        for off in range(start, end, 4096):
            va = span.VA+off
            pa, attr, depth = translate(words, va)
            base = 0x40000000000680 if name == 'exec' else 0x60000000000680
            want = base | (1 if depth == 2 else 3)
            require(pa == PHYS+off and attr & ~HINT == want, 'PA or permissions changed at '+hex(off))
            if attr & HINT:
                require(enabled and depth == 3 and name == 'exec', 'unexpected contiguous hint')
                hits.add(va)
            pages += 1
            blocks += int(depth == 2)
            digest.update(struct.pack('<QQQ', va, pa, attr & ~HINT))
        groups = {va & ~65535 for va in hits}
        require(all(not (PHYS+base-span.VA) % 65536 and set(range(base, base+65536, 4096)) <= hits
                    for base in groups), 'partial or misaligned hint group')
        require(len(hits) == (496 if name == 'exec' and enabled else 0) and
                blocks == {'prelink': 2560, 'const': 0, 'plk_const': 2560, 'exec': 2048}[name],
                'other block or hint population')
        summary[name] = {'pages_4k': pages, 'in_2m_blocks': blocks, 'hinted_pages': len(hits),
                         'hint_groups': len(groups), 'leaf_attributes_without_hint_or_type': hex(
                             0x40000000000680 if name == 'exec' else 0x60000000000680)}
    require(sum(v['pages_4k'] for v in summary.values()) == 9400, 'wrong ranges')
    return {'table_words': len(words), 'global_hint': enabled, 'regions': summary,
            'va_pa_attributes_without_hint_sha256': digest.hexdigest()}


def comparisons(cpu, rows, case):
    blocks = cpu.split(' PC=')[1:]
    require(len(blocks) == len(rows), 'malformed CPU record')
    duplicates = [i for i in range(1, len(blocks)) if blocks[i] == blocks[i-1]]
    require(duplicates == ([] if case == 'local' else [1434]) and
            all(rows[i].name == 'hint.compare' and rows[i].args[2] == PHYS+0xd8c000 for i in duplicates),
            'different duplicate')
    spans = ((0x8000, 0x1fc000), (0xbfc000, 0xdc0000), (0xf00000, 0xffc000),
             (0x19fc000, 0x1ac8000), (0xdc0000, 0xdfc000), (0xdfc000, 0xefc000))
    offsets = [p for lo, hi in spans for p in range(lo, hi, 4096)]
    indices = [i for i, r in enumerate(rows) if r.name == 'hint.compare' and i not in duplicates]
    require(len(indices) == len(offsets) == 1724, 'missing or additional comparison')
    for ix, off in zip(indices, offsets, strict=True):
        pairs = re.findall(r'\bX(\d\d)=([a-f0-9]{16})\b', blocks[ix])
        require([int(k) for k, v in pairs] == list(range(31)), 'partial or swapped registers')
        regs = [int(v, 16) for k, v in pairs]
        want = 0x60000000000683 | (PHYS+off)
        require(regs[24] == span.VA+off and regs[2] == PHYS+off and regs[28] == ((regs[24] >> 12) & 511)
                and regs[1] == want and regs[8] ^ want == (0 if 0x198000 <= off < 0x1fc000 else 0x80)
                and rows[ix].psr == 0x204, 'wrong L3 comparison at '+hex(off))
    return {'distinct_l3': len(indices), 'identical_adjacent_records': duplicates, 'changed_hint_bits': 0}


def inspect(case, reference):
    d = ledger(case)
    require(prior.cal.private(d) and sha(d/'run.json') == LEDGERS[case][1] and
            {p.name for p in d.iterdir()} == set(FILES), 'unexpected capture')
    require(all((d/k).resolve(strict=True) == d/k and (d/k).is_file() and (d/k).stat().st_uid == os.getuid()
                and (d/k).stat().st_nlink == 1 and (d/k).stat().st_mode & 0o777 == 0o600
                and 0 < (d/k).stat().st_size < 12 << 20 for k in FILES), 'other evidence')
    rec = json.loads((d/'run.json').read_bytes())
    pid = rec.pop('qemu_pid')
    with tempfile.TemporaryDirectory(dir=TWINS[0]) as folder:
        tmp = Path(folder)
        require(rec == walk.recipe(tmp, case) and type(pid) is int and pid > 0, 'other guest recipe')
        prior.old.check_files(tmp, rec)
    log = (d/'serial.log').read_text(errors='replace')
    require(log.count('DARWINBOOT: command line: ') == 1 and
            'DARWINBOOT: command line: '+guest.args(CASES[case])+'\n' in log and log.count('Exiting boot services.') == 1
            and re.fullmatch(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \([^\n]*\)\n',
                             (d/'qemu.log').read_text()), 'other boot or termination')
    cpu = (d/'cpu.log').read_text()
    rows, irq = prior.records(cpu, rec['symbols'])
    extra = guest.points()
    main = [r for r in rows if r.name not in extra]
    require(not irq and [(x.name, x.psr) for x in main] == reference and main[-1].name == prior.STOP and
            all(x.name not in ('hint.changed', 'hint.fail', guest.COLD) for x in rows), 'unexpected trajectory')
    prior.interval(main, rec['symbols'], prior.old.ranges())
    stats = comparisons(cpu, rows, case)
    mapped = verify_map(json.loads((d/'walk.json').read_bytes()), case != 'global')
    return pid, rec, stats | mapped | {'args': guest.args(CASES[case]), 'filtered_records': len(rows),
            'verified_pixels': prior.pixels((d/'banks.bin').read_bytes()), 's049_stop': True,
            'logs': {k: sha(d/k) for k in FILES}}


def verify():
    require(os.geteuid() and sha(audit.EVIDENCE) == walk.local.release.CONTROL, 'different previous controls')
    walk.qualify()
    anchor = audit.bundle.WINDOW
    require(sha(anchor/'verified.json') == audit.bundle.WINDOW_PIN and
            sha(anchor/'cpu.log') == json.loads((anchor/'verified.json').read_bytes())['capture']['cpu.log'] and
            sha(anchor/'run.json') == json.loads((anchor/'verified.json').read_bytes())['capture']['run.json'],
            'reference drift')
    ref, irq = prior.records((anchor/'cpu.log').read_text(), json.loads((anchor/'run.json').read_bytes())['symbols'])
    require(not irq and len(ref) == 531, 'different reference')
    results = {k: inspect(k, [(r.name, r.psr) for r in ref]) for k in CASES}
    require(len({pid for pid, _, _ in results.values()}) == 3 and
            len({r['va_pa_attributes_without_hint_sha256'] for _, _, r in results.values()}) == 1 and
            len({r['logs']['banks.bin'] for _, _, r in results.values()}) == 1 and
            all(r['verified_pixels'] == 16384 for _, _, r in results.values()), 'guests or images differ')
    return {'scope': 'Three diskless narrow TCG siblings, EL1 observations at S049. No Surface page tables.',
            'baseline_sha256': sha(audit.EVIDENCE), 'baseline_image': prior.WIN_IMAGE,
            'local_twins': walk.IMAGE, 'local_object': walk.OBJECT, 'local_members': walk.MEMBERS,
            'only_inner_text_exec_word_at': hex(walk.CODE), 'physical_base': hex(PHYS),
            'ranges': {k: [hex(a), hex(b)] for k, (a, b) in RANGES.items()},
            'guests': {k: value for k, (_, _, value) in results.items()},
            'inputs': {k: sha(ROOT/k) for k in ('tools/denali_hint_local.py', 'tools/denali_hint_walk.py',
                       'tools/denali_hint_walk_verify.py', 'tools/denali_hint_tcg.py', 'tools/denali_hint_verify.py')}}


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed capture set only')
    os.umask(0o077)
    record(EVIDENCE, verify())
