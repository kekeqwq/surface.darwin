"""TCG secondary SystemOS only. Explicit read-only C2SystemOnly clone; no actual boot volume, device path or user execution."""
import argparse
import json
import tempfile
from pathlib import Path

import apfs
import block
import c2
import collection
import cryptex
import restore_member
import runtime
import system_build
import system_fixture as fixture
import system_trace
import volumes
from adt import normalized_adt
from apfs import hash_bytes
from r0 import require, sha, toml
from sources import ROOT
from system_fixture import CASES, PROFILE


def exercise(out, case, *, single=False, replay=False):
    require(case in CASES and not (single and replay), 'unexpected SystemOS invocation')
    prefix = 'system-'+('single-' if single else '')+case
    stamp, console, trace = (ROOT/'build'/(prefix+ending) for ending in ('.json', '-console.log', '-trace.log'))
    with tempfile.TemporaryDirectory(dir=volumes.ARTIFACTS, prefix='tcg-system-') as work:
        tmp = Path(work).resolve()
        report = c2.stage(tmp, out, True, system_case=case)
        require(report['profile'] == PROFILE and report['branches'] == 0 and
                report['adt_keys'] == ['RAMDisk', 'RootPolicies', 'TrustCache'] and
                report['args'] == c2.ARGS+' rd=md0 offline-apfs-load=1 tcgsys=1 native-vroot-cache=8' and
                report['md_sha256'] == sha(out/PROFILE/'md0.hfs'), 'SystemOS auxiliary staging')
        symbols = c2.addresses(out/PROFILE/'mach.development.bcm2837', report['text_delta'], system_trace.POINTS)
        if replay:
            log, cpu = console.read_text(), trace.read_text()
        else:
            log, cpu = c2.trace(tmp, symbols, True, prefix, 'cortex-a710', nvme=True)
        with fixture.disk(tmp, case) as digest:
            require(digest == report['disk_sha256'], 'SystemOS namespace changed')
        adt = (tmp/'synthetic/EFI/UniXNU/Payloads/kernel.macho.adt').read_bytes()
        inputs = {'staged': report, 'console': sha(console), 'trace': sha(trace), 'normalized_adt': hash_bytes(normalized_adt(adt)),
                  'desktop': False, 'nvme_readonly': True, 'descriptor_sha256': sha(tmp/fixture.FILE)}
        image = out/(PROFILE+'-fileset')/'kernel.macho'
        cpu = block.unique_entries(cpu)
        observed = c2.verify(log, cpu, report, symbols)
        endpoint = c2.check_runtime(cpu, image, report, symbols, observed, 'hfs')
        anchor = (runtime.POLICIES/'SystemOS/trusted-key.bin').read_bytes()
        uuid = toml(collection.PROFILE)['root']['systemos_volume_uuid']
        result, interrupted = system_trace.verify(case, cpu, symbols, observed, image.read_bytes(), int(report['base'], 16),
                                                  anchor, uuid)
        inputs['interrupted_wrapper_observations'] = interrupted
        result.update(endpoint)
        if replay:
            require(json.loads(stamp.read_text()) == inputs, 'SystemOS replay provenance')
        else:
            stamp.write_text(json.dumps(inputs, indent=2)+'\n')
        return result, inputs


def controls(stamps):
    require(tuple(stamps) == CASES, 'incomplete SystemOS cases')
    good, bad = stamps.values()
    for key in ('normalized_adt', 'descriptor_sha256', 'nvme_readonly', 'desktop'):
        require(good[key] == bad[key], 'different SystemOS control inputs')
    a, b = good['staged'], bad['staged']
    require(a.keys() == b.keys() and {k for k in a if a[k] != b[k]} == {'disk_sha256'}, 'only the table tail may change')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--case', choices=CASES)
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    require(not (args.replay and (args.case or args.record or args.build)) and not (args.case and args.record),
            'record only a complete fresh SystemOS run')
    out = args.workspace.resolve(strict=True)/'out'
    restore_member.room(out, 512 << 20)
    apfs.storage_inputs(out)
    samples = fixture.oracle()
    if args.build:
        system_build.build(out, samples)
    report = system_build.audit(out, samples)
    if args.build and not (args.case or args.record):
        return
    if args.case:
        print(exercise(out, args.case, single=True)[0])
        return
    runs = {name: exercise(out, name, replay=args.replay) for name in CASES}
    controls({name: stamp for name, (_, stamp) in runs.items()})
    metadata = json.loads(cryptex.EVIDENCE.read_text())['images']['SystemOS']
    report.update(profile=PROFILE, cases=[result for result, _ in runs.values()], fileset=sha(out/(PROFILE+'-fileset')/'kernel.macho'),
                  policy_bundle=sha(out/'storage-runtime/build/sheng-source-storage/root-policies.bin'),
                  reference={k: metadata[k] for k in ('image_sha256', 'image_bytes', 'table_sha256', 'envelope_sha384')},
                  boot_root_authenticated=False, userspace=False, hardware=False,
                  scope='TCG, temporary read-only NVMe, fixed SystemOS only. Two files checked, no union, OS, dyld execution or install trust.')
    evidence = ROOT/'evidence/system-tcg.json'
    text = json.dumps(report, indent=2, sort_keys=True)+'\n'
    if args.record:
        evidence.write_text(text)
    require(evidence.read_text() == text, 'SystemOS evidence drift')
    print('PASS: read-only SystemOS, both complete files; bad table rejected, simulated controller stopped')


if __name__ == '__main__':
    main()
