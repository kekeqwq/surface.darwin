"""One pinned, read-only three-volume TCG root audit. No hardware, installation, or execution of user programs."""
import argparse
import json
import os
import tempfile
from pathlib import Path

import apfs
import c2
import cryptex
import guard
import os_volume
import restore_member
import runtime
import triad_build
import triad_capture
import triad_fixture as fixture
import triad_trace
import volumes
from adt import normalized_adt
from apfs import hash_bytes
from r0 import require, sha
from sources import ROOT
from triad_fixture import CASES, PROFILE

EVIDENCE = ROOT/'evidence/triad-tcg.json'
ARGS = c2.ARGS+' native-source-storage=1 sp11-nvme-root=1 native-vroot-cache=8'


def exercise(out, case, *, single=False, replay=False):
    require(case in CASES and not (single and replay), 'unexpected triad run')
    prefix = 'triad-'+('single-' if single else '')+case
    stamp, console, trace = (ROOT/'build'/(prefix+end) for end in ('.json', '-console.log', '-trace.log'))
    restore_member.room(volumes.ARTIFACTS, 1280 << 20)
    with tempfile.TemporaryDirectory(dir=volumes.ARTIFACTS, prefix='tcg-triad-') as work:
        tmp = Path(work).resolve()
        report = c2.stage(tmp, out, True, triad_case=case)
        require(report['profile'] == PROFILE and report['branches'] == 0 and report['args'] == ARGS and
                report['disk_sha256'] == fixture.DIGESTS[case] and report['adt_keys'] == ['RootPolicies', 'TrustCache'] and
                report['policies_sha256'] == sha(out/'storage-runtime/build/sheng-source-storage/root-policies.bin'),
                'unexpected triad staging')
        payload = tmp/'synthetic/EFI/UniXNU/Payloads'
        require(sorted(p.name for p in payload.iterdir()) == ['DarwinBoot.efi', 'kernel.macho', 'kernel.macho.adt',
                'kernel.macho.trustcache', 'kernel.macho.vroot'] and (payload.parent/'unixnu.toml').read_text() ==
                c2.CONFIG.format(args=ARGS), 'no auxiliary startup media or menu actions')
        adt = (payload/'kernel.macho.adt').read_bytes()
        symbols = c2.addresses(out/PROFILE/'mach.development.bcm2837', report['text_delta'], triad_capture.POINTS)
        guard.Monitor.setup(symbols, case, adt=adt)
        if replay:
            log, cpu = console.read_text(), trace.read_text()
        else:
            log, cpu = c2.trace(tmp, symbols, False, prefix, 'cortex-a710', nvme=True)
            with fixture.disk(tmp, case) as digest:
                require(digest == report['disk_sha256'], 'triad namespace changed')
        require((payload/'kernel.macho.adt').read_bytes() == adt and sha(payload/'kernel.macho') == report['sha256'] and
                sha(payload/'kernel.macho.trustcache') == report['trust_sha256'] and
                sha(payload/'kernel.macho.vroot') == report['policies_sha256'], 'triad payload changed')
        inputs = {'staged': report, 'normalized_adt': hash_bytes(normalized_adt(adt)), 'console': sha(console), 'trace': sha(trace),
                  'descriptor_sha256': sha(tmp/fixture.FILE), 'capture': 'kqueue-park-v1', 'nvme_readonly': True}
    require(hash_bytes(log.encode()) == inputs['console'] and hash_bytes(cpu.encode()) == inputs['trace'], 'log digest mismatch')
    raw = (out/(PROFILE+'-fileset')/'kernel.macho').read_bytes()
    require(hash_bytes(raw) == report['sha256'], 'triad fileset changed')
    anchor = (runtime.POLICIES/'OS/trusted-key.bin').read_bytes()
    result, inputs['observations'] = triad_trace.verify(case, log, cpu, symbols, report, raw, anchor)
    if replay:
        require(json.loads(stamp.read_text()) == inputs, 'triad replay provenance')
    else:
        stamp.write_text(json.dumps(inputs, indent=2)+'\n')
    return result, inputs


def controls(stamps):
    require(tuple(stamps) == CASES, 'incomplete triad controls')
    good, bad = stamps.values()
    a, b = good['staged'], bad['staged']
    require(a.keys() == b.keys() and {k for k in a if a[k] != b[k]} == {'disk_sha256'} and
            all(x['staged']['disk_sha256'] == fixture.DIGESTS[k] for k, x in stamps.items()) and
            all(good[key] == bad[key] for key in ('normalized_adt', 'descriptor_sha256', 'capture', 'nvme_readonly')) and
            good['trace'] != bad['trace'], 'only the App table tail may change between controls')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--case', choices=CASES)
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    require(os.getuid() and not (args.replay and (args.build or args.case or args.record)) and not (args.case and args.record),
            'non-root; record only a complete fresh run')
    out = args.workspace.resolve(strict=True)/'out'
    restore_member.room(out, 1280 << 20)
    apfs.storage_inputs(out)
    _, headers, records = fixture.references()
    bundle = fixture.policies(out, headers)
    host = triad_build.host()
    if args.build:
        triad_build.build(out)
    report = triad_build.audit(out)
    if args.build and not (args.case or args.record):
        return
    if args.case:
        print(exercise(out, args.case, single=True)[0])
        return
    runs = {case: exercise(out, case, replay=args.replay) for case in CASES}
    controls({case: stamp for case, (_, stamp) in runs.items()})
    report.update(profile=PROFILE, cases=[result for result, _ in runs.values()], host_queue=host,
                  fixed_images={label: {k: records[label][k] for k in ('image_bytes', 'image_sha256', 'table_sha256')}
                                for label in fixture.LABELS}, reference_audits=[sha(os_volume.EVIDENCE), sha(cryptex.EVIDENCE)],
                  root_bytes=fixture.SPAN, layout_sha256=fixture.LAYOUT, policy_bundle_sha256=hash_bytes(bundle),
                  flat_extents=len(fixture.SLICES), table_pages=list(fixture.TABLES), nvram_checkpoints=len(guard.NVRAM),
                  checkpoints=len(triad_capture.REQUIRED), boot_root_authenticated=False, userspace=False, hardware=False,
                  scope='Fixed three-volume TCG root audit. Reference-signed windows, original root authentication refusal. '
                        'No boot authorization, persistent Data, user execution, installation or physical media.')
    text = json.dumps(report, indent=2, sort_keys=True)+'\n'
    if args.record:
        EVIDENCE.write_text(text)
    require(EVIDENCE.read_text() == text, 'triad evidence drift')
    print('PASS: OS mounted read-only, EAUTH enforced; rejected App table rolled back all three windows; controller stopped')


if __name__ == '__main__':
    main()
