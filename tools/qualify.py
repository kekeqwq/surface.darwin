"""Audit retained private build products and TCG traces. Publish only path-free observations on --record."""
import argparse
import hashlib
import json
import re
from pathlib import Path

import bootstrap
import c2
import collection
import efi
import handoff
import standalone
from linked import verify_kernel
from r0 import require, sha
from sources import CACHE, ROOT, check

from probe import run


def check_efi():
    modules = {}
    for name in ('UniXNU', 'DarwinBoot', 'DarwinBootValidation'):
        file = handoff.MODULES / (name + '.efi')
        efi.inspect(file.read_bytes(), name, 10 if name == 'UniXNU' else 11)
        modules[name] = {'bytes': file.stat().st_size, 'sha256': sha(file)}
    for case in ('headless', 'ramfb'):
        handoff.verify((ROOT / f'build/handoff-{case}.log').read_text(), case == 'ramfb')
    return modules


def check_build(out):
    tree = out / 'tree'
    base = tree / bootstrap.OBJ
    bootstrap.link_contract(tree)
    files, linked = bootstrap.inspect(tree)
    stages = json.loads((ROOT / 'evidence/r0.json').read_text())['stages']
    require(sha(out / '.config') == stages['config_sha256'], 'configuration mismatch')
    failures = {}
    for label, log, expected in [('bootstrap', out / 'bootstrap.log', bootstrap.MISSING),
                                 ('board', out / 'baseline/link.log', {'_sheng_cpu_idle_mach', '_sp11_usb_service_attach'})]:
        text = log.read_text()
        names = re.findall(r'^  "([^"]+)", referenced from:', text, re.MULTILINE)
        require(sorted(names) == sorted(expected) and 'symbol(s) not found for architecture arm64e.kernel' in text,
                'wrong failure: ' + label)
        failures[label] = sorted(names)
    archives = {}
    for name in [*bootstrap.ARCHIVES, *(a.split('/build/')[1] for a in bootstrap.USB_EXTRA)]:
        file = tree / 'build' / name
        members = [m for m in run('xcrun', 'ar', 't', file).splitlines() if m.endswith('.o')]
        require(members and run('xcrun', 'lipo', '-archs', file) == 'arm64e', file.name)
        archives[file.name] = {'bytes': file.stat().st_size, 'members': len(members), 'sha256': sha(file)}
    check('corecrypto-2023')
    for suffix in ('', '-namespaced'):
        report = json.loads((tree / f'build/corecrypto-2023/build-report{suffix}.json').read_text())
        name = f'libcorecrypto_kernel_noasm{suffix}.a'
        require(report['source_revision'] == bootstrap.REVISION and report['namespace_isolated'] == bool(suffix) and
                report['archive_sha256'] == archives[name]['sha256'] and not report['failures'] and
                report['object_architecture_and_deployment_audited'] == report['compiled_sources'] == 529,
                'provider report')
    fixture = CACHE / 'sheng/scripts/usb-xhci-26C5035r.json'
    require(sha(fixture) == bootstrap.USB_XHCI_FIXTURE_SHA256, 'XHCI fixture')
    obj = tree / 'build/native-legacy-display/sp11-usb-xhci/SP11UsbXhci.o'
    imports = {s for s in run('xcrun', 'nm', '-uj', obj).splitlines() if '12AppleUSBXHCI' in s}
    slots = bootstrap.object_vtable(obj, '__ZTV11SP11UsbXhci', 427)
    targets = bootstrap.xhci_targets(json.loads(fixture.read_text()), slots, imports)
    for profile in ('c2', 'collection-abi'):
        kernel = out / profile / 'mach.development.bcm2837'
        require(bootstrap.link_argv(tree, files, kernel, profile) == json.loads((kernel.parent / 'link.argv.json').read_text()),
                'link replay mismatch')
    return {'config_sha256': stages['config_sha256'], 'compile_records': len(list(base.rglob('*.json'))),
            'direct': len(linked), 'auxiliary': sorted(x.stem for x in base.rglob('*.json') if x.with_suffix('') not in linked),
            'expected_undefined': failures, 'archives': archives, 'corecrypto_revision': bootstrap.REVISION,
            'xhci': {'slots': len(slots), 'imports': len(imports), 'targets': len(targets)}}


def check_kernels(out, spec):
    native, filesets = {}, {}
    for profile in ('c2', 'collection-abi', 'standalone'):
        folder = out / profile
        kernel = folder / 'mach.development.bcm2837'
        verified = verify_kernel(kernel, 'c2' if profile == 'standalone' else profile)
        saved = json.loads((folder / 'verified.json').read_text())
        # The first two retained links predate the format field. Check it against their binary headers.
        expected = 'threaded' if profile == 'standalone' else 'chained'
        require(verified['format'] == expected and all(saved.get(k, expected if k == 'format' else None) == v
                                                       for k, v in verified.items()), 'native report changed')
        if profile == 'standalone':
            converted, counts = standalone.convert((folder / 'chained.macho').read_bytes())
            require(hashlib.sha256(converted).hexdigest() == saved['unsealed_sha256'] and
                    all(saved[k] == v for k, v in counts.items()), 'standalone conversion')
            verified.update(counts)
        else:
            filesets[profile] = collection.verify(out, profile, out / (profile + '-fileset'), spec)
        native[profile] = verified
    return native, filesets


def check_traces(out, report, modules):
    symbols = c2.addresses(out / 'c2/mach.development.bcm2837', report['text_delta'])
    runs = {}
    for mode, md in [('headless', None), ('ramfb', None), ('ramfb', 'blank'), ('ramfb', 'hfs')]:
        label = mode + ('-' + md if md else '')
        prefix = f'build/kc-{mode}-cortex-a710' + ('-' + md if md else '')
        saved = json.loads((ROOT / (prefix + '.json')).read_text())
        args = c2.ARGS + (' rd=md0' if md else '')
        require(saved['sha256'] == report['sha256'] and saved['args'] == args and saved['md'] == md and
                saved['cpu'] == 'cortex-a710' and saved['ramfb'] == (mode == 'ramfb') and saved['fileset'] and
                saved['adt_keys'] == (['RAMDisk', 'TrustCache'] if md else ['TrustCache']) and
                saved['efi'] == {n: modules[n]['sha256'] for n in ('DarwinBoot', 'UniXNU')}, 'TCG inputs')
        console = ROOT / (prefix + '-console.log')
        trace = ROOT / (prefix + '-trace.log')
        require(sha(console) == saved['console_sha256'] and sha(trace) == saved['trace_sha256'], 'TCG log drift')
        text, cpu = console.read_text(), trace.read_text()
        video = 'display=1 row=3200 width=800 height=600 depth=32' if mode == 'ramfb' else 'display=0 row=0 width=0 height=0 depth=0'
        require(video in text, 'wrong display')
        observed = c2.verify(text, cpu, dict(report, args=args), symbols)
        result = c2.check_runtime(cpu, out / 'c2-fileset/kernel.macho', report, symbols, observed, md)
        require(observed == saved['observed'] and all(saved[k] == v for k, v in result.items()), 'TCG result drift')
        # The random seed, probe HFS volume UUID/time and raw register dumps are deliberately not exported.
        runs[label] = dict(result, observed=observed, memory_map=saved['adt_keys'])
    return {'cpu': 'cortex-a710', 'args': c2.ARGS, 'memory_disk_args': 'rd=md0', 'cases': runs}


def audit(out):
    spec, kc = collection.inputs(False)
    modules = check_efi()
    build = check_build(out)
    native, filesets = check_kernels(out, spec)
    return {'scope': 'local build and TCG only; no userspace, native boot, real NVMe or installation',
            'efi': modules, 'build': build, 'native': native, 'kernelcache_sha256': sha(kc), 'filesets': filesets,
            'tcg': check_traces(out, filesets['c2'], modules)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    result = json.dumps(audit(args.workspace.resolve() / 'out'), indent=2, sort_keys=True) + '\n'
    require(not re.search('/(Users|home|private|nix|tmp)/', result), 'unexpected local path')
    path = ROOT / 'evidence/xnu.json'
    if args.record:
        path.write_text(result)
    require(path.read_text() == result, 'different build or evidence; inspect before recording')
    print('PASS: verified local EFI, native links, prelink, TCG and md0 controls only')
