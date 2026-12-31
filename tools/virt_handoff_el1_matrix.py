"""Two independent diskless cross-builds, and a separate opt-in TCG matrix. Never accepts guest files or arguments."""
import argparse
import json
import os
import tempfile
from pathlib import Path

import virt_handoff_el1_evidence as pilot
from r0 import require, sha
from sources import ROOT
from virt_handoff_el1_evidence import build, io

REFERENCE = ROOT/'evidence/darwin-handoff-el1-pilot.json'
PIN = '57395fc3381e6fe9807ac685b810a02a52eadb06414d0cb81c21623e7d2f3e5b'


def reference():
    require(sha(REFERENCE) == PIN, 'changed EL1 pilot')
    report = json.loads(REFERENCE.read_bytes())
    require(all(sha(ROOT/'tools'/k) == h for k, h in report['observers'].items()) and
            all(sha(ROOT/k) == h for k, h in report['guest_sources'].items()), 'EL1 source drift')
    return report


def validate(results):
    ref = reference()
    require(results['sources'] == ref['guest_sources'] and results['generated'] == ref['generated'] and
            results['power'] == ref['power'] and len(results['objects']) == 3, 'unexpected build inputs')
    elfs = results['elfs']
    require(set(elfs) == set(io.CASES) and len(set(elfs.values())) == 35 and
            elfs['request_only'] == elfs['reset'] and
            all(elfs[k] == arm['files']['fixture.elf'] for k, arm in ref['cases'].items()), 'different ELF cohort')


def produce(folder):
    folder.mkdir(mode=0o700)
    result = build.prepare(folder)
    elfs = {}
    for name in io.CASES:
        elf = folder/'arm-32.elf' if name == 'request_only' else build.link(folder, name)
        elfs[name] = io.layout(elf, name)
    result['elfs'] = elfs
    validate(result)
    return result


def twins(root):
    build.private(root)
    reference()
    require(all(sha(path) == h for path, h in build.TOOLS.items()), 'different LLVM toolchain')
    first = produce(root/'a')
    second = produce(root/'b')
    require(first == second and all((root/'a'/f'arm-{i:02}.elf').read_bytes() ==
                                    (root/'b'/f'arm-{i:02}.elf').read_bytes() for i in range(35)), 'unstable builds')
    return first | {'pilot': PIN, 'builder': sha(Path(__file__)), 'tools': {p.name: h for p, h in build.TOOLS.items()},
                    'text_sha256': io.TEXT, 'zero_selector_elf_sha256': io.NEUTRAL, 'independent_builds': 2,
                    'different_selectors': 35, 'cases_planned': 36, 'guest_executed_by_build': False,
                    'hardware_execution': False, 'install_ready': False, 'erase_authorized': False}


def build_only():
    with tempfile.TemporaryDirectory(prefix=build.PREFIX+'twins-', dir=ROOT/'build') as tmp:
        return twins(Path(tmp))


def check_matrix(cases, summary):
    require(set(cases) == set(io.CASES) and len(cases) == 36 and summary['reset_cpu_prefix_sha256'] == pilot.PILOT_PREFIX,
            'wrong full cohort or PSCI prefix')
    for i, name in enumerate(io.CASES[:32]):
        case = cases[name]
        require(case['last_edge'] == i and case['payload_stores'] == min(19, max(0, i-1)) and
                case['last_sender_sample_at_edge'] == min(i, 24) and case['sender_valid_page_observed'] is (i >= 23) and
                case['sender_command'] == (0 if i >= 25 else 2) and case['publication_event'] is (i >= 29) and
                case['finish_w0'] == (1 if i >= 30 else None) and case['psci'] == [] and case['el1_entries'] == 1,
                'different cut: '+name)
    for key, start in (('valid_page_without_psci', 23), ('valid_sample_then_closed_without_psci', 25),
                       ('finish_success_without_psci', 30)):
        require(summary[key] == list(io.CASES[start:32]), 'unexpected publication overlap: '+key)
    prior = reference()['cases']
    for name, previous in prior.items():
        current = cases[name]
        skip = {'pid', 'parent', 'files', 'cpu_sha256', 'duplicate_copy_offsets'}
        require(current.keys() == previous.keys() and all(current[k] == previous[k] for k in set(current)-skip) and
                all(current['files'][k] == previous['files'][k] for k in ('fixture.elf', 'uart.log')),
                'different repeated observation: '+name)


def collect():
    io.reserve()
    qemu = build.check_tools()
    root = build.directory()
    print('ledger:', root, flush=True)
    result = twins(root)
    with (root/'build.json').open('x') as fp:
        json.dump(result, fp, indent=2, sort_keys=True)
    for name in io.CASES:
        d = io.capture(root, qemu, root/'a', name)
        obs, _, _ = pilot.observe(d, name)
        print(name, obs['pid'], obs['cpu_rows'], obs['finish_w0'], obs['psci'], flush=True)
    cases, summary = pilot.cohort(root, io.CASES)
    check_matrix(cases, summary)
    io.reserve()
    require(build_only() == result, 'changed matrix at recheck')
    data = pilot.scope() | {'pilot': False, 'complete_cut_matrix': True, 'guest_build': result,
                            'cases': cases, 'summary': summary, 'file_set_sha256': pilot.root_hash(cases)}
    with (root/'verified.json').open('x') as fp:
        fp.write(json.dumps(data, indent=2, sort_keys=True)+'\n')
    print('verified:', sha(root/'verified.json'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--collect', action='store_true', help='new diskless TCG guests, not a replay')
    args = parser.parse_args()
    require(os.geteuid() != 0, 'non-root required')
    os.umask(0o077)
    if args.collect:
        collect()
    else:
        print(json.dumps(build_only(), indent=2, sort_keys=True))
