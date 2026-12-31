"""Interrupt a temporary copy of the host-only publication path. No guest or storage path."""
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import virt_preflight_host as host
from r0 import require, sha
from sources import ROOT
from virt_preflight_host import PROBE, apfs

FLAGS = ['-fexceptions', '-UNDEBUG', '-Wall', '-Wextra', '-Werror']
BASELINE = ROOT/'evidence/darwin-preflight-host.json'
PIN = '5cdac5f86dc8e70bf5460cde5732bdc1af97964ad4784efd305c6e3075d2ca1d'
CASES = ('finish_entry', 'busy_checked', *(f'payload_{n:02d}' for n in range(1, 20)), 'payload_checked',
         'before_valid', 'valid_stored', 'valid_checked', 'command_written', 'command_barrier', 'command_checked',
         'state_complete', 'publication_returned', 'finish_returned', 'before_mock_hvc', 'mock_hvc_counted',
         'uncut_mock_return', 'uncut_mse_stuck')
FIELDS = ('index', 'boundaries', 'interrupted', 'park_stage', 'payload_stores', 'generation', 'command', 'state',
          'finish_return', 'mock_hvc', 'same_ram_and_config_as_control', 'efi_retained', 'retained_bar_reads',
          'efi_cleared', 'cleared_bar_reads')


def instrument(original):
    """Insert only observations; strip them again and require the exact input bytes."""
    require(apfs.hash_bytes(original.encode()) == host.ticket.PROBES['virt_ticket_kernel.inc'], 'different FINISH')
    prefix, start, body = original.partition('extern "C" int denali_ticket_finish(unsigned reset) {')
    require(start and '/*CUT*/' not in original, 'missing FINISH')

    def mark(text):
        return '/*CUT*/'+text+'/*END*/'

    body = mark(' boundary(0);')+body
    step = 'ticketRam[i] = ticketWords[i];'
    body = apfs.substitute(body, step, mark('{ ')+step+mark(' boundary(i+1); }'))
    for anchor, index in (
        ('(reset && ticketNumber >= TICKET_LAST)) return 0;', 1),
        ('if (!ticketCheck(TICKET_BUSY)) return 0;', 21),
        ('        fence();', 22),
        ('ticketRam[0] = TICKET_VALID;', 23),
        ('if (!ticketCheck(TICKET_VALID)) return 0;', 24),
        ('ticketCfg[1] = 0;', 25),
        ('\n    fence();', 26),
        ('if (ticketCfg[1]) return 0;', 27),
        ('ticketState = 3;', 28),
        ('denali_ticket_event(3, ticketNumber, reset, reset ? ticketNumber+1 : 0);', 29),
    ):
        indent = ' '*(8 if 21 <= index <= 24 else 4)
        body = apfs.substitute(body, anchor, anchor+mark(f'\n{indent}boundary({index});'))
    text = prefix+start+body
    require(re.sub(r'/\*CUT\*/.*?/\*END\*/', '', text, flags=re.DOTALL) == original and text.count('boundary(') == 12,
            'publication source not reversible')
    return text


def inputs():
    require(sha(BASELINE) == PIN, 'host baseline changed')
    baseline = json.loads(BASELINE.read_bytes())
    pins = baseline['sources'] | {'probe/test_handoff_cut.cpp': sha(PROBE/'test_handoff_cut.cpp'),
                                  'tools/virt_handoff_cut_host.py': sha(Path(__file__))}
    require(all(sha(ROOT/k) == h for k, h in pins.items()) and baseline['sp11_sources'] == host.SOURCES and
            baseline['builds'] == [list(b) for b in host.BUILDS], 'host inputs changed')
    original = host.fragments() | {'host_fixture.h': host.fixture()}
    require(baseline['generated'] == {k: apfs.hash_bytes(v.encode()) for k, v in original.items()}, 'host fragment drift')
    chain, marker, _ = (PROBE/'test_preflight_chain.cpp').read_text().partition('static void exercise(Fault which) {')
    require(marker and chain.endswith('}\n\n'), 'wrong host control prefix')
    chain = apfs.substitute(chain, 'return denali_ticket_finish(reset);',
                            'finish_result = denali_ticket_finish(reset);\n    if (finish_result) boundary(30);\n'
                            '    return finish_result;')
    chain = apfs.substitute(chain, '++resets;', '++resets; boundary(32);')
    # Adjust the *mock assertion* for partial payloads, not TcgWarm or its return value.
    loader = apfs.substitute((PROBE/'test_preflight_loader.inc').read_text(),
                             'const bool valid = fault == Clean || fault == FinishStuck;',
                             'const bool valid = ticket_generation(ram) == 1;')
    action = apfs.substitute(original['host_action.inc'], '(void)cycle_hvc(fid, 0);',
                             'boundary(31); (void)cycle_hvc(fid, 0);')
    derived = original | {'cut_chain.inc': chain, 'host_action.inc': action, 'test_preflight_loader.inc': loader,
                          'virt_ticket_kernel.inc': instrument((PROBE/'virt_ticket_kernel.inc').read_text())}
    require(derived['host_efi.inc'] == original['host_efi.inc'] and 'hvc #0' not in ''.join(derived.values()),
            'different EFI reader or unexpected real HVC')
    return pins, derived


def decode(raw):
    lines = raw.decode('ascii').splitlines()
    require(len(lines) == len(CASES) == 35, 'missing cut')
    cases = {}
    for index, line in zip((33, 34, *range(33)), lines, strict=True):
        row = [int(x) for x in line.split()]
        require(len(row) == len(FIELDS) and row[0] == index and line == ' '.join(map(str, row)), 'misordered cut')
        cases[CASES[index]] = dict(zip(FIELDS[1:], row[1:], strict=True))
    return cases


def validate(cases):
    require(set(cases) == set(CASES), 'wrong cuts')
    for i, name in enumerate(CASES):
        row = cases[name]
        require(set(row) == set(FIELDS[1:]) and all(type(v) is int for v in row.values()), 'incorrect cut schema')
        cut, stuck = i < 33, name == 'uncut_mse_stuck'
        valid = i >= CASES.index('valid_stored')
        accessible = i >= CASES.index('command_written') and not stuck
        complete = i >= CASES.index('state_complete') and not stuck
        returned = i >= CASES.index('finish_returned')
        sent = i >= CASES.index('mock_hvc_counted') and not stuck
        require((row['interrupted'], row['boundaries'], row['park_stage'], row['payload_stores']) ==
                (int(cut), i+1 if cut else 27 if stuck else 33, 0 if cut else 135, min(max(i-1, 0), 19)),
                'wrong prefix: '+name)
        require((row['generation'], row['command'], row['state'], row['finish_return'], row['mock_hvc']) ==
                (1 if valid else -1, 0 if accessible else 2, 3 if complete else 2, int(not stuck) if returned else -1,
                 int(sent)), 'wrong publication history: '+name)
        require((row['same_ram_and_config_as_control'], row['efi_retained'], row['retained_bar_reads'],
                 row['efi_cleared'], row['cleared_bar_reads']) ==
                (int(accessible), 0 if accessible else 1, int(accessible), 0 if valid else 3, 1), 'wrong receiver: '+name)
    return {'valid_without_mock_hvc': sum(r['generation'] == 1 and not r['mock_hvc'] for r in cases.values()),
            'same_bytes_without_mock_hvc': [k for k in CASES if cases[k]['same_ram_and_config_as_control']
                                            and not cases[k]['mock_hvc']],
            'same_bytes_before_finish_return': [k for k in CASES if cases[k]['same_ram_and_config_as_control']
                                                and cases[k]['finish_return'] == -1]}


def build(work, pins, generated, cc, cxx, opts):
    for name, digest in host.SOURCES.items():
        data = (host.CORE/name).read_bytes()
        require(apfs.hash_bytes(data) == digest, 'external C source changed')
        (work/Path(name).name).write_bytes(data)
    for path, digest in pins.items():
        data = (ROOT/path).read_bytes()
        require(apfs.hash_bytes(data) == digest, 'other host source')
        if path.startswith('probe/') and Path(path).name not in generated:
            (work/Path(path).name).write_bytes(data)
    for name, text in generated.items():
        (work/name).write_text(text)
    flags = [*opts, *FLAGS]
    prefix = ['xcrun'] if cc == 'clang' else []
    subprocess.run([*prefix, cc, '-std=c11', *flags, '-c', 'sp11_nvme_core.c', 'sp11_power_core.c'],
                   cwd=work, check=True, timeout=30)
    exe = work/'cut'
    subprocess.run([*prefix, cxx, '-std=c++17', *flags, 'test_handoff_cut.cpp', 'sp11_nvme_core.o', 'sp11_power_core.o',
                    '-o', exe], cwd=work, check=True, timeout=30)
    return subprocess.check_output([exe], cwd=work, stdin=subprocess.DEVNULL, timeout=60)


def evidence():
    require(sys.platform == 'darwin' and os.geteuid() != 0, 'non-root macOS host simulation only')
    pins, generated = inputs()
    outputs = []
    for spec in host.BUILDS:
        with tempfile.TemporaryDirectory() as name:
            raw = build(Path(name), pins, generated, *spec)
            validate(decode(raw))
            outputs.append(raw)
    require(len(outputs) == 3 and len(set(outputs)) == 1 and inputs() == (pins, generated), 'unstable controls')
    cases = decode(outputs[0])
    return {'scope': 'Host-only ordered C++ interruption points. Synthetic counters at STOP, no disk or guest.',
            'baseline_sha256': PIN, 'sources': pins, 'sp11_sources': host.SOURCES, 'builds': [list(b) for b in host.BUILDS],
            'common_flags': FLAGS, 'generated': {k: apfs.hash_bytes(v.encode()) for k, v in generated.items()},
            'stdout_sha256': apfs.hash_bytes(outputs[0]), 'cases': cases, 'summary': validate(cases),
            'efi_status': host.RESULTS, 'finish_return': {'-1': 'not yet returned', '0': 'failure', '1': 'success'},
            'same_bytes': 'All 4096 RAM bytes and 12 mock PCI configuration DWORDs vs uncut mock return',
            'efi_cleared': 'Only Command in a private copy set to zero. Not evidence of a real reset.',
            'mock_hvc': 'Counter only. The uncut control returns -1; no PSCI call is issued.',
            'mock_hvc_returns': True, 'hvc_executed': False, 'guest_executed': False, 'physical_power_loss': False,
            'torn_store_simulated': False, 'next_firmware_boot': False, 'media_takeover': False,
            'next_fence_opened': False, 'pre_stop_counters_and_fence_injected': True,
            'writable_cold_resume': False, 'hardware_execution': False, 'usb_staged': False,
            'install_ready': False, 'erase_authorized': False}


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'no input options')
    os.umask(0o077)
    print(json.dumps(evidence(), indent=2, sort_keys=True))
