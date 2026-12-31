"""Host-only STOP → receipt → preflight → PE/FINISH. Never stage a guest or open a disk."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import commit
import virt_preflight as trial
from r0 import require, sha
from sources import CACHE, ROOT
from virt_preflight import PROBE, apfs, fb, ticket

CORE = CACHE/'sp11/unixnu/sp11'
SOURCES = {
    'drivers/nvme/sp11_nvme_core.c': '6d341c945abe45e3984d48227341b6c2f7605ba6db1b291ca40402af6b208d3d',
    'drivers/nvme/sp11_nvme_core.h': 'c35b9fd3dc6640a6d8bb6c5e3fd269df6776f2381e0b3711a47ea3675165516a',
    'include/sp11_hw_map.h': 'c70d0338d15036b6616aa38a0d22b9c9742fa5cd64dd102af5b79186b2745220',
    'drivers/power/sp11_power_core.c': '90ec3144d311fb7dec15e385c9581484eb31654939e586b55d0b6095b3d8d3d3',
    'drivers/power/sp11_power_core.h': 'b1869c76674e570eb80899f669817fafc5735d86763de9a6fc5cb748d656cee4',
}


def fragments():
    # Only compile the original function bodies. The host has no IOKit, VFS, assembler HVC or syscall entry.
    trial.supervisor_source()
    text = (PROBE/'virt_commit.cpp').read_text()
    marker = '__attribute__((noinline,used)) void denali_commit_event(unsigned kind, unsigned a, unsigned b, unsigned c) {'
    observed = apfs.substitute(text, marker, 'void cycle_observe(unsigned, unsigned, unsigned, unsigned);\n'+marker+
                               '\n    cycle_observe(kind, a, b, c);')
    source = trial.controller_source(ticket.controller(observed))
    stop = source[source.index('extern "C" void denali_commit_stop(void) {'):]
    store = source[source.index('struct Locked {'):source.index('unsigned inspect(')]
    power = fb.power()
    require(apfs.hash_bytes(power.encode()) == '494140ecdc0b7d6b1067cce16e80823dc542750e7c22bb75b25510c1e359972a',
            'different PE dispatch')
    observe = power[power.index('#include "virt_feedback.inc"'):power.index('static __attribute__((noinline)) int32_t')]
    action = power[power.index('static __attribute__((noinline)) int\ncycle_invoke'):power.index(
        'static __attribute__((noinline)) void\ncycle_install')]
    bus = (PROBE/'virt_data.cpp').read_text()
    require(apfs.hash_bytes(bus.encode()) == '9f03b6461328dc5a1b702a6d773727a702777cc57ece8cd887f21886364682ff',
            'different GPT reader')
    tables = apfs.substitute(bus[bus.index('bool same('):bus.index('unsigned inspect(')],
                             'count > Lbas', 'count > sizeof(scratch)/512')
    event = source[source.index(marker):source.index('\n}\nnamespace {')]
    loader = (PROBE/'virt_ticket_efi.inc').read_text()
    require(apfs.hash_bytes(loader.encode()) == ticket.PROBES['virt_ticket_efi.inc'], 'changed ticket EFI reader')
    return {'host_store.inc': tables+store+'\n'+event+'\n'+stop, 'host_observe.inc': observe, 'host_action.inc': action,
            'host_efi.inc': loader[loader.index('STATIC EFI_STATUS\nTcgReadTicket'):]}


def fixture():
    # No APFS contents. One nonzero synthetic block, independent of the restart guest's random file.
    primary, backup = commit.tables()
    digest = hashlib.sha256
    require((digest(primary).hexdigest(), digest(backup).hexdigest()) == (
        '8fdd32bb3b183f27044a26035fc19ac5d8b06ed38062878bd17385952799c74a',
        '4326542aa8188a2c2e5c3f227b6deece8d9389011defe3a861dfd312e537c897'), 'wrong GPT fixture')
    empty, final = digest(), digest()
    page = bytes(4096)
    for k in range(8194):
        empty.update(page)
        final.update(b'\xa5'*4096 if k == 178 else page)
    arrays = {'primary': primary, 'backup': backup, 'primary_hash': digest(primary).digest(),
              'backup_hash': digest(backup).digest(), 'blank_hash': empty.digest(), 'expected_next': final.digest()}
    return ''.join('static const uint8_t '+name+'[] = {'+','.join(map(str, value))+'};\n' for name, value in arrays.items())


CASES = ('clean', 'flush_eio', 'wrong_cid', 'flush_timeout', 'bad_primary_gpt', 'last_read_eio', 'bad_page', 'bad_tail',
         'busy_changed_before_stop', 'revoke_mse_stuck', 'stop_timeout', 'bus_master_stuck', 'flush_eio_stop_timeout',
         'flush_eio_bus_master_stuck', 'preflight_copyout_error', 'still_mounted', 'late_scratch', 'late_ram_error',
         'late_not_ready', 'late_busy_magic', 'late_busy_tail', 'late_command', 'late_sticky_error', 'finish_mse_stuck')
FIELDS = ('index', 'submitted', 'completed', 'successful_reads', 'successful_flushes', 'last_status', 'driver_dead',
          'stopped', 'ticket_at_stop', 'command_at_stop', 'public_status', 'queries', 'refusals', 'park_stage',
          'reboot_requests', 'finish_calls', 'mock_hvc', 'final_command', 'ram_generation', 'efi_unchanged', 'efi_cleared')
RESULTS = ['success', 'unsupported', 'device_error', 'compromised_data']
BUILDS = [('cc', 'c++', ['-O0']), ('cc', 'c++', ['-O2']),
          ('clang', 'clang++', ['-O1', '-fsanitize=address,undefined', '-fno-sanitize-recover=all'])]


def decode(raw):
    lines = raw.decode('ascii').splitlines()
    require(len(lines) == len(CASES)+1 and lines[-1] ==
            'host only: 24 scenarios, 1 mock HVC, 1 valid page without HVC', 'incomplete host controls')
    rows = {}
    for i, name in enumerate(CASES):
        values = [int(k) for k in lines[i].split()]
        require(len(values) == len(FIELDS) and values[0] == i and lines[i] == ' '.join(map(str, values)),
                'wrong host case or row format')
        row = dict(zip(FIELDS[1:], values[1:], strict=True))
        for k in ('efi_unchanged', 'efi_cleared'):
            require(row[k] in range(len(RESULTS)), 'unknown mock EFI result')
            row[k] = RESULTS[row[k]]
        rows[name] = row
    return rows


def validate(rows):
    require(set(rows) == set(CASES), 'incomplete host matrix')
    for name in CASES:
        row = rows[name]
        require(set(row) == set(FIELDS[1:]) and all(type(row[k]) is int for k in FIELDS[1:-2]), 'host result schema')
        # The mock supplies responses, not PE, receipt, or EFI decisions. Check each layer separately.
        eio = name.startswith('flush_eio') or name == 'revoke_mse_stuck'
        fatal = name in ('wrong_cid', 'flush_timeout')
        flushed = not (eio or fatal)
        late_read = name == 'last_read_eio'
        n = {'bad_primary_gpt': 2, 'bad_page': 9, 'busy_changed_before_stop': 1}.get(name, 260 if flushed else 1)
        status = 0x280 if eio else 0x281 if late_read else 0
        require((row['submitted'], row['completed'], row['successful_reads'], row['successful_flushes'],
                 row['last_status'], row['driver_dead']) == (n, n-(name == 'flush_timeout'), n-1-late_read,
                                                            int(flushed), status, int(fatal)), 'driver result: '+name)
        quiesced = not name.endswith(('stop_timeout', 'bus_master_stuck'))
        bad = not flushed or late_read or name.startswith('bad_') or name == 'busy_changed_before_stop'
        revoked = bad and quiesced and name not in ('busy_changed_before_stop', 'revoke_mse_stuck')
        state = 5 if revoked else 6 if bad else 2
        public = 0 if not quiesced else 3 if bad else 2
        require((row['stopped'], row['ticket_at_stop'], row['command_at_stop'], row['public_status']) ==
                (int(quiesced), state, 0 if revoked else 2, public), 'unexpected STOP or revocation: '+name)
        request = public == 2 and name not in ('preflight_copyout_error', 'still_mounted')
        finish = request and name not in ('late_scratch', 'late_ram_error', 'late_not_ready')
        valid = name in ('clean', 'finish_mse_stuck')
        require((row['queries'], row['refusals'], row['park_stage'], row['reboot_requests'], row['finish_calls'],
                 row['mock_hvc']) == (2 if not quiesced else 4 if request else 5, 2*int(quiesced and not request),
                                      138 if not quiesced else 135 if request else 0, int(request), int(finish),
                                      int(name == 'clean')), 'unexpected policy decision: '+name)
        command = 0 if revoked or name == 'clean' else 3 if name == 'late_command' else 2
        result = 'success' if valid else 'compromised_data'
        require((row['final_command'], row['ram_generation'], row['efi_unchanged'], row['efi_cleared']) ==
                (command, 1 if valid else -1, 'unsupported' if command else result, result),
                'unexpected retained-page result: '+name)


def evidence():
    require(sys.platform == 'darwin' and os.geteuid() != 0, 'non-root macOS host control only')
    inputs = fragments() | {'host_fixture.h': fixture()}
    pins = {str(p.relative_to(ROOT)): sha(p) for p in (Path(__file__).resolve(), PROBE/'test_preflight_chain.cpp',
            PROBE/'test_preflight_loader.inc', PROBE/'virt_commit.cpp', PROBE/'virt_data.cpp', ROOT/'tools/virt_preflight.py',
            ROOT/'tools/virt_feedback.py', ROOT/'tools/virt_ticket.py', ROOT/'tools/commit.py')}
    pins.update({'probe/'+k: v for k, v in (trial.HEADERS | ticket.PROBES).items()})
    outputs = []
    for cc, cxx, opts in BUILDS:
        prefix = ['xcrun'] if cc == 'clang' else []
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            for path, pin in SOURCES.items():
                body = (CORE/path).read_bytes()
                require(hashlib.sha256(body).hexdigest() == pin, 'different SP11 source: '+path)
                (work/Path(path).name).write_bytes(body)
            for path, text in inputs.items():
                (work/path).write_text(text)
            for path, pin in pins.items():
                body = (ROOT/path).read_bytes()
                require(hashlib.sha256(body).hexdigest() == pin, 'different input: '+path)
                if path.startswith('probe/'):
                    (work/Path(path).name).write_bytes(body)
            flags = [*opts, '-UNDEBUG', '-Wall', '-Wextra', '-Werror']
            subprocess.run([*prefix, cc, '-std=c11', *flags, '-c', 'sp11_nvme_core.c', 'sp11_power_core.c'],
                           cwd=work, check=True, timeout=30)
            exe = work/'chain'
            subprocess.run([*prefix, cxx, '-std=c++17', *flags, 'test_preflight_chain.cpp', 'sp11_nvme_core.o',
                            'sp11_power_core.o', '-o', exe], cwd=work, check=True, timeout=30)
            output = subprocess.check_output([exe], cwd=work, stdin=subprocess.DEVNULL, timeout=45)
            validate(decode(output))
            outputs.append(output)
    require(len(outputs) == 3 and len(set(outputs)) == 1 and all(sha(ROOT/p) == h for p, h in pins.items()),
            'host control drift')
    return {'scope': 'macOS host mock only: synthetic counters at STOP, no preceding writes executed',
            'controller_source_sha256': trial.CONTROLLER, 'supervisor_source_sha256': trial.USER_SOURCE,
            'sources': pins, 'sp11_sources': SOURCES, 'builds': [list(b) for b in BUILDS], 'stdout_sha256': apfs.hash_bytes(outputs[0]),
            'generated': {k: apfs.hash_bytes(v.encode()) for k, v in inputs.items()}, 'cases': decode(outputs[0]),
            'stop_counters_injected': {'writes': 34, 'reads': 297, 'flushes': 2, 'next_cid': 338},
            'ticket_at_stop': {'2': 'candidate', '5': 'revoked', '6': 'uncertain'},
            'efi_unchanged': 'Original TcgWarm on a copy of final mock PCI configuration and BAR contents',
            'efi_cleared': 'Independent counterfactual: force Command=0 on the copy and retain identical RAM',
            'mock_hvc_returns': True, 'performed_reset': False, 'guest_executed': False, 'apfs_mounted': False,
            'surface_executed': False, 'usb_staged': False, 'install_ready': False, 'erase_authorized': False}


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'no input options')
    print(json.dumps(evidence(), indent=2, sort_keys=True))
