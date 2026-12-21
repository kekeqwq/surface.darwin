"""Diskless single-vCPU TCG: fixed Denali HID fixtures, no physical UART, external input or userspace."""
import argparse
import collections
import hashlib
import json
import shutil
import tempfile
from pathlib import Path

import block
import bootstrap
import c2
import gui
import hid_build
import hid_fixture
import pair
from adt import normalized_adt
from hid_build import DEVICE, HID, LATE, PROFILE
from hid_capture import Boundary
from hid_fixture import CASES, vectors
from r0 import require, sha
from sources import ROOT

PROBE = '_sp11_sam_hid_device_probe'
THREAD = '__ZN12_GLOBAL__N_117samHidStartThreadEPvi'
REGISTER = '_sp11_sam_register_hid_sink'
START = '__ZN16SP11SamHidDevice5startEP9IOService'
DESC = '__ZNK16SP11SamHidDevice19newReportDescriptorEPP18IOMemoryDescriptor'
SINKS = tuple('__ZN12_GLOBAL__N_1'+n for n in ('7sinkKeyEPvjjj', '7sinkPtrEPviij', '10sinkScrollEPvii'))
ACTION = '__ZN16SP11SamHidDevice12submitActionEP8OSObjectPvS2_S2_S2_'
EVENT, WITNESS, DELIVERY = '_denali_hid_event', '_denali_hid_witness', '_denali_hid_delivery'
ATTACH, DETACH = '__ZN9IOService6attachEPS_', '__ZN9IOService6detachEPS_'
PUBLISH, WAIT = '__ZN9IOService15registerServiceEj', '__ZN9IOService9waitQuietEy'
SHARED = (ATTACH, DETACH, PUBLISH, WAIT)
HANDLE = '__ZN11IOHIDDevice12handleReportEP18IOMemoryDescriptor15IOHIDReportTypej'
TIMED = '__ZN11IOHIDDevice20handleReportWithTimeEyP18IOMemoryDescriptor15IOHIDReportTypej'
FAMILY = {'handle': HANDLE, 'timed': TIMED, 'init': '__ZN11IOHIDDevice4initEP12OSDictionary',
          'handleStart': '__ZN11IOHIDDevice11handleStartEP9IOService', 'publish': '__ZN11IOHIDDevice17publishPropertiesEP9IOService',
          'interface': '__ZN11IOHIDDevice15createInterfaceEj', 'conforms': '__ZN11IOHIDDevice10conformsToEjj',
          'open': '__ZN11IOHIDDevice10handleOpenEP9IOServicejPv', 'close': '__ZN11IOHIDDevice11handleCloseEP9IOServicej'}
CODEC = ('_sam_parser_init', '_sam_parser_push', '_sam_parser_next', '_sam_parser_flush', '_sam_command_decode',
         '_sam_build_ack', '_cover_report', '_cover_release', '_sam_kbd_decode', '_sam_ptr_decode', '_sam_ptp_decode',
         '_sam_kbd_release_all')
NEVER = ('__ZN21SP11SamTrackpadDevice5startEP9IOService', '__ZN12_GLOBAL__N_110sinkPtpRawEPvPKhm',
         '__ZN16SP11SamHidDevice4stopEP9IOService', '_sam_mt2_feed_ptp', '_sam_build_command', '_IOSetRecoveryBoot',
         '_PEHaltRestart', '_devfs_kernel_mount', '_bsdinit_task', '_load_init_program', '_sam_s2_enable_clock_64mhz',
         '_sam_mt2_init', '_sam_mt2_handle_get_report', '_sam_mt2_handle_set_report', '_sam_build_nak')
POINTS = (PROBE, THREAD, LATE, REGISTER, START, DESC, *SINKS, ACTION, EVENT, WITNESS, *FAMILY.values(),
          *CODEC, *NEVER, pair.LOAD, DELIVERY)


def checkpoints(out, stage):
    kernel = out/PROFILE/'mach.development.bcm2837'
    symbols = c2.addresses(kernel, stage['text_delta'], (*POINTS, *SHARED))
    # Original kext targets stay at their fileset VAs; the native entry veneers are relocated.
    external = hid_build.targets(out)
    symbols.update({'kc.'+key: external[name] for key, name in FAMILY.items()})
    meta = gui.inputs()['hid-device']
    table = bootstrap.object_vtable(hid_build.members(out)[0], f'__ZTV{len(DEVICE)}{DEVICE}', len(meta['slots']))
    index, = (i for i, (name, _) in enumerate(table) if name == START)
    symbols['kc.start'] = int(meta['slots'][index][0], 16)+int(meta['collection_slide'], 16)
    require(len(symbols) == len(set(symbols.values())), 'HID checkpoint alias')
    return symbols


def submissions(rows, device, client, endpoint):
    """For each synthetic callback verify the command gate, real kext, pool buffer and exact report result."""
    _, events, reports = vectors()
    relevant = [r for r in rows if r[0] in (*SINKS, ACTION, HANDLE, TIMED, 'kc.handle', 'kc.timed', DELIVERY, WITNESS) or
                r[0] == EVENT and r[1][0] == 4]
    pool, pos, submitted = [], 0, 0
    def take(name):
        nonlocal pos
        require(pos < len(relevant) and relevant[pos][0] == name, 'unexpected HID order at '+str(pos)+': expected '+name)
        pos += 1
        return relevant[pos-1][1]
    for i, (kind, a, b, c) in enumerate(events, 1):
        actual = take(SINKS[kind-1])
        want = (a, b) if kind == 3 else (a, b, c)
        require(actual[0] == device and tuple(n & 0xffffffff for n in actual[1:1+len(want)]) ==
                tuple(n & 0xffffffff for n in want), 'not the expected synthetic transition')
        if kind == 3 and events[i-2][0] != 3:
            continue  # The first half-detent accumulates without a HID report.
        packet = reports[submitted]
        gate = take(ACTION)
        require(gate[0] == device and gate[1] and gate[2] == len(packet) and gate[3:5] == (0, 0), 'HID command gate')
        native, real = take(HANDLE), take('kc.handle')
        buf = real[1]
        require(buf and native[:4] == real[:4] == (device, buf, 0, 0), 'IOHIDDevice::handleReport binding or options')
        timestamped, timed = take(TIMED), take('kc.timed')
        require(timed[1] and timestamped[:5] == timed[:5] == (device, timed[1], buf, 0, 0), 'timed report binding')
        require(take(DELIVERY) == (client, timed[1], buf, 0, packet[0], endpoint), 'wrong interrupt delivery')
        require(take(WITNESS)[:4] == (device, buf, len(packet), 0) and
                take(EVENT) == (4, submitted+1, len(packet), 0, 1, i), 'report bytes, status, owner or length')
        pool.append(buf)
        submitted += 1
    require(pos == len(relevant) and submitted == len(reports) and len(set(pool[:8])) == 8 and
            pool[8:] == pool[:-8], 'unexpected report, loss or pool reuse')
    return submitted


def reception(rows, corrupt, wire_address):
    """Every push is followed by a full drain. Each completed SEQ frame has one in-memory ACK."""
    frames, events, _ = vectors()
    stream = [(n, a) for n, a in rows if n in (*CODEC, *SINKS)]
    seq = iter(stream)
    def take(name):
        actual, args = next(seq, (None, None))
        require(actual == name, f'expected {name} not {actual} in SAM receiver')
        return args
    parser, buf, cap, limit = take('_sam_parser_init')[:4]
    require(parser and buf and parser != buf and (cap, limit) == (1024, 512), 'SAM parser initialization')
    state = sink = None
    size = sum(len(f[0]) for f in frames)
    index = consumed = transitions = 0
    for offset in range(0, size, 13):
        length = min(13, size-offset)
        require(take('_sam_parser_push')[:3] == (parser, wire_address+offset, length), 'wrong memory stream or fragment')
        require(take('_sam_parser_next')[0] == parser, 'wrong SAM parser')
        # Even the shortest message is longer than a single fragment.
        wire, ack, status, end = frames[index]
        if offset+length < consumed+len(wire):
            continue
        consumed += len(wire)
        index += 1
        if corrupt:
            continue
        if ack:
            reply = take('_sam_build_ack')
            require(reply[0] and reply[1:3] == (len(ack), wire[5]) and reply[3], 'wrong ACK capacity or sequence')
        command = take('_sam_command_decode')
        require(command[:2] == (buf+8, len(wire)-10) and all(command[2:5]), 'SAM payload length or storage')
        report = take('_cover_report')
        if state is None:
            state, sink = report[:2]
        require(state and sink and report[:5] == (state, sink, command[2], buf+16, len(wire)-18), 'SAM report slice')
        rid = wire[16]
        if status == 1 and rid in (1, 2, 4):
            decoder = take({1: '_sam_kbd_decode', 2: '_sam_ptr_decode', 4: '_sam_ptp_decode'}[rid])
            require({1: decoder[0] == state and decoder[2] == 8, 2: decoder[:2] == (buf+16, 4),
                     4: decoder[0] != state and decoder[2] == 15}[rid], 'wrong report adaptation')
        for kind, *_ in events[transitions:end]:
            take(SINKS[kind-1])
        transitions = end
        require(take('_sam_parser_next')[0] == parser, 'missing drain after report')
    require(index == len(frames) and consumed == size and take('_sam_parser_flush')[0] == parser, 'missing flush')
    for i in range(2):
        release = take('_cover_release')
        if state is None:
            state, sink = release[:2]
        require(state and sink and release[:2] == (state, sink) and take('_sam_kbd_release_all')[0] == state,
                'release from a different input device')
        if not corrupt and not i:
            for kind, *_ in events[transitions:]:
                take(SINKS[kind-1])
    require(next(seq, None) is None, 'late SAM events')


def lifecycle(rows, device, provider, client, endpoint):
    require(len({0, device, provider, client, endpoint}) == 5, 'HID identity')
    # IOService::probeCandidates may attach and discard a temporary child whose address the allocator
    # reuses for our new IOService. Check those probes in balance, not as part of the later client lifetime.
    def position(name, tag=None):
        hits = [i for i, (n, a) in enumerate(rows) if n == name and (tag is None or a[0] == tag)]
        require(len(hits) == 1, 'missing or repeated '+name)
        return hits[0]
    start, create, ready, closed = (position('kc.init'), position('kc.interface'), position(EVENT, 8), position(EVENT, 10))
    require(start < create < ready < closed, 'HID creation / close order')
    pending = set()
    own = []
    for i, (n, a) in enumerate(rows):
        if n not in SHARED or i <= start:
            continue
        obj, parent = a[:2]
        if n in (ATTACH, DETACH) and parent == device and obj != endpoint:
            require(obj and i < ready and (obj in pending) == (n == DETACH), 'unbalanced or late HID probe')
            if n == ATTACH:
                pending.add(obj)
            else:
                pending.remove(obj)
        if obj == device or obj == endpoint and i > create or obj == client and i > ready:
            own.append((n, (obj, parent)))
            if obj == client:
                require((n == ATTACH and i < position('kc.open')) or (n == DETACH and i > closed), 'client lifetime')
            if obj == endpoint:
                require(i < ready, 'late interface registration')
    require(not pending and own == [(ATTACH, (device, provider)), (PUBLISH, (device, 0)), (WAIT, (device, 5000000000)),
                    (ATTACH, (endpoint, device)), (PUBLISH, (endpoint, 8)), (ATTACH, (client, endpoint)),
                    (DETACH, (client, endpoint))], 'device / interface / client attach or registration: '+str(own))
    def calls(key, count):
        actual = [a[:count] for n, a in rows if n == 'kc.'+key]
        require(actual == [a[:count] for n, a in rows if n == FAMILY[key]], 'HID binding for '+key)
        return actual
    require(calls('init', 2) == [(device, 0)] and calls('handleStart', 2) == [(device, provider)] and
            calls('publish', 2) == [(device, provider), (device, 0)] and calls('interface', 2) == [(device, 0)] and
            calls('conforms', 3) == [(device, 1, 2), (device, 1, 6)] and calls('open', 3) == [(device, client, 0)] and
            calls('close', 3) == [(device, client, 0)], 'HID lifecycle arguments or bindings')
    observed = {PROBE, THREAD, pair.LOAD, LATE, START, DESC, REGISTER, '_sam_parser_init', '_sam_parser_flush',
                '_cover_release', 'kc.start', *('kc.'+key for key in FAMILY if key not in ('handle', 'timed'))}
    phase = [a[0] if n == EVENT else n for n, a in rows if n in observed or n == EVENT and a[0] != 4]
    require(phase == [PROBE, THREAD, pair.LOAD, 1, pair.LOAD, LATE, 'kc.init', START, 'kc.start', 'kc.handleStart', DESC,
                      'kc.conforms', 'kc.publish', 'kc.publish', 'kc.conforms', REGISTER, 'kc.interface', 8, 'kc.open', 9,
                      2, 3, '_sam_parser_init', '_sam_parser_flush', '_cover_release', '_cover_release', 5, 6, 7,
                      'kc.close', 10], 'HID lifecycle: '+str(phase))


def validate(case, rows, strings, wire_address):
    require(case in CASES, 'unknown HID fixture')
    enabled, corrupt = case != 'disabled', case == 'bad-crc'
    names = [n for n, _ in rows]
    def rec(name):
        return [a for n, a in rows if n == name]
    require(not set(NEVER).intersection(names) and names.count(PROBE) == 1 and
            names.index('_IOKitBSDInit') < names.index(PROBE) < names.index('_IOFindBSDRoot'), 'wrong HID startup or fallback')
    require(strings == ([HID, 'com.apple.driver.AppleMultitouchDriver'] if enabled else []), 'kext requests')
    if not enabled:
        require(not set(names).intersection(set(POINTS)-{PROBE, pair.LOAD}) and not any(n.startswith('kc.') for n in names),
                'disabled bridge started')
        return {'case': case, 'registered': False, 'reports': 0}
    seq = [r for r in rec(EVENT) if r[0] != 4]
    require([r[0] for r in seq] == [1, 8, 9, 2, 3, 5, 6, 7, 10] and all(len(rec(n)) == 1 for n in
            (START, 'kc.start', DESC, REGISTER)), 'incomplete HID initialization or test')
    endpoint, client = seq[1][4], seq[2][1]
    dev, provider = rec(START)[0][:2]
    require(rec('kc.start')[0][:2] == (dev, provider) and rec(DESC)[0][0] == dev and rec(REGISTER)[0][0],
            'HID or provider identity')
    lifecycle(rows, dev, provider, client, endpoint)
    frames, events, reports = vectors()
    size = sum(len(row[0]) for row in frames)
    total = 0 if corrupt else len(frames)
    ack = 0 if corrupt else sum(bool(row[1]) for row in frames)
    count = 0 if corrupt else len(reports)
    require(seq == [(1, 208, 208, 1, 2 if corrupt else 1, 0), (8, 0, 22, 22, endpoint, 1),
                    (9, client, 1, 1, 1, 9), (2, dev, provider, 1, 163, 1), (3, 0x45e, 0x9c0, 9, 1, 1),
                    (5, total, ack, 0 if corrupt else len(events), 0, 0), (6, count, 0, count, size, size if corrupt else 0),
                    (7, ack, total-ack, len(frames)-total, 0, 0), (10, count, 0, 0, 1, 1)],
            'HID registry, descriptor, dispatch or teardown: '+str(seq))
    reception(rows, corrupt, wire_address)
    if corrupt:
        require(not any(rec(n) for n in (*SINKS, ACTION, HANDLE, TIMED, 'kc.handle', 'kc.timed', DELIVERY, WITNESS, '_sam_kbd_decode',
                                         '_sam_ptp_decode', '_sam_ptr_decode')) and len(rec(EVENT)) == len(seq), 'bad CRC delivered')
    else:
        require(submissions(rows, dev, client, endpoint) == count, 'wrong accepted count')
    return {'case': case, 'registered': True, 'input_frames': total, 'crc_rejections': len(frames)-total,
            'input_bytes': seq[6][4], 'skipped_bytes': seq[6][5], 'fragments': len(rec('_sam_parser_push')),
            'delivered_by_id': {f'{rid:02X}': sum(r[4] == rid for r in rec(DELIVERY)) for rid in (5, 6, 26)},
            'acks_checked_in_memory': ack, 'transitions': seq[5][3], 'reports': count, 'report_failures': seq[6][2],
            'interface_callbacks': seq[8][1], 'interface_matched': True, 'client_closed': True,
            'pool_buffers_used': 0 if corrupt else 8, 'explicit_release_checks': 2, 'descriptor_bytes': seq[3][4]}


def exercise(out, case, *, replay=False, single=False):
    prefix = 'hid-'+('single-' if single else '')+case
    stamp, console, trace = (ROOT/'build'/(prefix+s) for s in ('.json', '-console.log', '-trace.log'))
    with tempfile.TemporaryDirectory(prefix='denali-hid-') as w:
        tmp = Path(w).resolve()
        stage = c2.stage(tmp, out, True, hid_case=case)
        require(stage['profile'] == PROFILE and stage['branches'] == 69 and stage['adt_keys'] == ['TrustCache'] and
                ' rd=' not in stage['args'] and not (tmp/'mock.raw').exists(), 'unexpected diskless HID inputs')
        symbols = checkpoints(out, stage)
        if replay:
            log, cpu = console.read_text(), trace.read_text()
        else:
            log, cpu = c2.trace(tmp, symbols, False, prefix, 'cortex-a710')
        adt = (tmp/'synthetic/EFI/UniXNU/Payloads/kernel.macho.adt').read_bytes()
        boundary = Boundary(symbols, prefix)
        require(boundary.feed(cpu.encode('ascii')) and not boundary.fatal, 'incomplete or fatal HID capture')
        inputs = {'staged': stage, 'console': sha(console), 'trace': sha(trace), 'capture': 'kqueue-hmp-v1',
                  'normalized_adt': hashlib.sha256(normalized_adt(adt)).hexdigest()}
        require('pci_nvme_' not in cpu and 'DARWINBOOT: video base=0x0 display=0 row=0 width=0 height=0 depth=0' in log,
                'unexpected device in headless HID test')
        cpu = block.unique_entries(cpu)
        observed = c2.verify(log, cpu, stage, symbols)
        rows = pair.parse(cpu, symbols)
        print('HID events:', [r for n, r in rows if n == EVENT and r[0] != 4])
        print('calls:', collections.Counter(n for n, _ in rows if n in POINTS or n.startswith('kc.')))
        raw = (out/(PROFILE+'-fileset')/'kernel.macho').read_bytes()
        require(hashlib.sha256(raw).hexdigest() == stage['sha256'], 'HID fileset drift')
        def string(addr):
            pos = addr-int(stage['base'], 16)
            require(0 <= pos < len(raw), 'non-static kext argument')
            return raw[pos:raw.index(b'\0', pos, pos+256)].decode('ascii')
        for name, args in rows:
            if name == '_panic':
                print('unexpected panic:', string(args[0]))
        c2.check_runtime(cpu, None, stage, symbols, observed, None)
        streams = hid_fixture.wire_images(vectors()[0])
        require(all(raw.count(s) == 1 for s in streams), 'missing, altered or duplicated input stream')
        address = int(stage['base'], 16)+raw.index(streams[case == 'bad-crc'])
        result = validate(case, rows, [string(r[0]) for n, r in rows if n == pair.LOAD], address)
        if replay:
            require(json.loads(stamp.read_text()) == inputs, 'HID trace provenance')
        else:
            stamp.write_text(json.dumps(inputs, indent=2)+'\n')
        print('verified', result)
        return result, inputs


def controls(metas):
    require(len(metas) == len(CASES) and len({meta['normalized_adt'] for meta in metas}) == 1, 'HID ADT mismatch')
    base = metas[0]['staged']
    for case, meta in zip(CASES, metas, strict=True):
        args = c2.ARGS+' sam-legacy-mouse=1 tcghid='+('2' if case == 'bad-crc' else '1')
        if case != 'disabled':
            args += ' sp11-sam-hid=1'
        require(meta['staged'] == {**base, 'args': args}, 'only the expected HID arguments may differ')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--case', choices=CASES)
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    require(not (args.replay and (args.build or args.case or args.record)) and not (args.case and args.record),
            'only record a complete fresh run')
    out = args.workspace.resolve(strict=True)/'out'
    require(shutil.disk_usage(out).free > 10*2**30, 'less than 10 GiB free; stop')
    hid_build.inputs(out)
    host = hid_fixture.host()
    if args.build:
        hid_build.build(out)
    report = hid_build.audit(out)
    if args.build and not (args.case or args.record):
        return
    if args.case:
        exercise(out, args.case, single=True)
        return
    runs = [exercise(out, case, replay=args.replay) for case in CASES]
    controls([m for _, m in runs])
    report.update(host=host, cases=[result for result, _ in runs], stop='root search and test completion + 3 s; QEMU monitor',
                  bridge={'vid_pid': '045E:09C0', 'input_bytes': {'05': 9, '06': 3, '1A': 8}, 'transport': 'Serial'},
                  physical_bus=False, desktop=False,
                  scope='Synthetic reports through IOHIDDevice to a private in-kernel IOHIDInterface client in TCG. '
                        'No physical SAM, live user input, '
                        'desktop, gesture driver or actual detach detection.')
    text = json.dumps(report, sort_keys=True, indent=2)+'\n'
    evidence = ROOT/'evidence/hid-tcg.json'
    if args.record:
        evidence.write_text(text)
    require(evidence.read_text() == text, 'HID evidence drift')
    print('PASS: synthetic Denali Type Cover through real IOHIDDevice; no UART or user input')


if __name__ == '__main__':
    main()
