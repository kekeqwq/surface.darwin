"""Run four fixed, diskless C2 handoffs in TCG, or revalidate the complete recorded observations offline."""
import argparse
import json
import os
import tempfile
from pathlib import Path

import adt
import lease
import span_capture as capture
import span_image as image
import span_trace
from r0 import require
from sources import ROOT

OUT = ROOT/'build/span'
BASELINE = OUT/'recorded'
EVIDENCE = ROOT/'evidence/span-tcg.json'
SUFFIXES = ('-events.log', '-console.log', '.json')


def encode(obj):
    return (json.dumps(obj, indent=2, sort_keys=True)+'\n').encode()


def exercise(out, logs, case, inputs, replay):
    lease.private(logs)
    pcs, data, build = inputs
    events, console, stamp = [logs/(case+suffix) for suffix in SUFFIXES]
    with tempfile.TemporaryDirectory(dir=OUT, prefix='guest-') as directory:
        tmp = Path(directory)
        clean, files = image.stage(tmp, out, case)
        header = image.header(case, pcs, data, clean)
        binary = image.compile_observer(tmp, header)
        if replay:
            capture.command(tmp, case)  # Recreate argv and private vars only. Do not start a guest.
        else:
            raw, serial, ok = capture.capture(tmp, case, files, binary)
            if raw:
                lease.store(events, raw)
            if serial:
                lease.store(console, serial)
            require(ok, 'missing terminal boundary, changed inputs or abnormal TCG exit')
        argv = lease.checked(tmp/'argv.sha256', 64).decode('ascii')
        require(len(argv) == 64 and lease.checked(tmp/'span_points.h', len(header)) == header and
                lease.digest(tmp/'span.bundle') == binary, 'observer or command changed')
    raw, serial = lease.checked(events, capture.LIMIT), lease.checked(console, capture.SERIAL)
    result, observations = span_trace.verify(raw, serial, case, pcs, data, build, clean, files)
    result.update(argv_sha256=argv, observer_sha256=binary, header_sha256=image.digest(header))
    record = {'case': case, 'inputs': files, 'build_sha256': image.digest(encode(build)), 'result': result,
              'events_sha256': image.digest(raw), 'observations': observations}
    expected = encode(record)
    if not replay:
        lease.store(stamp, expected)
    require(lease.checked(stamp, 16384) == expected, 'private trace or provenance mismatch: '+case)
    print(case, 'records:', result['checkpoints'], 'rejected edits:', result['rejected_trace_edits'],
          'unmapped pages:', result.get('aperture_unmapped_pages'), 'observed:', observations or result['returned_to_unixnu'])
    # The private stamp retains the exact per-run counters and trace. Only
    # compare the mandatory checkpoints across independent runs.
    required = {**result, 'required_checkpoints': result['checkpoints']-observations.get('late_cpp', 0),
                'required_trace_edits_rejected': result['rejected_trace_edits']-3*observations.get('late_cpp', 0)}
    for key in ('checkpoints', 'rejected_trace_edits'):
        del required[key]
    return required, clean


def controls(cases, trees):
    require(set(cases) == set(trees) == set(image.CASES), 'require four complete span runs')
    graphic, headless, short, dirty = (cases[k] for k in ('ramfb', 'headless', 'one-slot', 'dirty-slot'))
    reference = trees['ramfb']
    require(reference == trees['headless'] and image.dirty_slot(reference) == trees['dirty-slot'], 'wrong ADT pair')
    nodes = adt.decode(reference)
    nodes['/chosen']['darwinboot-memory-excluded'] = bytes(16)
    require(adt.decode(trees['one-slot']) == nodes, 'one-slot changed unrelated properties')
    require(graphic['observer_sha256'] == dirty['observer_sha256'] and graphic['header_sha256'] == dirty['header_sha256'] and
            graphic['argv_sha256'] == dirty['argv_sha256'] == short['argv_sha256'] != headless['argv_sha256'],
            'control changed EFI observation or machine')
    require(dirty['returned_to_unixnu'] == 'EFI_COMPROMISED_DATA' and not dirty['exit_boot_services'] and
            graphic['final_sha256'] == short['final_sha256'] != headless['final_sha256'] and
            graphic['selection_sha256'] == short['selection_sha256'] and graphic['outside_bytes'] == short['outside_bytes'] and
            graphic['usable_bytes']-short['usable_bytes'] == image.PAGE == short['conservatively_excluded_bytes'] and
            headless['usable_bytes']-graphic['usable_bytes'] == graphic['gop_aperture_bytes'] == 3*image.MIB,
            'wrong control outcome, memory map, GOP or sacrificed page')
    for case in (graphic, headless, short):
        require(case['root_search'] and case['exit_boot_services'] and case['aperture_unmapped_pages'] ==
                case['page_error_stores'] == sum(case['excluded_pages_by_range']), 'inconsistent page counts')


def paths(record, replay):
    require(not (record and replay) and os.geteuid() != 0 and OUT.resolve() == OUT and
            EVIDENCE.resolve() == EVIDENCE, 'non-root, direct paths and a single mode required')
    if record:
        require(not os.path.lexists(BASELINE) and not os.path.lexists(EVIDENCE), 'refuse replacing span evidence')
    else:
        require(EVIDENCE.is_file() and not EVIDENCE.is_symlink(), 'missing span evidence')
    OUT.mkdir(mode=0o700, exist_ok=True)
    lease.private(OUT)
    if replay:
        lease.private(BASELINE)
        return BASELINE
    return Path(tempfile.mkdtemp(dir=OUT, prefix='run-'))


def fingerprint(logs):
    """Bind all four original stamps, including the hashes of unmodified raw logs."""
    lease.private(logs)
    require(set(logs.iterdir()) == {logs/(case+s) for case in image.CASES for s in SUFFIXES}, 'wrong capture set')
    stamps = {}
    for case in image.CASES:
        raw = lease.checked(logs/(case+'.json'), 16384)
        stamp = json.loads(raw)
        require(stamp['case'] == case and stamp['events_sha256'] == image.digest(
                lease.checked(logs/(case+'-events.log'), capture.LIMIT)) and stamp['result']['devices']['console_sha256'] ==
                image.digest(lease.checked(logs/(case+'-console.log'), capture.SERIAL)), 'raw span log changed')
        stamps[case] = image.digest(raw)
    return image.digest(encode(stamps))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('workspace', type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--replay', action='store_true', help='rebuild the observer and check all four original logs')
    group.add_argument('--record', action='store_true', help='publish a complete new run only; never replace a baseline')
    args = parser.parse_args()
    os.umask(0o077)
    logs = paths(args.record, args.replay)
    print('private capture:', logs.name)
    out = args.workspace/'out'
    inputs = image.inputs(out)
    if not args.record:
        require(json.loads(EVIDENCE.read_bytes())['build'] == inputs[2], 'span input drift')
    cases, trees = {}, {}
    for name in image.CASES:
        cases[name], trees[name] = exercise(out, logs, name, inputs, args.replay)
    controls(cases, trees)
    current = fingerprint(logs)
    original = current if args.record or args.replay else fingerprint(BASELINE)
    report = {'build': inputs[2], 'cases': cases, 'recorded_stamps_sha256': original,
              'machine': 'TCG virt GICv3, cortex-a710, 19.2 MHz, 1 vCPU, 1024 MiB',
              'scope': 'Original RELEASE EFI, C2 and TrustCache. Temporary read-only FAT and private firmware variables. '
                       'Three handoffs up to the first root search; one invalid ADT returned to UniXNU. '
                       'No Surface test, DMA safety, durable storage, root authentication or userspace claim.',
              'hardware': False, 'nvme': False, 'root_mounted': False, 'userspace': False}
    content = encode(report)
    if args.record:
        require(not os.path.lexists(BASELINE) and not os.path.lexists(EVIDENCE), 'existing baseline')
        logs.rename(BASELINE)
        with EVIDENCE.open('xb') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
    require(EVIDENCE.read_bytes() == content, 'span evidence drift')
    print('PASS:', 'replayed' if args.replay else 'captured', 'three EFI to C2 handoffs and one pre-EBS refusal; no real hardware')


if __name__ == '__main__':
    main()
