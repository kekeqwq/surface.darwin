"""Virt only: observe UEFI event groups without splicing different EBS attempts."""
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import denali_timer_pair_tcg as pair
from r0 import require, sha
from sources import ROOT, check

RUNS = (*pair.EFI_RUNS, pair.EFI_REFUSE)
STAGES = ('PRE', 'BEFORE', 'EXIT', 'POST')
HEADER_SHA = '60c8e6fd6aef7360d87e62cc1767a61bbd4f54a792a3c071ba4e2f9425cd8583'
EVENT_SHA = '82bcece35b58915dffacb051a146b4a7de30ce63c6b405f7c8ff0bbf6e46aab8'


def decode(data, rows):
    """Validate RAM samples against the PAIR pixels. Keep attempts separate."""
    require(len(data) == 800, 'wrong NOTIFY trace size')
    active, stray, sequence, accepted = struct.unpack_from('<4Q', data)
    a, b, span = pair.check_rows(rows)
    require(active == stray == 0 and accepted == span & 3 and span & 0x64 == 0x64,
            'unexpected or unfinished notification')
    attempts = []
    ordinal = last_count = 0
    for index in range(3):
        samples = {}
        for stage, name in enumerate(STAGES):
            words = struct.unpack_from('<8Q', data, 32 + (4*index+stage)*64)
            if not any(words):
                continue
            hits, order, context, *raw = words
            ordinal += 1
            require(index < accepted and hits == context == 1 and order == ordinal and
                    raw[2] > last_count and pair.timer(raw), 'invalid NOTIFY point or order')
            last_count = raw[2]
            samples[name] = raw
        if index >= accepted:
            continue
        require('PRE' in samples and ('POST' in samples) == (index+1 == accepted), 'wrong NOTIFY endpoints')
        if index+1 != accepted:
            require('EXIT' not in samples, 'exit witness on failed attempt')
        attempts.append(samples)
    require(ordinal == sequence, 'NOTIFY sequence count mismatch')
    final = attempts[-1]
    pre, post = final['PRE'], final['POST']
    require(pair.timer(pre) == a and pair.timer(post) == b and
            span == pair.row(accepted | 0x64 | (8 if pre[1] == post[1] else 0) |
                             (16 if (pre[0] & 3) == (post[0] & 3) else 0), post[2]-pre[2]),
            'accepted attempt differs from PAIR')
    # Missing notifications are not inferred from the failed attempt. A retry
    # can start after the firmware has already disabled its timer.
    segments = None
    if accepted == 1 and tuple(final) == STAGES:
        segments = [{'from': x, 'to': y, 'count_ticks': final[y][2]-final[x][2],
                     'compare_ticks': final[y][1]-final[x][1]} for x, y in zip(STAGES, STAGES[1:])]
    return {'accepted_attempt': accepted, 'attempts': attempts, 'first_attempt_segments': segments}


def audit_callbacks(obj):
    asm = subprocess.check_output([pair.efi.LLVM/'llvm-objdump', '-dr', '--no-show-raw-insn', obj],
                                  text=True, timeout=10)
    callbacks = asm[asm.index('<on_before>:'):asm.index('<pair_timer>:')]
    context = asm[asm.index('<pair_context>:'):asm.index('<pair_ready>:')]
    require(not re.search(r'\b(?:blr|br|msr|smc|svc|hvc|eret)\b', callbacks+context) and
            re.findall(r'IMAGE_REL_ARM64_BRANCH26\s+(\w+)', callbacks) ==
            ['observe', 'observe', 'pair_context', 'note'] and
            re.findall(r'\bmrs\s+x\d+, (\w+)', context) == ['CurrentEL', 'MPIDR_EL1', 'CNTFRQ_EL0'] and
            re.findall(r'\bmrs\s+x\d+, (\w+)', callbacks) ==
            ['CNTV_CTL_EL0', 'CNTV_CVAL_EL0', 'CNTVCT_EL0', 'CNTV_CVAL_EL0', 'CNTV_CTL_EL0'] and
            re.findall(r'\bmsr\s+([^\n]+)', asm) == ['DAIFSet, #0xf'], 'unexpected NOTIFY callback access')


def inspect(run, name):
    record = pair.inspect(run, name, notify=True)
    audit_callbacks(run/'entry.obj')
    serial = (run/'serial.log').read_bytes()
    witness = b'QEMU NOTIFY: BEFORE + EXIT registered\r\n'
    if name == pair.EFI_REFUSE:
        require(b'QEMU NOTIFY:' not in serial, 'registered before context check')
        return record
    require(serial.count(b'QEMU NOTIFY:') == 1 and serial.endswith(witness +
            b'EFI PAIR: virt RAM prepared; attempting EBS\r\n'), 'missing registration witness')
    trace = decode((run/'notify.bin').read_bytes(), pair.check_exit((run/'pair.bin').read_bytes(), name))
    # These are controls for the pinned virt firmware, not requirements for other implementations.
    expected = [STAGES[:2], STAGES] if name in pair.RETRY_RUNS else [STAGES]
    require([tuple(attempt) for attempt in trace['attempts']] == expected, 'unexpected virt event sequence')
    return {**record, **trace, 'notify_sha256': sha(run/'notify.bin'), 'object_sha256': sha(run/'entry.obj')}


def report(work):
    require(work.parent == ROOT/'build' and work.name.startswith('timer-notify-tcg-') and
            work.stat().st_uid == os.geteuid() and work.stat().st_mode & 0o777 == 0o700, 'private capture only')
    require(sha(ROOT/'probe/test_timer_notify.h') == HEADER_SHA and
            sha(ROOT/'probe/denali_timer_pair.h') == pair.PAIR_HEADER_SHA and
            sha(check('edk2')/'MdePkg/Include/Guid/EventGroup.h') == EVENT_SHA, 'unreviewed NOTIFY input')
    return {'qemu_sha256': pair.QEMU_SHA, 'pair_header_sha256': pair.PAIR_HEADER_SHA,
            'notify_header_sha256': HEADER_SHA, 'event_group_sha256': EVENT_SHA,
            'efi': {name: inspect(work/name, name) for name in RUNS}}


def main():
    qemu, _ = pair.firmware()
    require(os.geteuid() and sha(qemu) == pair.QEMU_SHA, 'non-root and pinned QEMU required')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='timer-notify-tcg-', dir=ROOT/'build'))
    print(work, flush=True)
    for name in RUNS:
        pair.efi_exit(qemu, work/name, name, notify=True)
    result = report(work)
    (work/'verified.json').write_text(json.dumps(result, indent=2)+'\n')
    print('Verified two normal exits, two retries, one frequency refusal; QEMU only.')


if __name__ == '__main__':
    main()
