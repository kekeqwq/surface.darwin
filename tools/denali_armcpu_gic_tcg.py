"""Additional QEMU-only tracepoints in the original diskless matching tests. No firmware or board changes."""
import argparse
import json
import os
import shutil
import struct
import tempfile
from pathlib import Path

import adt
import denali_matching_tcg as base
from denali_matching_tcg import CASES, DIST, LOGS, MAP_GIC, WORK, cal, method, trace
from r0 import require, sha

IO_DESC = '__ZN18IOMemoryDescriptor19withPhysicalAddressEyyj'
PRIOR = WORK/'ledger-matching-02_oyu7_'
PIN = 'f75a597920f274e7b8f92363a187051b4119286dbebbf24b596f281dfbf8c142'
MAP_POINTS = {
    'dist.descriptor': (0x4e8, 0x97fc193e), 'dist.object': (0x4ec, 0xaa0003f4),
    'redist.descriptor': (0x4fc, 0x97fc1939), 'redist.object': (0x500, 0xaa0003f6),
    'dist.va': (0x608, 0x529ffd08), 'version.load': (0x610, 0xb9400108),
    'version.value': (0x614, 0x121c0d08), 'version.test': (0x618, 0x7100c11f),
    'version.branch': (0x61c, 0x54000481), 'version.v3': (0x620, 0xf94062e0), 'version.other': (0x6ac, 0x52800013)}
DIST_POINTS = {
    'ctl.load': (8, 0xb9400108), 'ctl.value': (12, 0xf9406c09), 'ctl.first': (0x14, 0xb9000128),
    'ctl.after_first': (0x18, 0xf9406c09), 'ctl.second': (0x38, 0xb9000128), 'ctl.after_second': (0x3c, 0xf9406c08),
    'typer.load': (0x5c, 0xb9400108), 'typer.value': (0x60, 0x531b1109), 'spi.write': (0x88, 0xb900018b)}
EVENTS = tuple('gicv3_'+unit+'_'+op for unit in ('dist', 'redist') for op in ('read', 'badread', 'write', 'badwrite'))
EXTRA = set(MAP_POINTS) | set(DIST_POINTS)


def input_tree(blob):
    tree = adt.decode(blob)
    cpu, gic = tree['/cpus/cpu0'], tree['/arm-io/intc']
    require([n for n in tree if n.startswith('/cpus/')] == ['/cpus/cpu0'] and cpu['reg'] == bytes(4)
            and cpu['device_type'] == b'cpu\0' and gic['compatible'] == b'arm,gic-v3\0', 'other CPU or controller')
    bus, base_pa, extent = struct.unpack('<QQQ', tree['/arm-io']['ranges'])
    d, d_size, r, r_size = struct.unpack('<QQQQ', gic['reg'])
    stride, = struct.unpack('<Q', gic['redistributor-stride'])
    require(d >= bus and r >= d+d_size and r+r_size <= bus+extent and base_pa+extent <= 1 << 64 and
            d_size >= 65536 and all(n % 4096 == 0 for n in (d, r, d_size, r_size)) and
            stride in (0x20000, 0x30000, 0x40000) and r_size >= 0x20000, 'GIC window')
    return base_pa+d-bus, d_size, base_pa+r-bus, r_size, stride


def stage(d, case, baseline, *, descriptors=False):
    require(sha(PRIOR/'verified.json') == PIN and case in CASES, 'other control')
    ref = json.loads((PRIOR/'verified.json').read_bytes())[case]
    require(sha(PRIOR/case/'run.json') == ref['capture']['run.json'], 'other guest')
    rec = base.stage(d, case, baseline)
    require(rec | {'qemu_pid': ref['pid']} == json.loads((PRIOR/case/'run.json').read_bytes()) and
            input_tree((d/'synthetic'/method.TREE).read_bytes()) == (0x8000000, 0x10000, 0x80a0000, 0xf60000, 0x20000),
            'not the pinned virtual machine')
    syms, args = rec['symbols'], rec['argv']
    i = args.index('-dfilter')+1
    require(args[i] == ','.join(f'{pc:#x}+4' for pc in (0x4cb97488, *syms.values())) and
            args[-2:] == ['-icount', 'shift=3,align=off,sleep=on'] and args[2] == 'virt,accel=tcg,gic-version=3' and
            args[args.index('-smp')+1] == '1' and args[args.index('-nic')+1] == 'none', 'other VM filters')
    with base.IMAGE.open('rb') as f:
        for key, extra in ((MAP_GIC, MAP_POINTS), (DIST, DIST_POINTS)):
            for label, (off, insn) in extra.items():
                addr = syms[key]+off
                f.seek(addr-trace.BASE)
                require(struct.unpack('<I', f.read(4))[0] == insn and label not in syms and
                        addr not in syms.values(), 'different instruction or duplicate PC')
                syms[label] = addr
                args[i] += f',{addr:#x}+4'
    if descriptors:
        addr = base.c2.addresses(base.NATIVE, rec['report']['text_delta'], (IO_DESC,))[IO_DESC]
        require(IO_DESC not in syms and addr not in syms.values() and
                addr == syms['dist.descriptor']+(0x97fc193e-0x98000000)*4 ==
                syms['redist.descriptor']+(0x97fc1939-0x98000000)*4, 'unexpected descriptor request')
        syms[IO_DESC] = addr
        args[i] += f',{addr:#x}+4'
    args[-2:-2] = [a for event in EVENTS for a in ('-trace', 'enable='+event)]
    return rec


def create(*, descriptors=False):
    require(os.geteuid() and shutil.disk_usage(WORK).free > 12 << 30, 'private non-root TCG and 12 GiB free')
    baseline = base.qualify()
    prefix = 'ledger-armcpu-map-' if descriptors else 'ledger-armcpu-io-'
    ledger = Path(tempfile.mkdtemp(prefix=prefix, dir=WORK))
    print('ledger', ledger.name, flush=True)
    for case in CASES:
        d = ledger/case
        d.mkdir()
        with tempfile.TemporaryDirectory(dir=WORK) as scratch:
            p = Path(scratch)
            rec = stage(p, case, baseline, descriptors=descriptors)
            rec['qemu_pid'] = method.capture(p, rec)
            require(cal.hashes(p, phase=True) == rec['efi_normalized'], 'changed EFI input')
            for key in LOGS:
                (p/key).rename(d/key)
        with (d/'run.json').open('x') as f:
            json.dump(rec, f, indent=2)
            f.write('\n')
        print(case, sha(d/'run.json'), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--descriptors', action='store_true')
    create(descriptors=parser.parse_args().descriptors)
