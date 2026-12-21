"""DTB -> two R0 ADTs and two phandle-candidate ADTs, in a temporary lab only."""
import hashlib
import importlib.util
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from r0 import CORE, SP, context, require, sha
from sources import CACHE, git


def decode(blob):
    nodes = {}
    offset = 0

    def read(parent):
        nonlocal offset
        props, children = struct.unpack_from('<II', blob, offset)
        offset += 8
        node = {}
        for _ in range(props):
            key, size = struct.unpack_from('<32sI', blob, offset)
            key = key.rstrip(b'\0').decode('ascii')
            offset += 36
            require(key and key not in node and offset + size <= len(blob), f'bad ADT property {key}')
            node[key] = blob[offset:offset + size]
            offset += (size + 3) & ~3
        name = node['name'].rstrip(b'\0').decode('ascii')
        path = parent + '/' + name if parent is not None else ''
        require(path not in nodes and '/' not in name, 'duplicate ADT path')
        nodes[path] = node
        for _ in range(children):
            read(path)

    read(None)
    require(offset == len(blob), 'trailing/truncated ADT data')
    return nodes


def validate(nodes):
    cpus = [v for k, v in nodes.items() if k.startswith('/cpus/')]
    require(len(cpus) == 12, 'CPU topology')
    for n, cpu in enumerate(cpus):
        require(cpu['reg'] == struct.pack('<I', ((n // 4) << 16) | ((n % 4) << 8)), 'CPU affinity')
        require(cpu['timebase-frequency'] == struct.pack('<I', 19200000), 'counter frequency')
        require(cpu['state'] == (b'running\0' if n == 0 else b'waiting\0'), 'CPU state')
    require(nodes['/psci']['method'] == b'smc\0', 'PSCI')
    chosen = nodes['/chosen']
    require(chosen['dram-base'] == struct.pack('<Q', 0x880000000), 'test base')
    for key in ['dram-size', 'darwinboot-memory-size']:
        require(chosen[key] == struct.pack('<Q', 6 << 30), key)
    require(set(nodes['/chosen/memory-map']) == {'name'}, 'unexpected payload')
    require([k for k in nodes if k.startswith('/arm-io/')] == ['/arm-io/intc'], 'unexpected ADT hardware')
    gic = nodes['/arm-io/intc']
    require(gic['#interrupt-cells'] == struct.pack('<I', 3), 'interrupt cells')
    base = struct.unpack('<QQQ', nodes['/arm-io']['ranges'])[1]
    dist, size, redist, rsize = struct.unpack('<QQQQ', gic['reg'])
    require((base + dist, size, base + redist, rsize) == (0x17000000, 0x10000, 0x17080000, 0x300000), 'GIC reg')
    require(gic['redistributor-stride'] == struct.pack('<Q', 0x40000), 'GIC stride')
    require(gic['interrupts'] == struct.pack('<III', 1, 9, 4), 'GIC interrupt cells')
    handle = gic['phandle']
    require(len(handle) == 4 and handle != bytes(4) and handle == gic['interrupt-parent'] == gic.get('AAPL,phandle'),
            'invalid AAPL,phandle')


def normalized_adt(blob):
    """Redact only the per-boot /chosen seed, never the ADT staged for the loader."""
    seed = decode(blob)['/chosen']['random-seed']
    require(len(seed) == 256 and seed != bytes(256) and blob.count(seed) == 1, 'missing or ambiguous boot entropy')
    return blob.replace(seed, bytes(256), 1)


def pair(generator, path, board):
    # Synthetic non-device identifier. Nothing is staged, logged or persisted from the raw ADT.
    copies = [generator.generate(path, board, unique_chip_id='1', root_policies=False, data=False) for _ in range(2)]
    first, second = map(decode, copies)
    seeds = [n['/chosen'].pop('random-seed') for n in (first, second)]
    require(len(seeds[0]) == len(seeds[1]) == 256 and seeds[0] != seeds[1], 'seed')
    normalized = [normalized_adt(blob) for blob in copies]
    require(first == second and normalized[0] == normalized[1], 'ADT differs outside seed')
    print('ADT bytes / normalized SHA-256:', len(normalized[0]), hashlib.sha256(normalized[0]).hexdigest())
    return first


def expect_invalid(nodes):
    try:
        validate(nodes)
    except ValueError as exc:
        require(str(exc) == 'invalid AAPL,phandle', exc)
    else:
        raise ValueError('invalid provider accepted')


def test(tmp):
    ctx = context(tmp)
    from unixnu import devicetree
    dts = SP / 'dts/sp11_denali.dts'
    blobs = []
    for i in range(2):
        dtb = tmp / f'{i}.dtb'
        run = subprocess.run(['dtc', '-I', 'dts', '-O', 'dtb', '-i', dts.parent, '-o', dtb, dts],
                             check=True, capture_output=True)
        require(not run.stderr, run.stderr)
        blobs.append(dtb.read_bytes())
    require(blobs[0] == blobs[1], 'non-repeatable DTB')
    print('DTB bytes / SHA-256:', len(blobs[0]), sha(dtb))
    before = pair(devicetree, dtb, ctx.board)
    expect_invalid(before)
    rel = 'scripts/unixnu/devicetree.py'
    reference = CACHE / 'phandle'
    require(git(CORE, 'rev-parse', 'HEAD:' + rel) == git(reference, 'rev-parse', 'HEAD^:' + rel), 'generator base')
    # Only this one source file differs from core; do not replace the UniXNU tree.
    spec = importlib.util.spec_from_file_location('unixnu.phandle_candidate', reference / rel)
    candidate = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = candidate
    spec.loader.exec_module(candidate)
    after = pair(candidate, dtb, ctx.board)
    validate(after)
    intc = after['/arm-io/intc']
    handle = intc.pop('AAPL,phandle')
    require(after == before, 'unrelated generator change')
    for invalid in (bytes(4), b'\xff' * 4, handle[::-1]):
        intc['AAPL,phandle'] = invalid
        expect_invalid(after)
    print('PASS: 12 CPU / smc / 19.2 MHz / 6 GiB template; arm-io=intc only;',
          'missing, zero, wrong and swapped handles rejected; candidate resolves to', int.from_bytes(handle, 'little'))


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(tmp).resolve())
