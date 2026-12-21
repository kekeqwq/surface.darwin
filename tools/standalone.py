"""Build the C2 static MH_EXECUTE variant using XNU's own arm64e threaded-starts path.

Modern ld emits DYLD_CHAINED_PTR_ARM64E_KERNEL, while this XNU reads only __thread_starts
for a standalone kernel. Adapt the linker output, not XNU's pointer signing or selftests.
Only locally built standalone inputs with no binds, no collection references and no imports.
"""
import argparse
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

from bootstrap import OBJ, link_argv
from linked import verify_kernel
from r0 import CORE, require, sha

U43 = (1 << 43) - 1
TABLE_SIZE = 4096


def pack_target(target):
    """Inverse of XNU dyld_kernel_fixups.h:rebase_chain's plain 51-bit pointer format."""
    packed = ((target >> 56) << 43) | (target & U43)
    signed = (packed & U43) - ((packed & (1 << 42)) << 1)
    decoded = (packed >> 43) << 56 | (signed & ((1 << 56) - 1))
    require(0 <= target < 1 << 64 and decoded == target, 'target not representable in threaded format')
    return packed


def convert(raw):
    data = bytearray(raw)
    magic, cpu, subtype, kind, count, size, flags = struct.unpack_from('<7I', data)
    require((magic, cpu, subtype, kind) == (0xfeedfacf, 0x100000c, 0xc0000002, 2) and
            flags & 1 and not flags & 0x80000000 and 32 + size <= len(data), 'not a static arm64e kernel')
    pos, segments, fixups, tables = 32, [], [], []
    for _ in range(count):
        cmd, length = struct.unpack_from('<II', data, pos)
        require(8 <= length <= 32 + size - pos and not length % 8, 'bad load command')
        require(cmd not in (0x1d, 0x80000035), 'unexpected code signature or fileset member')
        if cmd == 0x19:
            name, va, mem, fileoff, extent, _, prot, nsec = struct.unpack_from('<16s4Q3I', data, pos + 8)
            require(length == 72 + nsec * 80 and extent <= mem and fileoff + extent <= len(data), 'bad segment')
            segments.append((name.rstrip(b'\0'), va, mem, fileoff, extent, prot))
            for i in range(nsec):
                sec, owner, addr, span, offset = struct.unpack_from('<16s16sQQI', data, pos + 72 + i * 80)
                if sec.rstrip(b'\0') == b'__thread_starts':
                    require(owner == name and name.rstrip(b'\0') == b'__TEXT' and span == TABLE_SIZE and
                            not offset % 4 and offset - fileoff == addr - va and fileoff <= offset and
                            offset + span <= fileoff + extent and data[offset:offset + span] == bytes(span),
                            'thread starts reservation')
                    tables.append(offset)
        elif cmd == 0x80000034:
            require(length == 16, 'fixup command')
            fixups.append((pos, *struct.unpack_from('<II', data, pos + 8)))
        pos += length
    require(pos == 32 + size and len(tables) == len(fixups) == 1 and segments[0][:2] ==
            (b'__TEXT', 0xfffffff007004000), 'incomplete linker layout')
    table, = tables
    (command, off, length), = fixups
    base = segments[0][1]
    require(any(n == b'__LINKEDIT' and start <= off and off + length <= start + extent
                for n, _, _, start, extent, _ in segments) and length >= 28, 'fixup extent')
    version, start, _, _, imports, _, _ = struct.unpack_from('<7I', data, off)
    require(version == imports == 0 and 28 <= start <= length - 4 - 4 * len(segments), 'unexpected fixup imports')
    header = off + start
    nseg, = struct.unpack_from('<I', data, header)
    require(nseg == len(segments), 'fixup segment count')
    heads, locations = [], set()
    auth = plain = 0
    for index, delta in enumerate(struct.unpack_from(f'<{nseg}I', data, header + 4)):
        if not delta:
            continue
        name, va, _, fileoff, extent, prot = segments[index]
        require(not prot & 4 and name in (b'__DATA_CONST', b'__LASTDATA_CONST', b'__KLDDATA', b'__DATA', b'__BOOTDATA'),
                f'unexpected fixup segment {name}')
        info = header + delta
        require(header + 4 + nseg * 4 <= info <= off + length - 22, 'segment fixup header')
        span, page, fmt, rel, maximum, pages = struct.unpack_from('<IHHQIH', data, info)
        require((page, fmt, rel, maximum) == (4096, 7, va - base, 0) and
                22 + pages * 2 <= span <= off + length - info, 'unsupported chained pointer format')
        for num, first in enumerate(struct.unpack_from(f'<{pages}H', data, info + 22)):
            if first == 0xffff:
                continue
            require(first < page and not first % 4, 'unexpected multi-start/unaligned page')
            within = first
            heads.append(rel + num * page + within)
            while True:
                at = fileoff + num * page + within
                # A 4-byte aligned 8-byte pointer may straddle the end of a 4 KiB page.
                require(within < page and at + 8 <= fileoff + extent and
                        not locations.intersection((at - 4, at, at + 4)), 'overlapping/out-of-range chain')
                locations.add(at)
                word, = struct.unpack_from('<Q', data, at)
                require(not word & (1 << 62), 'unexpected chained bind')
                authenticated = word >> 63
                target = base + (word & (0xffffffff if authenticated else U43))
                require(any(addr <= target < addr + mem for _, addr, mem, *_ in segments), 'target outside C2')
                if authenticated:
                    # Both formats use runtimeOffset32, diversity, addrDiv and key. Preserve every bit.
                    auth += 1
                else:
                    require(not ((word >> 43) & 255), 'tagged relative pointer')
                    struct.pack_into('<Q', data, at, (word & ~((1 << 51) - 1)) | pack_target(target))
                    plain += 1
                step = (word >> 51) & 2047
                if not step:
                    break
                require(step >= 2, 'overlapping chain step')
                within += step * 4
    require(auth and plain and len(heads) + 2 <= TABLE_SIZE // 4, 'thread starts count')
    struct.pack_into(f'<{len(heads) + 2}I', data, table, 0, *heads, 0xffffffff)
    # LC_DYLD_CHAINED_FIXUPS no longer describes the plain words. Compact only the commands;
    # file offsets, section VAs and all executed bytes stay at their original locations.
    data[command:pos] = data[command + 16:pos] + bytes(16)
    struct.pack_into('<II', data, 16, count - 1, size - 16)
    return data, {'chain_heads': len(heads), 'authenticated_unchanged': auth, 'plain_reencoded': plain}


def build(out):
    tree = out / 'tree'
    c2 = out / 'c2/mach.development.bcm2837'
    source = verify_kernel(c2, 'c2')
    require(source['format'] == 'chained', 'expected the C2 link input')
    directory = out / 'standalone'
    directory.mkdir(exist_ok=True)
    table = directory / 'thread-starts.bin'
    table.write_bytes(bytes(TABLE_SIZE))
    files = [Path(p) for p in (tree / OBJ / 'link.filelist').read_text().splitlines()]
    args = link_argv(tree, files, c2, 'c2')
    require(args == json.loads((out / 'c2/link.argv.json').read_text()), 'C2 argv drift')
    kernel = directory / c2.name
    args[args.index('-o') + 1] = str(kernel)
    args[args.index('-Wl,-map,' + str(c2.with_suffix('.map')))] = '-Wl,-map,' + str(kernel.with_suffix('.map'))
    args += ['-Wl,-sectcreate,__TEXT,__thread_starts,' + str(table), '-Wl,-sectalign,__TEXT,__thread_starts,0x4']
    (directory / 'link.argv.json').write_text(json.dumps(args, indent=2))
    with (directory / 'link.log').open('w') as log:
        subprocess.run(args, cwd=tree, check=True, stdout=log, stderr=subprocess.STDOUT, timeout=180)
    raw = kernel.read_bytes()
    image, counts = convert(raw)
    (directory / 'chained.macho').write_bytes(raw)
    kernel.write_bytes(image)
    before = sha(kernel)
    seal = tree / 'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(CORE / 'scripts' / seal.name), 'sealer drift')
    env = dict(os.environ, UNIXNU_XNU_ARCH='arm64e', UNIXNU_IOS_VERSION='27.0', UNIXNU_XNU_TARGET='macosx')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=tree, env=env, timeout=90, check=True)
    report = verify_kernel(kernel, 'c2')
    require(report['format'] == 'threaded' and source['linked_archives'] == report['linked_archives'], 'C2 profile')
    report.update(counts, unsealed_sha256=before, input_sha256=source['sha256'])
    (directory / 'verified.json').write_text(json.dumps(report, indent=2) + '\n')
    print('standalone C2', counts, report['sha256'])
    return kernel


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path, help='private bootstrap.py --keep directory')
    print(build(parser.parse_args().workspace.resolve() / 'out'))
