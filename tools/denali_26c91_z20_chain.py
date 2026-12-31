"""Z20: fix the Z19 frame-pointer walk and show pmap->max.

Z19 displayed the pmap illegal-VA panic arguments on Surface:
  MAP VA 00000073FA000000 PMAP FFFFFFF4D7AC06A0 U HIGH
but CHAIN and CHAIN2 were empty. The Z19 walk required a stack address at
or above 0xfffffff000000000; arm64 kernel stacks are allocated from
kernel_map, which starts at 0xffffffe000000000 (VM_MIN_KERNEL_ADDRESS), so
the first frame was rejected.

Z20 changes only the display hook:
  row 2: MAP VA <va> PMAP <pmap> K|U MAX <pmap->max> ZERO|LOW|HIGH|OTHER
  row 3: CHAIN <first 8 kernel return-address offsets>, or when the chain is
         still empty: CHAIN FP <x29> NEXT <fp[0]> LR <fp[1] masked>
  row 4: CHAIN2 <next 8 kernel return-address offsets>
The stack bound now accepts kernel_map addresses from 0xffffff8000000000
to 0xfffffffc00000000. No driver, I/O, policy or boot behaviour changes.
"""
import mmap
import os
import subprocess
import sys

import denali_26c91_z19_map as previous
from denali_26c91_yoga_aes import EXTRA, INITIAL, PROFILE, loader, require, rk, members, sha
from denali_26c91_image_services import one

OLD_EXTERN = ('\t\textern void denali_panic_map(uintptr_t, unsigned long long, unsigned long long,\n'
              '\t\t    const uintptr_t *, unsigned);')
NEW_EXTERN = ('\t\textern void denali_panic_map(uintptr_t, unsigned long long, unsigned long long,\n'
              '\t\t    const uintptr_t *, unsigned, uintptr_t, uintptr_t, uintptr_t);')
OLD_WALK = ('\t\t\t\tuintptr_t *fp = (uintptr_t *)__builtin_frame_address(0);\n'
            '\t\t\t\twhile (count < 16 && fp && ((uintptr_t)fp & 7U) == 0 &&\n'
            '\t\t\t\t    (uintptr_t)fp >= 0xfffffff000000000ULL) {\n'
            '\t\t\t\t\tuintptr_t next = fp[0];')
NEW_WALK = ('\t\t\t\tuintptr_t *frame0 = (uintptr_t *)__builtin_frame_address(0);\n'
            '\t\t\t\tuintptr_t first_fp = (uintptr_t)frame0, first_next = 0, first_lr = 0;\n'
            '\t\t\t\tif (frame0 && first_fp >= 0xffffff8000000000ULL && (first_fp & 7U) == 0 &&\n'
            '\t\t\t\t    first_fp < 0xfffffffc00000000ULL) {\n'
            '\t\t\t\t\tfirst_next = frame0[0];\n'
            '\t\t\t\t\tfirst_lr = frame0[1] & 0x0000ffffffffffffULL;\n'
            '\t\t\t\t}\n'
            '\t\t\t\tuintptr_t *fp = (uintptr_t *)__builtin_frame_address(0);\n'
            '\t\t\t\twhile (count < 16 && fp && ((uintptr_t)fp & 7U) == 0 &&\n'
            '\t\t\t\t    (uintptr_t)fp >= 0xffffff8000000000ULL &&\n'
            '\t\t\t\t    (uintptr_t)fp < 0xfffffffc00000000ULL) {\n'
            '\t\t\t\t\tuintptr_t next = fp[0];')
OLD_CALL = ('\t\t\t\tdenali_panic_map(panic_caller, map_va,\n'
            '\t\t\t\t    (unsigned long long)(uintptr_t)map_pmap, chain, count);')
NEW_CALL = ('\t\t\t\tdenali_panic_map(panic_caller, map_va,\n'
            '\t\t\t\t    (unsigned long long)(uintptr_t)map_pmap, chain, count,\n'
            '\t\t\t\t    first_fp, first_next, first_lr);')

OLD_SIG = ('extern "C" void denali_panic_map(uintptr_t pc, unsigned long long va, unsigned long long pmap,\n'
           '                                 const uintptr_t *chain, unsigned count) {')
NEW_SIG = ('extern "C" void denali_panic_map(uintptr_t pc, unsigned long long va, unsigned long long pmap,\n'
           '                                 const uintptr_t *chain, unsigned count,\n'
           '                                 uintptr_t fp, uintptr_t next, uintptr_t lr) {')
OLD_ROW2 = ('    line[47] = kp ? \'K\' : \'U\';\n'
            '    memcpy(line + 49, cond, 5);\n'
            '    render(base + 2 * width * 4 * rows, line, true);')
NEW_ROW2 = ('    line[47] = kp ? \'K\' : \'U\';\n'
            '    memcpy(line + 49, "MAX", 3);\n'
            '    hex64(line + 53, max);\n'
            '    memcpy(line + 70, cond, 5);\n'
            '    render(base + 2 * width * 4 * rows, line, true);')
OLD_CHAIN = ('    memcpy(c1 + 1, "CHAIN", 5);\n'
             '    memcpy(c2 + 1, "CHAIN2", 6);\n'
             '    for (unsigned i = 0; i < count && i < 16; i++) {')
NEW_CHAIN = ('    memcpy(c1 + 1, "CHAIN", 5);\n'
             '    memcpy(c2 + 1, "CHAIN2", 6);\n'
             '    if (count == 0) {\n'
             '        memcpy(c1 + 7, "FP", 2);\n'
             '        hex64(c1 + 10, (uint64_t)fp);\n'
             '        memcpy(c1 + 27, "NEXT", 4);\n'
             '        hex64(c1 + 32, (uint64_t)next);\n'
             '        memcpy(c1 + 49, "LR", 2);\n'
             '        hex64(c1 + 52, (uint64_t)lr);\n'
             '    }\n'
             '    for (unsigned i = 0; i < count && i < 16; i++) {')


def sources(end):
    out = previous.sources(end)
    debug = out['debug.c']
    for old, new in ((OLD_EXTERN, NEW_EXTERN), (OLD_WALK, NEW_WALK), (OLD_CALL, NEW_CALL)):
        debug = one(debug, old, new)
    out['debug.c'] = debug
    cpu = out['ArmCpu.cpp']
    for old, new in ((OLD_SIG, NEW_SIG), (OLD_ROW2, NEW_ROW2), (OLD_CHAIN, NEW_CHAIN)):
        cpu = one(cpu, old, new)
    out['ArmCpu.cpp'] = cpu
    return out


def verify(work, *, generate=sources):
    report = previous.verify(work, generate=generate)
    d = work/PROFILE
    debug = (d/'debug.c').read_text()
    cpu = (d/'ArmCpu.cpp').read_text()
    require(debug.count('0xffffff8000000000ULL') == 2 and
            'first_lr = frame0[1] & 0x0000ffffffffffffULL;' in debug and
            'first_fp, first_next, first_lr);' in debug and
            '0xfffffff000000000ULL' not in debug, 'missing Z20 stack bound')
    require(cpu.count('uintptr_t fp, uintptr_t next, uintptr_t lr) {') == 1 and
            'memcpy(line + 49, "MAX", 3);' in cpu and
            'hex64(line + 53, max);' in cpu and
            'memcpy(line + 70, cond, 5);' in cpu and
            'memcpy(c1 + 27, "NEXT", 4);' in cpu and
            'hex64(c1 + 52, (uint64_t)lr);' in cpu, 'missing Z20 display fields')
    syms = set(subprocess.check_output(
        ['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'], text=True, timeout=30).splitlines())
    require('_denali_panic_map' in syms, 'missing panic map symbol')
    kernel = work/(PROFILE + '-fileset')/'kernel.macho'
    with kernel.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        require(buf.find(previous.MAP_FORMAT + b'\0') >= 0 and
                buf.find(b'%s: attempt to map illegal VA\0') >= 0, 'panic format moved')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only build Z20')
    import denali_26c91_z20_chain as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=EXTRA, tag='z20', storage_inputs=members,
                    denali_gop=True, denali_cover=True, denali_aes=True, image4_pair=True)
    loader.package(work, driver.sources, 'Z20')
