"""Z21: strip arm64e PAC from saved return addresses before range checks.

Z20 showed on Surface:
  MAP VA 0000007AD2000000 PMAP FFFFFFF771C52B78 U MAX 0000004000000000 HIGH
  CHAIN FP FFFFFFF2865AC710 NEXT FFFFFFF2865AC730 LR 0000E6F00C28A664
The frame pointer and next frame were valid kernel stack addresses, but the
saved return address LR was masked to 48 bits only. On arm64e the kernel
signs LR with pacibsp, so the PAC field lives inside bits 47..40 of the low
48 bits: the true return address 0xfffffff00c28a664 (_panic+0x3c, the site
that calls panic_trap_to_debugger) appeared as 0x0000E6F00C28A664 and failed
the kernel-text range check, leaving CHAIN empty.

Z21 strips PAC with __builtin_ptrauth_strip(ptr, 0) (XPACI, the same idiom
XNU uses) for the first frame and every walked frame, compares against the
full kernel text base 0xfffffff007004000 and stores 32-bit offsets. Only the
display hook changes; drivers, I/O, policy and boot behaviour are unchanged.
"""
import mmap
import os
import subprocess
import sys

import denali_26c91_z20_chain as previous
from denali_26c91_yoga_aes import EXTRA, INITIAL, PROFILE, loader, require, rk, members
from denali_26c91_image_services import one

OLD_LOW = '\t\tconst uintptr_t map_low = 0x0000fff007004000ULL;\n'
NEW_LOW = ''
OLD_FIRST = '\t\t\t\t\tfirst_lr = frame0[1] & 0x0000ffffffffffffULL;'
NEW_FIRST = '\t\t\t\t\tfirst_lr = (uintptr_t)__builtin_ptrauth_strip((void *)frame0[1], 0);'
OLD_LR = ('\t\t\t\t\tuintptr_t lr = fp[1] & 0x0000ffffffffffffULL;\n'
          '\t\t\t\t\tif (lr >= map_low && lr < map_low + 0x9000000ULL)\n'
          '\t\t\t\t\t\tchain[count++] = lr - map_low;')
NEW_LR = ('\t\t\t\t\tuintptr_t lr = (uintptr_t)__builtin_ptrauth_strip((void *)fp[1], 0);\n'
          '\t\t\t\t\tif (lr >= map_base && lr < map_base + 0x9000000ULL)\n'
          '\t\t\t\t\t\tchain[count++] = lr - map_base;')


def sources(end):
    out = previous.sources(end)
    debug = out['debug.c']
    for old, new in ((OLD_LOW, NEW_LOW), (OLD_FIRST, NEW_FIRST), (OLD_LR, NEW_LR)):
        debug = one(debug, old, new)
    out['debug.c'] = debug
    return out


def verify(work, *, generate=sources):
    report = previous.previous.verify(work, generate=generate)
    d = work/PROFILE
    debug = (d/'debug.c').read_text()
    require('map_low' not in debug and
            debug.count('__builtin_ptrauth_strip(') == 3 and
            'first_lr = (uintptr_t)__builtin_ptrauth_strip((void *)frame0[1], 0);' in debug and
            'uintptr_t lr = (uintptr_t)__builtin_ptrauth_strip((void *)fp[1], 0);' in debug and
            'if (lr >= map_base && lr < map_base + 0x9000000ULL)' in debug and
            'chain[count++] = lr - map_base;' in debug, 'missing Z21 PAC strip')
    syms = set(subprocess.check_output(
        ['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'], text=True, timeout=30).splitlines())
    require('_denali_panic_map' in syms, 'missing panic map symbol')
    kernel = work/(PROFILE + '-fileset')/'kernel.macho'
    with kernel.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        require(buf.find(previous.previous.MAP_FORMAT + b'\0') >= 0 and
                buf.find(b'%s: attempt to map illegal VA\0') >= 0, 'panic format moved')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only build Z21')
    import denali_26c91_z21_strip as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=EXTRA, tag='z21', storage_inputs=members,
                    denali_gop=True, denali_cover=True, denali_aes=True, image4_pair=True)
    loader.package(work, driver.sources, 'Z21')
