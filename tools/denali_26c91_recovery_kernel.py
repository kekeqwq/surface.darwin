"""Cross-build Denali's 26C91 recovery kernel. Apple BaseSystem on md0, Samsung read-only."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import denali_26c91_disk_kernel as board
import denali_26c91_recovery as recovery
from denali_26c91_disk_kernel import n, prev, release, efi, one, substitute, MIB, PROFILE, STORAGE
from denali_26c91_recovery_media import CHECK
from denali_26c91_transfer import FIELD, live
from r0 import require, sha
from sources import ROOT

PROBE = ROOT/'probe'
TRUST_BYTES = 451480 + 4 + 26736
BASE = 0x880004000
VA = 0xfffffff007004000


def memory(end):
    require(not end % 16384 and 0x8800000 <= end < 0x9000000, 'recovery fileset size')
    # 4 KiB args, 12 KiB ADT, then the unmodified APFS image and four trust modules.
    used = end + 16384 + recovery.SIZE + ((TRUST_BYTES+16383) & -16384)
    head = used + 96*MIB
    require(1900*MIB < head < 2048*MIB-16384 and
            all(((a+head-1)>>30)-(a>>30) <= 2 for a in (VA, BASE)), 'L2 table count')
    return used, head, head - 64*MIB


def tables(asm):
    # The head now crosses a 1 GiB boundary on the identity side and two
    # on the kernel side. Keep first/last L3 tables and the display root.
    # Allocate at most pages 9..12 of the existing 16-page private pool.
    asm = one(asm, '    mov x9, x23\nLnarrow_root:',
              '    mov x9, x23\n    add x8, x25, #9, lsl #12\nLnarrow_root:')
    asm = one(asm, '    str x11, [x0, x10, lsl #3]\n    ubfx x10, x9, #21, #9',
              '    add x12, x0, x10, lsl #3\n    str x11, [x12]\n    ubfx x10, x9, #21, #9')
    asm = one(asm, '    subs x5, x5, #1\n    b.ne Lnarrow_blocks', '''    sub x5, x5, #1
    tst x10, #4095
    b.ne Lnarrow_same_l2
    add x13, x25, #13, lsl #12
    cmp x8, x13
    b.hs Lnarrow_stop
    orr x13, x8, #3
    str x13, [x12, #8]!
    mov x10, x8
    add x8, x8, #1, lsl #12
Lnarrow_same_l2:
    cbnz x5, Lnarrow_blocks''')
    # The 32-bit fixture path lacks space for this image. Reject that base.
    return one(asm, '    b.ne Lnarrow_denali\n    mov x9, #0x36000000',
               '    b.ne Lnarrow_denali\n    b Lnarrow_stop\n    mov x9, #0x36000000')


def transport():
    require(sha(n.BODY) == board.BODY_SHA and sha(live.OUTPUT) == FIELD, 'different SSD09 transport')
    src = n.BODY.read_text()
    src = src[src.index('extern "C" {'):src.index('extern "C" __attribute__((noreturn,noinline)) void denali_ssd_native(')]
    src = one(src, 'constexpr unsigned trial_seed=0x6d1c2ecbU;', '')
    src = one(src, 'bool pattern(unsigned page,unsigned key,bool fill)', 'bool pattern(unsigned page,unsigned key)')
    src = one(src, '        if (fill) data()[i]=uint8_t(x);\n        else if', '        if')
    src = substitute(src, '            } else if (opcode==1) {', '\n        }\n        if (page==4',
                     '            } else return fail(13,opcode);')
    src = one(src, '++completed;', '__atomic_fetch_add(&completed,1U,__ATOMIC_RELAXED);')
    src = one(src, 'if (((cq[3]>>16)&1)==r.phase || ++cid>65535)',
              'cid=(cid==65535U ? 1U : cid+1);\n        if (((cq[3]>>16)&1)==r.phase)')
    src = one(src, 'pattern(i,seed,false)', 'pattern(i,seed)')
    src = substitute(src, '    /* No metadata writes.', '    __attribute__((noinline)) bool stop()', '')
    require(all(k not in src for k in ('trial_seed', 'exercise(', 'submit(1,1,', 'submit(1,0,', 'if (fill)'))
            and src.count('submit(1,2,') == 1, 'unexpected NVMe command')
    panel = (PROBE/'denali_26c91_progress.inc').read_text()
    for old, new in [('OPEN SYSTEM IMAGES', 'PUBLISH NVME RO'), ('FIND ROOT DEVICE', 'FIND RAM ROOT'),
                     ('MOUNT ROOT"', 'MOUNT BASESYSTEM"'), ('DATA STORE ERROR', 'STORAGE ERROR')]:
        panel = one(panel, old, new)
    return src + panel + (PROBE/'denali_recovery_nvme.inc').read_text()


def sources(end):
    files = board.board_sources(end, memory(end), transport())
    files['start.s'] = tables(files['start.s'])
    # Keep the original BSD md0 selection, VFS mount and root policy intact.
    # Preserve the first VFS error on screen even if the regular retry loop runs.
    require('vfs_mountroot()' in files['bsd_init.c'] and 'IOSecureBSDRoot(rootdevice)' in files['bsd_init.c']
            and 'FSIOC_KERNEL_ROOTAUTH' in files['bsd_init.c'], 'unexpected BSD source')
    return files


def storage(dest, env, *, disk_source=None, service_source=None):
    directory = STORAGE.parent/'sp11-nvme-storage-sources'
    base = STORAGE/'IOBlockStorageDevice.late.o'
    require(sha(base) == 'f82488c81b4c9461f50e73335ca92336c81a7ea16d107ee1a265753d4298b5f3',
            'changed storage base object')
    disk = board.companion(dest, env, 'NativeUfs', disk_source or PROBE/'DenaliRecoveryDisk.cpp',
                           directory/'NativeUfs.cpp', 'iokit/DEVELOPMENT')
    service = board.companion(dest, env, 'SourceStorage', service_source or PROBE/'DenaliRecoveryStorage.cpp',
                              directory/'SourceStorage.cpp', 'iokit/DEVELOPMENT')
    deferred = dest/'DenaliRecoveryDisk.late.o'
    init = '__GLOBAL__sub_I_DenaliRecoveryDisk.cpp'
    subprocess.run(['llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
                    '--globalize-symbol='+init, disk, deferred], check=True, timeout=60)
    require(init in subprocess.check_output(['xcrun', 'nm', '-gjU', deferred], text=True).splitlines()
            and '__mod_init_func' not in subprocess.check_output(['xcrun', 'otool', '-l', deferred], text=True),
            'disk must register after IOStorageFamily')
    return [base, deferred, service]


def build(end=prev.END, *, generate=sources, extra_units=(), tag='y91', storage_inputs=storage,
          denali_gop=False, denali_cover=False, denali_aes=False, image4_pair=False):
    require(os.geteuid() and sha(recovery.REPORT) == CHECK and shutil.disk_usage(ROOT).free > 2 << 30,
            'missing recovery inventory or build space')
    for _ in range(4):
        work = Path(tempfile.mkdtemp(prefix=tag+'-kernel-', dir=ROOT/'build'))
        print('Building', work.name, hex(end), flush=True)
        board.compile_board(work, generate(end), storage_inputs, 0, owner_store=False,
                            extra_units=extra_units, denali_gop=denali_gop)
        report = release.prelink(work, denali_gop=denali_gop, denali_cover=denali_cover, denali_aes=denali_aes,
                                 image4_pair=image4_pair)
        if report['bytes'] != end:
            # This private staging directory has no deployable kernel. The
            # convergence log retains both sizes. Never follow its tree link.
            end = report['bytes']
            if (shutil.rmtree.avoids_symlink_attacks and work.parent == ROOT/'build' and
                    work.resolve() == work and (work/'tree').is_symlink()):
                print('Discarding size probe', work.name, 'next', hex(end), flush=True)
                shutil.rmtree(work)
            continue
        image = efi.layout.fileset(work)
        argv = json.loads((work/PROFILE/'bsd_init.argv.json').read_text())
        require(report['trust_sha256'] == efi.release.TRUST and
                all(k+'=0' in argv for k in ('XNU_OWNER_ROOT_TRUST', 'XNU_OWNER_ROOT_AUDIT')),
                'unexpected kernel or owner configuration')
        print('Recovery kernel', work.name, report['sha256'], flush=True)
        print('Report', sha(image.with_name('verified.json')), 'Map', sha(work/PROFILE/'mach.development.map'), flush=True)
        return work
    raise RuntimeError('recovery kernel size did not converge')


if __name__ == '__main__':
    require(sys.argv[1:] == ['--build'], 'fixed recovery kernel only')
    os.umask(0o077)
    build()
