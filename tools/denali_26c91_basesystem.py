"""Use XNU's BaseSystem designation for the original, read-only Apple Recovery image."""
import os
import sys

import denali_26c91_base as base
from denali_26c91_base import loader, rk, one, require, sha, storage

BSD = base.ROOT/'build/denali-entry-5ntyz9uo'/base.mount.PROFILE
VFS = BSD/'vfs_subr.c'
EXTRA = base.EXTRA + (('vfs_subr', 'vfs_subr.c', BSD),)


def sources(end):
    require((sha(VFS), sha(BSD/'vfs_subr.o'), sha(BSD/'vfs_subr.argv.json')) == (
        '8cc1308b86ee84aa0fb1f1d6f2560f2d714fb2df43b0312706550e10cc02dea8',
        '2f3ce0f4f537edf25c79848c3bc5f2c09bfaef8f1973cab79ab69142b6f19a55',
        '1576dfcb17f2eeed3281c95e746c7fd3807e5892254c551d40e953015a8945a2'), 'changed VFS entry source')
    out = base.sources(end)
    out['DenaliRecoveryDisk.cpp'] = base.disk(end, tree_pages=4)
    # In a normal two-step pivot this flag comes from vfs_syscalls.c. The EFI
    # loader already holds the BaseSystem in memory, so it is our first root.
    # Only arm the initial, read-only APFS attempt for the matched device.
    mount = '\t\tmp = vfs_rootmountalloc_internal(vfsp, "root_device");\n\t\tmp->mnt_devvp = rootvp;'
    vfs = one(VFS.read_text(), mount, mount+'''
        if (!strcmp(vfsp->vfc_name, "apfs") && (mp->mnt_flag & MNT_RDONLY)) {
            extern int denali_initial_base(unsigned);
            if (denali_initial_base((unsigned)rootdev)) {
                mp->mnt_supl_kern_flag |= MNTK_SUPL_BASESYSTEM;
            }
        }''')
    out['vfs_subr.c'] = vfs
    mark = '\t\td91_note(228, (unsigned)rootdev);'
    out['bsd_init.c'] = one(out['bsd_init.c'], mark, mark+'''
        {
            extern void denali_match_base(unsigned);
            denali_match_base((unsigned)rootdev);
        }''')
    out['ArmCpu.cpp'] = one(out['ArmCpu.cpp'], 'static unsigned base_seen;', '''static unsigned base_seen;
static unsigned base_device, base_state;
extern "C" void denali_match_base(unsigned);
extern "C" int denali_initial_base(unsigned);
extern "C" void denali_match_base(unsigned device) {
    if (!device || (__atomic_load_n(&base_seen,__ATOMIC_ACQUIRE)&0x1b)!=0x1b) return;
    unsigned initial=0;
    if (__atomic_compare_exchange_n(&base_state,&initial,1U,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) {
        base_device=device;
        __atomic_store_n(&base_state,2U,__ATOMIC_RELEASE);
    }
}
extern "C" int denali_initial_base(unsigned device) {
    unsigned ready=2;
    if (!__atomic_compare_exchange_n(&base_state,&ready,3U,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)
        || device!=base_device) return 0;
    __atomic_fetch_or(&base_seen,0x20U,__ATOMIC_RELEASE);
    return 1;
}''')
    return out


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only Y98')
    work = rk.build(142721024, generate=sources, extra_units=EXTRA, tag='y98', storage_inputs=storage)
    loader.package(work, sources, 'Y98')
