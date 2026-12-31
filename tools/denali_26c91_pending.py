"""Keep the Recovery device local to VFS until the read-only mount succeeds."""
import os
import sys

import denali_26c91_pivot as pivot
from denali_26c91_pivot import loader, rk, one, require, EXTRA, storage


def sources(end):
    out = pivot.sources(end)
    # setconf normally advertises an installed root before the mount. The
    # Recovery image must instead be an ordinary block device until promotion.
    # The matched device never changes. No other disk may be tried as fallback.
    bsd = one(out['bsd_init.c'], 'static void setconf(void);', '''static void setconf(void);
dev_t denali_pending_device = NODEV;''')
    bsd = one(bsd, 'err = IOFindBSDRoot(rootdevice, sizeof(rootdevice), &rootdev, &flags);',
              'err = IOFindBSDRoot(rootdevice, sizeof(rootdevice), &denali_pending_device, &flags);')
    bsd = one(bsd, '\t\trootdev = makedev( 6, 0 );', '\t\tpanic("Denali Recovery root match failed %d", err);')
    bsd = one(bsd, '\t\td91_note(228, (unsigned)rootdev);', '''
        if (denali_pending_device == NODEV || rootvp != NULLVP || mountroot != NULL)
            panic("Denali Recovery requires a local first mount");
        d91_note(228, (unsigned)denali_pending_device);''')
    out['bsd_init.c'] = one(bsd, 'denali_match_base((unsigned)rootdev);',
                            'denali_match_base((unsigned)denali_pending_device);')
    vfs = one(out['vfs_subr.c'], '\tif ((error = bdevvp(rootdev, &rootvp))) {', '''
    extern dev_t denali_pending_device;
    const dev_t pending = denali_pending_device;
    const int recovery = pending != NODEV;
    if ((error = bdevvp(recovery ? pending : rootdev, recovery ? &bdevvp_rootvp : &rootvp))) {''')
    vfs = one(vfs, '\tbdevvp_rootvp = rootvp;', '\tif (!recovery) bdevvp_rootvp = rootvp;')
    vfs = one(vfs, '\t\tmp = vfs_rootmountalloc_internal(vfsp, "root_device");\n\t\tmp->mnt_devvp = rootvp;',
              '''        if (recovery && strcmp(vfsp->vfc_name, "apfs")) continue;
        mp = vfs_rootmountalloc_internal(vfsp, "root_device");
        mp->mnt_devvp = bdevvp_rootvp;''')
    vfs = one(vfs, 'if (denali_initial_base((unsigned)rootdev)) {',
              'if (recovery && denali_initial_base((unsigned)pending)) {')
    vfs = one(vfs, '        if (base_mount) {', '''
        if (recovery && !base_mount) panic("Denali unqualified recovery device");
        if (base_mount) {
            extern void denali_base_note(unsigned);
            if (rootvp || rootdev == pending || vnode_specrdev(bdevvp_rootvp) != pending)
                panic("Denali invalid pending mount");
            denali_base_note(0x80U);''')
    for call in ('vfs_setmounting(rootvp)', 'VFS_MOUNT(mp, rootvp, USER_ADDR_NULL, ctx)',
                 'vfs_clearmounting(rootvp)', 'vfs_setmountedon(rootvp)'):
        vfs = one(vfs, call, call.replace('rootvp', 'bdevvp_rootvp'))
    vfs = one(vfs, 'if (rootvp != bdevvp_rootvp || mp->mnt_devvp != rootvp ||',
              '''if (rootvp || rootdev == pending || mp->mnt_devvp != bdevvp_rootvp ||
                vnode_specrdev(bdevvp_rootvp) != pending ||''')
    vfs = one(vfs, '            denali_base_mounted((unsigned)rootdev);', '''
            rootvp = bdevvp_rootvp;
            rootdev = pending;
            denali_pending_device = NODEV;
            denali_base_mounted((unsigned)rootdev);''')
    out['vfs_subr.c'] = vfs
    require('VNOP_IOCTL(rootvnode, FSIOC_KERNEL_ROOTAUTH, (caddr_t)1' in out['bsd_init.c'] and
            'if (base_error) panic(' in out['bsd_init.c'], 'BaseSystem authentication missing')
    return out


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only Z01')
    work = rk.build(142721024, generate=sources, extra_units=EXTRA, tag='z01', storage_inputs=storage)
    pivot.check_formats(work)
    loader.package(work, sources, 'Z01')
