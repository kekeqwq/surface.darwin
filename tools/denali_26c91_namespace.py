"""Give XNU's BaseSystem kernel mount a devfs directory and the matching block device."""
import os
import sys

import denali_26c91_pending as pending
from denali_26c91_pending import pivot, rk, loader, one, storage, require
from denali_26c91_mount import XNU, ROOT, board, sha

BSD = board.field.OBJ/'bsd/DEVELOPMENT'
EXTRA = tuple(row for row in pending.EXTRA if row[0] != 'vfs_subr') + (
    ('vfs_syscalls', 'vfs_syscalls.c', BSD),)


def sources(end):
    out = pending.sources(end)
    # The ordinary XNU mount path now handles open, authorization, vnode
    # and mount-list ownership. Restore the original vfs_subr.o.
    del out['vfs_subr.c']
    code = XNU/'bsd/vfs/vfs_syscalls.c'
    require((sha(code), sha(BSD/'vfs_syscalls.o'), sha(BSD/'vfs_syscalls.o.json')) == (
        '611c791a79152582812da21380c9b885d4a94f33fd4ecf4ab789b2284f14b21b',
        'e9372a8b3fea3f9427246a8a646deb131d4f4ee8f7f12c1467ce4403b29232e5',
        '8691cefa3ef7e22269702b7a90fa9d8a6740b6ff96b3489e85eeeb2a1a6faf71'),
        'unexpected VFS source')
    src = code.read_text()
    # This platform's XNU config does not select the BaseSystem option.
    option = '#if CONFIG_ROSV_STARTUP || CONFIG_MOUNT_VM || CONFIG_BASESYSTEMROOT'
    src = one(src, option, '#undef CONFIG_BASESYSTEMROOT\n#define CONFIG_BASESYSTEMROOT 1\n'+option)
    call = '\t\terror = VFS_MOUNT(mp, device_vnode, fsmountargs, ctx);'
    out['vfs_syscalls.c'] = one(src, call, '''
        if (internal_flags & KERNEL_MOUNT_BASESYSTEMROOT) {
            extern void denali_base_note(unsigned);
            extern void denali_base_info(unsigned, unsigned);
            extern dev_t denali_pending_device;
            if (!device_vnode || vnode_specrdev(device_vnode) != denali_pending_device ||
                !mp->mnt_vnodecovered || fsmountargs != USER_ADDR_NULL ||
                !(mp->mnt_flag & MNT_RDONLY) || (mp->mnt_flag & MNT_ROOTFS) ||
                !(mp->mnt_supl_kern_flag & MNTK_SUPL_BASESYSTEM))
                panic("Denali bad BaseSystem mount arguments");
            denali_base_info(3, (unsigned)vfs_flags(mp));
            denali_base_note(0x800U);
        }
'''+call)
    decl = 'extern void d91_note(unsigned, unsigned);'
    text = (ROOT/'probe/denali_recovery_namespace.inc').read_text()
    src = one(out['bsd_init.c'], decl, decl+'\n'+text)
    out['bsd_init.c'] = one(src, '\t\tif (0 == (err = vfs_mountroot())) {', '''
        err = denali_mount_recovery();
        if (err) {
            d91_note(249, (unsigned)err);
            panic("Denali kernel mount failed %d", err);
        }
        if (err == 0) {''')
    require('VNOP_IOCTL(rootvnode, FSIOC_KERNEL_ROOTAUTH, (caddr_t)1' in out['bsd_init.c']
            and 'if (base_error) panic(' in out['bsd_init.c'], 'missing Recovery verification')
    return out


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'Z02 cross-build only')
    work = rk.build(142721024, generate=sources, extra_units=EXTRA, tag='z02', storage_inputs=storage)
    pivot.check_formats(work)
    loader.package(work, sources, 'Z02')
