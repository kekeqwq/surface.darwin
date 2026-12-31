"""Mount the unmodified Apple BaseSystem as a kernel volume before making it root."""
import os
import sys

import denali_26c91_basesystem as bs
from denali_26c91_basesystem import loader, rk, one, require, EXTRA, storage


def sources(end):
    out = bs.sources(end)
    # The APFS root callback addresses an installed system snapshot. BaseSystem
    # has a single sealed volume and no snapshots. Use the kernel-mount contract
    # from vfs_syscalls.c, on the already opened block vnode from bdevvp().
    # There is no prior filesystem on which to look up /dev or a pivot point.
    vfs = one(out['vfs_subr.c'], '        if (!strcmp(vfsp->vfc_name, "apfs") &&', '''
        int base_mount = 0;
        if (!strcmp(vfsp->vfc_name, "apfs") &&''')
    vfs = one(vfs, '                mp->mnt_supl_kern_flag |= MNTK_SUPL_BASESYSTEM;', '''
                base_mount = 1;
                mp->mnt_supl_kern_flag |= MNTK_SUPL_BASESYSTEM;''')
    vfs = one(vfs, '\t\tif (vfsp->vfc_mountroot) {', '''
        if (base_mount) {
            extern char rootdevice[];
            extern void d91_note(unsigned, unsigned);
            extern void denali_base_mounted(unsigned);
            strlcpy(mp->mnt_vfsstat.f_mntfromname, "/dev/", MAXPATHLEN);
            strlcat(mp->mnt_vfsstat.f_mntfromname, rootdevice, MAXPATHLEN);
            mp->mnt_flag = (mp->mnt_flag & ~MNT_ROOTFS) | MNT_RDONLY | MNT_DONTBROWSE;
            mp->mnt_kern_flag |= MNTK_KERNEL_MOUNT;
            error = vfs_setmounting(rootvp);
            if (!error) {
                error = VFS_MOUNT(mp, rootvp, USER_ADDR_NULL, ctx);
                if (error) {
                    vfs_clearmounting(rootvp);
                } else {
                    vfs_setmountedon(rootvp);
                }
            }
            if (error) {
                d91_note(249, (unsigned)error);
                panic("Denali BaseSystem VFS_MOUNT returned %d", error);
            }
            if (rootvp != bdevvp_rootvp || mp->mnt_devvp != rootvp ||
                !(mp->mnt_flag & MNT_RDONLY)) {
                panic("Denali BaseSystem device or mount mode changed");
            }
            mp->mnt_flag |= MNT_ROOTFS;
            denali_base_mounted((unsigned)rootdev);
        } else if (vfsp->vfc_mountroot) {''')
    out['vfs_subr.c'] = one(vfs, '\t\t\tmp->mnt_devvp->v_specflags |= SI_MOUNTEDON;',
                             '\t\t\tif (!base_mount) mp->mnt_devvp->v_specflags |= SI_MOUNTEDON;')
    out['ArmCpu.cpp'] += '''
namespace d91panel {
extern "C" void denali_base_mounted(unsigned);
extern "C" int denali_base_root(unsigned);
extern "C" void denali_base_mounted(unsigned device) {
    if (__atomic_load_n(&base_state,__ATOMIC_ACQUIRE)!=3 || device!=base_device)
        panic("Denali BaseSystem mount mismatch");
    __atomic_fetch_or(&base_seen,0x40U,__ATOMIC_RELEASE);
    __atomic_store_n(&base_state,4U,__ATOMIC_RELEASE);
}
extern "C" int denali_base_root(unsigned device) {
    if (__atomic_load_n(&base_state,__ATOMIC_ACQUIRE)!=4) return 0;
    if (device!=base_device) panic("Denali BaseSystem device mismatch");
    return 1;
}
} // namespace d91panel
'''
    # As in imageboot_pivot_image(), (caddr_t)1 selects the BaseSystem
    # authentication domain. A nonzero result always stops this boot.
    out['bsd_init.c'] = one(out['bsd_init.c'], '\tif (!bsd_rooted_ramdisk()) {', '''
    extern int denali_base_root(unsigned);
    if (denali_base_root((unsigned)rootdev)) {
        int base_error = VNOP_IOCTL(rootvnode, FSIOC_KERNEL_ROOTAUTH, (caddr_t)1, 0, vfs_context_kernel());
        d91_note(232, (unsigned)base_error);
        if (base_error) panic("Denali BaseSystem authentication failed %d", base_error);
    } else if (!bsd_rooted_ramdisk()) {''')
    return out


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only Y99')
    work = rk.build(142721024, generate=sources, extra_units=EXTRA, tag='y99', storage_inputs=storage)
    loader.package(work, sources, 'Y99')
