/* The first mount has already authenticated the original installed system
 * snapshot. Reuse imageboot's mount point and switch_root contract for the
 * independently authenticated Apple BaseSystem block device. */
extern int denali_recovery_name(char *,unsigned,unsigned *,unsigned *);
extern void denali_match_base(unsigned);
extern int denali_initial_base(unsigned);
extern void denali_base_note(unsigned);
extern void denali_base_mounted(unsigned);

static int
denali_pivot_recovery(void)
{
    char path[DEVMAXNAMESIZE+5] = "/dev/";
    char *name = path;
    const char *pivot = "/System/Volumes/BaseSystem";
    unsigned mj = 0, mn = 0;
    vnode_t vp = NULLVP;
    vfs_context_t ctx = vfs_context_kernel();
    int err;
    d91_note(232, 0x10000000U);
    if (!denali_recovery_name(path+5, DEVMAXNAMESIZE, &mj, &mn) ||
        strncmp(path+5, "disk", 4) || strchr(path+5, '/')) return ENODEV;
    dev_t dev = makedev(mj,mn);
    if (dev == NODEV || dev == rootdev) return ENODEV;
    if ((err = vnode_lookup(path, 0, &vp, ctx))) return err;
    bool same = vnode_vtype(vp) == VBLK && vnode_specrdev(vp) == dev;
    vnode_put(vp);
    if (!same) return ENODEV;
    denali_pending_device = dev;
    denali_match_base((unsigned)dev);
    if (!denali_initial_base((unsigned)dev)) return EINVAL;
    denali_base_note(0x400U);
    d91_note(232, 0x20000000U | ((unsigned)dev & 0xfffffffU));
    err = kernel_mount("apfs", NULLVP, NULLVP, pivot, &name, 0,
                       MNT_RDONLY | MNT_DONTBROWSE, KERNEL_MOUNT_BASESYSTEMROOT, ctx);
    if (err) return err;
    if ((err = vnode_lookup(pivot, 0, &vp, ctx))) return err;
    mount_t base = vnode_mount(vp);
    if (!base || base == vnode_mount(rootvnode) || !base->mnt_devvp ||
        vnode_specrdev(base->mnt_devvp) != dev || !(base->mnt_flag & MNT_RDONLY) ||
        !(base->mnt_supl_kern_flag & MNTK_SUPL_BASESYSTEM) ||
        !(vp->v_flag & VROOT) || strcmp(base->mnt_vtable->vfc_name, "apfs"))
        panic("Denali unexpected BaseSystem device");
    denali_base_mounted((unsigned)dev);
    d91_note(232, 0x30000000U);
    err = VNOP_IOCTL(vp, FSIOC_KERNEL_ROOTAUTH, (caddr_t)1, 0, ctx);
    vnode_put(vp);
    if (err) return err;
    denali_base_note(0x2000U);
    d91_note(232, 0x40000000U);
    err = vfs_switch_root(pivot, "System/Volumes/macOS", 0);
    if (err) return err;
    if (vnode_mount(rootvnode) != base || !(base->mnt_flag & MNT_RDONLY))
        panic("Denali recovery switch did not select BaseSystem");
    IOSetImageBoot();
    denali_base_note(0x4000U);
    denali_pending_device = NODEV;
    d91_note(232, 0x50000000U);
    return 0;
}
