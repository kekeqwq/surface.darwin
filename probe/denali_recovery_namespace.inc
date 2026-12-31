/*
 * Mount an ephemeral devfs plane before the first APFS volume. It gives
 * kernel_mount a real directory and an already published block special
 * device. None of these directories is created on a physical disk.
 */
extern int denali_initial_base(unsigned);
extern void denali_base_note(unsigned);
extern void denali_base_mounted(unsigned);

static int
denali_mount_recovery(void)
{
    vfs_context_t ctx = vfs_context_kernel();
    mount_t devices = NULL, base = NULL;
    vnode_t dir = NULLVP, block = NULLVP;
    const dev_t wanted = denali_pending_device;
    char path[sizeof(rootdevice)+1];
    char *devname = path;
    int error = 0;

    if (wanted == NODEV || rootvnode || rootvp || mountlist.tqh_first ||
        strncmp(rootdevice, "disk", 4) || strchr(rootdevice, '/') ||
        !denali_initial_base((unsigned)wanted))
        panic("Denali Recovery device selection");
    path[0] = '/';
    strlcpy(path+1, rootdevice, sizeof(path)-1);
    denali_base_note(0x80U);
    if ((error = vfs_rootmountalloc("devfs", "devfs", &devices))) return error;
    devices->mnt_kern_flag |= MNTK_KERNEL_MOUNT;
    if ((error = VFS_MOUNT(devices, NULLVP, USER_ADDR_NULL, ctx))) return error;
    vfs_unbusy(devices);
    if ((error = mount_list_add(devices))) return error;
    if ((error = VFS_START(devices, 0, ctx))) return error;
    denali_base_note(0x100U);

    // Add directories only to this mount's private plane, never dev_root.
    struct devfsmount *plane = (struct devfsmount *)(void *)devices->mnt_data;
    if (!plane || plane->mount != devices || !plane->plane_root ||
        plane->plane_root == dev_root) return EINVAL;
    const char *const components[] = { "System", "Volumes", "BaseSystem" };
    DEVFS_LOCK();
    devdirent_t *parent = plane->plane_root;
    for (unsigned i = 0; i < 3; ++i) {
        devdirent_t *child = NULL;
        error = dev_add_entry(components[i], parent->de_dnp, DEV_DIR, NULL, NULL, plane, &child);
        if (error) break;
        parent = child;
    }
    DEVFS_UNLOCK();
    if (error) return error;
    if ((error = VFS_ROOT(devices, &dir, ctx))) return error;
    if ((error = vnode_ref(dir))) {
        vnode_put(dir);
        return error;
    }
    lck_rw_lock_exclusive(&rootvnode_rw_lock);
    set_rootvnode(dir);
    lck_rw_unlock_exclusive(&rootvnode_rw_lock);
    vnode_put(dir);
    denali_base_note(0x200U);

    if ((error = vnode_lookup(path, 0, &block, ctx))) return error;
    bool matches = vnode_vtype(block) == VBLK && vnode_specrdev(block) == wanted;
    vnode_put(block);
    if (!matches) return ENODEV;
    denali_base_note(0x400U);
    error = kernel_mount("apfs", NULLVP, NULLVP, "/System/Volumes/BaseSystem",
                         &devname, 0, MNT_RDONLY | MNT_DONTBROWSE,
                         KERNEL_MOUNT_BASESYSTEMROOT, ctx);
    if (error) return error;

    // Follow the imageboot handoff. Keep the devfs plane backing the
    // covered directory alive. bsd_init takes the new root vnode and
    // performs FSIOC_KERNEL_ROOTAUTH before proceeding.
    if ((error = vnode_lookup("/System/Volumes/BaseSystem", 0, &dir, ctx))) return error;
    base = vnode_mount(dir);
    if (!base || base == devices || !base->mnt_devvp ||
        vnode_specrdev(base->mnt_devvp) != wanted || !(base->mnt_flag & MNT_RDONLY) ||
        !(base->mnt_supl_kern_flag & MNTK_SUPL_BASESYSTEM) ||
        !(dir->v_flag & VROOT) || strcmp(base->mnt_vtable->vfc_name, "apfs"))
        panic("Denali Recovery unexpected mounted volume");
    vnode_put(dir);
    mount_list_remove(devices);
    mount_lock(devices);
    devices->mnt_kern_flag |= MNTK_BACKS_ROOT;
    devices->mnt_flag &= ~MNT_ROOTFS;
    mount_unlock(devices);
    if (mountlist.tqh_first != base) panic("Denali Recovery unexpected mount order");
    mount_lock(base);
    strlcpy(base->mnt_vfsstat.f_mntonname, "/", MAXPATHLEN);
    base->mnt_flag |= MNT_ROOTFS;
    mount_unlock(base);
    rootvp = base->mnt_devvp;
    rootdev = wanted;
    denali_pending_device = NODEV;
    denali_base_mounted((unsigned)wanted);
    return 0;
}
