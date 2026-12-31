// Tail of the diskless APFS selector in the private TCG view build only.
// No change to root discovery, root auth, owner mounts or the VFS lookup code.
#if !DEVELOPMENT || !CONFIG_UNION_MOUNTS || !defined(DENALI_TCG_APFS) || defined(DENALI_TCG_COMMIT)
#error diskless DEVELOPMENT lookup test only
#endif
#ifdef DENALI_TCG_BIND
    unsigned bind = 0, view = 4;
    if (!PE_parse_boot_argn("tcgbind", &bind, sizeof(bind)) || bind < 1 || bind > 4) return;
#else
    unsigned view = 0;
    if (!PE_parse_boot_argn("tcgview", &view, sizeof(view)) || view < 1 || view > 4) return;
#endif
    vfs_context_t ctx = vfs_context_current();
    vnode_t original = rootvnode;
    mount_t lower = vnode_mount(original);
    if (!(vfs_flags(lower) & MNT_ROOTFS) || !(vfs_flags(lower) & MNT_RDONLY) ||
        strcmp(vfs_statfs(lower)->f_fstypename, "hfs")) return;
    const char *path = view == 4 ? "/" : "/view";
    vnode_t target = NULLVP;
    if (vnode_lookup(path, VNODE_LOOKUP_NOFOLLOW, &target, ctx)) return;
    bool safe = vnode_mount(target) == lower && vnode_vtype(target) == VDIR &&
        (target == original) == (view == 4) && !vnode_mountedhere(target);
    vnode_put(target);
    if (!safe) return;
    denali_apfs_event(20, view, native_ram_block_writes, native_ram_block_failures);
    if (view == 1) return;
    uint8_t options[0x150] = {};
    user64_addr_t spec = scratch + 0x160;
    uint64_t flags = MNT_RDONLY;
    uint16_t mount_mode = 1;
    uint32_t owner = 99;
    memcpy(options, &spec, sizeof(spec));
    memcpy(options+8, &flags, sizeof(flags));
    memcpy(options+16, &mount_mode, sizeof(mount_mode));
    memcpy(options+0x144, &owner, sizeof(owner));
    memcpy(options+0x148, &owner, sizeof(owner));
    struct mount_args args = {.type = scratch+0x100, .path = scratch+0x120,
        .flags = MNT_RDONLY | (view >= 3 ? MNT_UNION : 0), .data = scratch+0x200};
    if (copyout("apfs", args.type, 5) || copyout(path, args.path, strlen(path)+1) ||
        copyout(name, spec, strlen(name)+1) || copyout(options, args.data, sizeof(options))) return;
    int32_t result = 0;
    int error = mount(p, &args, &result);
    denali_apfs_event(21, (unsigned)error, (unsigned)result, args.flags);
    if (error) return;
    vnode_t top = NULLVP;
    if (vnode_lookup(path, 0, &top, ctx)) return;
    mount_t fs = vnode_mount(top);
    vnode_t device = vfs_devvp(fs);
    bool same = device && vnode_specrdev(device) == dev && fs != lower &&
        !strcmp(vfs_statfs(fs)->f_fstypename, "apfs") && vfs_isrdonly(fs);
    if (device) vnode_put(device);
    bool linked = fs->mnt_vnodecovered && fs->mnt_vnodecovered->v_mount == lower &&
        vnode_mountedhere(fs->mnt_vnodecovered) == fs;
    denali_apfs_event(22, same, linked, rootvnode == top);
    denali_apfs_event(23, fs->mnt_flag & (MNT_RDONLY | MNT_UNION),
        vfs_flags(fs) & (MNT_RDONLY | MNT_UNION), rootvnode == original);
    denali_apfs_event(24, native_ram_block_reads > 0, native_ram_block_writes, native_ram_block_failures);
    vnode_put(top);
#ifdef DENALI_TCG_BIND
    if (same && linked && rootvnode != original && (fs->mnt_flag & MNT_UNION))
        denali_preboot(p, scratch, bind, lower, fs);
#endif
