// Diskless DEVELOPMENT fixture only. All mount points and the relative
// link already exist in md0. The three source-target pairs are constants.
// native_cryptex_os_bind is copied verbatim from the reviewed XNU source.
#if !DEVELOPMENT || !CONFIG_UNION_MOUNTS || !defined(DENALI_TCG_BIND) || !defined(DENALI_TCG_APFS) || defined(DENALI_TCG_COMMIT)
#error isolated APFS union and Preboot test only
#endif
extern int bindfs_getbackingvnode(vnode_t, vnode_t *);

static void
denali_preboot(proc_t p, user_addr_t scratch, unsigned stage, mount_t lower, mount_t upper)
{
    static const char *const sources[] = {"/private/var/ngpu/preboot", "/System", "/usr"};
    static const char *const points[] = {"/System/Volumes/Preboot",
        "/System/Volumes/Preboot/Cryptexes/OS/System", "/System/Volumes/Preboot/Cryptexes/OS/usr"};
    vfs_context_t ctx = vfs_context_current();
    if (native_bindfs_boot_mount || lower == upper || !vfs_isrdonly(upper) || !vfs_isrdonly(lower)) return;
    mount_t outer = NULL;
    denali_apfs_event(25, stage, native_ram_block_writes, native_ram_block_failures);
    for (unsigned i = 0; i+1 < stage; ++i) {
        vnode_t source = NULLVP, target = NULLVP, top = NULLVP, backing = NULLVP;
        if (vnode_lookup(sources[i], VNODE_LOOKUP_NOFOLLOW, &source, ctx)) return;
        if (vnode_lookup(points[i], VNODE_LOOKUP_NOFOLLOW, &target, ctx)) {
            vnode_put(source);
            return;
        }
        bool safe = source != target && vnode_vtype(source) == VDIR && vnode_vtype(target) == VDIR &&
            vnode_mount(source) == (i ? upper : lower) && vnode_mount(target) == (i ? outer : lower) &&
            !vnode_mountedhere(target) && !vnode_mountedhere(source);
        int flags = i ? 0 : MNT_UNION;
        int error = safe ? native_cryptex_os_bind(p, scratch, sources[i], points[i], flags) : EINVAL;
        if (!error) error = vnode_lookup(points[i], VNODE_LOOKUP_NOFOLLOW, &top, ctx);
        mount_t fs = top ? vnode_mount(top) : NULL;
        if (!error) error = bindfs_getbackingvnode(top, &backing);
        bool same = !error && !native_bindfs_boot_mount && source == backing && fs != lower && fs != upper &&
            fs->mnt_vnodecovered == target && vnode_mountedhere(target) == fs && vnode_vtype(top) == VDIR &&
            !strcmp(vfs_statfs(fs)->f_fstypename, "bindfs") && vfs_isrdonly(fs) &&
            (fs->mnt_flag & (MNT_RDONLY | MNT_UNION)) == (MNT_RDONLY | flags);
        unsigned actual = fs ? fs->mnt_flag & (MNT_RDONLY | MNT_UNION) : 0;
        if (backing) vnode_put(backing);
        if (top) vnode_put(top);
        vnode_put(target);
        vnode_put(source);
        denali_apfs_event(26+i, (unsigned)error, same, actual);
        if (!same) return;
        if (!i) outer = fs;
    }
    denali_apfs_event(29, native_bindfs_boot_mount, native_ram_block_writes, native_ram_block_failures);
}
