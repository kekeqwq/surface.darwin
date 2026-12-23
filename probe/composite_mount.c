/* Included only by the composite kern_exec derivative. Mount the published
 * APFS volume read-only at /System/Volumes/Data from the real init task. */
extern void denali_composite_media(unsigned, unsigned, unsigned);
extern const char *denali_composite_bsd_name(void);

__attribute__((noinline,used)) void
denali_composite_mount(proc_t p, user_addr_t scratch)
{
    char devname[40];
    const char *bsd = denali_composite_bsd_name();
    if (!bsd || !bsd[0]) { denali_composite_media(7, 1, 0); return; }
    snprintf(devname, sizeof(devname), "/dev/%s", bsd);
    const char *name = devname;
    denali_composite_media(8, strlen(name), (unsigned char)name[0]);
    vfs_context_t ctx = vfs_context_current();
    {
        vnode_t probe = NULLVP;
        int perr = 1;
        for (unsigned i = 0; i < 50 && perr; ++i) {
            perr = vnode_lookup(name, VNODE_LOOKUP_NOFOLLOW, &probe, ctx);
            if (perr) { for (volatile unsigned j = 0; j < 100000; ++j) __asm__ volatile ("nop"); }
        }
        denali_composite_media(16, (unsigned)perr, probe ? vnode_vtype(probe) : 0);
        if (!perr) vnode_put(probe);
    }
    vnode_t target = NULLVP;
    int error = vnode_lookup("/mnt", VNODE_LOOKUP_NOFOLLOW, &target, ctx);
    if (error) { denali_composite_media(7, 2, (unsigned)error); return; }
    denali_composite_media(13, target->v_mountedhere != NULL, 0);
    bool safe = vnode_vtype(target) == VDIR;
    vnode_put(target);
    if (!safe) { denali_composite_media(7, 3, 0); return; }
    uint8_t options[0x150] = {};
    user64_addr_t spec = scratch + 0x160;
    uint16_t mount_mode = 1; /* Data-style; verify MNT_RDONLY afterwards */
    uint32_t owner = 99;
    memcpy(options, &spec, sizeof(spec));
    uint64_t one = 1;
    memcpy(options+8, &one, sizeof(one)); /* mount_common consumes devpath at 0, APFS reads this word next */
    memcpy(options+16, &mount_mode, sizeof(mount_mode));
    memcpy(options+0x144, &owner, sizeof(owner));
    memcpy(options+0x148, &owner, sizeof(owner));
    struct mount_args args = {.type = scratch+0x100, .path = scratch+0x120, .flags = MNT_RDONLY, .data = scratch+0x200};
    if (copyout("apfs", args.type, 5) || copyout("/mnt", args.path, sizeof("/mnt")) ||
        copyout(name, spec, strlen(name)+1) || copyout(options, args.data, sizeof(options))) { denali_composite_media(7, 4, 0); return; }
    int32_t result = 0;
    {
        unsigned before = 0;
        mount_list_lock();
        for (mount_t fs = TAILQ_FIRST(&mountlist); fs; fs = TAILQ_NEXT(fs, mnt_list)) before++;
        mount_list_unlock();
        denali_composite_media(10, before, 0);
    }
    {
        vnode_t dev = NULLVP;
        int derr = vnode_lookup(name, VNODE_LOOKUP_NOFOLLOW, &dev, ctx);
        denali_composite_media(18, derr, dev ? vnode_vtype(dev) : 0);
        if (!derr) vnode_put(dev);
    }
    error = mount(p, &args, &result);
    denali_composite_media(5, (unsigned)error, (unsigned)result);
    if (error) {
        mount_list_lock();
        for (mount_t fs = TAILQ_FIRST(&mountlist); fs; fs = TAILQ_NEXT(fs, mnt_list)) {
            const char *n = vfs_statfs(fs)->f_fstypename;
            denali_composite_media(17, (unsigned char)n[0] | ((unsigned char)n[1] << 8) | ((unsigned char)n[2] << 16), 0);
        }
        mount_list_unlock();
        return;
    }
    vnode_t mounted = NULLVP;
    int lookup_error = vnode_lookup("/dev", 0, &mounted, ctx);
    if (!lookup_error) {
        denali_composite_media(12, mounted->v_mountedhere != NULL, mounted->v_mountedhere ? 1 : 0);
        vnode_put(mounted);
    }
    {
        vnode_t again = NULLVP;
        if (!vnode_lookup("/dev", VNODE_LOOKUP_NOFOLLOW, &again, ctx)) {
            denali_composite_media(15, again->v_mountedhere != NULL, 0);
            vnode_put(again);
        }
    }
    bool apfs = false, readonly = false;
    unsigned count = 0;
    char first[16] = {};
    mount_list_lock();
    for (mount_t fs = TAILQ_FIRST(&mountlist); fs; fs = TAILQ_NEXT(fs, mnt_list)) {
        const char *n = vfs_statfs(fs)->f_fstypename;
        denali_composite_media(9, count, (unsigned char)n[0] | ((unsigned char)n[1] << 8) | ((unsigned char)n[2] << 16));
        if (!strcmp(n, "apfs")) { apfs = true; readonly = (vfs_flags(fs) & MNT_RDONLY) != 0; }
        count++;
    }
    mount_list_unlock();
    denali_composite_media(6, apfs, readonly);
}
