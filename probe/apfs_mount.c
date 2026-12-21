/* Included only by the synthetic TCG kern_exec derivatives. Exercise a scratch APFS
 * mount from the real init task, before its expected missing PID 1 executable.
 * This is NOT the macOS owner startup path; leave its boot-manifest requirement in place. */
#if !defined(DENALI_TCG_APFS) || XNU_OWNER_DATA_MOUNT || XNU_OWNER_BOOT_MANIFEST || XNU_OWNER_CACHE_MOUNT
#error "unexpected owner configuration in scratch experiment"
#endif
#include "apfs_fixture.h"
extern int native_ram_block_volume_seed(const char *, dev_t *, char *, size_t, uint64_t *, uint64_t *, uint8_t *);
extern unsigned denali_apfs_published(void);
extern void denali_apfs_event(unsigned, unsigned, unsigned, unsigned);
extern volatile uint64_t native_ram_block_reads, native_ram_block_writes, native_ram_block_failures;
extern volatile uint32_t native_data_persist_state;
#ifdef DENALI_TCG_COMMIT
extern unsigned denali_commit_begin(void);
extern void denali_commit_stop(void);
#endif
void denali_apfs_mount(proc_t, user_addr_t);
#define TCG_DATA "/System/Volumes/Data"
#define TCG_NAME "/private/denali-fixture"

static int
denali_marker(mount_t wanted, const char *path, bool update)
{
    char text[] = "Denali-Memory-1\n";
    char actual[sizeof(text)] = {};
    const int length = sizeof(text)-1;
    vfs_context_t ctx = vfs_context_current();
    vnode_t vp = NULLVP;
    int error = vnode_lookup(path, VNODE_LOOKUP_NOFOLLOW, &vp, ctx);
    if (error) return error;
    off_t size = 0;
    int resid = 0;
    if (!update) text[length-2] = '2';
    if (vnode_vtype(vp) != VREG || vnode_mount(vp) != wanted || vnode_size(vp, &size, ctx) || size != length) {
        error = EINVAL;
    } else {
        error = vn_rdwr(UIO_READ, vp, actual, length, 0, UIO_SYSSPACE, 0,
                        vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx));
        if (!error && (resid || memcmp(actual, text, sizeof(text)))) error = EIO;
        if (!error && update) {
            text[length-2] = '2';
            error = vn_rdwr(UIO_WRITE, vp, text, length, 0, UIO_SYSSPACE, IO_UNIT,
                            vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx));
            if (!error && resid) error = EIO;
            if (!error) error = VNOP_FSYNC(vp, MNT_WAIT, ctx);
        }
    }
    vnode_put(vp);
    return error;
}

__attribute__((noinline,used)) void
denali_apfs_mount(proc_t p, user_addr_t scratch)
{
    unsigned mode = denali_apfs_published();
    unsigned registered = 0;
    mount_list_lock();
    for (struct vfstable *entry = vfsconf; entry; entry = entry->vfc_next) {
        if (!strncmp(entry->vfc_name, "apfs", MFSNAMELEN) && entry->vfc_vfsops) registered++;
    }
    mount_list_unlock();
    denali_apfs_event(10, registered, native_ram_block_reads > 0, (unsigned)native_ram_block_failures);
    if (!mode || !scratch || mode > 2 || native_data_persist_state || registered != 1) return;
    bool update = true;
    unsigned expected_store = 0;
#ifdef DENALI_TCG_COMMIT
    if (mode != 1) return;
    unsigned phase = denali_commit_begin();
    if (phase != 1 && phase != 2) return;
    update = phase == 1;
    expected_store = update ? 3 : 2;
#endif
    dev_t dev = NODEV;
    char name[64] = {};
    uint8_t digest[32] = {};
    uint64_t base = 0, bytes = 0;
    int selected = native_ram_block_volume_seed(volume_uuid[mode-1], &dev, name, sizeof(name), &base, &bytes, digest);
    bool id_ok = selected && dev != NODEV && !strncmp(name, "/dev/disk", 9) && !base &&
        bytes == (32ULL << 20) && !memcmp(digest, seed_hash, 32);
    const uint8_t zero[32] = {};
    bool cleared = dev == NODEV && !name[0] && !base && !bytes && !memcmp(digest, zero, 32);
    denali_apfs_event(5, (unsigned)selected, id_ok, cleared);
    if (!id_ok || mode != 1 || native_data_persist_state != expected_store) return;
    vfs_context_t ctx = vfs_context_current();
    vnode_t target = NULLVP;
    int error = vnode_lookup(TCG_DATA, VNODE_LOOKUP_NOFOLLOW, &target, ctx);
    if (error) return;
    mount_t root_fs = vnode_mount(target);
    bool safe = vnode_vtype(target) == VDIR && !strcmp(vfs_statfs(root_fs)->f_fstypename, "hfs") &&
                (vfs_flags(root_fs) & MNT_ROOTFS);
    vnode_put(target);
    if (!safe) return;
    // Same APFS request ABI as the pinned kernel's macOS Data mount, with no system, trust or user payload.
    uint8_t options[0x150] = {};
    user64_addr_t spec = scratch + 0x160;
    uint16_t mount_mode = 1;
    uint32_t owner = 99;
    memcpy(options, &spec, sizeof(spec));
    memcpy(options+16, &mount_mode, sizeof(mount_mode));
    memcpy(options+0x144, &owner, sizeof(owner));
    memcpy(options+0x148, &owner, sizeof(owner));
    struct mount_args args = {.type = scratch+0x100, .path = scratch+0x120, .flags = 0, .data = scratch+0x200};
    if (copyout("apfs", args.type, 5) || copyout(TCG_DATA, args.path, sizeof(TCG_DATA)) ||
        copyout(name, spec, strlen(name)+1) || copyout(options, args.data, sizeof(options))) return;
    int32_t result = 0;
    error = mount(p, &args, &result);
    denali_apfs_event(6, (unsigned)error, (unsigned)result, native_ram_block_reads > 0);
    if (error) return;
    vnode_t mounted = NULLVP;
    if (vnode_lookup(TCG_DATA, 0, &mounted, ctx)) return;
    mount_t fs = vnode_mount(mounted);
    vnode_t device = vfs_devvp(fs);
    bool same = device && vnode_specrdev(device) == dev;
    bool apfs = fs != root_fs && !strcmp(vfs_statfs(fs)->f_fstypename, "apfs");
    bool writable = !(vfs_flags(fs) & MNT_RDONLY);
    if (device) vnode_put(device);
    denali_apfs_event(7, same, apfs, writable);
    if (same && apfs && writable) {
        error = denali_marker(fs, TCG_DATA TCG_NAME, update);
        denali_apfs_event(8, (unsigned)error, native_ram_block_writes > 0, (unsigned)native_ram_block_failures);
        if (!error) {
            vnode_t source = NULLVP, dest = NULLVP;
            error = vnode_lookup("/private", VNODE_LOOKUP_NOFOLLOW, &source, ctx);
            if (!error) error = vnode_lookup(TCG_DATA "/private", VNODE_LOOKUP_NOFOLLOW, &dest, ctx);
            if (!error && (vnode_mount(source) != root_fs || vnode_mount(dest) != fs ||
                vnode_vtype(source) != VDIR || vnode_vtype(dest) != VDIR)) error = EINVAL;
            if (!error) error = vnode_setasfirmlink(source, dest);
            if (dest) vnode_put(dest);
            int readback = error ? EINVAL : denali_marker(fs, TCG_NAME, false);
            denali_apfs_event(9, (unsigned)error, (unsigned)readback, native_data_persist_state);
#ifdef DENALI_TCG_COMMIT
            if (!error) error = vnode_setasfirmlink(source, NULLVP);
            denali_apfs_event(11, (unsigned)error, (unsigned)readback, (unsigned)native_ram_block_failures);
#endif
            if (source) vnode_put(source);
        }
    }
    vnode_put(mounted);
#ifdef DENALI_TCG_COMMIT
    // Only detach the identified scratch volume. No forced unmount or global sync.
    if (same && apfs && writable && !error) {
        struct unmount_args detach = {.path = args.path, .flags = 0};
        int32_t status = 0;
        error = unmount(p, &detach, &status);
        denali_apfs_event(12, (unsigned)error, (unsigned)status, (unsigned)native_ram_block_failures);
    }
#endif
}
