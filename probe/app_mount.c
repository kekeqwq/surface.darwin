// Only a secondary, read-only mount from init on an empty HFS+ root. Never select an OS, change trust, or execute App.
#if !defined(DENALI_TCG_APP) || XNU_OWNER_DATA_MOUNT || XNU_OWNER_BOOT_MANIFEST || XNU_OWNER_CACHE_MOUNT
#error unexpected configuration for App window test
#endif
#include "app_fixture.h"
#define APP_POINT "/System/Volumes/Preboot/Cryptexes/App"
#define APP_INFO APP_POINT "/System/Applications/Safari.app/Contents/Info.plist"
extern int native_verified_block_root_authorized(dev_t);
extern int native_verified_block_volume_device(const char *, dev_t *, char *, size_t);
extern int native_verified_block_manifest_sha384(dev_t, const char *, uint8_t[48]);
extern bool denali_app_ready(void);
extern void denali_app_event(unsigned, unsigned, unsigned, unsigned);
extern void denali_app_finish(void);
void denali_app_mount(proc_t, user_addr_t);

__attribute__((noinline,used)) void
denali_app_mount(proc_t p, user_addr_t scratch)
{
    bool ready = denali_app_ready();
    denali_app_event(5, ready, !!scratch, 0);
    if (!ready || !scratch) return;
    vfs_context_t ctx = vfs_context_current();
    vnode_t point = NULLVP;
    if (vnode_lookup(APP_POINT, VNODE_LOOKUP_NOFOLLOW, &point, ctx)) return;
    mount_t root = vnode_mount(point);
    bool safe = vnode_vtype(point) == VDIR && (vfs_flags(root) & MNT_ROOTFS) && !strcmp(vfs_statfs(root)->f_fstypename, "hfs");
    vnode_put(point);
    if (!safe) return;
    char name[64] = {};
    dev_t selected = NODEV;
    bool device = native_verified_block_volume_device(APP_UUID, &selected, name, sizeof(name));
    denali_app_event(6, device, selected != NODEV, !strncmp(name, "/dev/disk", 9));
    if (!device || selected == NODEV || strncmp(name, "/dev/disk", 9)) return;
    uint8_t digest[48], zero[48] = {};
    memset(digest, 0xff, sizeof(digest));
    bool rejected = !native_verified_block_manifest_sha384(selected, APP_OTHER, digest) && !memcmp(digest, zero, 48);
    bool signed_ok = native_verified_block_manifest_sha384(selected, APP_UUID, digest) && !memcmp(digest, app_envelope, 48);
    bool stable = native_verified_block_manifest_sha384(selected, APP_UUID, digest) && !memcmp(digest, app_envelope, 48);
    denali_app_event(7, rejected, signed_ok, stable);
    if (!rejected || !signed_ok || !stable) return;
    // Match the read-only mount ABI of native_owner_macos_app_cryptex. No SystemOS or Preboot grafts in this test.
    _Static_assert(sizeof(APP_POINT) <= 0x40, "point overlaps device path");
    uint8_t options[0x150] = {};
    user64_addr_t spec = scratch+0x160;
    uint64_t flags = MNT_RDONLY;
    uint16_t mode = 1;
    uint32_t owner = 99;
    memcpy(options, &spec, sizeof(spec));
    memcpy(options+8, &flags, sizeof(flags));
    memcpy(options+16, &mode, sizeof(mode));
    memcpy(options+0x144, &owner, sizeof(owner));
    memcpy(options+0x148, &owner, sizeof(owner));
    struct mount_args args = {.type = scratch+0x100, .path = scratch+0x120,
                              .flags = MNT_RDONLY | MNT_DONTBROWSE, .data = scratch+0x200};
    if (copyout("apfs", args.type, 5) || copyout(APP_POINT, args.path, sizeof(APP_POINT)) ||
        copyout(name, spec, strlen(name)+1) || copyout(options, args.data, sizeof(options))) return;
    int32_t status = 0;
    int error = mount(p, &args, &status);
    denali_app_event(8, (unsigned)error, (unsigned)status, 0);
    if (error) return;
    vnode_t mounted = NULLVP;
    if (vnode_lookup(APP_POINT, VNODE_LOOKUP_NOFOLLOW, &mounted, ctx)) return;
    mount_t fs = vnode_mount(mounted);
    vnode_t node = vfs_devvp(fs);
    dev_t actual = node ? vnode_specrdev(node) : NODEV;
    if (node) vnode_put(node);
    bool same = fs != root && actual == selected;
    bool readonly = (vfs_flags(fs) & MNT_RDONLY) && !strcmp(vfs_statfs(fs)->f_fstypename, "apfs");
    bool binding = same && native_verified_block_root_authorized(actual) &&
        native_verified_block_manifest_sha384(actual, APP_UUID, digest) && !memcmp(digest, app_envelope, 48);
    denali_app_event(9, same, readonly, binding);
    vnode_put(mounted);
    if (!same || !readonly || !binding) return;
    vnode_t info = NULLVP;
    off_t length = 0;
    error = vnode_lookup(APP_INFO, VNODE_LOOKUP_NOFOLLOW, &info, ctx);
    if (!error && (vnode_mount(info) != fs || vnode_vtype(info) != VREG || vnode_size(info, &length, ctx) ||
                   length < 8 || length > 1048576)) error = EINVAL;
    denali_app_event(10, (unsigned)error, (unsigned)length, info != NULLVP);
    int resid = 0;
    char magic[8] = {};
    if (!error) error = vn_rdwr(UIO_READ, info, magic, sizeof(magic), 0, UIO_SYSSPACE, 0,
                                vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx));
    if (info) vnode_put(info);
    denali_app_event(11, (unsigned)error, (unsigned)resid, !memcmp(magic, "bplist00", 8) || !memcmp(magic, "<?xml ve", 8));
    struct unmount_args detach = {.path = args.path, .flags = 0};
    status = 0;
    error = unmount(p, &detach, &status);
    denali_app_event(12, (unsigned)error, (unsigned)status, 0);
}
