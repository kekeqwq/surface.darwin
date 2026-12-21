// Included only by a DEVELOPMENT kern_exec derivative. No union, Preboot graft, dyld environment or owner startup.
#if !defined(DENALI_TCG_SYSTEM) || !DEVELOPMENT || XNU_OWNER_DATA_MOUNT || XNU_OWNER_BOOT_MANIFEST || XNU_OWNER_CACHE_MOUNT || XNU_OWNER_UNION_SYSTEMOS
#error unexpected startup path for the auxiliary SystemOS test
#endif
#include "system_fixture.h"
#define SYSTEM_POINT "/private/preboot"
#define SYSTEM_CACHE SYSTEM_POINT "/System/Library/dyld/dyld_shared_cache_arm64e"
#define SYSTEM_PLIST SYSTEM_POINT "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Resources/Info.plist"
#define OLD_CACHE SYSTEM_POINT "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e"
extern void denali_system_event(unsigned, unsigned, unsigned, unsigned);
extern bool denali_system_verify(unsigned, const void *, unsigned);
extern void denali_system_stop(void);

static int
system_sample(mount_t fs, vfs_context_t ctx, bool plist)
{
    vnode_t file = NULLVP;
    off_t length = 0;
    const unsigned size = plist ? 1777 : 753664, bytes = plist ? 4096 : 16384;
    int error = vnode_lookup(plist ? SYSTEM_PLIST : SYSTEM_CACHE, VNODE_LOOKUP_NOFOLLOW, &file, ctx);
    if (!error && (vnode_mount(file) != fs || vnode_vtype(file) != VREG || vnode_size(file, &length, ctx) ||
                   length != size)) error = EINVAL;
    denali_system_event(10, (unsigned)error, (unsigned)length, plist);
    if (error) {
        if (file) vnode_put(file);
        return error;
    }
    unsigned done = 0;
    uint8_t *data = kalloc_data(bytes, Z_WAITOK | Z_ZERO);
    if (!data) error = ENOMEM;
    while (!error && done < size) {
        int resid = 0;
        unsigned chunk = MIN(bytes, size-done);
        error = vn_rdwr(UIO_READ, file, (caddr_t)data, (int)chunk, done, UIO_SYSSPACE, 0,
                        vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx));
        if (!error && resid) error = EIO;
        if (!error && !denali_system_verify(plist ? 46 : done/16384, data, bytes)) error = EAUTH;
        if (!error) done += chunk;
    }
    if (data) kfree_data(data, bytes);
    vnode_put(file);
    denali_system_event(11, (unsigned)error, done, plist);
    return error;
}

static void
system_samples(mount_t fs, vfs_context_t ctx)
{
    vnode_t old = NULLVP;
    int error = vnode_lookup(OLD_CACHE, VNODE_LOOKUP_NOFOLLOW, &old, ctx);
    denali_system_event(18, (unsigned)error, old != NULLVP, vnode_mount(rootvnode) != fs);
    if (old) vnode_put(old);
    if (error != ENOENT || old || system_sample(fs, ctx, false)) return;
    (void)system_sample(fs, ctx, true);
}

// The same md0, UUID, signed provider, APFS read-only and unmount checks as the App test, with SystemOS identity.
#include "system_binding.inc"
