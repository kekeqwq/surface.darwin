"""Use the BaseSystem pivot mount name and record APFS's reported volume type."""
import mmap
import os
import sys

import denali_26c91_base_mount as volume
from denali_26c91_base_mount import loader, rk, one, require, EXTRA, storage
from denali_26c91_mount import PROFILE, owner

MESSAGES = {
    0xd27fd9: b'%s:%d: importing root hash (basesystem ? %d)...',
    0xd3d623: b'%s:%d: %s failed to retrieve default root snapshot xid: %s (%d)',
    0xd3cbd5: b'%s:%d: %s failed to find named root snapshot: %s (%d)',
}


def sources(end):
    out = volume.sources(end)
    # Present the BaseSystem at the same kernel mount point as imageboot.c
    # until it has mounted, then publish it at / for the first root.
    vfs = one(out['vfs_subr.c'], '            error = vfs_setmounting(rootvp);', '''
            extern void denali_base_info(unsigned, unsigned);
            strlcpy(mp->mnt_vfsstat.f_mntonname, "/System/Volumes/BaseSystem", MAXPATHLEN);
            mp->mnt_lflag |= MNT_LMOUNT;
            denali_base_info(3, (unsigned)vfs_flags(mp));
            error = vfs_setmounting(rootvp);''')
    vfs = one(vfs, '            mp->mnt_flag |= MNT_ROOTFS;', '''
            mp->mnt_lflag &= ~MNT_LMOUNT;
            strlcpy(mp->mnt_vfsstat.f_mntonname, "/", MAXPATHLEN);
            mp->mnt_flag |= MNT_ROOTFS;''')
    out['vfs_subr.c'] = vfs
    # The APFS logger only provides a format pointer to the existing panel.
    # Decode three known layouts from a private copy, reading integer status
    # values only. Never dereference or store any strings passed to the logger.
    pos = '    denali_log_fmt((uintptr_t)fmt);'
    out['log.c'] = one(out['log.c'], pos, pos+'''
    uintptr_t pos = (uintptr_t)fmt - 0xfffffff007004000ULL;
    if (pos == 0xd27fd9U || pos == 0xd3d623U || pos == 0xd3cbd5U) {
        extern void denali_base_info(unsigned, unsigned);
        va_list copy;
        va_copy(copy, args);
        (void)va_arg(copy, const char *);
        (void)va_arg(copy, int);
        if (pos != 0xd27fd9U) {
            (void)va_arg(copy, const char *);
            (void)va_arg(copy, const char *);
        }
        int code = va_arg(copy, int);
        va_end(copy);
        denali_base_info(pos == 0xd27fd9U ? 0 : (pos == 0xd3d623U ? 1 : 2), (unsigned)code);
    }''')
    cpu = one(out['ArmCpu.cpp'], 'bytes=5*width*4*rows;', 'bytes=6*width*4*rows;')
    cpu = one(cpu, 'static unsigned log_slots[16];', '''
static unsigned log_slots[16];
static unsigned base_info[4] = {~0U,~0U,~0U,~0U};
extern "C" void denali_base_info(unsigned,unsigned);
extern "C" void denali_base_info(unsigned slot,unsigned value) {
    if (slot<4) __atomic_store_n(&base_info[slot],value,__ATOMIC_RELEASE);
}''')
    pos = '    render(base+2*width*4*rows,first,false);'
    out['ArmCpu.cpp'] = one(cpu, pos, pos+'''
    char extra[80]=" BASE              DEFAULT           NAMED             FLAGS";
    for (unsigned slot=0;slot<4;++slot)
        hex(extra+10+18*slot,__atomic_load_n(&base_info[slot],__ATOMIC_ACQUIRE));
    render(base+5*width*4*rows,extra,false);''')
    return out


def check_formats(work):
    image = work/(PROFILE+'-fileset')/'kernel.macho'
    with image.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as blob:
        for off, fmt in MESSAGES.items():
            require(owner(blob, off, b'__TEXT') == 'com.apple.filesystems.apfs' and
                    blob[off-1] == 0 and blob[off:off+150].split(bytes(1))[0].rstrip() == fmt,
                    'different APFS message layout')


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only Z00')
    work = rk.build(142721024, generate=sources, extra_units=EXTRA, tag='z00', storage_inputs=storage)
    check_formats(work)
    loader.package(work, sources, 'Z00')
