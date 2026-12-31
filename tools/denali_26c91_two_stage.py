"""Mount the exact Apple System snapshot before requesting an authenticated BaseSystem pivot."""
import os
import sys
from uuid import UUID

import denali_26c91_base as base
import denali_26c91_namespace as ns
from denali_26c91_namespace import rk, loader, one, require, EXTRA, storage, pivot, ROOT
from denali_26c91_bootstrap import inputs, MIB
from denali_26c91_disk_kernel import substitute

PROBE = ROOT/'probe'


def memory(end):
    old = rk.memory(end)
    size = inputs()['size']
    used, head, small = (x+size for x in old)
    require(not size % MIB and head < 3 << 30 and head == used+96*MIB
            and all(((a+head-1) >> 30)-(a >> 30) <= 2 for a in (rk.BASE, rk.VA))
            and (head+16384) % (2*MIB), 'extra L2 tables required')
    return used, head, small


def address(end):
    return rk.BASE+end+5*4096+rk.recovery.SIZE


def disk(src, end):
    doc = inputs()
    cursor = 0
    rows = []
    for start, count, payload in doc['runs']:
        require(cursor == start and count > 0 and (payload in (-1, -2) or
                0 <= payload and (payload+count)*512 <= doc['size']), 'invalid boot disk range')
        rows.append('    {%dU,%dU,%d},' % (start, count, payload))
        cursor += count
    require(cursor == doc['sectors'] and
            (address(end)+doc['size']+rk.TRUST_BYTES+16383)&-16384 == rk.BASE+memory(end)[0],
            'system disk layout')
    code = '''
namespace denalisystem {
static constexpr UInt64 address=%#xULL, bytes=%dULL, blocks=%dULL;
struct Run { unsigned start, count; int offset; };
static const Run runs[]={
%s
};
}
''' % (address(end), doc['size'], cursor, '\n'.join(rows))
    # The methods and write protection are shared with the original
    # DenaliBaseDisk. Only the backing store and product label differ.
    template = src[src.index('class DenaliBaseDisk : public IOBlockStorageDevice'):]
    newdisk = (template.replace('DenaliBaseDisk', 'DenaliSystemDisk')
               .replace('denalibase::', 'denalisystem::').replace('denali_base_disk', 'denali_system_disk')
               .replace('"BaseSystem"', '"System snapshot cache"').replace('denalisystem::root', 'denalisystem::image'))
    require('denalisystem::read(' in newdisk and 'kIOReturnNotWritable' in newdisk, 'system cache device')
    return src+code+(PROBE/'denali_system_disk.inc').read_text()+'\n'+newdisk


def bsd(src):
    decl = 'extern void d91_note(unsigned, unsigned);'
    src = one(src, decl, decl+'\n'+(PROBE/'denali_system_pivot.inc').read_text())
    src = one(src, 'err = IOFindBSDRoot(rootdevice, sizeof(rootdevice), &denali_pending_device, &flags);',
              'err = IOFindBSDRoot(rootdevice, sizeof(rootdevice), &rootdev, &flags);')
    src = substitute(src, '        if (denali_pending_device == NODEV || rootvp != NULLVP || mountroot != NULL)',
                     '#if CONFIG_NETBOOT', '''
        if (rootdev == NODEV || rootvp != NULLVP || mountroot != NULL || strncmp(rootdevice,"disk",4))
            panic("Denali requires installed System as first mount");
        d91_note(228, (unsigned)rootdev);
''')
    src = one(src, '\t\td91_note(249, (unsigned)err);',
              '\t\td91_note(249, (unsigned)err);\n\t\tpanic("Denali installed System mount %d",err);')
    src = substitute(src, '    extern int denali_base_root(unsigned);',
                     '\t\tboolean_t require_rootauth = FALSE;', '''
    if (bsd_rooted_ramdisk() || !(vfs_flags(vnode_mount(rootvnode)) & MNT_RDONLY))
        panic("Denali requires a read-only System snapshot");
    {
''')
    src = one(src, '\t\tif (require_rootauth) {', '''
        if (!require_rootauth) panic("Denali missing System root authorization");
        if (require_rootauth) {''')
    call = '\t\t\tint autherr = VNOP_IOCTL(rootvnode, FSIOC_KERNEL_ROOTAUTH, NULL, 0, vfs_context_kernel());'
    src = one(src, call, call+'''
            d91_note(232, (unsigned)autherr);
            if (autherr) panic("Denali System authentication failed %d",autherr);
            denali_base_note(0x8000U);''')
    pos = '#endif /* DEVFS */\n\n#if CONFIG_BASESYSTEMROOT'
    src = one(src, pos, '''#endif /* DEVFS */
    {
        int switch_error = denali_pivot_recovery();
        if (switch_error) {
            d91_note(249, (unsigned)switch_error);
            panic("Denali BaseSystem pivot failed %d", switch_error);
        }
    }

#if CONFIG_BASESYSTEMROOT''')
    require(src.count('FSIOC_KERNEL_ROOTAUTH') == 2 and 'vfs_mountroot()' in src and
            'vfs_switch_root(pivot' in src and 'if (err) return err;' in src, 'incomplete two-volume mount')
    return src


def sources(end):
    out = ns.sources(end)
    standard = ns.pending.sources(end)
    # Recompute both bootstrap page tables for the two contiguous payloads.
    fresh = rk.board.board_sources(end, memory(end), rk.transport())
    out['start.s'] = rk.tables(fresh['start.s'])
    out['arm_init.c'] = one(out['arm_init.c'], hex(rk.memory(end)[0]), hex(memory(end)[0]))
    out['bsd_init.c'] = bsd(standard['bsd_init.c'])
    out['DenaliRecoveryDisk.cpp'] = disk(out['DenaliRecoveryDisk.cpp'], end)
    service = one(out['DenaliRecoveryStorage.cpp'], 'static IOService *appleBase;', '''
static IOService *appleBase;
static IOService *appleSystem;
extern "C" IOService *denali_system_disk(void);''')
    service = one(service, '    appleBase=denali_base_disk();', '''
    appleSystem=denali_system_disk();
    if (!appleSystem || !appleSystem->init() || !appleSystem->attach(provider) || !appleSystem->start(provider)) {
        d91_note(247,0x08000000);
        panic("Denali System cache failed to start");
    }
    appleBase=denali_base_disk();''')
    identity = str(UUID(bytes=base.private_inputs()[3])).upper()
    finder = one((PROBE/'denali_find_recovery.inc').read_text(), '@RECOVERY_UUID@', identity)
    out['DenaliRecoveryStorage.cpp'] = service+'\n'+finder
    cpu = one(out['ArmCpu.cpp'], 'MATCH BASESYSTEM', 'MATCH SYSTEM')
    cpu = one(cpu, 'MOUNT BASESYSTEM', 'MOUNT SYSTEM SNAPSHOT')
    cpu = one(cpu, '    case 232:return "ROOT POLICY RESULT";', '''    case 232:
        switch (info>>28) {
        case 1:return "LOOKUP BASESYSTEM";
        case 2:return "MOUNT BASESYSTEM";
        case 3:return "AUTH BASESYSTEM";
        case 4:return "PIVOT BASESYSTEM";
        case 5:return "RECOVERY ROOT READY";
        default:return "SYSTEM AUTH RESULT";
        }''')
    cpu = one(cpu, 'bytes=6*width*4*rows;', 'bytes=7*width*4*rows;')
    cpu = one(cpu, 'static unsigned base_seen;', '''
static unsigned base_seen, system_lba=~0U, system_length;
extern "C" void denali_missing_sector(unsigned, unsigned);
extern "C" void denali_missing_sector(unsigned start, unsigned count) {
    unsigned initial=~0U;
    if (__atomic_compare_exchange_n(&system_lba,&initial,start,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))
        __atomic_store_n(&system_length,count,__ATOMIC_RELEASE);
}''')
    pos = '    render(base+5*width*4*rows,extra,false);'
    cpu = one(cpu, pos, pos+'''
    char line[80]=" LBA MISS          SECTORS";
    hex(line+10,__atomic_load_n(&system_lba,__ATOMIC_ACQUIRE));
    hex(line+28,__atomic_load_n(&system_length,__ATOMIC_ACQUIRE));
    render(base+6*width*4*rows,line,false);''')
    out['ArmCpu.cpp'] = one(cpu, 'n==229 || n==238 || n==249', 'n==229 || n==232 || n==238 || n==249')
    return out


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'Z03 only')
    # Report the final folder before packaging so the USB receipt can be tied to it.
    work = rk.build(142721024, generate=sources, extra_units=EXTRA, tag='z03', storage_inputs=storage)
    pivot.check_formats(work)
    loader.package(work, sources, 'Z03')
