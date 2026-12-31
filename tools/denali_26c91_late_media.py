"""Publish the Recovery disk only after authentication of the System snapshot."""
import mmap

from denali_26c91_namespace import BSD, XNU, one, require, sha
from denali_26c91_pivot import PROFILE, owner

EXTRA = ('kpi_vfs', 'kpi_vfs.c', BSD)
LABELS = {0xd3b932: b'Root Volume', 0xd3b93e: b'Root Volume (tagged)',
          0xd3b953: b'Root Volume (other)', 0xd3b967: b'BaseSystem',
          0xd3b972: b'RSR Graft', 0xd3b97c: b'Strict Graft', 0xd3b989: b'Generic',
          0xd3b991: b'%s:%d: %s %s, root hash authentication %s'}


def check(work):
    with (work/(PROFILE+'-fileset')/'kernel.macho').open('rb') as f, mmap.mmap(
            f.fileno(), 0, access=mmap.ACCESS_READ) as raw:
        for off, expected in LABELS.items():
            require(owner(raw, off, b'__TEXT') == 'com.apple.filesystems.apfs' and raw[off-1] == 0 and
                    raw[off:off+140].split(bytes(1))[0].rstrip() == expected, 'changed APFS label')


def delayed(src):
    start = src.index('    appleBase=denali_base_disk();')
    stop = src.index('    samsung=denali_recovery_disk();', start)
    publish = src[start:stop]
    src = one(src, publish, '')
    pos = 'extern "C" int denali_recovery_name(char *dest,unsigned capacity,unsigned *majorOut,unsigned *minorOut) {'
    return one(src, pos, '''extern "C" void denali_base_note(unsigned);
'''+pos+'''
    // bsd_init has finished the primary root, ROOTAUTH and devfs at this point.
    // Attach the image once and wait for its own media subtree to complete.
    if (appleBase || !appleSystem) return 0;
    IOService *provider=appleSystem->getProvider();
    if (!provider) return 0;
'''+publish+'''
    IOReturn quiet=appleBase->waitQuiet(30000000000ULL);
    if (quiet!=kIOReturnSuccess) {
        d91_note(247,0x09000000U | ((unsigned)quiet & 0xffffffU));
        panic("Denali Recovery media enumeration %x",quiet);
    }
    denali_base_note(0x40000U);''')


def observe():
    path = XNU/'bsd/vfs/kpi_vfs.c'
    require((sha(path), sha(BSD/'kpi_vfs.o'), sha(BSD/'kpi_vfs.o.json')) == (
        '28571515c902b76377fc834902eb94948a7619b8c92daa164aa1ccdd873fe295',
        '92507735b0a46c1d715be080c84a56f64b907d0602a20a5a06349da663fb782a',
        '07a7dd4ca09dd0d7d1207b9a0642454a58e2389dfa360414f9c2f8251c25b64d'), 'unexpected KPI input')
    pos = 'vfs_is_basesystem(mount_t mp)\n{'
    return one(path.read_text(), pos, pos+'''
    extern void denali_base_note(unsigned);
    /* Record observations only. The original KPI and its result are unchanged. */
    denali_base_note((mp->mnt_supl_kern_flag & MNTK_SUPL_BASESYSTEM) ? 0x10000U : 0x20000U);''')


def apply(out):
    out['DenaliRecoveryStorage.cpp'] = delayed(out['DenaliRecoveryStorage.cpp'])
    out['kpi_vfs.c'] = observe()
    pos = '    uintptr_t pos = (uintptr_t)fmt - 0xfffffff007004000ULL;'
    out['log.c'] = one(out['log.c'], pos, pos+'''
    if (pos == 0xd3b991U) {
        /* Only retain a known, static volume-kind label offset. No string
         * pointers, names or user data are read or retained. */
        extern void denali_root_kind(unsigned);
        va_list copy;
        va_copy(copy, args);
        (void)va_arg(copy, const char *);
        (void)va_arg(copy, int);
        (void)va_arg(copy, const char *);
        uintptr_t kind = (uintptr_t)va_arg(copy, const char *) - 0xfffffff007004000ULL;
        va_end(copy);
        switch (kind) {
        case 0xd3b932U: case 0xd3b93eU: case 0xd3b953U: case 0xd3b967U:
        case 0xd3b972U: case 0xd3b97cU: case 0xd3b989U:
            denali_root_kind((unsigned)kind); break;
        default: denali_root_kind(0); break;
        }
    }''')
    pos = 'static unsigned log_slots[16];'
    cpu = one(out['ArmCpu.cpp'], pos, pos+'''
static unsigned root_kinds[2]={~0U,~0U};
extern "C" void denali_root_kind(unsigned);
extern "C" void denali_root_kind(unsigned kind) {
    unsigned index=(__atomic_load_n(&base_seen,__ATOMIC_ACQUIRE)&0x800U) ? 1 : 0;
    __atomic_store_n(&root_kinds[index],kind,__ATOMIC_RELEASE);
}''')
    pos = '    render(base+6*width*4*rows,line,false);'
    cpu = one(cpu, ' LBA MISS          SECTORS"', ' LBA MISS          SECTORS           FIRST             SECOND"')
    out['ArmCpu.cpp'] = one(cpu, pos, '''    hex(line+46,__atomic_load_n(&root_kinds[0],__ATOMIC_ACQUIRE));
    hex(line+64,__atomic_load_n(&root_kinds[1],__ATOMIC_ACQUIRE));
'''+pos)
    return out
