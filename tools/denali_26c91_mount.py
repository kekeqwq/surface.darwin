"""Y95: record APFS boot log formats and presence of named device-tree properties only."""
import mmap
import os
import sys

import denali_26c91_recovery_trace as trace
from denali_26c91_recovery_trace import recovery, board, loader, one, require, sha, PROFILE, ROOT
from denali_26c91_y93_live import owner

XNU = board.field.TREE/'.cache/xnu-work'
LOG = board.field.OBJ/'libkern/DEVELOPMENT'
IO = board.field.OBJ/'iokit/DEVELOPMENT'
EXTRA = trace.EXTRA + (('log', 'log.c', LOG), ('IORegistryEntry', 'IORegistryEntry.cpp', IO))
KEYS = ('system-volume-auth-blob', 'base-system-volume-auth-blob', 'root-snapshot-name',
        'osenvironment', 'boot-uuid', 'apfs-preboot-uuid', 'boot-manifest-hash', 'crypto-hash-method')


def sources(end):
    out = trace.sources(end)
    for src, obj, a, b, c in (
        (XNU/'libkern/os/log.c', LOG/'log.o',
         '1fd21f03d482d3fb52544b5dec7de5e918bf1f1d4c4393c314c6cf5ba67fe17a',
         '9f38674ddcbcd6bc50078ab731cce7008ef4eb0a243626d58a9e8e37e18c7664',
         '93d4a42091cc08a40ccaf5ce576bad0d8802ca54665487309978d56c3a4e5b89'),
        (XNU/'iokit/Kernel/IORegistryEntry.cpp', IO/'IORegistryEntry.cpo',
         '50e1ea9a8aca9618fe71b7eaa8d95b63b96561d59d332147bfd5280a51d18bc8',
         'f348f4c4f42347264f7750e771d3f30a809a904987e67565a7e3cb740cf988e5',
         '1659a0e379469131ec0128b4d6608228c11b4dbc230dcd58295f65ca6b1bf766')):
        require((sha(src), sha(obj), sha(obj.with_name(obj.name+'.json'))) == (a, b, c), 'different log input')
        out[src.name] = src.read_text()
    pos = '    va_list args, uint64_t ts, void *addr, void *dso, bool driverKit, bool addcr)\n{'
    out['log.c'] = one(out['log.c'], pos, pos+'''
    extern void denali_log_fmt(uintptr_t);
    denali_log_fmt((uintptr_t)fmt);''')
    start = 'OSObject *\nIORegistryEntry::getProperty( const OSSymbol * aKey) const\n{'
    io = one(out['IORegistryEntry.cpp'], start,
             'extern "C" void denali_log_key(unsigned, unsigned);\n'+start)
    pos = '\tobj = getPropertyTable()->getObject( aKey );\n\tPUNLOCK;'
    checks = '\n'.join(f'        if (aKey->isEqualTo("{key}")) denali_log_key({1<<i}U,obj!=nullptr);'
                       for i, key in enumerate(KEYS))
    out['IORegistryEntry.cpp'] = one(io, pos, pos+'''
    if (aKey && aKey->getLength() >= 9 && aKey->getLength() <= 30) {
'''+checks+'''
    }''')
    cpu = one(out['ArmCpu.cpp'], 'bytes=2*width*4*rows;', 'bytes=5*width*4*rows;')
    pos = 'static unsigned panic_drawn;'
    cpu = one(cpu, pos, (ROOT/'probe/denali_recovery_log.inc').read_text()+'\n'+pos)
    place = '    render(base+width*4*rows,text,true);'
    require(cpu.count(place) == 2, 'fault and panic paths')
    cpu = cpu.replace(place, place+'\n    log_rows(base);')
    out['ArmCpu.cpp'] = one(cpu, '        render(base,text,bad);', '''        render(base,text,bad);
        if (n==228 || n==229 || n==238 || n==249) log_rows(base);''')
    guard = 'if (dtrace_kernel_symbol_mode == DTRACE_KERNEL_SYMBOLS_NEVER)\n        return TRUE;'
    require(out['dtrace_subr.c'].count(guard) == 2, 'provider mode')
    out['dtrace_subr.c'] = out['dtrace_subr.c'].replace(guard, guard.replace(')\n', ') {\n')+'\n    }')
    return out


def package(work):
    image = work/(PROFILE+'-fileset')/'kernel.macho'
    with image.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as blob:
        require(all(owner(blob, addr, b'__TEXT') == 'com.apple.filesystems.apfs'
                    for addr in (0xd13700, 0xd69c01)), 'different APFS logging region')
    return loader.package(work, sources, 'Y95')


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only Y95')
    package(recovery.build(142721024, generate=sources, extra_units=EXTRA, tag='y95'))
