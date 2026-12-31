"""Connect the 26C91 Recovery system to a software-key-only AES-CBC service.

A stock AppleImage4 client can wait for IOAESAccelerator on a board with no
Apple AES engine. Keep the original service match and the original client.
Do not implement UID, GID or device-specific keys with board identifiers.
"""
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

import bootstrap
import denali_26c91_gop as abi
import denali_26c91_panel as panel
import denali_26c91_route as route
from denali_26c91_route import EXTRA, PROFILE, loader, one, require, rk
from denali_26c91_disk_kernel import substitute
from objects import load_target
from r0 import sha
from sources import check

INITIAL = 0x8840000  # Prelinked 26C91 collection including the late AES class.
FAMILY = 'com.apple.iokit.IOCryptoAcceleratorFamily'
REF = abi.CACHE/'sheng/scripts/software-aes-26C5035r.json'
DRIVER = abi.CACHE/'SoftwareAES'
BOARD = abi.CACHE/'sheng/package/SoftwareAesProbe.cpp'
OLD = panel.BASE/'software-aes'
COMMANDS = panel.GUI/'build/commands.jsonl'
PINS = {
    DRIVER/'NativeAES.cpp':'84ff85ab76455324126b7c1e2016c2f9e843a6130426abaecb58de0dbb808a5c',
    DRIVER/'OriginalAESABI.h':'2b3f65a6244a20b23429725d16cdff87e36331602b893e863ebc44578a74dcf7',
    BOARD:'532bc9a90160cfbbd51e45597946b4e0e2f9df7654abb0cb4970504e361c7d06',
    OLD/'aes-addresses.S':'59200b33faa6bf4127be6027479557fd1c401e396a6fc9c977a1729193ad6e53',
    OLD/'aes-bindings.S':'e5027dd37123a380eb025fe9aed4b8aad404e9ca185bc788dce904e6c9fc4464',
    COMMANDS:'94b522de60200b18ff60e2f070d8f976b15c9ca716adfa6887c420720acd8d7d',
    REF:abi.gui.FIXTURES['software-aes'][1],
}


def software_only():
    require(all(sha(p)==pin for p,pin in PINS.items()), 'changed software AES inputs')
    original = (DRIVER/'NativeAES.cpp').read_text()
    # A Surface has no Apple hardware key service. Only accept an explicit
    # software key, and leave unsupported selectors on the original error path.
    src = substitute(original, '// Per-device UID-parented selectors', 'class NativeAES :', '')
    src = substitute(src, '    if (selector == 0) return true;', '  unsigned getSupportedOptions()',
                     '    return selector == 0;\n  }\n')
    src = substitute(src, '  IOAESKeyData derived = {};', '  if (key->selector ||', '')
    require('derivedDeviceKey' not in src and 'readUniqueChipId' not in src and
            'if (key->selector ||' in src and 'return kIOReturnUnsupported;' in src and
            'native_aes_kat_status = knownAnswerTest(this) ? 1 : 2;' in src and
            src.index('if (native_aes_kat_status != 1) return false;') < src.index('registerService();') and
            original[original.index('static bool knownAnswerTest'):original.index('  IOAESKeyData derived = {};')]
            in src, 'unexpected software provider or self-test')
    return src


def declarations(obj):
    """Resolve every import from the selected build, retaining only ABI names from the fixture."""
    sys.path.insert(0,str(check('XnuPrelink')))
    from kc_image import Image
    require(abi.ipsw.sha(abi.BOARD)==abi.release.KC and sha(REF)==PINS[REF], 'unexpected kernel collection')
    ref = json.loads(REF.read_bytes())
    with abi.BOARD.open('rb') as f, abi.Reader(f.fileno(), 0, access=mmap.ACCESS_READ) as raw:
        image = Image(raw)

        def exports(name):
            owner = Image(raw, image.entries[name][1])
            return {k:v for v,names in owner.symbols().items() for k in names}

        family = exports(FAMILY)
        pure = exports('com.apple.kernel')['___cxa_pure_virtual']
        fixups = image.fixups()
        base = family['__ZTV16IOAESAccelerator']+16
        table, addresses = [], set(family.values())
        while (addr:=base+len(table)*8) in fixups and fixups[addr][1] and addr not in addresses:
            table.append(fixups[addr])
        for name, expected in (('16IOAESAccelerator', 288), ('19IOCryptoAccelerator', 136)):
            meta = family['__ZN'+name+'9MetaClassC2Ev']
            size, = [(word>>5)&65535 for word, in struct.iter_unpack('<I', image.read(meta,128))
                     if word&0xffe0001f==0x52800003]
            require(size==expected, 'accelerator class size changed')
        require(len(table)==285 and int(ref['instance_size'],16)==288 and
                image.base+abi.SLIDE==0xfffffff007004000, 'accelerator ABI changed')

    decl = bootstrap.object_vtable(obj,'__ZTV9NativeAES',len(table))
    own = []
    for i, ((symbol,word),slot,old) in enumerate(zip(decl,table,ref['slots'],strict=True)):
        require(word>>48==0x8001 and ((word>>32)&65535)==slot[3]==int(old[1],16) and
                slot[0]!=pure, f'NativeAES declaration {i}')
        if symbol.startswith(('__ZN9NativeAES','__ZNK9NativeAES')):
            own.append(i)
        elif symbol in family:
            require(slot[0]==family[symbol],f'wrong inherited method {i}')
    require(own==[0,1,7,190,215,221,272,273,274,275,276], 'changed accelerator overrides')
    bindings = {}
    for key in re.findall(r'^\.set (\S+), ', (OLD/'aes-addresses.S').read_text(), re.MULTILINE):
        sym = key.removesuffix('.original')
        require(sym in ref['bindings'] and sym not in bindings and family[sym]!=pure, 'unexpected AES import')
        bindings[sym] = family[sym]+abi.SLIDE
    funcs, values = bootstrap.usb_bindings(bindings)
    require(len(bindings)==11 and values.count('.original,')==10 and
            funcs==(OLD/'aes-bindings.S').read_text(), 'incomplete accelerator imports')
    return funcs, values, {
        'build':abi.release.BUILD, 'family':FAMILY, 'kernelcache_sha256':abi.release.KC,
        'slots':len(table), 'overrides':own, 'functions':10, 'data_symbols':1, 'class_bytes':288,
        'software_keys_only':True, 'device_key_emulation':False, 'self_tests_required':True,
        'address_file_sha256':hashlib.sha256(values.encode()).hexdigest(),
        'native_source_sha256':sha(obj.parent/'NativeAES.cpp'), 'probe_sha256':sha(BOARD),
        'native_object_sha256':sha(obj), 'declarations_sha256':sha(REF)}


def objects(dest, env):
    require((dest/'NativeAES.cpp').read_text()==software_only() and
            (dest/BOARD.name).read_text()==BOARD.read_text(), 'changed provider source')
    rows = [json.loads(line) for line in COMMANDS.read_text().splitlines()]
    target = load_target()
    for stem in ('NativeAES','SoftwareAesProbe'):
        row, = [r for r in rows if r['args'][1]=='-xc++' and Path(r['args'][2]).name==stem+'.cpp']
        cmd = [arg.replace(panel.OLDER,str(panel.OUT)+'/') for arg in row['args']]
        cwd = Path(row['cwd'].replace(panel.OLDER,str(panel.OUT)+'/'))
        require(cwd==panel.field.OBJ/'iokit/DEVELOPMENT' and cmd[3]=='-o' and cmd.count('-o')==1 and
                not set(cmd)&{'-MD','-MJ','-MMD','-MF'} and
                (stem!='NativeAES' or '-DNATIVE_AES_DARWIN26=1' in cmd), 'driver compile recipe')
        obj = dest/(stem+'.o')
        cmd[2], cmd[4] = str(dest/(stem+'.cpp')),str(obj)
        cmd += ['-iquote',str(DRIVER),'-ffile-prefix-map='+str(dest)+'=/denali/ioaes']
        (dest/(stem+'.argv.json')).write_text(json.dumps(cmd,indent=2))
        proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=120)
        (dest/(stem+'.log')).write_bytes(proc.stdout+proc.stderr)
        require(not proc.returncode, proc.stderr.decode(errors='replace')[-1800:])
        target.check_object(obj.read_bytes(),obj.name)

    deferred = dest/'NativeAES.late.o'
    subprocess.run(['llvm-objcopy','--remove-section=__DATA,__mod_init_func',
                    '--globalize-symbol=__GLOBAL__sub_I_NativeAES.cpp',dest/'NativeAES.o',deferred],
                   check=True,env=env,timeout=60)
    require('__mod_init_func' not in subprocess.check_output(['xcrun','otool','-l',deferred],text=True),
            'NativeAES must wait for its parent family')
    target.check_object(deferred.read_bytes(),deferred.name)
    funcs, values, info = declarations(deferred)
    (dest/'accelerator.json').write_text(json.dumps(info, indent=2)+'\n')
    sdk = subprocess.check_output(['xcrun','--sdk','macosx','--show-sdk-path'],text=True).strip()
    result = [deferred, dest/'SoftwareAesProbe.o']
    for kind,source in (('bindings',funcs),('addresses',values)):
        path = dest/('aes-'+kind+'.S')
        path.write_text(source)
        obj = path.with_suffix('.o')
        subprocess.run(['xcrun','clang','-target',target.TRIPLE,'-mkernel','-isysroot',sdk,
                        '-c',path,'-o',obj],env=env,check=True,timeout=45)
        target.check_object(obj.read_bytes(),obj.name)
        result.append(obj)
    return result


def members(dest, env):
    return route.members(dest,env)+objects(dest,env)


def sources(end):
    out = route.sources(end)
    out['NativeAES.cpp'] = software_only()
    out[BOARD.name] = BOARD.read_text()
    # Register after the Apple root checks and before entering user space.
    pos = '    native_mobile_graphics_load_probe();'
    out['bsd_init.c'] = one(out['bsd_init.c'],pos,'''    {
        extern void sheng_software_aes_probe(void);
        sheng_software_aes_probe();
    }
'''+pos)
    cpu = one(out['ArmCpu.cpp'],'bytes=15*width*4*rows;','bytes=16*width*4*rows;')
    pos = 'extern "C" void denali_cover_status(unsigned);'
    cpu = one(cpu,pos,'''extern "C" {
    extern volatile int sheng_software_aes_state;
    extern volatile uint32_t native_aes_kat_status, native_aes_interface_status, native_aes_registered;
}
'''+pos)
    pos = '    render(base+14*width*4*rows,state,false);'
    out['ArmCpu.cpp'] = one(cpu,pos,pos+'''
    char status[80]=" AES               KAT               INTERFACE         REGISTER";
    hex(status+10,(unsigned)sheng_software_aes_state);
    hex(status+28,native_aes_kat_status);
    hex(status+46,native_aes_interface_status);
    hex(status+64,native_aes_registered);
    render(base+15*width*4*rows,status,false);''')
    out['IOService.cpp'] = one(out['IOService.cpp'],
        '        static const char *const names[] = {'+','.join('"'+s+'"' for s in route.CLASSES)+'};',
        '        static const char *const names[] = {'+','.join('"'+s+'"' for s in route.CLASSES+('IOAESAccelerator',))+'};')
    return out


def verify(work, *, generate=sources):
    report = route.verify(work,generate=generate)
    d = work/PROFILE
    funcs,values,info = declarations(d/'NativeAES.late.o')
    require((d/'aes-bindings.S').read_text()==funcs and (d/'aes-addresses.S').read_text()==values and
            json.loads((d/'accelerator.json').read_bytes())==info and report['branches']==291,
            'unexpected accelerator linkage')
    syms = set(subprocess.check_output(['xcrun','nm','-gUj',d/'mach.development.bcm2837'],text=True).splitlines())
    require({'_sheng_software_aes_probe','_native_aes_registered','_native_aes_kat_status',
             '_native_aes_interface_status','__ZN9NativeAES5startEP9IOService'} <= syms, 'missing software provider')
    bsd = (d/'bsd_init.c').read_text()
    require(bsd.index('int switch_error = denali_pivot_recovery();') < bsd.index('    sheng_software_aes_probe();') <
            bsd.index('    native_mobile_graphics_load_probe();'), 'accelerator activation order')
    return report


if __name__=='__main__':
    os.umask(0o077)
    require(sys.argv[1:]==['--build'], 'only build Z11')
    import denali_26c91_accelerator as driver
    work = rk.build(INITIAL,generate=driver.sources,extra_units=EXTRA,tag='z11',storage_inputs=members,
                    denali_gop=True,denali_cover=True,denali_aes=True)
    loader.package(work,driver.sources,'Z11')
