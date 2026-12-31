"""Single field build: match the root, call ArmCpu's mapper and stop before controller initialization."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import denali_armcpu_capacity as cpu
import denali_gic_id_live as live
import denali_root_loop as parent
import denali_root_loop_tcg as root
from denali_armcpu12_link import stage_archive
from denali_root_loop import IO, PROFILE, UNITS, execute, field, layout, members, one
from r0 import require, sha
from sources import ROOT, check

HEADER = ROOT/'probe/denali_match_map.h'
CPU = field.TREE/'drivers/ArmCpu/ArmCpu.cpp'
RECIPE = field.TREE/'build/armcpu/compile-command.json'
PINS = {HEADER:'f3917dfacfd421fd55dab36bfd0ced425f68c6592ddfcf122d0023383bffad86',
        CPU:cpu.SOURCE_SHA, RECIPE:cpu.RECORD_SHA,
        live.OUTPUT:'640303b11bcdb53f255f9bdf546f5c2b64e874dd1633991802b1c963e69fc885',
        root.FIELD/PROFILE/'link.argv.json':'f4edd9c8d71c6c02c862dd866ba476db27f3d637bb11126c263c67675a6e8f08'}
STEPS = {138:'root entry', 139:'no work loop', 140:'work loop created', 141:'root registerService returned',
         142:'PE_lockdown_iokit returned', 143:'CPU start entered', 144:'before PIDR2',
         145:'PIDR2 version mismatch', 146:'mapGic returned true', 147:'provider, geometry or map failure',
         148:'startup thread parking before BSD', 149:'VM restrictions returned', 150:'unexpected wait failure or wake'}

ROOT_RUN = '''extern "C" void denali_startup_mark(unsigned);
extern "C" __attribute__((noreturn)) void denali_match_stop(unsigned);

bool
IOPlatformExpertDevice::startIOServiceMatching(void)
{
	denali_startup_mark(138);
	workLoop = IOWorkLoop::workLoop();
	if (!workLoop) denali_match_stop(139);
	denali_startup_mark(140);
	registerService();
	denali_startup_mark(141);
	return true;
}'''

HALT = r'''void denali_match_stop(unsigned) __attribute__((noreturn));
__attribute__((noinline, noreturn)) void
denali_match_stop(unsigned n)
{
	__asm__ volatile("msr daifset, #15\n\tisb" ::: "memory");
	denali_startup_mark(n);
	for (;;) __asm__ volatile("wfe");
}
'''

WAIT = '''	/* Let the independent IOKit worker run even if this thread
	 * arrives first. No BSD boot in this field image. */
	static unsigned char denali_wait_key;
	denali_startup_mark(148);
	if (assert_wait((event_t)&denali_wait_key, THREAD_UNINT) == THREAD_WAITING) {
		thread_block(THREAD_CONTINUE_NULL);
	}
	denali_match_stop(150);'''


def driver():
    src = CPU.read_text()
    src = one(src,'bool ArmCpu::mapGic (void)', '''extern "C" void denali_startup_mark(unsigned);
extern "C" __attribute__((noreturn)) void denali_match_stop(unsigned);

__attribute__((noinline)) bool ArmCpu::mapGic (void)''')
    anchor = '  OSSharedPtr<IOMemoryDescriptor> distMemory (IOMemoryDescriptor::withPhysicalAddress ('
    src = one(src, anchor, '''  if (bus[1] + regions[0] - bus[0] != 0x17000000ULL || regions[1] != 0x10000 ||
      bus[1] + regions[2] - bus[0] != 0x17080000ULL || regions[3] != 0x300000 ||
      gRedistStride != 0x40000) return false;
'''+anchor)
    version = '  if (((read32 (dist, 0xffe8) >> 4) & 15) != 3) {'
    src = one(src, version+'\n    return false;', '''  if (!dist || (dist & 4095)) return false;
  denali_startup_mark(144);
'''+version+'\n    denali_match_stop(145);')
    # Replace the primary dispatch itself. No path through its original
    # secondary, GIC programming, CPU registration or power management code.
    first = 'bool ArmCpu::start (IOService *provider)\n{'
    require(src.count(first)==1,'other driver start')
    pos = src.index(first)+len(first)
    end = src.index('\n}',pos)
    require(src[pos:end].count('prepareGic ()')==1 and src[pos:end].count('ml_processor_register (&info')==1,
            'other CPU start body')
    src = src[:pos]+'''
  denali_startup_mark(143);
  if (provider == nullptr) denali_match_stop(147);
  const bool mapped = mapGic ();
  denali_match_stop(mapped ? 146 : 147);'''+src[end:]
    for decl in ('static IOCPUInterruptController *gController = nullptr;', 'static bool gSmpWanted = false;',
                 'static volatile uint32_t gBootRegistered = 0;', 'static void armcpuPlatformSleep (boolean_t bootCpu)\n{'):
        src = one(src, decl, '[[maybe_unused]] '+decl)
    return src


def sources():
    require(all(sha(p)==h for p,h in PINS.items()) and sha(layout.fileset(root.FIELD))==root.IMAGE,
            'source, GIC field or root-loop baseline drift')
    diag = json.loads(live.OUTPUT.read_bytes())['observation']
    require(diag['armcpu_version_condition'] and diag['words']==['00000030','000000d0','016b001f'],
            'different board observations')
    data = parent.files(False)
    require(all((root.FIELD/PROFILE/k).read_text()==v for k,v in data.items()),'field predecessor differs')
    data['denali_interval.h'] = HEADER.read_text()
    data['arm_init.c'] = one(data['arm_init.c'], '(!sample && step > 140)', '(!sample && step > 150)')
    data[parent.SRC.name] = one(data[parent.SRC.name],parent.ROOT_STOP,ROOT_RUN)
    boot = data['startup.c']
    boot = one(boot, 'Startup-thread only.', 'Single CPU, startup and CPU matching threads.')
    boot = one(boot, '\t\tif (step == 139 || step == 140) for (;;) __asm__ volatile("wfe");\n', '')
    boot = one(boot, '\tif (step == 139 || step == 140) { for (;;) __asm__ volatile("wfe"); }\n}', '}\n\n'+HALT)
    for before, after in ((50,142),(51,149)):
        boot = one(boot, f'denali_startup_mark({before});', f'denali_startup_mark({after});')
    data['startup.c'] = one(boot, '\tdenali_startup_mark(52);\n\tbsd_init();\n\tdenali_startup_mark(53);', WAIT)
    data['ArmCpu.cpp'] = driver()
    return data


def archive(dest, env):
    argv = json.loads(RECIPE.read_bytes())
    prefix = '/private/tmp/denali-xsn4s0os/out/tree/'
    argv = [v.replace(prefix,str(field.TREE)+'/') for v in argv]
    require(argv[2:5]==[str(CPU),'-o',str(RECIPE.parent/'ArmCpu.o')] and argv.count('-o')==1 and
            not any(a.startswith('-M') or '/private/tmp/' in a for a in argv), 'unexpected CPU command')
    src, obj = dest/'ArmCpu.cpp', dest/'ArmCpu.o'
    argv[2:5] = [str(src),'-o',str(obj)]
    argv.extend(['-iquote',str(CPU.parent),f'-ffile-prefix-map={dest}=/denali/match-map'])
    execute(dest,'cpu',argv,IO,env)
    lib = dest/'armcpu'
    lib.mkdir()
    return stage_archive(lib,obj,sha(obj))


def build():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 2 << 30,'private build space')
    data = sources()
    work = Path(tempfile.mkdtemp(prefix='match-map-field-',dir=ROOT/'build'))
    print(work.name,flush=True)
    dest = work/PROFILE
    dest.mkdir()
    (work/'tree').symlink_to(field.TREE,target_is_directory=True)
    env = dict(field.runtime.environment(),ZERO_AR_DATE='1')
    for k,v in data.items():
        (dest/k).write_text(v)
    library = archive(dest,env)
    for name in ('IOPlatformExpert',*UNITS):
        cmd = parent.recipe(False,name,dest)
        cmd[-1] = one(cmd[-1],'/denali/root-loop','/denali/match-map')
        execute(dest,name,cmd,IO if name=='IOPlatformExpert' else field.OBJ/'osfmk/DEVELOPMENT',env)
        os.utime(cmd[4], (1577836800,1577836800))
    rows = parent.changes(False,dest)
    (dest/'link.filelist').write_text('\n'.join(rows)+'\n')
    old = root.FIELD/PROFILE
    link = [v.replace(str(old)+'/',str(dest)+'/') for v in json.loads((old/'link.argv.json').read_bytes())]
    before = '-Wl,-force_load,'+str(RECIPE.parent/'libArmCpu.a')
    require(link.count(before)==1 and link[link.index('-o')+1]==str(dest/'mach.development.bcm2837') and
            '-Wl,-map,'+str(dest/'mach.development.map') in link and str(dest/'link.filelist') in link,
            'unisolated link')
    link[link.index(before)] = '-Wl,-force_load,'+str(library)
    execute(dest,'link',link,field.TREE,env)
    native = dest/'mach.development.bcm2837'
    seal = field.TREE/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal)==sha(check('core')/'scripts/seal-source-crypto-kernel.py'),'different build tool')
    subprocess.run([sys.executable,'-B',seal,native],check=True,cwd=field.TREE,env=env,timeout=120)
    field.collection.build(work,PROFILE,*field.collection.inputs(False))
    image = layout.fileset(work)
    item = json.loads(image.with_name('verified.json').read_bytes())
    require(sha(image)==item['sha256'] and sha(native)==item['native_sha256'] and
            sha(image.with_name('kernel.macho.trustcache'))==layout.STOCK and
            item['members']==80 and item['bytes']==0x8804000 and item['text_delta']==0x4648000 and
            item['missing']==item['stubbed']==item['branches']==0,'unexpected field image')
    print(item['entry'],item['sha256'],sha(dest/'mach.development.map'),members(rows),flush=True)


if __name__ == '__main__':
    require(len(sys.argv)==1,'single fixed field build')
    os.umask(0o077)
    build()
