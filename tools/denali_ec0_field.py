"""Offline-only single-core field observer build. No USB/SSH or installation entry point."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import collection
import denali_entry as entry
import denali_vm_tcg as vm
import runtime
from apfs import substitute as one
from r0 import require, sha
from sources import ROOT, check

PROFILE = 'denali-vm-split-tcg'
OLD = ROOT/'build/denali-entry-5ntyz9uo'/PROFILE
OUT = Path.home()/'.cache/surface.darwin/work/denali-xsn4s0os/out'
TREE = OUT/'tree'
OBJ = TREE/'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
PIN = {
    'link.argv.json': 'e07346191990666f5dce796a8b268dfeb835991ff8ef9bb6ad1fecd167383c75',
    'link.filelist': 'c11ede266dc75ab229f6c65da0c159ce39a6b319e0a09231eb65e9778ed80d9d',
    'arm_init.c': '51c7955e0bc644bcc9e1470dadfc2108b9eebcf8c26f9b34f5f26722117ba2ce',
    'startup.c': 'c22b46213aabe5204538bb3eb86269a9a767547bee936b40c8989adc36df820f',
    'sleh.c': '20ae3e3158cfe091a9b9a270bf913d289783be1ac205386e9e98aac65eb14d95',
    'denali_dispatch_fault.h': '4038cdcd87d89a167311e136613404e601aeccf9fbc1daa42ffce650b031c3e3',
}
UNITS = {
    'startup': '1a2de5a46c18779967d57d42d74e2e69a3b890c22dad728003568ebc9a171350',
    'arm_init': 'e24570c33a974b23e17433dbe9b4eb64652009ee2d312317e21c41058f705dce',
    'sleh': '102761444a8a790a2d659467c72bda9698941e4edd3196f40764883e81f8133e',
    'interface': 'fec2d4c94c75cf62829f76925fe5682cc08e9651f1ed32794703611460773636',
    'image4_v2': 'd6cf393068bb38c06a6196c60746e6ef1e8cc213eeca8171f0246b76a478a0bd',
}
REG = {'interface': ('20dbc34529635b18a5e50ee360187068abc705037a6cdffc02472330bada0e4e', 'img4if = i4;', 2),
       'image4_v2': ('facc84c8caed40dea8ee9cae957fe8e6b58c3ab1cbf4722affef0195d31df8ed',
                     '_image4_v2_interface = interface;', 4)}


def instrument(name, src):
    if name in REG:
        _, assign, flag = REG[name]
        return one(src, '\t'+assign, '\t'+assign+'''
    extern unsigned denali_field_phase;
    if (__atomic_load_n(&denali_field_phase, __ATOMIC_RELAXED) & 1u)
        __atomic_fetch_or(&denali_field_phase, '''+str(flag)+'''u, __ATOMIC_RELAXED);''')
    if name == 'startup':
        # This is a terminal observation even if the original callback returns.
        # Stop only after the existing mark, TTBR0 check and DAIF restoration.
        restore = '\t__asm__ volatile("msr daif, %0\\n\\tisb" :: "r"(mask) : "memory");'
        src = one(src, restore, restore+'\n\tif (step == 111) { for (;;) __asm__ volatile("wfe"); }')
        # Delete the previous classifier's extra read of the saved PC.
        first = src.index('static unsigned denali_dispatch_state;')
        last = src.index('void\nkernel_bootstrap(void)', first)
        return src[:first]+'''#include "denali_ec0_packet.h"
unsigned denali_dispatch_state, denali_field_phase, denali_field_valid;
struct denali_ec0_packet denali_field_packet;
void denali_dispatch_arm(void);
void denali_dispatch_disarm(void);
void denali_dispatch_arm(void)
{
    const boot_args *args = (const boot_args *)PE_state.bootArgs;
    if (args && args->physBase == 0x880004000ULL && !denali_field_phase) {
        __atomic_store_n(&denali_field_phase, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&denali_dispatch_state, DENALI_DISPATCH_ARMED, __ATOMIC_RELEASE);
    }
}
void denali_dispatch_disarm(void)
{
    if (__atomic_exchange_n(&denali_dispatch_state, DENALI_DISPATCH_IDLE, __ATOMIC_ACQ_REL))
        __atomic_fetch_or(&denali_field_phase, 8u, __ATOMIC_RELAXED);
}

'''+src[last:]
    if name == 'sleh':
        src = one(src, '\textern void denali_dispatch_sync(unsigned long long, unsigned long long);\n', '')
        site = 'void\nsleh_synchronous(arm_context_t *context, uint64_t esr, vm_offset_t far, __unused bool did_initiate_panic_lockdown)\n{'
        src = one(src, site, '#include "denali_ec0_field.inc"\n\n'+site)
        src = one(src, 'denali_dispatch_sync(esr, get_saved_state_pc(state));', 'denali_field_observe(state, esr);')
        start = src.index('static void\nhandle_uncategorized(arm_saved_state_t *state)\n{')
        end = src.index('\n}', start)
        read = 'COPYIN(get_saved_state_pc(state), (char *)&instr, sizeof(instr));'
        return src[:start]+one(src[start:end], read, 'int denali_error = '+read+
                              '\n\tdenali_field_copied(state, instr, denali_error);')+src[end:]
    require(name == 'arm_init', 'unexpected unit')
    anchor = 'extern uint8_t bootstrap_pagetables[];'
    src = one(src, anchor, anchor+'''
#include "denali_ec0_field_display.h"
extern unsigned denali_field_phase, denali_field_valid;
extern struct denali_ec0_packet denali_field_packet;''')
    site = 'error ? 0xffff4040U : UINT32_MAX);'
    return one(src, site, site+'''
            if ((requested == 115 || requested == 111) && row == 11520) {
                bool mapped = true;
                for (uint64_t delta = 0; delta < row*32; delta += 4096) {
                    __asm__ volatile("at s1e1w, %1\\n\\tisb\\n\\tmrs %0, PAR_EL1" : "=r"(par) : "r"(label+delta) : "memory");
                    if ((par & 1) || (par & 0x0000fffffffff000ULL) != fb+64*row+label_bank+delta) {
                        mapped = false;
                        break;
                    }
                }
                if (mapped) {
                    const struct denali_ec0_packet *record = requested == 115 &&
                        __atomic_load_n(&denali_field_valid, __ATOMIC_ACQUIRE) ? &denali_field_packet : NULL;
                    denali_field_render((volatile unsigned *)(uintptr_t)label, 2880,
                        __atomic_load_n(&denali_field_phase, __ATOMIC_RELAXED), record);
                }
            }''')


def build():
    require(os.geteuid() and shutil.disk_usage(ROOT).free > 12 << 30 and OLD.resolve() == OLD and
            sha(OLD.parent/(PROFILE+'-fileset')/'kernel.macho') == vm.SPLIT_IMAGE and
            all(sha(OLD/n) == h for n, h in PIN.items()), 'expected original Denali split capture, space and non-root')
    members = (OLD/'link.filelist').read_text().splitlines()
    digest = hashlib.sha256(b''.join(bytes.fromhex(sha(Path(p))) for p in members)).hexdigest()
    require(digest == 'a7a494ab7a72eb1426f868168980b00d33cf13d2099eca021920362f31a96de9', 'link member drift')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='denali-ec0-field-', dir=ROOT/'build'))
    print(work, flush=True)
    dest = work/PROFILE
    dest.mkdir()
    (work/'tree').symlink_to(TREE, target_is_directory=True)
    env = dict(runtime.environment(), ZERO_AR_DATE='1')
    for name in ('denali_dispatch_fault.h', 'denali_ec0_field.inc', 'denali_ec0_field_display.h', 'denali_ec0_packet.h'):
        shutil.copyfile(ROOT/'probe'/name, dest/name)
    require(sha(dest/'denali_dispatch_fault.h') == PIN['denali_dispatch_fault.h'] and
            sha(dest/'denali_ec0_packet.h') == 'd5b0f60dadba9a99192bd070af4bf3d91c6043d9fce771307c011636d34d5379',
            'unqualified packet encoder')
    for name, pin in UNITS.items():
        cwd = OBJ/('libkern' if name in REG else 'osfmk')/'DEVELOPMENT'
        recipe = cwd/(name+'.o.json')
        require(sha(recipe) == pin, 'unexpected recipe: '+name)
        record = json.loads(recipe.read_text().replace(entry.OLD, str(OUT.parent)+'/').strip().rstrip(','))
        cmd = record['arguments']
        src = Path(cmd[2]) if name in REG else OLD/(name+'.c')
        old = (cwd if name in REG else OLD)/(name+'.o')
        require(Path(record['directory']) == cwd and cmd[3:5] == ['-o', old.name] and members.count(str(old)) == 1 and
                not any(k.startswith('-M') for k in cmd) and (name not in REG or sha(src) == REG[name][0]), 'source drift')
        derived = dest/src.name
        derived.write_text(instrument(name, src.read_text()))
        target = dest/old.name
        cmd[2:5] = [str(derived), '-o', str(target)]
        cmd += ['-DDENALI_FIELD_EC0=1', '-ffile-prefix-map='+str(dest)+'=/denali/ec0-field']
        (dest/(name+'.argv.json')).write_text(json.dumps(cmd, indent=2))
        with (dest/(name+'.log')).open('x') as log:
            r = subprocess.run(cmd, env=env, cwd=cwd, stdout=log, stderr=subprocess.STDOUT, timeout=90, check=False)
        require(not r.returncode, (dest/(name+'.log')).read_text()[-1200:])
        os.utime(target, (1577836800, 1577836800))
        members[members.index(str(old))] = str(target)
    (dest/'link.filelist').write_text('\n'.join(members)+'\n')
    cmd = json.loads((OLD/'link.argv.json').read_text().replace(str(OLD)+'/', str(dest)+'/'))
    kernel = dest/'mach.development.bcm2837'
    require(cmd[cmd.index('-o')+1] == str(kernel) and str(dest/'link.filelist') in cmd and
            '-Wl,-map,'+str(dest/'mach.development.map') in cmd, 'non-private link')
    cmd += ['-Wl,-oso_prefix,'+str(dest)+'/']
    (dest/'link.argv.json').write_text(json.dumps(cmd, indent=2))
    with (dest/'link.log').open('x') as log:
        r = subprocess.run(cmd, env=env, cwd=TREE, stdout=log, stderr=subprocess.STDOUT, timeout=150, check=False)
    require(not r.returncode, (dest/'link.log').read_text()[-1200:])
    seal = TREE/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(check('core')/'scripts'/seal.name), 'sealer input drift')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=TREE, env=env, check=True, timeout=120)
    collection.build(work, PROFILE, *collection.inputs(False))
    p = work/(PROFILE+'-fileset')
    report = json.loads((p/'verified.json').read_text())
    print({k: report[k] for k in ('text_delta', 'base', 'entry', 'bytes', 'sha256')})
    require(sha(p/'kernel.macho.trustcache') == vm.span.CACHE and report['bytes'] == 0x8804000 and
            report['entry'] == '0xfffffff00bb97488', 'not the expected split geometry; no deployment')
    return work


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'fixed offline build only')
    build()
