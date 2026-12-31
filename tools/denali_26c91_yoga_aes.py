"""Z18: serve AppleImage4's nonce selector with the Yoga Slim 7x software AES baseline.

Z17 stopped in NativeAES::start: the interface self-test decrypted the source
plaintext instead of the ECB ciphertext, so the service never registered.
Z18 writes the ciphertext back into the source descriptor before decrypting.

The Z16 Surface run stopped at AppleImage4 "encryption failed": the
software-only provider rejected one non-software key request with
kIOReturnUnsupported. The working Yoga Slim 7x baseline (X1ESoftwareAES and
X1EBlockModes.hpp) accepts every selector and serves a selector other than 0
with a synthetic device key derived only from the selector value, including
AppleImage4's nonce selector 0x8a4 (2212). This build swaps only the provider
source; service match, boot arguments, trust cache, the read-only Samsung path
and every diagnostic stay as in Z16. No device identity is read.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

import denali_26c91_accelerator as accelerator
import denali_26c91_service_result as z16
import denali_26c91_start_status as previous
from denali_26c91_accelerator import (
    BOARD, COMMANDS, DRIVER, EXTRA, INITIAL, PROFILE, declarations, load_target, loader, panel, require, rk,
    route, sha,
)
from sources import ROOT

PROVIDER = ROOT/'probe/DenaliYogaAES.cpp'
PIN = 'a1bceec52d26727ef074e106566ce8286b739a81ad5d5d77a8ebf9cae8397693'


def yoga_source():
    require(sha(PROVIDER) == PIN, 'changed Yoga baseline provider source')
    return PROVIDER.read_text()


def sources(end):
    out = z16.sources(end)
    out['NativeAES.cpp'] = yoga_source()
    return out


def objects(dest, env):
    require((dest/'NativeAES.cpp').read_text() == yoga_source() and
            (dest/BOARD.name).read_text() == BOARD.read_text(), 'changed provider source')
    rows = [json.loads(line) for line in COMMANDS.read_text().splitlines()]
    target = load_target()
    for stem in ('NativeAES', 'SoftwareAesProbe'):
        row, = [r for r in rows if r['args'][1] == '-xc++' and Path(r['args'][2]).name == stem+'.cpp']
        cmd = [arg.replace(panel.OLDER, str(panel.OUT)+'/') for arg in row['args']]
        cwd = Path(row['cwd'].replace(panel.OLDER, str(panel.OUT)+'/'))
        require(cwd == panel.field.OBJ/'iokit/DEVELOPMENT' and cmd[3] == '-o' and cmd.count('-o') == 1 and
                not set(cmd) & {'-MD', '-MJ', '-MMD', '-MF'} and
                (stem != 'NativeAES' or '-DNATIVE_AES_DARWIN26=1' in cmd), 'driver compile recipe')
        obj = dest/(stem+'.o')
        cmd[2], cmd[4] = str(dest/(stem+'.cpp')), str(obj)
        cmd += ['-iquote', str(DRIVER), '-ffile-prefix-map='+str(dest)+'=/denali/ioaes']
        (dest/(stem+'.argv.json')).write_text(json.dumps(cmd, indent=2))
        proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=120)
        (dest/(stem+'.log')).write_bytes(proc.stdout+proc.stderr)
        require(not proc.returncode, proc.stderr.decode(errors='replace')[-1800:])
        target.check_object(obj.read_bytes(), obj.name)

    deferred = dest/'NativeAES.late.o'
    subprocess.run(['llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
                    '--globalize-symbol=__GLOBAL__sub_I_NativeAES.cpp', dest/'NativeAES.o', deferred],
                   check=True, env=env, timeout=60)
    require('__mod_init_func' not in subprocess.check_output(['xcrun', 'otool', '-l', deferred], text=True),
            'NativeAES must wait for its parent family')
    target.check_object(deferred.read_bytes(), deferred.name)
    funcs, values, info = declarations(deferred)
    (dest/'accelerator.json').write_text(json.dumps(info, indent=2)+'\n')
    sdk = subprocess.check_output(['xcrun', '--sdk', 'macosx', '--show-sdk-path'], text=True).strip()
    result = [deferred, dest/'SoftwareAesProbe.o']
    for kind, source in (('bindings', funcs), ('addresses', values)):
        path = dest/('aes-'+kind+'.S')
        path.write_text(source)
        obj = path.with_suffix('.o')
        subprocess.run(['xcrun', 'clang', '-target', target.TRIPLE, '-mkernel', '-isysroot', sdk,
                        '-c', path, '-o', obj], env=env, check=True, timeout=45)
        target.check_object(obj.read_bytes(), obj.name)
        result.append(obj)
    return result


def members(dest, env):
    return route.members(dest, env)+objects(dest, env)


def verify(work, *, generate=sources):
    report = previous.verify(work, generate=generate)
    d = work/PROFILE
    driver = d/'NativeAES.cpp'
    code = driver.read_text()
    require(sha(driver) == PIN and code == yoga_source(), 'changed Yoga baseline provider')
    require('isKeySupported(unsigned /*selector*/) override { return true; }' in code and
            'kNonceEntangleSelector = 0x8a4' in code and 'fillSyntheticDeviceKey' in code and
            'selector != 0u && mode > 3u' in code and 'setProperty("NativeAESYogaBaseline", true);' in code and
            all(token not in code for token in
                ('derivedDeviceKey', 'readUniqueChipId', 'unique-chip-id', 'return selector == 0;')),
            'unexpected provider policy')
    require(code.index('const bool vectors = blockModesKAT();') < code.index('_modesReady = vectors;') <
            code.index('interfaceTest(this)') < code.index('native_aes_kat_status = (vectors && interface) ? 1 : 2;') <
            code.index('native_aes_registered = 1;') < code.index('registerService();'),
            'self-test must finish before registration')
    require(code.count('provider->performAES(') == 7 and code.count('!provider->performAES(') == 5 and
            code.count('== kIOReturnUnsupported') == 1 and code.count('== kIOReturnBadArgument') == 1 and
            code.index('completion.count == 2 && completion.status == 0 &&') <
            code.index('source->writeBytes(0, block, 16) == 16 &&') <
            code.index('static_cast<IOAESOperation>(3), &nonce'),
            'unexpected interface self-test')
    syms = set(subprocess.check_output(['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'],
                                       text=True, timeout=30).splitlines())
    require({'_sheng_software_aes_probe', '_native_aes_registered', '_native_aes_kat_status',
             '_native_aes_interface_status', '_native_aes_nonce_key_uses', '_native_aes_fairplay_key_uses',
             '_native_aes_last_unsupported_selector', '__ZN9NativeAES5startEP9IOService'} <= syms,
            'missing Yoga baseline provider')
    bsd = (d/'bsd_init.c').read_text()
    require(bsd.index('int switch_error = denali_pivot_recovery();') < bsd.index('    sheng_software_aes_probe();') <
            bsd.index('    native_mobile_graphics_load_probe();'), 'accelerator activation order')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only build Z18')
    import denali_26c91_yoga_aes as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=EXTRA, tag='z18', storage_inputs=members,
                    denali_gop=True, denali_cover=True, denali_aes=True, image4_pair=True)
    loader.package(work, driver.sources, 'Z18')
