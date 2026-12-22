"""Compile an isolated 12-slot ArmCpu candidate from the pinned workspace, not a boot payload."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from r0 import require, sha
from sources import ROOT

SOURCE_SHA = '8cc7acb1cbdc20017647cd62c265d209cc0dfa1793c0b1c060fbd1acd6d12030'
RECORD_SHA = 'c1ad01a67fd4755944f09f4b42a892e41159ccd1b6f07f4f1ef9b3acbbf9d391'
ARRAYS = ('armcpu_core_timer', 'armcpu_core_sgi', 'armcpu_smp_step',
          'armcpu_smp_mpidr', 'armcpu_smp_seen_mpidr', 'armcpu_smp_fail', 'armcpu_smp_sys', 'armcpu_smp_psci_rc')


def transform(src):
    def replace(a, b, n=1):
        nonlocal src
        require(src.count(a) == n, 'ArmCpu source anchor drift: '+a)
        src = src.replace(a, b)
    replace('#define ARMCPU_SMP_SLOTS 8\n', '')
    replace('volatile uint32_t armcpu_gic_boot[8];', '#define ARMCPU_SMP_SLOTS 12\nvolatile uint32_t armcpu_gic_boot[8];')
    for name in ARRAYS:
        replace(name+'[8]', name+'[ARMCPU_SMP_SLOTS]')
    replace('  logicalId = static_cast<uint32_t> (ml_get_cpu_number (physical));', '''  const int denaliLogical = ml_get_cpu_number (physical);
  if (denaliLogical < 0 || denaliLogical >= ARMCPU_SMP_SLOTS) { return false; }
  logicalId = static_cast<uint32_t> (denaliLogical);''')
    replace('static const uint32_t kIpiSpiBase', 'static const unsigned kIpiSpiSlots = 8;\nstatic const uint32_t kIpiSpiBase')
    replace('core < ARMCPU_SMP_SLOTS) {', 'static_cast<unsigned> (core) < kIpiSpiSlots) {', 2)
    replace('kIpiSpiBase + 8)', 'kIpiSpiBase + kIpiSpiSlots)')
    replace('  gSpiIpi = spiIpi == 1;', '''  // SPI 1008..1015 is an eight-route legacy mode, not the architectural SGI route.
  if (spiIpi == 1 && ml_get_topology_info ()->num_cpus > kIpiSpiSlots) { return false; }
  gSpiIpi = spiIpi == 1;''')
    replace('spiIpiSend (gDist, peer->logicalId & 7);', 'if (peer->logicalId < kIpiSpiSlots) { spiIpiSend (gDist, peer->logicalId); }')
    src, changes = re.subn(r'(?<![A-Za-z_])logicalId & 7\b', 'logicalId', src)
    require(changes == 14 and not re.search(r'logicalId\s*&\s*7\b', src), 'unexpected ArmCpu logical index masking')
    return src


def publish_after_registration(source):
    # A device-tree match is not a registration. Do not publish a slot before
    # the successful branch, even if XNU starts its CPU during registration.
    guard = '  if (status != KERN_SUCCESS) { armcpu_smp_fail[logicalId] = 4; return false; }'
    require(source.count(guard) == 1, 'ArmCpu secondary registration guard drift')
    return source.replace(guard, guard+'\n  __atomic_store_n(&denali_smp_affinity[logicalId], info.phys_id, __ATOMIC_RELEASE);')


def order_secondary_start(source):
    # Pinned XNU's ml_processor_register calls processor_boot, which can
    # launch the secondary before it returns. Give initCPU the correct
    # IOCPU number and preserve its Running state on that interleaving.
    anchor = 'bool ArmCpu::finishSecondary (void)\n{'
    require(source.count(anchor) == 1, 'ArmCpu secondary start anchor drift')
    head, tail = source.split(anchor)
    body, rest = tail.split('\n}\n', 1)
    reg = '  kern_return_t status = ml_processor_register (&info, &machProcessor, &ipi_handler, &pmi);'
    old_state = '  setCPUNumber (info.log_id);\n  armcpu_smp_step[logicalId] = 2;\n  setCPUState (kIOCPUStateUninitalized);'
    require(body.count(reg) == 1 and body.count(old_state) == 1 and body.index(reg) < body.index(old_state),
            'ArmCpu secondary initialization anchors drifted')
    body = body.replace(old_state, '  denali_smp_advance(&armcpu_smp_step[logicalId], 2);')
    body = body.replace(reg, '  setCPUNumber (info.log_id);\n  setCPUState (kIOCPUStateUninitalized);\n'+reg)
    return head+anchor+body+'\n}\n'+rest


def add_observer(source):
    def patch(old, new):
        nonlocal source
        require(source.count(old) == 1, 'ArmCpu observer anchor drift: '+old)
        source = source.replace(old, new)
    patch('#include "ArmCpuSleep.h"', '#include "ArmCpuSleep.h"\n#include "denali_smp_bits.h"')
    patch('volatile uint32_t armcpu_gic_boot[8];',
          'volatile uint32_t armcpu_gic_boot[8];\nunsigned denali_smp_observed[ARMCPU_SMP_SLOTS];\n'
          'unsigned denali_smp_affinity[ARMCPU_SMP_SLOTS];')
    patch('  memcpy (&physical, reg->getBytesNoCopy (), sizeof (physical));',
          '  if (reg == nullptr || reg->getLength () != sizeof (physical)) { return false; }\n'
          '  memcpy (&physical, reg->getBytesNoCopy (), sizeof (physical));')
    source = order_secondary_start(publish_after_registration(source))
    for phase in (1, 3, 4, 5, 6, 7):
        slot = 'self->logicalId' if phase == 3 else 'logicalId'
        patch(f'armcpu_smp_step[{slot}] = {phase};', f'denali_smp_advance(&armcpu_smp_step[{slot}], {phase});')
    patch('if (boot) { armcpu_smp_running = armcpu_smp_running + 1; }',
          'if (boot) { __atomic_fetch_add(&armcpu_smp_running, 1U, __ATOMIC_RELAXED); }')
    patch('    __atomic_store_n (&gPending[logicalId], this, __ATOMIC_RELEASE);\n'
          '    if (gBootRegistered != 0) { drainPending (); }',
          '    // Order enqueue/ready and ready/drain as one rendezvous.\n'
          '    __atomic_store_n (&gPending[logicalId], this, __ATOMIC_SEQ_CST);\n'
          '    if (__atomic_load_n (&gBootRegistered, __ATOMIC_SEQ_CST) != 0) { drainPending (); }')
    patch('__atomic_store_n (&gBootRegistered, 1U, __ATOMIC_RELEASE);',
          '__atomic_store_n (&gBootRegistered, 1U, __ATOMIC_SEQ_CST);')
    patch('__atomic_exchange_n (&gPending[id], static_cast<ArmCpu *> (nullptr), __ATOMIC_ACQ_REL);',
          '__atomic_exchange_n (&gPending[id], static_cast<ArmCpu *> (nullptr), __ATOMIC_SEQ_CST);')
    patch('void ArmCpu::startSecondary (void)', '''extern "C" unsigned denali_smp_read_code(unsigned target)
{
  // Never draw here. The only reader is a later main-CPU diagnostic checkpoint.
  uint64_t mpidr;
  __asm__ volatile ("mrs %0, mpidr_el1" : "=r" (mpidr));
  if (!denali_smp_affinity_matches(mpidr, 0)) { return 0; }
  return denali_smp_sample(denali_smp_affinity, denali_smp_observed, ARMCPU_SMP_SLOTS, target);
}

void ArmCpu::startSecondary (void)''')
    patch('    if ((mpidr & 0xffff) != (affinity & 0xffff)) { armcpu_smp_fail[logicalId] = 1; parkCore (); }',
          '    if (!denali_smp_affinity_matches(mpidr, affinity)) { armcpu_smp_fail[logicalId] = 1; parkCore (); }\n'
          '    if (boot) { denali_smp_note(&denali_smp_observed[logicalId], DENALI_SECONDARY_AFFINITY_OK); }')
    patch('      armcpu_core_timer[logicalId] = armcpu_core_timer[logicalId] + 1;',
          '      armcpu_core_timer[logicalId] = armcpu_core_timer[logicalId] + 1;\n'
          '      if (secondary) { denali_smp_note(&denali_smp_observed[logicalId], DENALI_SECONDARY_TIMER_IRQ); }')
    patch('    } else if ((id & 0xffffff) == 0) {',
          '    } else if ((id & 0xffffff) == 0) {\n'
          '      if (secondary) { denali_smp_note(&denali_smp_observed[logicalId], DENALI_SECONDARY_SGI0); }')
    patch('  armcpu_smp_psci_rc[logicalId] = static_cast<int32_t> (result);',
          '  armcpu_smp_psci_rc[logicalId] = static_cast<int32_t> (result);\n'
          '  if (result == 0) { denali_smp_note(&denali_smp_observed[logicalId], DENALI_CPU_ON_OK); }')
    return source


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--observe', action='store_true', help='include passive per-core observations; not a boot payload')
    args = parser.parse_args()
    require(os.geteuid() != 0, 'non-root host compiler only')
    work = args.workspace.resolve(strict=True)
    tree = work/'out/tree'
    source = tree/'drivers/ArmCpu/ArmCpu.cpp'
    record = tree/'build/armcpu/compile-command.json'
    require(sha(source) == SOURCE_SHA and sha(record) == RECORD_SHA, 'ArmCpu inputs drifted')
    cmd = json.loads(record.read_text())
    original = str(Path(cmd[2]).parents[4])
    require(original == '/private/tmp/denali-xsn4s0os' and cmd[3] == '-o' and
            cmd[4].endswith('/build/armcpu/ArmCpu.o'), 'compile record coordinates')
    build = Path(tempfile.mkdtemp(prefix='denali-armcpu12-', dir=ROOT/'build')).resolve()
    print(build, flush=True)
    changed = transform(source.read_text())
    if args.observe:
        changed = add_observer(changed)
        (build/'denali_smp_bits.h').write_bytes((ROOT/'probe/denali_smp_bits.h').read_bytes())
    candidate = build/'ArmCpu.cpp'
    candidate.write_text(changed)
    obj = build/'ArmCpu.o'
    cmd = [arg.replace(original, str(work)) for arg in cmd]
    cmd[2], cmd[4] = str(candidate), str(obj)
    cmd.extend(['-iquote', str(source.parent)])
    provenance = tree/'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cwd = Path(json.loads(provenance.read_text().strip().rstrip(','))['directory'].replace(original, str(work)))
    require(cwd.is_relative_to(tree) and (cwd/'meta_features.h').is_file(), 'wrong kernel compiler working directory')
    with (build/'compile.log').open('xb') as log:
        rc = subprocess.run(cmd, cwd=cwd, stdout=log, stderr=subprocess.STDOUT, timeout=90)
    require(rc.returncode == 0, (build/'compile.log').read_text()[-3500:])
    nm = subprocess.check_output(['/usr/bin/xcrun', 'llvm-nm', '-f', 'darwin', '-n', str(obj)], text=True, timeout=15)
    symbols = [(int(addr, 16), name) for addr, name in re.findall(
        r'^([0-9a-f]+) \(__DATA,__common\) (?:non-)?external _([A-Za-z_0-9]+)$', nm, re.M)]
    found = {}
    for name in ARRAYS:
        index, = [i for i, (_, symbol) in enumerate(symbols) if symbol == name]
        require(index+1 < len(symbols), 'missing next COMMON symbol')
        found[name] = symbols[index+1][0]-symbols[index][0]
        debug = subprocess.check_output(['/usr/bin/xcrun', 'dwarfdump', '--name', name, str(obj)], text=True, timeout=15)
        base = 'int32_t' if name == 'armcpu_smp_psci_rc' else 'uint32_t'
        extents = '[12][5]' if name == 'armcpu_smp_sys' else '[12]'
        require(f'"volatile {base}{extents}"' in debug, 'wrong compiled array type: '+name)
    expected = {name: 240 if name == 'armcpu_smp_sys' else 48 for name in ARRAYS}
    require(found == expected, '12-slot Mach-O COMMON spans differ: '+repr(found))
    if args.observe:
        debug = subprocess.check_output(['/usr/bin/xcrun', 'dwarfdump', '--name', 'denali_smp_observed', str(obj)],
                                        text=True, timeout=15)
        require('"unsigned int[12]"' in debug and ' _denali_smp_observed\n' in nm and
                ' _denali_smp_affinity\n' in nm and ' _denali_smp_read_code\n' in nm, 'missing compiled 12-slot observer or sampler')
    result = {'scope': 'compiled isolated candidate only; not linked into XNU, not deployed or executed',
              'arrays_bytes': found, 'object_sha256': sha(obj), 'source_sha256': sha(candidate),
              'legacy_spi_route_count': 8, 'passive_observer': args.observe, 'runtime_qualified': False}
    (build/'verified.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
