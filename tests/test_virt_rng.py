"""Per-boot UEFI entropy: fresh QEMU RNG, XNU copy/clear, four pre-EBS refusals."""
import copy
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_darwin_store as store
import virt_rng as rng

SAMPLE = json.loads((ROOT/'evidence/darwin-rng-tcg.json').read_text())
BOOTS = SAMPLE['boots']
REFUSALS = SAMPLE['refusals']
DEV = '0x7ad5e8c600'


def cpu(rows):
    """Rebuild the exact QEMU RNG trace grammar: zero-length requests have no completion."""
    out = []
    for n in rows:
        out.append(f'virtio_rng_request rng {DEV}: {n} bytes requested, 4294967295 bytes quota left')
        if n:
            out.extend([f'virtio_rng_popped rng {DEV}: elem popped',
                        f'virtio_rng_pushed rng {DEV}: {n} bytes pushed'])
    return '\n'.join(out)


def menu(timeout):
    return (f"UNIXNU: menu: shown 1 entries, default 0 'c2', timeout {timeout} ms, input yes, rotate 0 ms")


def refusal_log(status, *, detail):
    text = 'UEFI firmware (version x)\nUNIXNU: UniXNU 0.1.0 starting\n'+menu(1000)+'\n'
    text += 'UNIXNU: menu: timeout, booting default 0\n'
    text += 'DARWINBOOT: loader v2 installed EL1\nUNIXNU: xnu: handing off 0 staged kext(s) to loader\n'
    text += ('TCG-RNG: unavailable Not Found\n' if detail else '')+f'DARWINBOOT: boot refused: {status}; firmware retained\n'
    text += f'UNIXNU: menu: entry 0 returned {status}\n'+menu(-1)+'\n'
    return text


class RNGCycle(unittest.TestCase):
    def test_record(self):
        content = (json.dumps(BOOTS, sort_keys=True, indent=2)+'\n').encode()
        self.assertEqual(SAMPLE['record_sha256'], hashlib.sha256(content).hexdigest())
        self.assertEqual(SAMPLE['driver']['raw_sha256'], rng.DRIVER['BootRng.dll'])
        self.assertEqual(SAMPLE['driver']['efi_sha256'], rng.DRIVER['BootRng.efi'])
        self.assertEqual(SAMPLE['driver']['source_sha256'], rng.DRIVER['DarwinBoot.c'])
        record = {'boots': BOOTS, 'refusals': REFUSALS}
        raw = (json.dumps(record, sort_keys=True, indent=2)+'\n').encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), SAMPLE['verified_sha256'])
        guest = BOOTS['create']['guest']
        self.assertEqual(SAMPLE['xnu']['fileset'], guest[rng.ADT[:-4]])
        self.assertEqual(SAMPLE['xnu']['guest_trust_with_two_local_programs'], guest[rng.ADT[:-4]+'.trustcache'])
        self.assertFalse(any(SAMPLE[k] for k in ('surface_executed', 'usb_staged', 'install_ready', 'erase_authorized')))
        rng.compare(BOOTS, REFUSALS)
        for case in store.power.CASES:
            boot = BOOTS[case]
            self.assertTrue(boot['empty_seed_slot'])
            self.assertEqual(boot['rng'], {'virtio_pushed_bytes': [4, 4, 4, 4, 256],
                                           'pe_receipt': [1, 256, 256, 15], 'adt_cleared': True, 'verified_copy': True})
        self.assertEqual(BOOTS['empty']['warm_boot']['rng'], BOOTS['empty']['rng'])
        for key in ('qemu_pid', 'adt', 'output'):
            self.assertEqual(len({v[key] for v in BOOTS.values()}), 3)
        for case in rng.REFUSALS:
            row = REFUSALS[case]
            self.assertEqual(row['refused'], 'Unsupported' if case == 'absent' else 'Compromised Data')
            self.assertTrue(row['returned_to_menu'])
            self.assertEqual(row['virtio_pushed_bytes'], [] if case == 'absent' else [4, 4, 4, 4])

    def test_transfer_and_refusal_matrices(self):
        trace = cpu([0, 0, 4, 4, 4, 4, 256])
        self.assertEqual(rng.transfers(trace, filled=True), [4, 4, 4, 4, 256])
        self.assertEqual(rng.transfers(cpu([0, 0, 4, 4, 4, 4]), filled=False), [4, 4, 4, 4])
        self.assertEqual(rng.transfers(trace.replace(DEV, '0x7ae5'), filled=True), [4, 4, 4, 4, 256])
        for bad in (trace.replace(DEV, '0x7ae5', 1), trace.replace('0 bytes requested', '5 bytes requested', 1),
                    trace.replace('4 bytes pushed', '4 bytes requested', 1), trace[:-80]):
            with self.subTest(bad=bad[:40]), self.assertRaises(ValueError):
                rng.transfers(bad, filled=True)
        good = refusal_log('Unsupported', detail=True)
        with self.assertRaises(ValueError):
            rng.refusal('absent', 'Darwin Kernel Version 25.5.0:\n'+good, '')
        out = rng.refusal('absent', good, 'arm_psci_call\narm_psci_call\n')
        self.assertEqual(out, {'refused': 'Unsupported', 'returned_to_menu': True, 'virtio_pushed_bytes': []})
        self.assertEqual(rng.refusal('prefilled', refusal_log('Compromised Data', detail=False),
                                     'arm_psci_call\narm_psci_call\n'+cpu([0, 0, 4, 4, 4, 4]))['virtio_pushed_bytes'],
                         [4, 4, 4, 4])
        for log_bad in (good.replace('Unsupported', 'Compromised Data'), good[:-1],
                        good.replace('DARWINBOOT: loader v2 installed EL1\n', ''), good+'X'):
            with self.subTest(), self.assertRaises(ValueError):
                rng.refusal('absent', log_bad, 'arm_psci_call\narm_psci_call\n')

    def test_bad_tree_never_touches_loaded_tree(self):
        def prop(name, value):
            return struct.pack('<32sI', name, len(value))+value+bytes(-len(value) % 4)
        raw = (struct.pack('<II', 1, 1)+prop(b'name', b'device-tree\0')+struct.pack('<II', 2, 0)+
               prop(b'name', b'chosen\0')+prop(b'random-seed', bytes(256)))
        expected = [bytes(256), bytes(255)+b'\1', bytes(255), None]
        for case, want in zip(rng.REFUSALS, expected, strict=True):
            derived = rng.bad_tree(case, raw)
            self.assertEqual(len(derived), len(raw))
            self.assertEqual(rng.decode(derived)['/chosen'].get('random-seed'), want)
            self.assertEqual(rng.decode(raw)['/chosen']['random-seed'], bytes(256))
            if case == 'prefilled':
                self.assertEqual(rng.normalized_adt(derived), raw)  # Ordinary loader requires nonzero.
            else:
                with self.assertRaises(KeyError if want is None else ValueError):
                    rng.normalized_adt(derived)

    def test_driver_and_recipe_guards(self):
        self.assertEqual(rng.DRIVER['virt_rng.inc'], rng.sha(ROOT/'probe/virt_rng.inc'))
        base = ['-smp', '1', '-nic', 'none', '-monitor', 'none']
        for args in ({'source': 1}, {'source': None}):
            with self.subTest(), self.assertRaises(ValueError):
                rng.argv(base.copy(), **args)
        cmd = base.copy()
        rng.argv(cmd)
        self.assertEqual(cmd[len(base):len(base)+len(rng.RNG)], list(rng.RNG))
        for bad in (cmd, base+['-object', 'x'], base+['-device', 'virtio-rng-pci']):
            with self.assertRaises(ValueError):
                rng.argv(bad)
        for cycle, enabled in ((False, True), (True, 1), (1, True)):
            with self.assertRaises(ValueError):
                store.compare(BOOTS, cycle=cycle, rng=enabled)
        for key, value in (('qemu_pid', BOOTS['create']['qemu_pid']), ('returned_to_menu', False),
                           ('virtio_pushed_bytes', [256]), ('refused', 'Unsupported')):
            controls = copy.deepcopy(REFUSALS)
            controls['short'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                rng.compare(BOOTS, controls)

    def test_boot_order_and_copy_receipt(self):
        names = ('__start', '_arm_init', '_arm_vm_init', rng.GET, '_pmap_bootstrap', '_load_init_program',
                 rng.REPORT, rng.EVENT, '_denali_commit_begin', '_load_init_program_at_path')
        symbols = {key: 4096+4*i for i, key in enumerate(names)}
        report = {'base': '1000', 'tcg_rng_loader': rng.DRIVER['BootRng.efi']}
        log = ('UNIXNU: xnu: handing off\nTCG-RNG: in-memory seed 256\nDARWINBOOT: ARM64 va=0\n'
               'inputs validated; exiting boot services\nDarwin Kernel Version 25.5.0:\n')
        prefix = cpu([4]*4+[256])+'\n PC=0000000048004000 X00=0\n'
        rows = [f' PC={symbols[k]:016x} X00=1 X01=100\nX02=100 X03=f\n' for k in names[1:]]
        full = prefix+''.join(rows)
        self.assertEqual(rng.check_boot(log, full, report, symbols), BOOTS['empty']['warm_boot']['rng'])
        for bad in (full+cpu([256]), full.replace(cpu([256]), ''), full+rows[2],
                    full.replace('X03=f', 'X03=b'), full.replace(rows[2], rows[2].replace('X01=100', 'X01=80')),
                    full.replace(rows[1]+rows[2], rows[2]+rows[1])):
            with self.subTest(), self.assertRaises(ValueError):
                rng.check_boot(log, bad, report, symbols)
