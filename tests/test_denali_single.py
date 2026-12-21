"""Synthetic topology variations. The real-DTS audit is tools/denali_single.py."""
import copy
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_single as s


def fdt():
    many = {p: {'reg': struct.pack('>2I', 0, a), 'compatible': b'qcom,oryon\0', 'device_type': b'cpu\0'}
            for a, p in zip(s.AFFINITIES, s.FDT_CPU, strict=True)}
    many.update({'': {'model': b'synthetic\0'}, '/psci': {'method': b'smc\0'}})
    single = copy.deepcopy(many)
    for p in s.FDT_CPU[1:]:
        single[p]['status'] = b'disabled\0'
    return many, single


def apple():
    cpus = {f'/cpus/cpu{i}': {'reg': struct.pack('<I', a), 'state': b'waiting\0' if i else b'running\0',
                             'timebase-frequency': struct.pack('<I', 19200000), 'device_type': b'cpu\0',
                             'compatible': b'qcom,oryon\0', 'name': f'cpu{i}\0'.encode()}
            for i, a in enumerate(s.AFFINITIES)}
    chosen = {'name': b'chosen\0'}
    for key, val in (('dram-base', s.BANK), ('dram-size', s.MEM), ('darwinboot-memory-size', s.MEM)):
        chosen[key] = struct.pack('<Q', val)
    chosen.update({'random-seed': bytes(256), 'darwinboot-memory-excluded': bytes(1024), 'darwinboot-memory-outside': bytes(1024),
                   'darwinboot-loader-inputs': bytes(64), 'nvram-proxy-data': b'inert unit stand-in', 'nvram-bank-count': bytes(4),
                   'nvram-bank-size': bytes(4), 'nvram-current-bank': bytes(4)})
    gic = {'#interrupt-cells': struct.pack('<I', 3), 'reg': struct.pack('<4Q', 0, 0x10000, 0x80000, 0x300000),
           'redistributor-stride': struct.pack('<Q', 0x40000), 'interrupts': struct.pack('<3I', 1, 9, 4),
           **dict.fromkeys(('phandle', 'interrupt-parent', 'AAPL,phandle'), b'\1\0\0\0')}
    many = {**cpus, '/psci': {'method': b'smc\0'}, '/chosen': chosen, '/arm-io/intc': gic,
            '/arm-io': {'ranges': struct.pack('<3Q', 0, 0x17000000, 0x380000)},
            '/chosen/memory-map': {'name': b'memory-map\0'}, '/chosen/manifest-properties': {'name': b'manifest-properties\0'}}
    return many, copy.deepcopy({k: v for k, v in many.items() if k not in s.DROPPED})


class Single(unittest.TestCase):
    def test_fdt_only_changes_enabled_secondaries(self):
        many, single = fdt()
        s.fdt_delta(many, single)
        for path, key, val in (('/cpus/cpu@0', 'status', b'disabled\0'), ('/cpus/cpu@100', 'status', b'okay\0'),
                               ('/cpus/cpu@10100', 'reg', bytes(8)), ('/psci', 'method', b'hvc\0')):
            changed = copy.deepcopy(single)
            changed[path][key] = val
            with self.assertRaises(ValueError):
                s.fdt_delta(many, changed)
        with self.assertRaises(ValueError):
            s.fdt_delta(many, {**single, '/soc/unspecified': {}})

    def test_exact_projection(self):
        many, single = apple()
        with patch.object(s.guard, 'volatile_proxy') as proxy:
            result = s.validate(many, single)
            proxy.assert_called_once_with(single['/chosen'])
        self.assertEqual((result['cpu_count'], result['psci_exported'], result['payloads']), (1, False, []))
        for item in ('/psci', '/cpus/cpu1'):
            with self.assertRaises(ValueError):
                s.validate(many, {**single, item: many[item]})
        for item in ('/arm-io/nvme', '/arm-io/its', '/chosen/asmb'):
            with self.assertRaises(ValueError):
                s.validate(many, {**single, item: {}})

    def test_full_projection_accepts_twelve_cpus(self):
        many, _ = apple()
        report = s.validate_full(many)
        self.assertEqual((report['cpu_count'], report['clusters']), (12, 3))
        self.assertTrue(report['psci_exported'])
        self.assertEqual(report['hardware_exports'], ['intc', 'psci'])

    def test_full_projection_rejects_secondary_drift(self):
        many, _ = apple()
        many['/cpus/cpu11']['reg'] = struct.pack('<I', 0x10300)  # wrong affinity (AFF2=1, not 2)
        with self.assertRaises(ValueError):
            s.validate_full(many)
        many, _ = apple()
        many['/cpus/cpu5']['status'] = b'disabled\0'  # disabled secondary
        with self.assertRaises(ValueError):
            s.validate_full(many)
        many, _ = apple()
        del many['/psci']  # no PSCI conduit
        with self.assertRaises(ValueError):
            s.validate_full(many)
        many, _ = apple()
        del many['/cpus/cpu11']  # eleven CPUs
        with self.assertRaises(ValueError):
            s.validate_full(many)

    def test_reject_shared_chosen_drift_not_just_delta(self):
        for field, value in (('root-matching', b'test\0'), ('boot-uuid', b'test\0'), ('boot-manifest-hash', bytes(48)),
                             ('random-seed', b'x'*256), ('darwinboot-memory-outside', b'\1'*1024),
                             ('darwinboot-loader-inputs', b'\1'*64)):
            many, single = apple()
            for nodes in (many, single):
                nodes['/chosen'][field] = value
            with self.assertRaises(ValueError):
                s.validate(many, single)
        many, single = apple()
        for nodes in (many, single):
            nodes['/chosen/memory-map']['RAMDisk'] = bytes(16)
        with self.assertRaises(ValueError):
            s.validate(many, single)


if __name__ == '__main__':
    unittest.main()
