"""Synthetic live Linux metadata, no real devices or SSH."""
import contextlib
import copy
import io
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import surface_pci as p


def ints(*values):
    return struct.pack('>'+len(values)*'I', *values).hex()


def fixture():
    blank = (0, 0, 0)
    report = '\n'.join(' '.join(f'0x{x:016x}' for x in r) for r in ((0x71000000, 0x71003fff, 0x100200), *((blank,)*6)))
    port = {'vendor': '0x17cb', 'device': '0x0111', 'class': '0x060400', 'resource': report,
            'dma_mask_bits': None, 'consistent_dma_mask_bits': None, 'driver': 'pcieport',
            'iommu': None, 'iommu_group': None}
    drive = {**port, 'vendor': '0x144d', 'device': '0xa80b', 'class': '0x010802', 'driver': 'nvme',
             'dma_mask_bits': '64', 'consistent_dma_mask_bits': '64'}
    pcie = {'reg': ints(0, 0x70000000, 0, 3872, 0, 0x70000f40, 0, 168, 0, 0x70001000, 0, 4096,
                        0, 0x70100000, 0, 1048576), 'reg-names': b'dbi\0elbi\0atu\0config\0'.hex(),
            'linux,pci-domain': ints(6), 'bus-range': ints(0, 255), 'dma-coherent': '',
            'msi-map': ints(0, 1, 0xe0000, 0x10000), 'status': b'okay\0'.hex(),
            **dict.fromkeys(('msi-map-mask', 'iommu-map', 'iommu-map-mask', 'iommus', 'dma-ranges'))}
    return {'port': port, 'drive': drive, 'pcie': pcie,
            'smmu': {'status': b'reserved\0'.hex(), 'reg': ints(0, 0x15400000, 0, 0x80000), '#iommu-cells': ints(1)}}


class Live(unittest.TestCase):
    def test_metadata_not_hardware_authority(self):
        report = p.audit(fixture())
        self.assertEqual(report['linux_bar0_bytes'], 16384)
        self.assertTrue(report['linux_bar0_memory64_flag'])
        self.assertEqual(report['resources_bytes'], {'dbi': 3872, 'elbi': 168, 'atu': 4096, 'config': 1048576})
        self.assertEqual(report['smmu_status'], 'reserved')
        self.assertFalse(report['firmware_ownership_known'] or report['stream_binding_verified'] or report['iommu_group_visible'])
        doc = json.dumps(report)
        self.assertNotIn('71000000', doc)
        self.assertNotIn('0006:', doc)
        self.assertNotIn('/sys', doc)
        self.assertNotIn('reserved\\u0000', doc)
        different = fixture()
        different['port']['device'] = '0x0112'
        self.assertFalse(p.audit(different)['root_port_matches_sp11_ids'])

    def test_known_scope_fields_and_rejections(self):
        for group, field, val in (('drive', 'vendor', '0x17cb'), ('drive', 'class', '0x010801'),
                                  ('drive', 'driver', 'other'), ('drive', 'dma_mask_bits', '65'),
                                  ('drive', 'iommu_group', '/tmp/path'), ('port', 'class', '0x010802'),
                                  ('pcie', 'linux,pci-domain', ints(4)), ('pcie', 'bus-range', ints(0, 0)),
                                  ('pcie', 'reg-names', b'dbi\0elbi\0atu\0dbi\0'.hex()),
                                  ('pcie', 'reg', '01'), ('pcie', 'iommu-map', 'unknown'),
                                  ('pcie', 'status', b'disabled\0'.hex()), ('smmu', 'status', b'future\0'.hex()),
                                  ('smmu', '#iommu-cells', ints(2)), ('smmu', 'reg', ints(0, 0x15400000, 0, 0x90000))):
            raw = fixture()
            raw[group][field] = val
            with self.subTest(group=group, field=field), self.assertRaises(ValueError):
                p.audit(raw)

    def test_resource_parsing_strict_and_no_unsafe_reads(self):
        raw = fixture()
        old = raw['drive']['resource']
        for val in (old+'\n0x-1',
                    old.replace('71003fff', '710000ff').replace('71000000', '71000100'),
                    old.replace('0000000000100200', '0000000000100100'), old.splitlines()[0],
                    old.replace('0x', '0y', 1)):
            changed = copy.deepcopy(raw)
            changed['drive']['resource'] = val
            with self.assertRaises(ValueError):
                p.audit(changed)
        self.assertIn("bounded(path/'resource', 4096)", p.inspect.getsource(p.remote))
        for banned in ("'config'", "'resource0'", '/dev/', 'efivars', 'sudo', 'O_RDWR'):
            self.assertNotIn(banned, p.inspect.getsource(p.remote))

    def test_remote_reader_against_inert_sysfs_tree(self):
        raw = fixture()
        with tempfile.TemporaryDirectory() as d:
            sysfs = Path(d).resolve()/'sys'
            base = sysfs/'firmware/devicetree/base'
            pcie, smmu = base/'soc@0/pcie@1bf8000', base/'soc@0/iommu@15400000'
            for node, key in ((pcie, 'pcie'), (smmu, 'smmu')):
                node.mkdir(parents=True)
                for name, value in raw[key].items():
                    if value is not None:
                        (node/name).write_bytes(bytes.fromhex(value))
            (base/'compatible').write_bytes(b'microsoft,denali-oled\0')
            bus = sysfs/'bus/pci/devices'
            bus.mkdir(parents=True)
            port = sysfs/'devices/mock/pci0006:00'/p.PORT
            drive = port/p.DRIVE
            drive.mkdir(parents=True)
            for node, key in ((port, 'port'), (drive, 'drive')):
                (bus/node.name).symlink_to(node)
                for name, value in raw[key].items():
                    if value is None:
                        continue
                    if name == 'driver':
                        driver = bus.parent/'drivers'/value
                        driver.mkdir(parents=True)
                        (node/name).symlink_to(driver)
                    else:
                        (node/name).write_text(value+'\n')
            fake_stdout = io.StringIO()
            with patch('pathlib.Path', return_value=sysfs), patch('platform.machine', return_value='aarch64'), \
                    patch.object(os, 'geteuid', return_value=501), contextlib.redirect_stdout(fake_stdout):
                p.remote(p.PORT, p.DRIVE)
                self.assertEqual(json.loads(fake_stdout.getvalue()), raw)
                (drive/'resource').unlink()
                trap = sysfs.parent/'not-pci-metadata'
                # Instantiate from sysfs.parent so the trap is an ordinary file in this fixture.
                trap.write_text('private sentinel')
                (drive/'resource').symlink_to(trap)
                with self.assertRaisesRegex(ValueError, 'metadata path'):
                    p.remote(p.PORT, p.DRIVE)
                self.assertNotIn('private sentinel', fake_stdout.getvalue())
                wrong_parent = sysfs/'devices/other'/p.DRIVE
                wrong_parent.mkdir(parents=True)
                (bus/p.DRIVE).unlink()
                (bus/p.DRIVE).symlink_to(wrong_parent)
                with self.assertRaisesRegex(SystemExit, 'parent/endpoint'):
                    p.remote(p.PORT, p.DRIVE)

    def test_connection_failure_cannot_emit_record(self):
        with tempfile.TemporaryDirectory() as d:
            evidence = Path(d).resolve()/'audit.json'
            error = p.subprocess.CalledProcessError(255, p.SSH)
            with patch.object(p, 'EVIDENCE', evidence), patch.object(os, 'geteuid', return_value=501), \
                    patch.object(p.subprocess, 'run', side_effect=error), \
                    patch.object(sys, 'argv', ['audit', '--surface', '--record']):
                with self.assertRaisesRegex(SystemExit, 'no evidence written'):
                    p.main()
                self.assertFalse(evidence.exists())

    def test_explicit_remote_and_exclusive_redacted_record(self):
        with tempfile.TemporaryDirectory() as d:
            evidence = Path(d).resolve()/'audit.json'
            reply = SimpleNamespace(stdout=json.dumps(fixture()).encode())
            with patch.object(p, 'EVIDENCE', evidence), patch.object(os, 'geteuid', return_value=501), \
                    patch.object(p.subprocess, 'run', return_value=reply) as ssh, contextlib.redirect_stdout(io.StringIO()):
                for argv in (['audit'], ['audit', '--record']):
                    with patch.object(sys, 'argv', argv), self.assertRaises(ValueError):
                        p.main()
                ssh.assert_not_called()
                with patch.object(sys, 'argv', ['audit', '--surface', '--record']):
                    p.main()
                    with self.assertRaises(ValueError):
                        p.main()
                ssh.assert_called_once()
                cmd = ssh.call_args.args[0]
                self.assertEqual(tuple(cmd[-2:]), ('surface', 'python3 -IB -'))
                self.assertIn('-oStrictHostKeyChecking=yes', cmd)
                self.assertIn('-oControlPath=none', cmd)
                self.assertEqual(json.loads(evidence.read_bytes()), p.audit(fixture()))
                self.assertNotIn('0006:', evidence.read_text())


if __name__ == '__main__':
    unittest.main()
