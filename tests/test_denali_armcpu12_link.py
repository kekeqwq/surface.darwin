import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from denali_armcpu12_link import stage_archive, verify_map, ARRAYS


class ArmCpuLink(unittest.TestCase):
    def test_rejects_wrong_object_and_nonempty_stage_before_invoking_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, stage = root/'input.o', root/'stage'
            stage.mkdir()
            source.write_bytes(b'fixture')
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            symlink = root/'alias.o'
            symlink.symlink_to(source)
            for path, key in ((source, '0'*64), (symlink, digest)):
                with self.assertRaises(ValueError):
                    stage_archive(stage, path, key)
                self.assertEqual(list(stage.iterdir()), [])
            archive = stage/'libArmCpu.a'
            archive.symlink_to(root/'missing.a')
            with self.assertRaises(ValueError):
                stage_archive(stage, source, digest)
            self.assertTrue(archive.is_symlink())
            self.assertFalse((stage/'ArmCpu.o').exists())

    def test_requires_new_archive_and_exact_array_sizes(self):
        arc = Path('/fixture/new/libArmCpu.a')
        header = f'[1] {arc}(ArmCpu.o)\n'
        rows = [f'0x1234 0x{240 if name == "armcpu_smp_sys" else 48:x} [1] _{name}' for name in ARRAYS]
        linked = '\n'.join(rows)
        self.assertEqual(verify_map(header+linked, arc)['armcpu_smp_sys'], 240)
        observed = header+linked+'\n0x1280 0x30 [1] _denali_smp_observed'
        self.assertEqual(verify_map(observed, arc, observer=True)['denali_smp_observed'], 48)
        with self.assertRaises(ValueError):
            verify_map(observed, arc)
        with self.assertRaises(ValueError):
            verify_map(header+linked, arc, observer=True)
        sampled = observed+'\n0x1300 0x30 [1] _denali_smp_affinity\n0x1400 0x60 [1] _denali_smp_read_code'
        self.assertEqual(verify_map(sampled, arc, observer=True, sampler=True)['denali_smp_affinity'], 48)
        with self.assertRaises(ValueError):
            verify_map(sampled.replace('[1] _denali_smp_read_code', '[2] _denali_smp_read_code'),
                       arc, observer=True, sampler=True)
        for bad in (header+linked.replace('[1] _', '[2] _', 1),
                    header+linked.replace('0x30', '0x20', 1),
                    header+'[2] /fixture/old/libArmCpu.a(ArmCpu.o)\n'+linked,
                    header+linked+'\n'+rows[0], header+'\n'.join(rows[:-1])):
            with self.assertRaises(ValueError):
                verify_map(bad, arc)
