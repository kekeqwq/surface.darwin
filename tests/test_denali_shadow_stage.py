"""Local controls for the private shadow fixture; never launches firmware."""
import struct
import sys
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_shadow_stage as t
from test_denali_single import apple


def template():
    _, nodes = apple()
    nodes.update({'': {'name': b'device-tree\0'}, '/cpus': {'name': b'cpus\0'}})
    for path, props in nodes.items():
        props.setdefault('name', path.rsplit('/', 1)[-1].encode()+b'\0')
    return nodes


class ShadowInputs(unittest.TestCase):
    def test_only_two_empty_properties_removed(self):
        nodes = template()
        trimmed = t.adt.decode(t.projection(t.encode(nodes)))
        for key in t.OMIT:
            del nodes['/chosen'][key]
        self.assertEqual(trimmed, nodes)
        for key in t.OMIT:
            mutated = template()
            orig = mutated['/chosen'][key]
            mutated['/chosen'][key] = b'\1'+orig[1:]
            with self.assertRaisesRegex(ValueError, 'must not be silently dropped'):
                t.projection(t.encode(mutated))

    def test_inert_entry_and_confirmation(self):
        buf = t.inert_macho()
        self.assertEqual(len(buf), 4096)
        self.assertEqual(struct.unpack_from('<Q', buf, 32+72+272)[0], t.BASE_VA+t.ENTRY_OFFSET)
        self.assertFalse(any(buf[t.ENTRY_OFFSET:]))
        cfg = tomllib.loads(t.CONFIG.decode())
        self.assertEqual(cfg['boot']['timeout'], -1)
        self.assertFalse(cfg['kits']['autoload'])
        self.assertTrue(cfg['entry'][0]['confirm'])
        self.assertNotIn('DarwinBoot.efi', cfg['driver'][0]['path'])


if __name__ == '__main__':
    unittest.main()
