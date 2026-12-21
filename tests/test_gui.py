"""The display-only controls must not turn arbitrary imports into local bindings."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import gui


def chains(names, ordinal=0xfd):
    imports = bytearray()
    pool = bytearray(b'\0')
    for name in names:
        imports.extend(struct.pack('<I', len(pool) << 9 | ordinal))
        pool.extend(name.encode()+b'\0')
    return struct.pack('<8I', 0, 28, 32, 32+len(imports), len(names), 1, 0, 0) + imports + pool


class Gui(unittest.TestCase):
    def test_local_weak_coalescing_only(self):
        self.assertEqual(gui.weak_imports(chains(())), ())
        self.assertEqual(gui.weak_imports(chains(gui.FALLBACKS)), gui.FALLBACKS)
        for bad in (chains(gui.FALLBACKS, 1), chains(gui.FALLBACKS, 0x1fd), chains(gui.FALLBACKS[:-1]),
                    chains((*gui.FALLBACKS, '_extra')), chains(gui.FALLBACKS)[:-1], b'',
                    chains(('_other', *gui.FALLBACKS[1:]))):
            with self.assertRaises(ValueError):
                gui.weak_imports(bad)

    def test_symbol_must_match_its_slot(self):
        fixture = {'collection_slide': '0x10', 'pure_target': '0x900', 'bindings': {'data': '0x90'}}
        slots = {'a': {0x50}, 'b': {0x60}, 'abstract': {0x900}, 'ambiguous': {0x50, 0x60}}
        self.assertTrue(gui.binding_match(fixture, slots, 'a', 0x60))
        self.assertTrue(gui.binding_match(fixture, slots, 'data', 0xa0))
        for name, value in [('a', 0x70), ('b', 0x60), ('ambiguous', 0x60), ('abstract', 0x910),
                            ('a', 0x50), ('unknown', 0x60), ('data', 0x60)]:
            self.assertFalse(gui.binding_match(fixture, slots, name, value))

    def test_single_tool_discovery_edit(self):
        original = 'Path(run(["brew", "--prefix", "llvm"], text=True).strip()) / "bin"'
        self.assertEqual(gui.adapt('a = '+original+'\nverify()'), 'a = Path(os.environ["DENALI_LLVM_BIN"])\nverify()')
        for bad in ('', original*2):
            with self.assertRaises(ValueError):
                gui.adapt(bad)
