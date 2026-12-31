"""XNU EC0 calibration: at most one precise record, never a substitute for the actual field instruction."""
import binascii
import copy
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import denali_ec0_tcg as sim
import denali_ec0_trace as t

SAMPLE = json.loads((ROOT/'evidence/denali-ec0-tcg.json').read_text())
RESULTS = SAMPLE['results']


class EC0Calibration(unittest.TestCase):
    def test_record(self):
        content = (json.dumps(RESULTS, sort_keys=True, indent=2)+'\n').encode()
        self.assertEqual(SAMPLE['verified_sha256'], hashlib.sha256(content).hexdigest())
        self.assertEqual(sim.OUTPUTS, SAMPLE['reproducible_sha256'])
        self.assertEqual(sim.HEADERS, SAMPLE['inputs']['probe_sha256'])
        for name, digest in sim.HEADERS.items():
            self.assertEqual(hashlib.sha256((ROOT/'probe'/name).read_bytes()).hexdigest(), digest)
        old = SAMPLE['historical_input']
        self.assertEqual(old['sha256'], hashlib.sha256((ROOT/'evidence'/old['record']).read_bytes()).hexdigest())
        self.assertFalse(any(SAMPLE[k] for k in ('surface_executed', 'usb_staged', 'install_ready', 'erase_authorized')))
        sim.compare(RESULTS)
        for i, name in enumerate(t.CASES):
            arm, out = SAMPLE['cases'][name], RESULTS[name]
            self.assertEqual(arm['selector'], i+1)
            self.assertEqual(arm['armed'], name != 'disarmed')
            self.assertEqual(arm['endpoint'], out['endpoint'])
            for key in ('kc_offset', 'instruction'):
                self.assertEqual(int(arm[key], 16), out[key])
            if i >= 2:
                self.assertEqual([int(x, 16) for x in arm['packet']], out['packet'])
                self.assertEqual(t.packet(*out['packet']), {'kc_offset': out['kc_offset'], 'word': out['instruction'],
                                 'esr': 0x02000000, 'saved_mode_daif': 0x204, 'observer_fpen': 3})
            else:
                self.assertIsNone(out['packet'])
        for key in ('qemu_pid', 'seed_sha256', 'kc_offset', 'packet', 'capture', 'efi_normalized'):
            bad = copy.deepcopy(RESULTS)
            bad['high'][key] = bad['nop'][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                sim.compare(bad)

    def test_identical_fault_records_different_call_history(self):
        sample = json.loads((ROOT/'evidence/denali-ec0-phase-tcg.json').read_text())
        results = sample['results']
        content = (json.dumps(results, sort_keys=True, indent=2)+'\n').encode()
        self.assertEqual(sample['verified_sha256'], hashlib.sha256(content).hexdigest())
        self.assertEqual(sample['calibration_sha256'], sim.sha(ROOT/'evidence/denali-ec0-tcg.json'))
        self.assertEqual(sim.PHASE_OUTPUTS, sample['reproducible_sha256'])
        self.assertEqual(sim.PHASE_HEADERS, sample['headers'])
        self.assertEqual(sim.OUTPUTS['c2/sleh.o'], sim.PHASE_OUTPUTS['c2/sleh.o'])
        self.assertNotIn('c2/startup.o', sim.PHASE_OUTPUTS)
        self.assertFalse(any(sample[k] for k in ('surface_executed', 'usb_staged', 'install_ready', 'erase_authorized')))
        sim.compare(results, phase=True)
        for mixed, flag in ((results, False), (RESULTS, True), (results, 1)):
            with self.assertRaises(ValueError):
                sim.compare(mixed, phase=flag)
        before, after = results['before-high'], results['after-high']
        self.assertEqual(before['packet'], after['packet'])
        self.assertEqual(before['capture']['strip.bin'], after['capture']['strip.bin'])
        self.assertNotEqual(before['capture']['cpu.log'], after['capture']['cpu.log'])
        self.assertEqual(before['img4_interface_register_count'], 0)
        self.assertEqual(after['img4_interface_register_count'], 1)
        for name in t.PHASES:
            arm = results[name]
            path = arm['placement_path'].copy()
            if name.endswith('nop'):
                path += ['_image4_v2_interface_register', '_amfi_interface_register']
            events = iter(map(tuple, arm['phase_events']))
            rows = [(k, next(events) if k == t.PHASE else (), 0x204) for k in path]
            out = t.check_phase(name, rows)
            self.assertEqual(json.loads(json.dumps(out)), {k: arm[k] for k in out})
            i = path.index(t.PHASE)
            for k in range(4):
                broken = rows.copy()
                regs = list(rows[i][1])
                regs[k] ^= 1
                broken[i] = t.PHASE, tuple(regs), 0x204
                with self.subTest(arm=name, field=k), self.assertRaises(ValueError):
                    t.check_phase(name, broken)
            for broken in (rows[:i]+rows[i+1:], rows+[(t.PHASE, (), 0x204)],
                           [('_img4_interface_register', (), 0x204), *rows], [rows[1], rows[0], *rows[2:]]):
                with self.subTest(arm=name), self.assertRaises(ValueError):
                    t.check_phase(name, broken)

    def test_dispatch_source_guards(self):
        anchor = 'OSReturn\nOSKext::start(bool startDependenciesFlag)\n{'
        guard = '\tresult = OSRuntimeInitializeCPP(this);\n\tif (result == KERN_SUCCESS) {'
        prefix = anchor+'\n'+guard+'\n#if defined(XNU_SOURCE_CORECRYPTO14)\n\t\tif (Q) { f(); } else\n#endif\n'
        call = '\t\tresult = startfunc(kmod_info, kmodStartData);'
        text = prefix+call+'\n\t}\n}'
        derived = sim.bracket(text)
        self.assertIn(prefix, derived)
        self.assertEqual(derived.count(call), 1)
        self.assertLess(derived.index('denali_phase_point(1,'), derived.index(call))
        self.assertLess(derived.index(call), derived.index('denali_phase_point(2,'))
        self.assertNotIn('result = 0', derived)
        for bad in (text+call, text.replace('} else', '}'), text.replace('KERN_SUCCESS', '0'), text.replace(call, '')):
            with self.assertRaises(ValueError):
                sim.bracket(bad)

    def test_every_bit_and_valid_crc_but_bad_geometry(self):
        for name in ('zero', 'high'):
            for bit in range(96):
                p = list(RESULTS[name]['packet'])
                p[bit//32] ^= 1 << (bit % 32)
                with self.subTest(name=name, bit=bit), self.assertRaises(ValueError):
                    t.packet(*p)
        for offset, header in ((0x90000000, 0xd004), (0xa0000001, 0xd004), (0xa0000000+t.SIZE, 0xd004),
                               (0xa0000000, 0xc004), (0xa0000000, 0xd000), (0xa0000000, 0xd014)):
            crc = binascii.crc_hqx(struct.pack('<IIH', offset, 0, header), 0xffff)
            with self.subTest(offset=offset, header=header), self.assertRaises(ValueError):
                t.packet(offset, 0, (header << 16) | crc)

    def test_host_encoder_bounds_and_pixels(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp)/'packet'
            subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
                            '-I', str(ROOT/'probe'), '-x', 'c', '-', '-o', str(exe)], input=r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "denali_ec0_packet.h"
#define B 0xfffffff007004000ULL
#define E (B + DENALI_EC0_KC_BYTES)
static unsigned raw[2880*32+2];
int main(void) {
    struct denali_ec0_packet p = {1, 2, 3};
    assert(!denali_ec0_pack(NULL,B,E,B,0,4,0,0));
    assert(!denali_ec0_pack(&p,B-4,E,B,0,4,0,0));
    assert(!denali_ec0_pack(&p,B,E+4,B,0,4,0,0));
    assert(!denali_ec0_pack(&p,B,E,B-4,0,4,0,0));
    assert(!denali_ec0_pack(&p,B,E,B+2,0,4,0,0));
    assert(!denali_ec0_pack(&p,B,E,E,0,4,0,0));
    assert(!denali_ec0_pack(&p,B,E,B,0,5,4,0));
    assert(!denali_ec0_pack(&p,B,E,B,0x02000001,5,0,0));
    for (unsigned i=1;i<64;i++) assert(!denali_ec0_pack(&p,B,E,B,(unsigned long long)i<<26,4,0,1));
    for (unsigned i=0;i<32;i++) if (i!=4 && i!=5) assert(!denali_ec0_pack(&p,B,E,B,0,i,0,0));
    assert(p.offset==1 && p.instruction==2 && p.context==3);
    assert(denali_ec0_pack(&p,B,E,E-4,0,5,0,0));
    assert(!denali_ec0_draw(NULL,800,8,p));
    assert(!denali_ec0_draw(raw,2880,8,p) && !denali_ec0_draw(raw,800,32,p));
    for (unsigned i=0;i<2;i++) {
        assert(denali_ec0_pack(&p,B,E,B+0x4b90130+8*i,0x02000000,0x60400204,3,i?~0U:0));
        for (unsigned j=0;j<2;j++) {
            const unsigned w=j?2880:800, h=j?32:8;
            memset(raw,0,sizeof(raw));
            raw[0]=raw[1+w*h]=0xaabbccdd;
            assert(denali_ec0_draw(raw+1,w,h,p));
            assert(raw[0]==0xaabbccdd && raw[1+w*h]==0xaabbccdd);
            assert(fwrite(raw+1,4,w*h,stdout)==w*h);
        }
    }
    return 0;
}
''', text=True, check=True)
            data = io.BytesIO(subprocess.check_output([str(exe)]))
        for name in ('zero', 'high'):
            for scale, size in ((1, 800*8*4), (4, 2880*32*4)):
                raw = data.read(size)
                self.assertEqual(list(t.decode_strip(raw, scale=scale)), RESULTS[name]['packet'])
                if scale == 1:
                    self.assertEqual(hashlib.sha256(raw).hexdigest(), RESULTS[name]['capture']['strip.bin'])
                for position in (0, -1, 128*4, (128+6*scale)*4, 749*scale):
                    corrupt = bytearray(raw)
                    corrupt[position] ^= 1
                    with self.subTest(name=name, pos=position, scale=scale), self.assertRaises(ValueError):
                        t.decode_strip(corrupt, scale=scale)
        self.assertEqual(data.read(), b'')
        self.assertIsNone(t.decode_strip(bytes(25600)))
        for raw in (b'', bytes(25599), bytes(25601)):
            with self.assertRaises(ValueError):
                t.decode_strip(raw)

    def test_copy_context_is_bound_to_the_trigger_and_original_panic(self):
        image = struct.pack('<III', *t.WORDS.values())+t.PANIC
        symbols = {label: t.BASE+i*4 for i, label in enumerate(t.WORDS)}
        a, b = 0xa0000008, 0xffffffff
        p = a, b, 0xdf040000 | binascii.crc_hqx(struct.pack('<IIH', a, b, 0xdf04), 0xffff)
        frame = t.BASE+0x10000000
        rows = []

        def add(name, *regs):
            rows.append((name, regs+(0,)*(4-len(regs)), 0x204))

        add('_pl011_uart_init')
        add('_pl011_uart_init')
        add('_source_corecrypto14_start_once')
        add(t.TRIAL)
        add(t.EVENT, 0, 4, 1, 1)
        add(t.EVENT, 3, 4, 1, 3)
        add(t.HIGH)
        add(t.SYNC, frame, 0x2000000)
        add(t.OBSERVE, frame, 0x2000000)
        add(t.EVENT, 1, 0x2000000, 0x204, 3)
        add(t.COPY, symbols[t.HIGH], frame-0x144, 4)
        add(t.COPIED, frame, 0xffffffff, 0)
        add(t.EVENT, 2, *p)
        add('_panic', t.BASE+12)
        t.check_rows('high', rows, symbols, io.BytesIO(image), p)
        for i, field in ((4, 2), (5, 2), (7, 0), (7, 1), (8, 0), (8, 1), (9, 1), (9, 2), (9, 3),
                         (10, 0), (10, 2), (11, 0), (11, 1), (11, 2), (12, 1), (12, 2), (12, 3), (13, 0)):
            bad = rows.copy()
            label, regs, ps = bad[i]
            regs = list(regs)
            regs[field] ^= 4
            bad[i] = label, tuple(regs), ps
            with self.subTest(row=i, field=field), self.assertRaises(ValueError):
                t.check_rows('high', bad, symbols, io.BytesIO(image), p)
        for bad in (rows[:-1], rows[:9]+rows[7:], rows[:6]+[(t.HIGH, (0,)*4, 0x3c4)]+rows[7:]):
            with self.assertRaises(ValueError):
                t.check_rows('high', bad, symbols, io.BytesIO(image), p)
        for bad in (image[:8]+bytes(4)+image[12:], image[:-1], image[:12]+b'not the expected panic\0'):
            with self.assertRaises(ValueError):
                t.check_rows('high', rows, symbols, io.BytesIO(bad), p)
