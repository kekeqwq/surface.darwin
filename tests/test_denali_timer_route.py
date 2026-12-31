import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import denali_timer_route_tcg as route
import denali_timer_snapshot as field
from denali_handoff_marker import assemble
from denali_timer_preflight_tcg import STRIDE, verify_tiles
from denali_timer_snapshot_tcg import check_samples
from host import CFLAGS
from probe import CC
from sources import ROOT


class RouteTests(unittest.TestCase):
    def test_host_gtdt_bounds_checksums_and_nonstandard_assignment(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([CC, *CFLAGS, ROOT/'probe/test_gtdt.c', '-o', 'test'], cwd=tmp, check=True, timeout=30)
            ref = field.usb.load('evidence/denali-timer-route-reference.json')['public_gtdt']
            raw = bytes.fromhex(''.join(ref['raw_hex']))
            self.assertEqual(hashlib.sha256(raw).hexdigest(), ref['sha256'])
            self.assertEqual((len(raw), sum(raw) % 256), (156, 0))
            self.assertEqual(struct.unpack_from('<8I', raw, 48), (29, 4, 30, 4, 27, 4, 26, 4))
            subprocess.run(['./test', '--reference'], input=raw, cwd=tmp, check=True, timeout=10)

    def test_efi_positive_and_negative_are_not_interchangeable(self):
        for mode, result in route.LINES.items():
            data = b'BdsDxe: starting Boot0001\r\n'+result+b'\r\nBdsDxe: starting Boot0000'
            route.check_console(data, mode)
            for bad in (data + result, data.split(result)[0], data.replace(result, route.LINES['on' if mode == 'off' else 'off']),
                        data.split(b'\r\nBdsDxe:')[0], data + b'MARKER ARMED'):
                with self.subTest(mode=mode), self.assertRaises(ValueError):
                    route.check_console(bad, mode)

    def test_no_combination_with_mask_clear_or_field_fault(self):
        for flags in ({}, {'snapshot': True, 'mask': True}, {'snapshot': True, 'mask': True, 'dwell': True},
                      {'snapshot': True, 'clear': True}, {'snapshot': True, 'fault': 'group'}):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                assemble(Path('.'), probe=True, wake=True, route=True, **flags)

    def test_require_group_read_but_no_group_or_timer_write(self):
        def read(offset, data=0):
            return (f'gicv3_redist_read GICv3 redistributor 0x0 read: offset {offset:#x} data {data:#x} '
                    f'size {8 if offset == 8 else 4} secure 0\n').encode()
        group = read(0x10080)
        ctlr = b'gicv3_dist_read GICv3 distributor read: offset 0x0 data 0x50 size 4 secure 0\n'
        typer = b'gicv3_dist_read GICv3 distributor read: offset 0x4 data 0x37a0008 size 4 secure 0\n'
        dist = ctlr + typer
        pending = read(0x10200, 1 << 27)
        ctl = b'arm_gt_ctl_write gt_ctl_write: timer 1 value 0x1\n'
        log = (b'arm_gt_cval_write gt_cval_write: timer 1 value 0x0\n' + ctl +
               b'gicv3_redist_set_irq GICv3 redistributor 0x0 interrupt 27 level changed to 1\n' +
               read(8, 0x1000011) + read(0x14, 6) + read(0x14, 4).replace(b'read', b'write') + read(0x14) +
               read(0x10c04) + read(0x10100) + pending + read(0x10300) + group + dist)
        args = route.CASES['due']
        check_samples(log, *args, route=True)
        for bad in (log.removesuffix(dist), log+dist, log.replace(dist, dist.replace(b'read', b'write')),
                    log.removesuffix(typer), log.replace(dist, typer+ctlr), log.replace(b'0x37a0008', b'0x37a0408'),
                    log.replace(typer, typer.replace(b'size 4', b'size 8')),
                    log.replace(group, b''), log + ctl, log + group, log.replace(group, group.replace(b'read', b'write')),
                    log + read(0x10280, 1 << 27).replace(b'read', b'write'), log.replace(pending, read(0x10200))):
            with self.assertRaises(ValueError):
                check_samples(bad, *args, route=True)

    def test_two_state_separates_secure_fixture_and_nonsecure_observations(self):
        def io(offset, val, *, secure, write=False):
            op = 'write' if write else 'read'
            return (f'gicv3_redist_{op} GICv3 redistributor 0x0 {op}: offset {offset:#x} data {val:#x} '
                    f'size {8 if offset == 8 else 4} secure {secure}\n').encode()
        p27, p28 = 1 << 27, 1 << 28
        setup = b''.join(io(o, n, secure=1, write=w) for o, n, w in (
            (0x14, 6, False), (0x14, 4, True), (0x14, 0, False), (0x10200, p28, True),
            (0x10080, p27, True), (0x10080, p27, False), (0x10200, p28, False)))
        timer = (b'arm_gt_cval_write gt_cval_write: timer 1 value 0x0\n'
                 b'arm_gt_ctl_write gt_ctl_write: timer 1 value 0x1\n'
                 b'gicv3_redist_set_irq GICv3 redistributor 0x0 interrupt 27 level changed to 1\n')
        ns = b''.join(io(o, n, secure=0) for o, n in (
            (8, 0x1000011), (0x14, 0), (0x10c04, 0), (0x10100, 0),
            (0x10200, p27), (0x10300, 0), (0x10080, 0)))
        dist = (b'gicv3_dist_read GICv3 distributor read: offset 0x0 data 0x10 size 4 secure 0\n'
                b'gicv3_dist_read GICv3 distributor read: offset 0x4 data 0x37a0408 size 4 secure 0\n')
        log = setup + timer + ns + dist
        args = route.CASES['two-state']
        check_samples(log, *args, route=True)
        for bad in (log.replace(b'secure 1', b'secure 0'), log.replace(b'secure 0', b'secure 1'),
                    log.replace(io(0x10200, p28, secure=1), b''), log.replace(b'0x37a0408', b'0x37a0008'),
                    log.replace(ns, ns.replace(b'0x8000000', b'0x18000000')),
                    log.replace(io(0x10080, 0, secure=0), io(0x10080, p27, secure=0))):
            with self.assertRaises(ValueError):
                check_samples(bad, *args, route=True)

    def test_route_pair_order_and_full_frame(self):
        raw = bytearray(STRIDE*64)
        for y in range(64):
            for x in range(64):
                if not (x ^ y) & 8:
                    struct.pack_into('<I', raw, y*STRIDE+x*4, 0xffffffff)
        masks = ['0010000000010100', '0000100000001000', '1000010010010001', '0100000000000010']
        self.assertEqual(route.masks('matrix'), masks)
        for i, bits in enumerate(['10101010', '00001010', '0001000000000000', *masks]):
            start = (84, 264, 444, 84, 424, 84, 424)[i]
            top = (0, 0, 0, 20, 20, 40, 40)[i]
            for y in range(top, top+16):
                if i == 0:
                    struct.pack_into('<16I', raw, y*STRIDE+64*4, *([0xff00ff00]*16))
                for x, b in enumerate(bits):
                    color = 0xffffffff if b == '1' else 0xff0000ff
                    struct.pack_into('<16I', raw, y*STRIDE+(start+20*x)*4, *([color]*16))
        opts = dict(bits_row='10101010', dist_bits='00001010', typer_bits='0001000000000000')
        verify_tiles(raw, 0xff00ff00, route_masks=masks, **opts)
        for change in ({'dist_bits': '01010000'}, {'typer_bits': None}, {'typer_bits': '0001000000100000'}):
            with self.assertRaises(ValueError):
                verify_tiles(raw, 0xff00ff00, route_masks=masks, **(opts | change))
        for bad in (masks[::-1], masks[1:], [m[::-1] for m in masks], None):
            with self.assertRaises(ValueError):
                verify_tiles(raw, 0xff00ff00, route_masks=bad, **opts)
        for y, x in ((55, 400), (55, 423), (55, 740), (55, 2879), (15, 420), (15, 443), (15, 760)):
            buf = raw.copy()
            buf[y*STRIDE+x*4] = 1
            with self.assertRaises(ValueError):
                verify_tiles(buf, 0xff00ff00, route_masks=masks, **opts)

    def test_prior_dwell_and_separate_menu_required(self):
        source = f'''[boot]
timeout = -1
default = "cpu-features"
[kits]
autoload = false
[[driver]]
path = "Payloads/DwellMarker.efi"
[[entry]]
id = "timer-dwell"
title = "{field.DWELL.title}"
path = "Payloads/timer-dwell.macho"
args = "window-auto=0"
confirm = "{field.DWELL_CONFIRM}"
[[entry]]
id = "cpu-features"
'''
        cfg = tomllib.loads(field.menu(source, field.ROUTE))
        self.assertEqual(cfg['entry'][0]['confirm'], field.ROUTE_CONFIRM)
        self.assertEqual(cfg['driver'], [{'path': 'Payloads/RouteMarker.efi'}])
        self.assertEqual(field.ROUTE.files & field.DWELL.files, {field.usb.ACTIVE})
        self.assertEqual(field.ROUTE.switch.prior_count, 47)
        with self.assertRaises(ValueError):
            field.menu(source.replace(field.DWELL_CONFIRM, 'unexpected'), field.ROUTE)
        live = field.usb.load('evidence/denali-timer-dwell-live.json')
        live['masked_pending_27'] = '11111110'
        with patch.object(field.usb, 'load', return_value=live), patch.object(route, 'verify_capture') as verify:
            with self.assertRaises(ValueError):
                field.verify_capture(Path('.'), field.ROUTE)
            verify.assert_not_called()
