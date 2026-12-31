"""Public fixtures and private test directories only. Never opens a device or a guest."""
import binascii
import hashlib
import json
import struct
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import denali_interval as interval
import denali_interval_bundle as bundle
import denali_interval_control as control
import denali_interval_layout as layout
import denali_interval_pins as pins
import denali_interval_tcg as tcg
import denali_interval_usb as deploy
import denali_timer_clear_active_usb as usb
from r0 import sha

DOC = json.loads(deploy.CANDIDATE.read_bytes())
TRACE = ROOT/'evidence/denali-interval-tcg.json'
SIM = json.loads(TRACE.read_bytes())
CONTROL = DOC['control']['interval']


def digest(item, *, ordered=False):
    return hashlib.sha256((json.dumps(item, indent=2, sort_keys=not ordered)+'\n').encode()).hexdigest()


class Interval(unittest.TestCase):
    def test_lineage(self):
        self.assertEqual(deploy.PIN, sha(deploy.CANDIDATE))
        self.assertEqual(sha(TRACE), DOC['tcg_sha256'])
        self.assertEqual(sha(ROOT/'evidence/denali-cache-counts-live.json'), DOC['observed_predecessor_sha256'])
        self.assertEqual(sha(ROOT/'evidence/denali-cache-counts-usb.json'), DOC['prior_usb_sha256'])
        self.assertEqual(sha(ROOT/'evidence/denali-lockdown-tcg.json'), SIM['prior_reference_sha256'])
        self.assertEqual(sha(ROOT/'tools/denali_interval_tcg.py'), SIM['tool_sha256'])
        for path, pin in DOC['inputs'].items():
            self.assertEqual(sha(ROOT/path), pin, path)
        release = DOC['manifest']
        self.assertEqual(digest(release, ordered=True), deploy.MANIFEST)
        self.assertEqual(deploy.MANIFEST, DOC['manifest_sha256'])
        self.assertEqual(digest(DOC['control'], ordered=True), bundle.CONTROL_PIN)
        self.assertEqual(release['control'], bundle.CONTROL_PIN)
        self.assertEqual(set(release['files']), bundle.FILES)
        self.assertEqual(release['files'][bundle.PAYLOAD+bundle.DRIVER], bundle.EFI)
        self.assertEqual(release['files'][bundle.PAYLOAD+bundle.STEM], pins.IMAGE)
        self.assertEqual(release['files'][bundle.PAYLOAD+bundle.STEM+'.trustcache'], layout.STOCK)
        self.assertEqual(release['layout']['steps'], [48, *range(126, 136), 49])
        self.assertEqual(set(release['layout']['shared_objects']), {'arm_vm_init', 'machine_routines', 'return'})
        self.assertEqual(DOC['manual_entry'], bundle.TITLE)
        self.assertEqual((DOC['manual_key'], DOC['default_entry'], DOC['timeout']), ('M', 'cpu-features', -1))
        self.assertEqual(DOC['prior_count'], deploy.SWITCH.prior_count)
        self.assertEqual(DOC['offline_rehearsal']['result_count'], 130)
        self.assertEqual(len(pins.CHECKS), DOC['code_blocks'])
        self.assertEqual(len({o for o, _, _ in pins.CHECKS}), 55)
        self.assertEqual(pins.CHECKS[3][0], 0x4b9b5d8)
        self.assertEqual(pins.CHECKS[0][0], 0x529430c)
        self.assertFalse(release['field_runtime'] or release['usb_staged'] or release['layout']['s049_returns'])
        for item in (SIM, DOC, release):
            self.assertFalse(item['install_ready'] or item['erase_authorized'])
        self.assertFalse(SIM['surface_executed'] or DOC['surface_executed'])

    def test_two_gates(self):
        for key, pin in (('field', bundle.EARLY_PIN), ('window', bundle.WINDOW_PIN)):
            self.assertEqual(SIM[key]['verified_sha256'], pin)
            self.assertEqual(digest(SIM[key]['result']), pin)
        f, w = (SIM[k]['result'] for k in ('field', 'window'))
        self.assertEqual(f['image'], pins.IMAGE)
        self.assertEqual(w['image'], layout.WIN_IMAGE)
        self.assertNotEqual(f['image'], w['image'])
        self.assertNotEqual(f['qemu_pid'], w['qemu_pid'])
        self.assertEqual(f['normalized_efi'] | {tcg.KEY: w['image']}, w['normalized_efi'])
        self.assertEqual(f['filtered_pcs'], list(map(hex, pins.PCS)))
        self.assertNotIn('interval', f)
        self.assertEqual((w['prelude_records'], w['filtered_records'], w['verified_pixels']), (423, 531, 16384))
        late = w['interval']
        self.assertEqual(late['events'], tcg.order())
        self.assertEqual(late['steps'], [48, *range(126, 136), 49])
        self.assertEqual(late['draw_returns'], [1]*12)
        self.assertEqual(late['queries'], [[48, 7, 7, 50]]+[[50, 7, 7, 50]]*8+[[50, 7, 0, 50]]*2+[[49, 7, 0, 50]])
        self.assertNotIn(50, late['steps'])
        self.assertTrue(late['lock_return_pc_seen'])
        self.assertFalse(late['s49_return_pc_seen'])
        self.assertEqual(late['events'][-1], tcg.STOP)
        self.assertEqual([n for n in late['events'] if n.startswith('s') and n[1:2].isdigit()],
                         [f's{n}.return' for n in (48, *range(126, 136))])
        self.assertEqual(late['events'][late['events'].index(tcg.ALLOC):][:4],
                         [tcg.ALLOC, 'alloc.return', tcg.REPLACE, 'stack.return'])
        self.assertFalse(set(late['events']) & {'s49.return', '_kernel_do_post', '_bsd_init', '_PE_lockdown_iokit'})

    def test_wide_el1(self):
        rows = []
        for i, case in enumerate(CONTROL['cases']):
            words = case['words']
            line = [4, i, case['step'], int(bool(words)), *(words or [0]*3), case['bank'], case['glyph'], *case['tiles']]
            rows.append(''.join(f'{value:08x}' for value in line))
            if not words:
                continue
            self.assertEqual(interval.packet(*words)['step'], case['step'])
            with self.assertRaises(ValueError):
                interval.counts.packet(*words)
            for bit in range(96):
                bad = words.copy()
                bad[bit//32] ^= 1 << (bit % 32)
                with self.subTest(case=i, bit=bit), self.assertRaises(ValueError):
                    interval.packet(*bad)
        raw = ('\n'.join(rows)+'\n').encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), CONTROL['uart'])
        self.assertEqual(control.verify(raw), CONTROL['cases'])
        for pos in (0, 8, 16, 24, 32, 56, 64, 72, 80, 88, 96, 104):
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                control.verify(raw[:pos]+(b'1' if raw[pos] != 49 else b'2')+raw[pos+1:])
        for head in (0xff7d, 0xff88, 0xff31, 0xff32, 0xef7e, 0xf97e):
            first = 0xd2bb0201
            crc = binascii.crc_hqx(struct.pack('<IIH', first, 0, head), 65535)
            with self.assertRaises(ValueError):
                interval.packet(first, 0, head << 16 | crc)

    def test_label_and_tags(self):
        anchors = ((138, 16), (1482, 16), (2778, 16))
        for case in CONTROL['cases'][:10]:
            words = case['words']
            colors = {138: (32, 224, 64), 2778: (208, 64, 255)}
            colors.update({2808+i*20: colors[138] for i in range(4)})
            for n in range(96):
                bit = (words[n//32] >> (n % 32)) & 1
                colors[138+24*(1+n+n//8+n//32)] = (0, 224, 255) if bit else (255, 176, 32)

            def sample(x, y, colors=colors):
                return next((colors[k] for k in range(x-5, x+6) if k in colors), (0, 0, 0))

            result = interval.decode(sample, anchors, f'S{case["step"]}')
            self.assertEqual(result['words'], words)
            self.assertTrue(result['label_matches'])
            self.assertFalse(interval.decode(sample, anchors, 'S050')['label_matches'])
            with patch.dict(colors, {2868: (178, 64, 64)}), self.assertRaises(ValueError):
                interval.decode(sample, anchors, 'S048')

    def test_lower_grid(self):
        buf = bytearray(64*3200)
        glyphs = {ch: rows for rows, ch in tcg.gop.font().items()}
        for y in range(32):
            for x in range(96):
                ink = 2 <= y < 30 and x % 24 < 20 and glyphs['S049'[x//24]][(y-2)//4] & (16 >> (x//4 % 6))
                struct.pack_into('<I', buf, y*3200+x*4, 0xffffffff if ink else 0xff000000)
            for x in range(384, 800):
                value = (0xffffffff if x % 64 < 32 else 0) if x < 640 else (0xff20e040 if x % 16 < 12 else 0xff000000)
                struct.pack_into('<I', buf, (32+y)*3200+x*4, value)
        self.assertEqual(tcg.pixels(buf), 16384)
        for x in (384, 639, *range(640, 800, 16), 795, 799):
            pos = 63*3200+x*4
            buf[pos] ^= 1
            with self.subTest(x=x), self.assertRaises(ValueError):
                tcg.pixels(buf)
            buf[pos] ^= 1


class Usb(unittest.TestCase):
    def test_deployed_receipt(self):
        def evidence(tag):
            return ROOT/f'evidence/denali-{tag}-usb.json'

        stage = json.loads(evidence('lock-interval').read_bytes())
        self.assertEqual(sha(evidence('lock-interval')), '5b43d145b5563d2a8e7863c0fa1f3374e82429b842e2ea563d1ee21c8e90c85d')
        self.assertEqual(stage['deployment_tool_sha256'], sha(Path(deploy.__file__)))
        self.assertEqual(stage['candidate_sha256'], deploy.PIN)
        self.assertEqual(stage['manifest_sha256'], deploy.MANIFEST)
        self.assertEqual(stage['prior_live_sha256'], interval.LIVE)
        self.assertEqual(stage['prior_usb_sha256'], sha(evidence('cache-counts')))
        self.assertEqual(stage['transfer']['exit'], 0)
        self.assertEqual(stage['volume'], usb.VOLUME)
        self.assertFalse(stage['install_ready'] or stage['erase_authorized'] or stage['offline_package']['space_gate_relaxed'])
        for key in ('manual_entry', 'manual_key', 'default_entry', 'timeout'):
            self.assertEqual(stage[key], DOC[key])
        binding = stage['attachment']
        for key in ('single_reserved_attachment', 'new_session', 'new_device_interface_and_media_ids',
                    'matched_serial_vendor_product_port_and_topology'):
            self.assertIs(binding[key], True)
        self.assertFalse(binding['forced_unmount'] or binding['usb_reset'])
        self.assertNotEqual(binding['attachment_sha256'], deploy.RESERVED)
        # Preserve insertion order when reconstructing each private receipt from public fixtures.
        before = json.loads(evidence('method-fix').read_bytes())['new_sha256']
        for tag, switch in (('return-code', usb.RETURN_CODE), ('cache-counts', usb.CACHE_COUNTS),
                            ('lock-interval', deploy.SWITCH)):
            row = json.loads(evidence(tag).read_bytes())
            overlay, fields = row['overlay_sha256'], row['receipt_fields']
            self.assertEqual(set(overlay) & set(before), {usb.ACTIVE})
            self.assertEqual(row['usb_rollback'], switch.backup)
            self.assertEqual(row['rollback_sha256'], before[usb.ACTIVE])
            after = before | overlay | {switch.backup: before[usb.ACTIVE]}
            self.assertNotIn(switch.pending, after)
            receipt = {'before_sha256': before, 'read_only_remount_sha256': after} | fields
            self.assertEqual(digest(receipt, ordered=True), row['receipt_sha256'])
            if tag == 'cache-counts':
                self.assertEqual(row['receipt_sha256'], stage['prior_receipt_sha256'])
            if tag == 'lock-interval':
                self.assertEqual(overlay, DOC['manifest']['files'])
                self.assertEqual((len(before), len(after), sum(after[k] == v for k, v in before.items())), (125, 130, 124))
                self.assertEqual((row['prior_count'], row['read_only_verified'], row['unchanged_nonmenu']), (125, 130, 124))
                self.assertEqual((fields['volume_uuid'], fields['whole_bytes']), (usb.UUID, usb.SIZE))
                self.assertEqual(Path(fields['local_rollback']).name, Path(switch.backup).name)
                self.assertEqual(Path(fields['local_rollback']).parent.parent, Path(row['receipt']).parent)
                for record in (row, fields):
                    self.assertIs(record['ejected'], True)
                    self.assertIs(record['hardware_execution'], False)
                    self.assertIs(record['internal_media_modified'], False)
            before = after

    def test_attachment(self):
        identity = {'USB Vendor Name': 'SanDisk', 'USB Product Name': 'Cruzer Force', 'locationID': 0x01120000,
                    'idVendor': 0x0781, 'idProduct': 0x557d, 'IOObjectClass': 'IOUSBHostDevice', 'bDeviceClass': 0}
        prior = {'identity': identity | {'serial_match': hashlib.sha256(b'test').hexdigest()},
                 'entry': 1, 'session': 2, 'media_ids': [3, 4], 'interface': 5}
        disk = {'IOObjectClass': 'IOMedia', 'Whole': True, 'Leaf': False, 'Content': 'FDisk_partition_scheme',
                'Size': usb.SIZE, 'Removable': True, 'Ejectable': True, 'BSD Name': 'disk8', 'IORegistryEntryID': 8}
        part = disk | {'Whole': False, 'Leaf': True, 'Content': 'DOS_FAT_32', 'Size': 30764171264,
                       'BSD Name': 'disk8s1', 'IORegistryEntryID': 9}
        rest = [{'IOObjectClass': k} for k in ('IOUSBMassStorageDriver', 'IOBlockStorageDriver')]
        interface = {'IOObjectClass': 'IOUSBHostInterface', 'IORegistryEntryID': 10}
        leaf = identity | {'USB Serial Number': 'test', 'kUSBSerialNumberString': 'test', 'sessionID': 6,
                           'IORegistryEntryID': 7, 'IORegistryEntryChildren': [interface, *rest, disk, part]}
        self.assertEqual(deploy.binding([leaf], prior, 'disk8', 'disk8s1')['interface'], 10)
        for change in ({'sessionID': 2}, {'IORegistryEntryID': 5}, {'locationID': 0}, {'USB Serial Number': 'other'},
                       {'IORegistryEntryChildren': [interface | {'IORegistryEntryID': 8}, *rest, disk, part]},
                       {'IORegistryEntryChildren': [interface, *rest, disk, part | {'Size': 1}]}):
            with self.assertRaises(ValueError):
                deploy.binding([leaf | change], prior, 'disk8', 'disk8s1')

    def test_private_transfer_and_refusals(self):
        for mode in ('ok', 'busy', 'missing', 'stale', 'disconnect', 'unmount', 'readback'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
                work = Path(folder).resolve()
                root = work/'test-volume'
                overlay = work/'overlay'
                for d in (root, overlay):
                    (d/bundle.PAYLOAD).mkdir(parents=True)
                old = {}
                new = {}
                for name in (usb.ACTIVE, *(f'file{i}' for i in range(124))):
                    (root/name).write_bytes(name.encode())
                    old[name] = sha(root/name)
                for name in bundle.FILES:
                    (overlay/name).write_bytes(('new '+name).encode())
                    new[name] = sha(overlay/name)
                if mode == 'stale':
                    (root/usb.ACTIVE).write_bytes(b'other')
                stack.enter_context(patch.multiple(deploy, WORK=work, ROOT=work))
                stack.enter_context(patch.object(deploy, 'inputs', return_value=(old, new)))
                stack.enter_context(patch.object(deploy, 'predecessor', return_value={}))
                stack.enter_context(patch.object(deploy, 'idle', side_effect=ValueError('busy') if mode == 'busy' else None))
                stack.enter_context(patch.object(deploy.shutil, 'disk_usage', return_value=SimpleNamespace(free=20 << 30)))
                current = stack.enter_context(patch.object(deploy, 'current', return_value={'session': 6}))
                if mode == 'disconnect':
                    current.side_effect = [{'session': 6}, {'session': 6}, {'session': 7}]
                stack.enter_context(patch.object(usb, 'MOUNT', root))
                stack.enter_context(patch.object(usb, 'mounted', return_value=root.stat().st_dev))
                stack.enter_context(patch.object(usb, 'find_target', return_value=('disk8', 'disk8s1'),
                                                 side_effect=ValueError('missing') if mode == 'missing' else None))
                actions = []

                def disk(*args, mode=mode, root=root, actions=actions):
                    actions.append(args)
                    if mode == 'unmount':
                        raise ValueError('unmount refused')
                    if mode == 'readback' and len(actions) == 6:
                        (root/usb.ACTIVE).write_bytes(b'corrupt')
                    return b''

                stack.enter_context(patch.object(usb, 'disk', side_effect=disk))
                receipt = work/'usb-readback.json'
                if mode == 'ok':
                    deploy.deploy()
                    self.assertEqual(actions, [('unmount', 'disk8s1'), ('mount', 'readOnly', 'disk8s1'),
                                     ('unmount', 'disk8s1'), ('mount', 'disk8s1'), ('unmount', 'disk8s1'),
                                     ('mount', 'readOnly', 'disk8s1'), ('eject', 'disk8')])
                    record = json.loads(receipt.read_bytes())
                    self.assertEqual(record['read_only_remount_sha256'], old | new | {deploy.SWITCH.backup: old[usb.ACTIVE]})
                    self.assertEqual(sha(root/deploy.SWITCH.backup), old[usb.ACTIVE])
                    self.assertFalse(record['hardware_execution'] or record['internal_media_modified'])
                else:
                    with self.assertRaises(ValueError):
                        deploy.deploy()
                    self.assertFalse(receipt.exists())
                    self.assertNotIn(('eject', 'disk8'), actions)
                    if mode != 'readback':
                        self.assertFalse((root/deploy.SWITCH.backup).exists())
                        self.assertFalse((root/bundle.PAYLOAD/bundle.STEM).exists())
                    if mode in ('busy', 'missing', 'disconnect'):
                        self.assertEqual(actions, [])
                if mode in ('busy', 'missing'):
                    self.assertFalse(list(work.glob('attachment-*.json')))
                else:
                    self.assertEqual(len(list(work.glob('attachment-*.json'))), 1)
                    before = list(actions)
                    with self.assertRaisesRegex(ValueError, 'already used'):
                        deploy.deploy()
                    self.assertEqual(actions, before)
