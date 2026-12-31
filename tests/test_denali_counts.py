"""Public fixtures only. No discovery of devices or private build trees."""
import binascii
import copy
import hashlib
import json
import plistlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import denali_counts as counts
import denali_counts_bundle as bundle
import denali_counts_control as control
import denali_counts_gop as gop
import denali_counts_pins as pins
import denali_counts_usb as deploy
import denali_timer_clear_active_usb as usb
import denali_vm_tcg as vm
from denali_ec0_control import checksum
from r0 import sha


def evidence(tag):
    return ROOT/f'evidence/denali-{tag}.json'


def load(tag):
    return json.loads(evidence(tag).read_bytes())


def digest(value, *, ordered=False):
    return hashlib.sha256((json.dumps(value, indent=2, sort_keys=not ordered)+'\n').encode()).hexdigest()


CANDIDATE = load('cache-counts-candidate')
SIM = load('counts-tcg')
PACKETS = SIM['c2']['guests']['appended']['packets']


class Counts(unittest.TestCase):
    def test_gates(self):
        manifest = CANDIDATE['manifest']
        self.assertEqual(digest(manifest, ordered=True), deploy.MANIFEST)
        self.assertEqual(CANDIDATE['manifest_sha256'], deploy.MANIFEST)
        self.assertEqual(CANDIDATE['observed_predecessor_sha256'], sha(evidence('return-code-live')))
        self.assertEqual(CANDIDATE['prior_usb_evidence_sha256'], sha(evidence('return-code-usb')))
        self.assertEqual(manifest['prior'], load('return-code-usb')['receipt_sha256'])
        self.assertEqual(CANDIDATE['tcg_sha256'], sha(evidence('counts-tcg')))
        self.assertEqual(manifest['control'], digest(CANDIDATE['control'], ordered=True))
        self.assertEqual(manifest['early_vm'], digest(CANDIDATE['early_vm'], ordered=True))
        self.assertEqual(manifest['sim'], digest(SIM['c2']['guests']))
        self.assertEqual(manifest['gop'], digest(SIM['window']['result']))
        self.assertEqual(CANDIDATE['early_vm']['filtered_pcs'], list(map(hex, pins.PCS)))
        self.assertEqual(CANDIDATE['early_vm']['fileset_sha256'], pins.IMAGE)
        self.assertEqual(CANDIDATE['unchanged_runtime_object_sha256'], counts.live.TRUST_OBJECT)
        self.assertEqual(set(manifest['files']), bundle.FILES)
        self.assertEqual(manifest['files'][bundle.PAYLOAD+bundle.STEM], pins.IMAGE)
        self.assertEqual(manifest['files'][bundle.PAYLOAD+bundle.DRIVER], bundle.EFI)
        self.assertEqual(manifest['files'][bundle.PAYLOAD+bundle.STEM+'.trustcache'], gop.span.CACHE)
        self.assertEqual(len({pins.IMAGE, SIM['window']['result']['image'], SIM['c2']['fileset_sha256']}), 3)
        self.assertEqual([CANDIDATE[k] for k in ('default_entry', 'timeout', 'manual_key')], ['cpu-features', -1, 'M'])
        self.assertEqual(CANDIDATE['manual_entry'], bundle.TITLE)
        for item in (CANDIDATE, SIM, manifest):
            self.assertFalse(item['install_ready'] or item['erase_authorized'])
        self.assertFalse(manifest['field_runtime'] or manifest['usb_staged'] or CANDIDATE['surface_executed'])
        self.assertEqual(manifest['layout']['call_sites_including_excluded_next'][-8:], [46, '_kernel_startup_initialize_upto',
                         47, '_OSKextRemoveKextBootstrap', 48, '_machine_lockdown', 49, '_PE_lockdown_iokit'])
        self.assertEqual(len(pins.CHECKS), CANDIDATE['code_blocks'])
        self.assertEqual(len({v[0] for v in pins.CHECKS}), len(pins.CHECKS))
        for off, n, pin in pins.CHECKS:
            self.assertTrue(0 < off < off+n <= 0x8804000 and len(pin) == 64)
        layout = manifest['layout']
        self.assertEqual(layout['retained']['_bootstrap_pagetables'], ['__DATA_CONST', '0xdd7000', 65536])
        self.assertEqual(layout['display_tables_pa'], [hex(0x880004000+0xdd7000+i*4096) for i in (6, 7, 8)])
        for _, addr, size in layout['retained'].values():
            for base, length in layout['excluded'].values():
                self.assertTrue(int(addr, 16)+size <= int(base, 16) or int(addr, 16) >= int(base, 16)+int(length, 16))
        with self.assertRaises(ValueError):
            vm.capture(None, None, None, counts_probe=True)

    def test_record(self):
        self.assertEqual([p['step'] for p in PACKETS], [111, 54, 59, 46, 47, 48, 49])
        self.assertEqual(SIM['c2']['guests']['omitted']['packets'], [])
        self.assertEqual(SIM['c2']['guests']['omitted']['endpoint'], 'panic')
        self.assertEqual(SIM['c2']['guests']['appended']['endpoint'], 'S049')
        for packet in PACKETS[3:]:
            words = packet['words']
            self.assertEqual(counts.packet(*words), {k: v for k, v in packet.items() if k not in ('words', 'bank_fnv32')})
            self.assertEqual([packet[k] for k in ('static', 'engineering', 'init', 'loaded', 'result_u32')], [2, 1, True, True, 0])
            self.assertEqual(checksum(words, packet['phase']), packet['bank_fnv32'])
            for n in range(96):
                bad = words.copy()
                bad[n//32] ^= 1 << (n % 32)
                with self.subTest(step=packet['step'], bit=n), self.assertRaises(ValueError):
                    counts.packet(*bad)
        for first, head in ((0xd1abffff, 0xff2e), (0xd2b30201, 0xff31), (0xd2bb0201, 0xf931),
                            (0xd2bb0201, 0xff2d), (0xd2bb0201, 0xff32), (0xd2bb0201, 0xef30)):
            crc = binascii.crc_hqx(struct.pack('<IIH', first, 0, head), 65535)
            with self.assertRaises(ValueError):
                counts.packet(first, 0, head << 16 | crc)
        with self.assertRaises(ValueError):
            counts.packet(words[0], False, words[2])

    def test_controls(self):
        doc = CANDIDATE['control']
        self.assertEqual(tuple(doc['cases']), control.CASES)
        lines = []
        for i, case in enumerate(control.CASES):
            row = doc['cases'][case]
            words = row['words'] if row else [0]*3
            fnv = row['bank_fnv32'] if row else checksum([], 0)
            lines.append(''.join(f'{v:08x}' for v in [4, i, int(bool(row)), *words, fnv]))
        raw = ('\n'.join(lines)+'\n').encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), doc['uart'])
        self.assertEqual(control.verify(raw), doc['cases'])
        self.assertIsNone(doc['cases']['saturated']['static'])
        self.assertEqual(doc['cases']['called-empty']['static'], 0)
        self.assertFalse(doc['cases']['called-empty']['loaded'])
        self.assertEqual(doc['cases']['not-called-error']['result_u32'], 0xdc008017)
        for broken in (raw[57:], b'00000008'+raw[8:], raw[:-9]+b'00000000\n'):
            with self.assertRaises(ValueError):
                control.verify(broken)

    def test_photo(self):
        anchors = [(138, 16), (1482, 16), (2778, 16)]
        for case, packet in [('loads', PACKETS[0]), ('counts', PACKETS[-1]),
                             ('counts', CANDIDATE['control']['cases']['not-called-error']),
                             ('old', load('return-code-live')['record'])]:
            colors = {138: (32, 224, 64), 2778: (208, 64, 255)}
            for n in range(96):
                bit = (packet['words'][n//32] >> (n % 32)) & 1
                colors[138+24*(1+n+n//8+n//32)] = (0, 220, 255) if bit else (255, 176, 32)
            for i in range(4):
                colors[2808+20*i] = colors[138] if packet['phase'] & (1 << i) else (176, 64, 64)

            def sample(x, y, colors=colors):
                center = min(colors, key=lambda k: abs(x-k))
                return colors[center] if abs(x-center) < 8 and abs(y-16) < 13 else (0, 0, 0)

            label = f'S{packet["step"]:03d}'
            if case == 'old':
                with self.assertRaises(ValueError):
                    counts.decode(sample, anchors, label)
                continue
            result = counts.decode(sample, anchors, label)
            self.assertEqual(result['kind'], case)
            self.assertEqual(result['words'], packet['words'])
            self.assertTrue(result['label_matches'])
            self.assertFalse(counts.decode(sample, anchors, 'S050')['label_matches'])
            for key, color in ((162, (0, 0, 0)), (2868, (170, 65, 65)), (2778, (70, 70, 70))):
                with patch.dict(colors, {key: color}), self.assertRaises(ValueError):
                    counts.decode(sample, anchors, label)

    def test_narrow_frame(self):
        window = SIM['window']['result']
        self.assertEqual(window['queries'], [[46, 7, 7, 50], [47, 7, 7, 50], [48, 7, 7, 50], [49, 7, 0, 50]])
        self.assertEqual(window['filtered_records'], 250)
        self.assertEqual(window['verified_pixels'], 11264)
        self.assertEqual(window['image'], gop.IMAGE)
        self.assertEqual(len({window['qemu_pid'], *(v['pid'] for v in SIM['c2']['guests'].values())}), 3)
        frame = bytearray(64*3200)
        font = {ch: rows for rows, ch in gop.font().items()}
        for y in range(32):
            for x in range(96):
                ink = 2 <= y < 30 and x % 24 < 20 and font['S049'[x//24]][(y-2)//4] & (16 >> (x//4 % 6))
                struct.pack_into('<I', frame, 3200*y+4*x, 0xffffffff if ink else 0xff000000)
            for col in range(4, 8):
                start = (y+32)*3200+4*(128+64*col)
                frame[start:start+128] = b'\xff'*128
        self.assertEqual(gop.pixels(frame), window['verified_pixels'])
        for pos in (0, 31*3200+95*4, 32*3200+4*384, 63*3200+4*639):
            frame[pos] ^= 1
            with self.assertRaises(ValueError):
                gop.pixels(frame)
            frame[pos] ^= 1


class Usb(unittest.TestCase):
    def test_deployed_receipt(self):
        stage = load('cache-counts-usb')
        prior = load('return-code-usb')
        switch = usb.CACHE_COUNTS
        self.assertEqual(stage['candidate_sha256'], sha(evidence('cache-counts-candidate')))
        self.assertEqual(stage['manifest_sha256'], deploy.MANIFEST)
        self.assertEqual(stage['prior_usb_sha256'], sha(evidence('return-code-usb')))
        self.assertEqual(stage['prior_receipt_sha256'], prior['receipt_sha256'])
        self.assertEqual(stage['volume'], usb.VOLUME)
        for key in ('manual_entry', 'manual_key', 'default_entry', 'timeout'):
            self.assertEqual(stage[key], CANDIDATE[key])
        connection = stage['reconnect']
        self.assertEqual((connection['initial_published_media'], connection['new_iomedia_count']), (0, 2))
        for key in ('device_only_reenumeration', 'new_usb_session', 'same_serial_vendor_product_and_port',
                    'single_reserved_attachment'):
            self.assertIs(connection[key], True)
        for key in ('whole_hub_reset', 'direct_scsi_commands', 'forced_unmount', 'root_or_sudo_for_reconnect'):
            self.assertIs(connection[key], False)
        self.assertEqual(connection['attachment_sha256'],
                         '35e614a6f55c64d38274131ee38148cdfb6dffe7c43de3e97c7c663a53128140')
        preflight = stage['host_preflight']
        self.assertEqual((preflight['first_exit'], preflight['transfer_exit']), (1, 0))
        self.assertFalse(preflight['first_reserved_attachment'] or preflight['first_usb_transaction_started'] or
                         preflight['space_check_relaxed'])
        # Rebuild both private receipts in their original order. No local media or private data needed.
        base = load('method-fix-usb')['new_sha256']
        old = base | prior['overlay_sha256'] | {usb.RETURN_CODE.backup: base[usb.ACTIVE]}
        previous = {'before_sha256': base, 'read_only_remount_sha256': old} | prior['receipt_fields']
        self.assertEqual(digest(previous, ordered=True), stage['prior_receipt_sha256'])
        new = stage['overlay_sha256']
        self.assertEqual(new, CANDIDATE['manifest']['files'])
        self.assertEqual(set(old) & set(new), {usb.ACTIVE})
        self.assertEqual(stage['usb_rollback'], switch.backup)
        self.assertEqual(stage['rollback_sha256'], old[usb.ACTIVE])
        final = old | new | {switch.backup: old[usb.ACTIVE]}
        self.assertEqual((len(old), len(final), sum(final[k] == v for k, v in old.items())), (120, 125, 119))
        self.assertEqual((stage['prior_count'], stage['read_only_verified'], stage['unchanged_nonmenu']), (120, 125, 119))
        self.assertNotIn(switch.pending, final)
        fields = stage['receipt_fields']
        self.assertEqual((fields['volume_uuid'], fields['whole_bytes']), (usb.UUID, usb.SIZE))
        self.assertEqual(Path(fields['local_rollback']).name, Path(switch.backup).name)
        self.assertEqual(Path(fields['local_rollback']).parent.parent, Path(stage['receipt']).parent)
        for doc in (fields, stage):
            self.assertIs(doc['ejected'], True)
            self.assertIs(doc['hardware_execution'], False)
            self.assertIs(doc['internal_media_modified'], False)
        self.assertFalse(stage['install_ready'] or stage['erase_authorized'])
        receipt = {'before_sha256': old, 'read_only_remount_sha256': final} | fields
        self.assertEqual(digest(receipt, ordered=True), stage['receipt_sha256'])
        self.assertEqual(stage['receipt_sha256'], '69b475fbb5ab2d3c06cc517fbf0af878de55a5f2a80f748ae686e75a61bfd257')

    def test_binding(self):
        ident = {'USB Vendor Name': 'SanDisk', 'USB Product Name': 'Cruzer Force', 'locationID': 0x01120000,
                 'idVendor': 0x0781, 'idProduct': 0x557d, 'IOObjectClass': 'IOUSBHostDevice', 'bDeviceClass': 0}
        previous = {'identity': ident | {'serial_match': hashlib.sha256(b'fake').hexdigest()},
                    'session': 1, 'entry': 2, 'media_ids': [3, 4]}
        disk = {'IOObjectClass': 'IOMedia', 'Whole': True, 'Leaf': False, 'Content': 'FDisk_partition_scheme',
                'Size': usb.SIZE, 'Removable': True, 'Ejectable': True, 'BSD Name': 'disk8', 'IORegistryEntryID': 7}
        part = disk | {'Whole': False, 'Leaf': True, 'Content': 'DOS_FAT_32', 'Size': 30764171264,
                       'BSD Name': 'disk8s1', 'IORegistryEntryID': 8}
        kids = [{'IOObjectClass': k} for k in ('IOUSBHostInterface', 'IOUSBMassStorageDriver', 'IOBlockStorageDriver')]
        leaf = ident | {'USB Serial Number': 'fake', 'kUSBSerialNumberString': 'fake', 'sessionID': 5,
                        'IORegistryEntryID': 6, 'IORegistryEntryChildren': [*kids, disk, part]}
        self.assertEqual(deploy.identify([leaf], previous, 'disk8', 'disk8s1')['media_ids'], [7, 8])
        for roots in ([], [leaf, leaf], [leaf | {'sessionID': 1}], [leaf | {'IORegistryEntryID': 2}],
                      [leaf | {'locationID': 0}], [leaf | {'USB Serial Number': 'other', 'kUSBSerialNumberString': 'other'}],
                      [leaf | {'IORegistryEntryChildren': kids}], [leaf | {'IORegistryEntryChildren': [*kids, disk]}],
                      [leaf | {'IORegistryEntryChildren': [*kids, disk, part, part]}],
                      [leaf | {'IORegistryEntryChildren': [*kids, disk, part | {'IORegistryEntryID': 4}]}]):
            with self.assertRaises(ValueError):
                deploy.identify(roots, previous, 'disk8', 'disk8s1')
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp).resolve()
            identity = d/'previous.json'
            identity.write_text(json.dumps(previous))
            with patch.multiple(deploy, LEAF=identity, LEAF_PIN=sha(identity), WORK=d), \
                    patch.object(usb, 'identify'), patch.object(deploy.subprocess, 'check_output') as ioreg:
                # Even a fresh exact USB leaf can have a driver but no IOMedia after ejection.
                ioreg.return_value = plistlib.dumps([leaf | {'IORegistryEntryChildren': kids}])
                with self.assertRaisesRegex(ValueError, 'topology'):
                    deploy.bind_session('disk8', 'disk8s1')
                self.assertEqual(list(d.iterdir()), [identity])
                ioreg.return_value = plistlib.dumps([leaf])
                guard = deploy.bind_session('disk8', 'disk8s1')
                guard()
                with self.assertRaises(FileExistsError):
                    deploy.bind_session('disk8', 'disk8s1')
                moved = copy.deepcopy(leaf)
                moved['sessionID'] += 1
                ioreg.return_value = plistlib.dumps([moved])
                with self.assertRaises(ValueError):
                    guard()

    def test_no_media_cannot_reserve_or_mount(self):
        part = {'Content': 'DOS_FAT_32', 'VolumeName': usb.VOLUME, 'VolumeUUID': usb.UUID, 'DeviceIdentifier': 'disk8s1'}
        whole = {'OSInternal': False, 'Size': usb.SIZE, 'DeviceIdentifier': 'disk8', 'Partitions': [part]}
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp).resolve()
            old = {usb.ACTIVE: 'old'} | {str(n): 'old' for n in range(119)}
            inputs = (d, d/'overlay', old, dict.fromkeys(bundle.FILES, 'new'))
            for disks in ([], [whole | {'Partitions': []}], [whole | {'OSInternal': True}], [whole, whole],
                          [whole | {'Partitions': [part | {'VolumeUUID': 'different'}]}]):
                with (self.subTest(disks=disks), patch.object(deploy, 'inputs', return_value=inputs),
                      patch.object(usb, 'plist', return_value={'AllDisksAndPartitions': disks}) as listing,
                      patch.object(usb, 'disk', side_effect=AssertionError('device operation')),
                      patch.object(deploy, 'bind_session', side_effect=AssertionError('session reservation'))):
                    with self.assertRaisesRegex(ValueError, 'absent or ambiguous'):
                        usb.deploy(*inputs, usb.CACHE_COUNTS)
                    listing.assert_called_once_with('list', '-plist', 'external', 'physical')
                    self.assertEqual(list(d.iterdir()), [])

    def test_stage(self):
        switch = usb.CACHE_COUNTS
        self.assertEqual(switch.prior_count, 120)
        with patch.object(deploy, 'inputs', return_value=(None, None, {}, {})), \
                patch.object(usb, 'find_target', side_effect=AssertionError('device lookup')), self.assertRaises(ValueError):
            usb.deploy(None, None, {}, {'wrong': 1}, switch)
        with tempfile.TemporaryDirectory() as tmp, patch.object(usb, 'disk', side_effect=AssertionError('real USB')):
            root, local = [Path(tmp).resolve()/name for name in ('volume', 'overlay')]

            def make(folder, keys):
                for name in keys:
                    p = folder/name
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes((folder.name+name).encode())
                return {k: sha(folder/k) for k in keys}

            old = make(root, [usb.ACTIVE]+[bundle.PAYLOAD+str(n) for n in range(119)])
            new = make(local, bundle.FILES)
            dev = root.stat().st_dev
            active = (root/usb.ACTIVE).read_bytes()
            result = usb.stage(root, dev, local, old, new, active, switch)
            self.assertEqual(len(result), 125)
            self.assertEqual(result, old | new | {switch.backup: old[usb.ACTIVE]})
            self.assertEqual((root/switch.backup).read_bytes(), active)
            self.assertFalse((root/switch.pending).exists())
            with self.assertRaises(ValueError):
                usb.preflight(root, dev, old, new, switch)
