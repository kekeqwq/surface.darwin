"""Public ledger and synthetic negative cases. No private logs, QEMU, SDK or device required."""
import copy
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import c2
import commit
import virt_darwin as guest
import virt_darwin_store as store
import virt_darwin_trace as trace

SAMPLE = json.loads((ROOT/'evidence/darwin-store-tcg.json').read_text())
ARMS = SAMPLE['results']
OBS = SAMPLE['observations']
TOKEN = OBS['create']['tx'][1].removeprefix('put ')


class DarwinStore(unittest.TestCase):
    def test_three_process_chain(self):
        raw = (json.dumps(ARMS, sort_keys=True, indent=2)+'\n').encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), SAMPLE['verified_sha256'])
        self.assertEqual(SAMPLE['order'], list(commit.CASES))
        store.compare(ARMS)
        for key, value in [('input', 'wrong'), ('output', 'wrong'), ('seed', ARMS['create']['seed']),
                           ('qemu_pid', ARMS['create']['qemu_pid']), ('adt_without_seed_claim', 'diff')]:
            bad = copy.deepcopy(ARMS)
            bad['bad-claim'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                store.compare(bad)
        for name in ARMS['create']['guest']:
            bad = copy.deepcopy(ARMS)
            bad['bad-claim']['guest'][name] = 'unreviewed'
            if name.endswith('.adt'):
                for arm in bad.values():
                    arm['guest'][name] = 'same'
            with self.subTest(name=name), self.assertRaises(ValueError):
                store.compare(bad)
        self.assertNotEqual(ARMS['create']['input'], ARMS['create']['output'])
        for case, counts in zip(commit.CASES, ((34, 3), (0, 0), (26, 1)), strict=True):
            result = ARMS[case]
            self.assertEqual((result['writes'], result['flushes']), counts)
            self.assertTrue(result['controller_stopped'])
            self.assertEqual(OBS[case]['post_stop_io'], 0)
            self.assertEqual(OBS[case]['flags'], [] if case == 'bad-claim' else [0])
            self.assertNotIn(result['file_page'], result['kernel_marker_pages'])
            self.assertEqual(result['file_lba'], commit.FIRST+(result['file_page']+2)*8)
            if case == 'bad-claim':
                self.assertEqual(OBS[case]['user_io'], [])
                self.assertEqual(OBS[case]['xnu_nvme_commands'], len(commit.prefix_ops()))
            else:
                commit.marker_transfer('\n'.join(OBS[case]['user_io']), {result['file_page']}, case == 'create')
        claim = bytearray.fromhex(OBS['bad-claim']['window_claim'])
        claim[0] ^= 1
        self.assertEqual(claim.hex(), OBS['reopen']['window_claim'])
        self.assertFalse(any(SAMPLE[k] for k in ('surface_executed', 'usb_staged', 'install_ready', 'erase_authorized')))

    def test_no_serial_reinjection_or_fake_unmount(self):
        for case in commit.CASES:
            log = '\n'.join(OBS[case]['console'])
            self.assertEqual(store.requests(case, TOKEN), OBS[case]['tx'])
            self.assertEqual(store.console(log, case, TOKEN), ARMS[case]['ticks'])
            self.assertEqual(TOKEN in '\n'.join(OBS[case]['tx']), case == 'create')
            for bad in (log[:-1], log.replace('exited 23', 'exited 0'), log.replace('sleeps: 5', 'sleeps: 1'),
                        log.replace('store absent', 'store present') if case == 'bad-claim' else
                        log.replace('launchd.denali (pid 1)', 'init (pid 1)'),
                        log.replace('get\n', 'put '+TOKEN+'\n') if case != 'create' else log.replace('fsync', 'skip')):
                with self.subTest(case=case), self.assertRaises(ValueError):
                    store.console(bad, case, TOKEN)
        for token in ('', 'd4c97b0451c2759', '123456789abcdefg', TOKEN+'\n', TOKEN.upper()):
            with self.subTest(token=token), self.assertRaises(ValueError):
                store.requests('create', token)

    def test_user_receipts_require_the_original_token_and_both_children(self):
        boot_id = struct.pack('<QQ', 17, 91)
        base = trace.bootstrap_receipts(boot_id, 1)
        lo, hi = struct.unpack('<QQ', TOKEN.encode())
        for case in commit.CASES:
            create, mounted = int(case == 'create'), int(case != 'bad-claim')
            events = [(96, create, mounted, 1, 0)]
            if mounted:
                events += [(97, create, lo, hi, 4096), (98, create, 0, 1, 0)]
            sleeps = [('init_receipt', (64, i, 1, 17, 91, 0, 0, 0)) for i in range(1, 6)]
            file_rows = [('init_receipt', row+(0, 0, 0)) for row in events]
            rows = base[:9]+sleeps[:2]+file_rows+sleeps[2:4]+base[9:]+sleeps[4:]
            self.assertEqual(len(rows), ARMS[case]['el0'])
            store.receipts(rows, case, TOKEN, boot_id, 5)
            for i in range(len(rows)):
                with self.subTest(case=case, omit=i), self.assertRaises(ValueError):
                    store.receipts(rows[:i]+rows[i+1:], case, TOKEN, boot_id, 5)
            if mounted:
                with self.assertRaises(ValueError):
                    store.receipts(rows, case, TOKEN[::-1], boot_id, 5)

    def test_only_one_complete_aligned_committed_page_inside_fence(self):
        image = bytearray(commit.SECTORS*512)
        content = TOKEN.encode()*256
        offset = commit.START+3*commit.PAGE
        image[offset:offset+commit.PAGE] = content
        with self.assertRaises(ValueError):
            store.file_page(TOKEN, image)
        image[commit.START+commit.PAGE] = 2  # Page 1, after header and bitmap.
        self.assertEqual(store.file_page(TOKEN, image), 1)
        image[offset+commit.PAGE:offset+2*commit.PAGE] = content
        with self.assertRaises(ValueError):
            store.file_page(TOKEN, image)
        image[offset:offset+2*commit.PAGE] = bytes(commit.PAGE*2)
        for pos in (offset+1, commit.END, commit.START-commit.PAGE, commit.START):
            image[pos:pos+commit.PAGE] = content
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                store.file_page(TOKEN, image)
            image[pos:pos+commit.PAGE] = bytes(commit.PAGE)
        image.pop()
        with self.assertRaises(ValueError):
            store.file_page(TOKEN, image)

    def test_private_drive_and_separate_init_only(self):
        with patch.object(guest, 'command', return_value=['qemu', '-machine', 'virt,accel=tcg']):
            template = store.command_template(None, ())
        self.assertEqual(template.count(store.DRIVE), 1)
        self.assertEqual(template[template.index(store.DRIVE)-1], '-drive')
        self.assertIn('nvme,addr=0x3,serial=C2ApfsOnly,drive=scratch', template)
        for other in (None, Path('data.raw'), object()):
            with self.assertRaises(ValueError):
                store.bind_medium(template, other, None)
        for unexpected in (1, 'store', {}, None):
            with self.assertRaises(ValueError):
                guest.program_pins(unexpected)
        self.assertNotEqual(guest.program_pins(True)['init'], guest.program_pins(False)['init'])
        self.assertEqual(guest.program_pins(True)['job'], guest.program_pins(False)['job'])
        for role, (digest, cdhash, target) in guest.program_pins(True).items():
            self.assertEqual(SAMPLE['programs'][role], {'sha256': digest, 'cdhash': cdhash, 'path': target})
        with self.assertRaises(ValueError):
            c2.stage(None, None, True, commit=('create', bytes(32)), virt_init=True)
