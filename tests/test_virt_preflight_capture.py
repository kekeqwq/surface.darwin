"""The two df responses need complete PID 1 output, not just matching serial strings."""
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_darwin_store as store
import virt_preflight_capture as capture
from virt_detach_trace import Row

RET = {'syscall.ret': 0x5554}


def sample(name, *, proc=0, number=0, value=0):
    regs = [0]*31
    regs[0] = proc
    if name == '_unix_syscall':
        regs[0], regs[2], regs[25] = 0, proc, number
    elif name == 'init_receipt':
        regs[:3] = (64, value, 1)
    else:
        regs[26:28] = number, number
        regs[30] = RET['syscall.ret']
    return Row(name, tuple(regs), 0x9000, 0x204)


def response(beat):
    rows = []

    def call(n, target, console=None):
        rows.extend([sample('_unix_syscall', proc=7, number=n), sample(target, proc=7, number=n)])
        if console:
            rows.append(sample(console))
        if n != 93:
            rows.append(sample('syscall.ret'))

    def say():
        call(4, '_write', '_cnwrite')

    say()
    if beat is None:
        return rows
    say()
    call(93, '_select')
    call(20, '_getpid')
    call(20, '_getpid')
    rows.append(sample('init_receipt', value=beat))
    call(3, '_read', '_cnread')
    for _ in ('/', '/System/Volumes/Data'):
        call(345, '_statfs64')
        for _ in range(6):
            say()
    say()
    call(93, '_select')
    return rows


class PreflightCapture(unittest.TestCase):
    def test_complete_console_sample_and_each_removed_pc(self):
        for beat in (7, 9, None):
            rows = response(beat)
            self.assertEqual(capture.response(rows, 7, RET, beat), {
                'df_heartbeat': beat, 'console_read_ok': int(bool(beat)), 'statfs_ok': 2 if beat else 0,
                'console_write_ok': 15 if beat else 1, 'rows': 81 if beat else 4})
            for i in range(len(rows)):
                with self.subTest(beat=beat, missing=i), self.assertRaises(ValueError):
                    capture.response(rows[:i]+rows[i+1:], 7, RET, beat)
            for pos, row in enumerate(rows):
                if row.key in ('_cnread', '_cnwrite'):
                    continue
                fields = {'_unix_syscall': (2, 25), 'init_receipt': (0, 1, 2), 'syscall.ret': (0, 29)}
                for field in fields.get(row.key, (0, 26, 27, 30)):
                    values = list(row.regs)
                    values[field] ^= 1
                    changed = row._replace(regs=tuple(values))
                    with self.subTest(beat=beat, pos=pos, reg=field), self.assertRaises(ValueError):
                        capture.response(rows[:pos]+[changed]+rows[pos+1:], 7, RET, beat)
                if row.key == 'syscall.ret':
                    for changed in (row._replace(psr=0x3c4), row._replace(sp=0xa000)):
                        with self.subTest(beat=beat, pos=pos, context=changed), self.assertRaises(ValueError):
                            capture.response(rows[:pos]+[changed]+rows[pos+1:], 7, RET, beat)

    def test_each_df_has_a_distinct_heartbeat(self):
        for beat in (7, 9):
            with self.assertRaises(ValueError):
                capture.response(response(beat), 7, RET, 16-beat)
            with self.assertRaises(ValueError):
                capture.response(response(beat), 8, RET, beat)
            with self.assertRaises(ValueError):
                capture.response(response(beat)+response(beat), 7, RET, beat)

    def test_fixed_capture_is_not_a_qualification(self):
        path = ROOT/'evidence/darwin-preflight-capture.json'
        self.assertEqual(capture.sha(path), '9f9df02be4e59eadd0f9eb56b82bca88fdb10a9086d54c9eff0d2902cee9c731')
        doc = json.loads(path.read_bytes())
        self.assertEqual(doc['observer_sha256'], capture.sha(Path(capture.__file__)))
        self.assertEqual(doc['capture_sha256'], capture.CAPTURE)
        self.assertEqual(doc['manifest_sha256'], capture.layout.MANIFEST)
        self.assertEqual(doc['efi'], capture.io.expected_efi())
        self.assertEqual(len(doc['capture_sources']), 13)
        self.assertEqual(doc['capture_sources'], {k: capture.sha(ROOT/k) for k in doc['capture_sources']})
        self.assertTrue(doc['guest_executed_in_capture'] and doc['no_reboot'])
        self.assertNotIn('verified_sha256', doc)
        for k in ('qualification_issued_by_this_audit', 'recipe_rebuilt_in_this_audit', 'guest_reboot_completed',
                  'second_firmware_boot', 'cold_mount_tested', 'physical_power_loss', 'hardware_execution',
                  'writable_cold_resume', 'usb_staged', 'install_ready', 'erase_authorized'):
            self.assertIs(doc[k], False)
        self.assertEqual(doc['refused_followups'], ['df', 'restart', 'df'])
        self.assertEqual(doc['after_decisions']['flush'], [capture.response(response(i), 7, RET, i) for i in (7, 9)])
        self.assertEqual(doc['after_decisions']['clean'], [capture.response(response(None), 7, RET, None)])
        self.assertEqual(doc['comparison']['changed_logical_pages'], [178, 181, 184])
        self.assertTrue(doc['comparison']['user_page_identical'])
        self.assertEqual(sum(v['different_bytes'] for v in doc['comparison']['metadata'].values()), 91)
        for case, boot in doc['boots'].items():
            clean = case == 'clean'
            self.assertEqual(boot['qemu_pid'], capture.PIDS[case])
            self.assertEqual(boot['query_results'], [1, 2, 2] if clean else [1, 3, 3])
            self.assertEqual(boot['preflight_status'], [2] if clean else [3, 3])
            self.assertEqual(boot['release_events'], [] if clean else [[1, 4, 2, 1], [2, 5, 0, 1]])
            self.assertIs(boot['mse_disabled_before_stop_receipt'], not clean)
            for key in ('global_shutdown', 'ticket_finish_called', 'successor_published',
                        'ticket_mse_cleared_at_dispatch', 'psci_reset_requested'):
                self.assertIs(boot[key], clean)
        capture.verify.compare(doc['boots'])

    @unittest.skipUnless(capture.LEDGER.is_dir() and capture.AUDIT.is_dir() and os.geteuid() != 0,
                         'requires private capture and pinned local XNU tree')
    def test_full_capture_audit_never_stages_or_qualifies(self):
        with (patch.object(capture.io, 'recipe', side_effect=AssertionError('stage')),
              patch.object(capture.io, 'collect', side_effect=AssertionError('capture')),
              patch.object(capture.verify, 'verify', side_effect=AssertionError('qualify'))):
            result = capture.observation().encode()
        self.assertEqual(result, (ROOT/'evidence/darwin-preflight-capture.json').read_bytes())

    def test_replay_only_routes_to_verify_and_bad_cli_arguments_fail_before_staging(self):
        # Only exercise the router. No disk checks, stored commands or VM are invoked in these tests.
        path = 'build/darwin-preflight-_5p0aghr/ledger-preflight-s5socad7'
        with (patch.object(capture.io, 'collect', side_effect=AssertionError('unexpected capture')) as start,
              patch.object(capture.verify, 'verify') as replay):
            capture.verify.run(Path(path))
            replay.assert_called_once_with(Path(path).absolute(), replay=True)
            start.assert_not_called()
        for args in (['--preflight', 'image.raw'], ['--preflight-replay'], ['--preflight', '--preflight-replay', path],
                     ['--preflight', '--flush-restart'], ['--prefl']):
            with (self.subTest(args=args), patch.object(sys, 'argv', ['store', *args]),
                  patch.object(sys, 'stderr'), self.assertRaises(SystemExit) as error):
                store.main()
            self.assertEqual(error.exception.code, 2)
