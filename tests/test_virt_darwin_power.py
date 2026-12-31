"""Exercise the public four-boot evidence and fail-closed power checks without a guest."""
import copy
import hashlib
import json
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_darwin as guest
import virt_darwin_power as power
import virt_darwin_store as store

SAMPLE = json.loads((ROOT/'evidence/darwin-cycle-tcg.json').read_text())
OBS = SAMPLE['observations']
RESULTS = SAMPLE['results']
TOKEN = 'f00dcafe12345678'  # Substitute for the redacted serial value, not the real challenge.


def lines(case, key):
    return '\n'.join(OBS[case][key]).replace('<token>', TOKEN)+'\n'


class PowerCycle(unittest.TestCase):
    def test_four_boot_ledger(self):
        raw = (json.dumps(RESULTS, sort_keys=True, indent=2)+'\n').encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), SAMPLE['verified_sha256'])
        self.assertEqual(tuple(SAMPLE['order']), power.CASES)
        store.compare(RESULTS, cycle=True)
        self.assertEqual([v['nvme_commands'] for v in OBS.values()], [334, 349, 336, 292])
        self.assertEqual(OBS['create']['window_after'], OBS['drop']['window_claim'])
        self.assertEqual(OBS['drop']['window_after'], OBS['empty']['window_claim'])
        for key in ('window_claim', 'window_after', 'qemu_pid'):
            self.assertEqual(OBS['empty'][key], OBS['bad-claim'][key])
        self.assertNotEqual(OBS['empty']['window_after'], OBS['empty']['window_claim'])
        self.assertFalse(OBS['empty']['no_reboot'])
        self.assertEqual(RESULTS['empty']['logs']['snapshot.zlib'], RESULTS['empty']['logs']['pre-reset.zlib'])
        self.assertEqual(OBS['drop']['store_and_power_receipts'], [96, 97, 99, 98, 101])
        self.assertEqual(OBS['empty']['store_and_power_receipts'], [96, 100, 98, 101])
        self.assertEqual(OBS['bad-claim']['events'], [[1, 2, 15, 292], [2, 0, 0, 0], [3, 0, 0, 1]])
        self.assertTrue(all(arm['residual_file_page_offset'] == 34192*512 for arm in OBS.values()))
        self.assertFalse(any(SAMPLE[k] for k in ('surface_executed', 'usb_staged', 'install_ready', 'erase_authorized')))
        for role, (digest, cdhash, path) in guest.program_pins(True, cycle=True).items():
            self.assertEqual(SAMPLE['programs'][role], {'sha256': digest, 'cdhash': cdhash, 'path': path})
        for invalid in (False, 1, 'store'):
            with self.assertRaises(ValueError):
                guest.program_pins(invalid, cycle=True)
        for key, value in [('input', 'wrong'), ('output', 'wrong'), ('writes', 1), ('flushes', 2),
                           ('controller_stopped', False)]:
            bad = copy.deepcopy(RESULTS)
            bad['empty']['warm_boot'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                store.compare(bad, cycle=True)

    def test_console_and_power_boundaries(self):
        for case, arm in OBS.items():
            result = RESULTS['empty']['warm_boot'] if case == 'bad-claim' else RESULTS[case]
            self.assertEqual(arm['qemu_exit'], 0)
            self.assertEqual(arm['post_stop_nvme'], 0)
            self.assertEqual(arm['events'][-1], [3, result['writes'], result['flushes'], 1])
            commands = [cmd.replace(TOKEN, '<token>') for cmd in store.requests(case, TOKEN)]
            self.assertEqual(arm['tx'], [*commands, power.command(case)])
            log = lines(case, 'serial_selection')
            prefix = power.check_serial(log, case)
            self.assertEqual(store.console(prefix, case, TOKEN), result['ticks'])
            for needle in ('syncing disks...', 'unmount(0) /dev', 'vfs_unmountall(system) end', 'ret=e00002d8',
                           'TCG: PSCI power via HVC ready', 'power: normal'):
                with self.subTest(case=case, omit=needle), self.assertRaises(ValueError):
                    power.check_serial(log.replace(needle, ''), case)
            for extra in ('panic(cpu', 'Quick reboot...', 'giving up', 'denali> ', 'DARWINBOOT:'):
                with self.subTest(case=case, extra=extra), self.assertRaises(ValueError):
                    power.check_serial(log+extra, case)
            if case == 'empty':
                for bad in (prefix.replace('both names absent on APFS', 'isolated: store absent'),
                            prefix.replace('apfs  /dev/disk1s1  rw', 'hfs  root_device  ro')):
                    with self.assertRaises(ValueError):
                        store.console(bad, case, TOKEN)
            if case == 'drop':
                for bad in (prefix.replace('unlinked: saved name absent\n', ''), prefix.replace(TOKEN, TOKEN[::-1])):
                    with self.assertRaises(ValueError):
                        store.console(bad, case, TOKEN)

    def test_reset_requires_two_distinct_firmware_sequences(self):
        a, b = (lines(k, 'serial_selection') for k in ('empty', 'bad-claim'))
        c, d = (lines(k, 'psci_trace') for k in ('empty', 'bad-claim'))
        self.assertEqual(power.split_reset(a+b, c+d), ((a, c), (b, d)))
        for log, cpu in ((a, c+d), (a+b, c), (a+b+b, c+d), (a+b, d+c), (a+b, c+'host stop\n'+d),
                         (a+b, c+d.replace('cpuid=0x0', 'cpuid=0x1'))):
            with self.assertRaises(ValueError):
                power.split_reset(log, cpu)
        for reset, cpu in ((True, c), (False, d)):
            self.assertEqual(power.check_psci(cpu, reset)[-1], (power.RESET if reset else power.OFF, 0))
            for extra in ('qemu_system_shutdown_request reason=6', 'qemu_system_powerdown_request',
                          'virtio_blk_handle_write', 'arm_psci_call malformed'):
                with self.subTest(extra=extra), self.assertRaises(ValueError):
                    power.check_psci(cpu+extra, reset)
            for line in cpu.splitlines():
                with self.assertRaises(ValueError):
                    power.check_psci(cpu.replace(line+'\n', '', 1), reset)

    def test_controller_stop_and_global_mount_scope(self):
        # Minimal PC/argument rows for XNU halt; no saved private addresses or register dumps.
        names = sorted(set(power.PATH) | {'_sp11_power_install_platform', '_sp11_psci_invoke', '_IOSetRecoveryBoot',
                                         '_safedounmount', '_cycle_observe', '_denali_commit_event', '_cycle_install'})
        sym = {name: i*4 for i, name in enumerate(names, 1)}
        pcs = {'init_receipt': 4096}

        def pc(name, a=0, b=0, c=0, d=0):
            return f' PC={sym[name]:016x} X00={a:016x} X01={b:016x}\nX02={c:016x} X03={d:016x}\n'

        wire = OBS['create']['psci_trace']
        cpu = '\n'.join(wire[:2])+'\n'+pc('_cycle_install')
        for i, (fid, arg) in enumerate(power.check_psci(lines('create', 'psci_trace'), False)[:-1]):
            cpu += pc('_cycle_hvc', fid, arg)+wire[i+2]+'\n'
        cpu += pc('_safedounmount', 100)
        for state in OBS['create']['events']:
            cpu += pc('_denali_commit_event', *state)+pc('_cycle_observe', *state)
        cpu += ' PC=0000000000001000 X00=0000000000000065 X01=0000000000000008\n'
        args = {'_mac_system_check_reboot': [(1, 8)], '_reboot_kernel': [(8, 0)],
                '_IOSystemShutdownNotification': [(8, i) for i in range(3)],
                '_proc_shutdown': [(1,), (0,)], '_vfs_unmountall': [(1,), (0,)],
                '_dounmount': [(200, 0x80000), (300, 0x80000)], '_VFS_UNMOUNT': [(200, 0x80000), (300, 0x80000)],
                '_host_reboot': [(1, 8)], '_sp11_power_dispatch': [(0, 1, 1)],
                '_cycle_invoke': [(power.OFF,)], '_cycle_hvc': [(power.OFF, 0)]}
        for name in power.PATH:
            cpu += pc(name, *args.get(name, [()]).pop(0))
        cpu += '\n'.join(wire[-2:])+'\n'
        rows = [('init_receipt', (0x65, 8, 1, 0, 0, 0, 0, 0))]
        self.assertEqual(power.verify(cpu, sym, pcs, 'create', rows), RESULTS['create']['power'])
        for before, after in ((pc('_reboot_kernel', 8), pc('_reboot_kernel', 12)),
                              (pc('_safedounmount', 100), pc('_safedounmount', 100, 0x80000)),
                              (pc('_safedounmount', 100), pc('_safedounmount', 200)),
                              (pc('_cycle_observe', 3, 34, 3, 1), pc('_cycle_observe', 3, 34, 3, 0)),
                              (pc('_sync'), ''), (pc('_cycle_action'), pc('_cycle_action', 1)),
                              (pc('_cycle_install'), pc('_sp11_psci_invoke'))):
            with self.subTest(before=before), self.assertRaises(ValueError):
                power.verify(cpu.replace(before, after), sym, pcs, 'create', rows)
        with self.assertRaises(ValueError):
            power.verify(cpu, sym, pcs, 'create', [])

    def test_reset_snapshot_must_be_complete_and_unique(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'snapshot.zlib'
            good = zlib.compress(bytes(64 << 20), 1)
            path.write_bytes(good)
            self.assertEqual(len(store.read_snapshot(path)), 64 << 20)
            for bad in (good[:-1], good+good, zlib.compress(b'short'), zlib.compress(bytes((64 << 20)+1), 1)):
                path.write_bytes(bad)
                with self.assertRaises(ValueError):
                    store.read_snapshot(path)
