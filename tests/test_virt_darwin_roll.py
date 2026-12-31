"""One process, three RESETs; host-assisted synthetic FAT changes only."""
import copy
import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_darwin_roll as roll
from virt_darwin_roll import commit, power, store

SAMPLE = json.loads((ROOT/'evidence/darwin-roll-tcg.json').read_text())
OBS = SAMPLE['observations']
BOOTS = SAMPLE['results']['boots']
TOKEN = '0123456789abcdef'


def lines(case, key):
    return '\n'.join(OBS[case][key]).replace('<token>', TOKEN)+'\n'


def adt(seed, key, fixed=b'keep'):
    def prop(name, value):
        return struct.pack('<32sI', name, len(value))+value+bytes(-len(value) % 4)
    return (struct.pack('<II', 1, 1)+prop(b'name', b'device-tree\0')+struct.pack('<II', 4, 0)+prop(b'name', b'chosen\0')+
            prop(b'random-seed', seed)+prop(b'denali-store-sha256', key)+prop(b'fixed', fixed))


class RollingBoot(unittest.TestCase):
    def test_public_chain_and_control(self):
        raw = (json.dumps(SAMPLE['results'], sort_keys=True, indent=2)+'\n').encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), SAMPLE['verified_sha256'])
        self.assertEqual(tuple(SAMPLE['order']), power.ROLL)
        roll.compare(BOOTS)
        self.assertGreater(SAMPLE['results']['qemu_pid'], 0)
        self.assertEqual(SAMPLE['results']['qemu_exit'], 0)
        self.assertTrue(SAMPLE['host_restage'])
        self.assertFalse(any(SAMPLE[key] for key in ('surface_executed', 'usb_staged', 'install_ready',
                                                      'erase_authorized', 'autonomous_data_resume')))
        control = roll.reference()
        self.assertEqual(SAMPLE['control']['sha256'], roll.CYCLE_SHA)
        self.assertEqual(SAMPLE['programs'], control['programs'])
        self.assertEqual(control['results']['empty']['warm_boot']['writes'], 0)
        self.assertEqual({k: v for k, v in control['results']['create']['guest'].items() if k not in (roll.ADT, roll.MENU)},
                         SAMPLE['results']['fixed'])
        self.assertEqual(BOOTS['create']['input'], control['results']['create']['input'])
        self.assertEqual(BOOTS['create']['claim'], control['observations']['create']['window_claim'])
        self.assertEqual([OBS[k]['nvme_commands'] for k in power.ROLL], [334, 349, 348, 338])
        self.assertEqual({arm['adt_without_seed_claim'] for arm in OBS.values()},
                         {control['results']['create']['adt_without_seed_claim']})
        for key in power.ROLL:
            row, arm = BOOTS[key], OBS[key]
            self.assertEqual(arm['post_stop_nvme'], 0)
            self.assertEqual(arm['events'][-1], [3, row['writes'], row['flushes'], 1])
            self.assertEqual(arm['apfs_unmount_flags'], [0])
            self.assertEqual(arm['residual_file_page_offset'], 34192*512)
            self.assertEqual(row['power']['nvram_sync'], 'kIOReturnNotReady')
            self.assertNotIn(SAMPLE['results']['original_file_page'], SAMPLE['results']['kernel_marker_pages'])

    def test_serial_and_three_real_firmware_boundaries(self):
        boots = tuple((lines(k, 'serial_selection'), lines(k, 'psci_trace')) for k in power.ROLL)
        serial, cpu = (''.join(part) for part in zip(*boots, strict=True))
        self.assertEqual(power.split_reset(serial, cpu, rolling=True), boots)
        for i, (key, (log, trace)) in enumerate(zip(power.ROLL, boots, strict=True)):
            cmd = power.command(key, rolling=True)
            self.assertEqual(cmd, 'restart' if i < 3 else 'off')
            self.assertEqual([s.replace('<token>', TOKEN) for s in OBS[key]['tx']], [*store.requests(key, TOKEN), cmd])
            prefix = power.check_serial(log, key, rolling=True)
            self.assertEqual(store.console(prefix, key, TOKEN), BOOTS[key]['ticks'])
            power.check_psci(trace, i < 3)
            broken = [(serial.replace(log, '', 1), cpu), (serial, cpu.replace(trace, '', 1))]
            if i < 3:
                broken.append((serial, cpu.replace(trace, trace+'unexpected stop\n', 1)))
            for raw, wire in broken:
                with self.subTest(boot=i), self.assertRaises(ValueError):
                    power.split_reset(raw, wire, rolling=True)
            with self.assertRaises(ValueError):
                power.check_serial(log.replace('denali> '+cmd, 'denali> ticks'), key, rolling=True)
            with self.assertRaises(ValueError):
                store.console(prefix.replace('apfs  /dev/disk1s1  rw', 'hfs  root_device  ro'), key, TOKEN)
        for bad in (1, None, 'yes'):
            with self.assertRaises(ValueError):
                power.split_reset(serial, cpu, rolling=bad)
        with self.assertRaises(ValueError):
            power.command('bad-claim', rolling=True)
        with self.assertRaises(ValueError):
            power.command('reopen')

    def test_no_stale_or_reordered_generation(self):
        for field in ('seed', 'adt', 'input', 'output', 'claim', 'next', 'menu'):
            bad = copy.deepcopy(BOOTS)
            bad['drop'][field] = bad['create'][field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                roll.compare(bad)
        for case in power.ROLL:
            for field in ('controller_stopped', 'writes', 'flushes', 'normal_sync', 'scratch_flags', 'how', 'psci'):
                bad = copy.deepcopy(BOOTS)
                branch = bad[case] if field in bad[case] else bad[case]['power']
                branch[field] = 1 if field in ('how', 'scratch_flags') else 0
                with self.subTest(case=case, field=field), self.assertRaises(ValueError):
                    roll.compare(bad)

    def test_reissue_changes_only_claim_seed_and_menu(self):
        a, b = bytes([1])*256, bytes([2])*256
        snapshot = bytes(commit.SECTORS*512)
        claim = hashlib.sha256(snapshot[commit.START:commit.END]).digest()
        initial = b'args="tcgcommit=1 data-reset=1"\n'
        menu = roll.menu_after_create(initial)
        self.assertEqual(len(initial), len(menu))
        self.assertEqual(menu.rstrip(), b'args="tcgcommit=2"')
        old = {'code': 'fixed'}, adt(a, b'x'*32), initial
        correct = old[0], adt(b, claim), menu
        roll.check_transition(old, correct, snapshot)
        for change in (adt(a, claim), adt(b, b'x'*32), adt(b, b'z'*32), adt(b, claim, b'edit'),
                       adt(bytes(256), claim), adt(b, claim, claim), adt(b, claim, b)):
            with self.assertRaises(ValueError):
                roll.check_transition(old, (old[0], change, menu), snapshot)
        for wrong in (initial, menu.rstrip(), menu.replace(b'2', b'3')):
            with self.assertRaises(ValueError):
                roll.check_transition(old, (old[0], correct[1], wrong), snapshot)
        for wrong in (initial*2, menu, initial+menu):
            with self.assertRaises(ValueError):
                roll.menu_after_create(wrong)
        with self.assertRaises(ValueError):
            roll.check_transition(old, ({'code': 'changed'}, *correct[1:]), snapshot)
        with self.assertRaises(ValueError):
            roll.check_transition(old, correct, snapshot[:-1])

    def test_private_fat_readback_and_file_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            fat = base/'synthetic'
            path = fat/roll.ADT
            path.parent.mkdir(parents=True)
            path.write_bytes(adt(b'a'*256, b'x'*32))
            (fat/roll.MENU).write_bytes(roll.MODES[0])
            for i in range(5):
                (fat/str(i)).write_bytes(b'unchanged')
            old = roll.read_inputs(base)
            new = old[0], adt(b'b'*256, b'y'*32), roll.menu_after_create(old[2])
            roll.install(base, old, new)
            self.assertEqual(roll.read_inputs(base), new)
            with self.assertRaises(ValueError):
                roll.install(base, old, new)
            with self.assertRaises(ValueError):
                roll.install(base, new, (*old[:2], b'short'))
            (base/'extra').hardlink_to(path)
            with self.assertRaises(ValueError):
                roll.install(base, new, old)
            self.assertEqual(roll.read_inputs(base), new)
