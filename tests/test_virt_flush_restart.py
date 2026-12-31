"""Synthetic ticket driver returns; no user data, replay ledgers or QEMU required."""
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_flush_restart_evidence as public
import virt_flush_restart_io as io
import virt_flush_restart_trace as audit
from virt_detach_trace import Row


def call(name, x0, x1=0, x2=0, lr=0):
    return Row(name, (x0, x1, x2)+(0,)*26+(0x9000, lr), 0x8000, 0x204)


def ticket_driver(good):
    ops, bus = audit.late.groups('control') if good else audit.flush.groups()
    keys = {k: io.BASE+v[0] for k, v in io.EXTRA.items()}
    keys.update({k: io.BASE+v for k, v in io.reset.POINTS.items()})
    keys['write.ret'] = io.BASE+io.reset.base.CALLS['write.ret'][0]
    rows, parts, at = [], [], {}
    pos = 8
    for cid, (op, sector, length) in enumerate(ops, 5):
        at[cid] = len(rows)
        n = 3+int(bool(op))+2*(not good and cid == 338)
        parts.append('\n'.join(bus[pos:pos+n]))
        pos += n
        if cid == 7:
            rows.append(call(audit.flush.PARSE, 1))
            continue
        if op == 0:
            key = 'final.flush' if cid == 338 else 'setup.flush'
        elif op == 1:
            key = 'write.ret'
        elif cid in (5, 297, 304, 339):
            key = 'gpt.first'
        elif cid in (6, 298, 305, 340):
            key = 'gpt.last'
        elif 8 <= cid <= 39:
            key = 'gpt.scan'
        elif cid == 299:
            key = 'store.read'
        else:
            key = 'initial.read' if cid <= 296 else 'final.read'
        rows.append(call((io.FLUSH, audit.late.WRITE, io.READ)[op], 1, sector, length, keys[key]))
        rows.append(call(key, 0xfffffff9 if not good and cid == 338 else 0))
        parts.append('')
    return ops, bus, keys, rows, parts, at


class TicketFlush(unittest.TestCase):
    def test_inputs_are_not_feedback_or_earlier_restart_ledgers(self):
        docs = io.references()
        self.assertNotEqual(docs['last-flush']['writer']['results']['efi'], docs['restart-gate']['results']['efi'])
        self.assertEqual(io.CONFIG, {'flush': docs['last-flush']['injection'], 'clean': ''})
        self.assertEqual(len(io.EXTRA), 6)
        self.assertEqual(audit.RETURNS, set(io.reset.last.RETURNS))
        for name, (pc, target) in io.EXTRA.items():
            with self.subTest(name=name):
                self.assertEqual(io.reset.last.RETURNS[name], (pc+0x200, target))
        for case in ('late', 'eio', 'control', 'latest'):
            with self.assertRaises(ValueError):
                io.recipe(ROOT, case, '0'*16)
            with self.assertRaises(ValueError):
                io.bind(ROOT, {}, case, object())
        with self.assertRaises(ValueError):
            audit.controller('', [], {k: io.BASE+v[0] for k, v in io.reset.last.RETURNS.items()}, 'flush')

    def test_per_cid_including_initial_and_readback_sweeps(self):
        for good in (False, True):
            ops, bus, keys, rows, parts, at = ticket_driver(good)
            check = audit.healthy_returns if good else audit.flush.associate

            def verify(events, fragments, check=check, keys=keys, ops=ops, bus=bus):
                check(''.join(' PC=\n'+p+'\n' for p in fragments), events, keys, ops, bus)

            self.assertEqual(len(rows), 1185 if good else 667)
            self.assertEqual(at[338], 665)
            verify(rows, parts)
            cids = [5, 6, 7, 8, 39, 40, 296, 299, 301, 303, 322, 336, 337, 338]
            if good:
                cids.extend([339, 340, 341, 596, 597])
            for cid in cids:
                i = at[cid]
                moved = parts.copy()
                moved[i], moved[i+1] = moved[i+1], moved[i]
                with self.subTest(good=good, cid=cid), self.assertRaises(ValueError):
                    verify(rows, moved)
                if cid == 7:
                    with self.assertRaises(ValueError):
                        verify(rows[:i]+[call(io.READ, 1, 1, 1)]+rows[i+1:], parts)
                    continue
                entry, ret = rows[i:i+2]
                for bad in (ret._replace(sp=0x9000), ret._replace(psr=0x3c4),
                            ret._replace(regs=(ret.rc ^ 1,)+ret.regs[1:])):
                    with self.subTest(good=good, cid=cid, kind='return'), self.assertRaises(ValueError):
                        verify(rows[:i+1]+[bad]+rows[i+2:], parts)
                wrong = entry._replace(regs=entry.regs[:30]+(entry.regs[30]+0x200,))
                with self.subTest(good=good, cid=cid, kind='other layout'), self.assertRaises(ValueError):
                    verify(rows[:i]+[wrong]+rows[i+1:], parts)

    def test_new_pair_is_not_a_relabelled_read_fault_or_feedback_run(self):
        doc = json.loads((ROOT/'evidence/darwin-flush-restart-tcg.json').read_bytes())
        result = doc['results']
        boots = result['boots']
        prior = io.references()
        self.assertEqual(doc['verified_sha256'], public.PIN)
        self.assertEqual(doc['capture_sha256'], public.CAPTURE)
        self.assertEqual(doc['cli_replay_log_sha256'], public.LOG)
        self.assertEqual(public.apfs.hash_bytes((json.dumps(result, indent=2, sort_keys=True)+'\n').encode()), public.PIN)
        self.assertEqual(result['references'], io.REFERENCES)
        self.assertEqual(doc['rules'], io.CONFIG)
        self.assertEqual(result['efi'], prior['restart-gate']['results']['efi'])
        self.assertEqual(doc['terminal_bus_sha256'], prior['last-flush']['fault']['terminal_bus_sha256'])
        self.assertEqual({k: public.sha(ROOT/k) for k in public.SOURCES}, doc['sources'])
        self.assertTrue(doc['no_reboot'] and doc['flush_failure_injected'])
        for flag in ('feedback_profile', 'failed_guest_issued_reset', 'failed_guest_published_successor',
                     'pid1_received_storage_status', 'second_firmware_boot', 'cold_mount_tested', 'physical_power_loss',
                     'guest_reboot_completed', 'writable_cold_resume', 'hardware_execution', 'install_ready', 'erase_authorized'):
            self.assertIs(doc[flag], False)
        check = public.verify.compare
        check(boots)
        for case in io.CASES:
            other = boots['clean' if case == 'flush' else 'flush']
            for field in ('qemu_pid', 'output', 'execution', 'cid338_status', 'cid338_signed_w0', 'cid597_status',
                          'driver_returns', 'commands', 'final_readback', 'ticket_before_request', 'ticket_events',
                          'store_events', 'psci_calls', 'psci_reset_requested', 'successor_published', 'ready_at_gate',
                          'ticket_finish_called', 'ticket_mse_cleared_at_dispatch', 'callback_path', 'pe_return_signed_w0',
                          'returned_to_halt_loop', 'raw_spin_entries', 'vfs_projection'):
                mutated = copy.deepcopy(boots)
                mutated[case][field] = other[field]
                with self.subTest(case=case, field=field), self.assertRaises(ValueError):
                    check(mutated)
            for name, old in prior['restart-gate']['results']['boots'].items():
                mutated = copy.deepcopy(boots)
                mutated[case]['logs']['run.json'] = old['logs']['run.json']
                with self.subTest(case=case, old=name), self.assertRaises(ValueError):
                    check(mutated)
            for field in ('scratch_forced', 'second_firmware_boot', 'guest_reboot_completed'):
                mutated = copy.deepcopy(boots)
                mutated[case][field] = True
                with self.subTest(case=case, field=field), self.assertRaises(ValueError):
                    check(mutated)

    def test_restart_requires_original_pid1_not_feedback(self):
        token = '0123456789abcdef'
        df = 'df\n/  hfs  root_device  ro\n/System/Volumes/Data  '
        log = ('UEFI firmware (version test)\nTCG-TICKET: generation 0\nTCG-RNG: test\n'
               'TCG: PSCI power via HVC ready\nDarwin 25.5.0  arm64   PID 1 running\n'
               'CPUs: 1   page bytes: 4096   memory MiB: 512\n'+audit.guest.trace.READY+'\n'
               'denali> '+df+'apfs  /dev/disk1s1  rw\ndenali> put '+token+'\n'
               'saved: 4096 bytes, fsync and rename OK\n'
               'disk1s1 unmounting volume TCGData, requested by: launchd.denali (pid 1)\n'
               '(numMountedAPFSVolumes 0)\nscratch unmounted; md0 visible\ndenali> '+df+'hfs  root_device  ro\n'
               'denali> job\nchild exited 23; boot ID verified\ndenali> ticks\ncompleted sleeps: 5\n'
               'denali> restart\npower: normal restart\nsyncing disks... Killing all processes \n'
               'vfs_unmountall(nonsystem) start\nvfs_unmountall(nonsystem) end\nKilling all processes \n'
               'continuing\nvfs_unmountall(system) start\nunmount(0) /dev\nunmount(0) /\n'
               'hfs: unmount initiated on C2Scratch on device b(3, 0)\nvfs_unmountall(system) end\n'
               'done\nMACH Reboot\nNo _nvramController\n[Event: sync] completed with ret=e00002d8\n')
        term = 'qemu-system-aarch64: terminating on signal 15 from pid 42 (<unknown process>)\n'
        for case in io.CASES:
            data = log+(term if case == 'flush' else '')
            self.assertEqual(audit.serial(data.encode(), case, token)[1], 5)
            for a, b in (('exited 23', 'exited 0'), ('saved: 4096', 'pending: 4096'), ('denali> restart', 'denali> off'),
                         ('scratch unmounted', 'aio failed:\nscratch unmounted'), ('MACH Reboot', 'panic(cpu'),
                         ('done\n', 'done\nstore: I/O failure; persistence NOT confirmed\n'),
                         ('syncing disks', 'skipping disks'), ('numMountedAPFSVolumes 0', 'numMountedAPFSVolumes 1')):
                with self.subTest(case=case, old=a), self.assertRaises(ValueError):
                    audit.serial(data.replace(a, b).encode(), case, token)
            with self.assertRaises(ValueError):
                audit.serial(data.encode(), 'flush' if case == 'clean' else 'clean', token)
