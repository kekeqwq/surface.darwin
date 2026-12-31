"""Synthetic traces only. No guest launch, PCI transport or disk access."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_preflight_layout as layout
import virt_preflight_trace as test
from virt_detach_trace import Row


def row(key, *args, lr=0, number=0):
    regs = args+(0,)*(26-len(args))+(number, number, 0, 0x7ff0, lr)
    return Row(key, regs, 0x7fc0, 0 if key == 'init_receipt' else 0x204)


def query(value, tag, repeat=0):
    return [row('_unix_syscall'), row(test.QUERY, 33, lr=1, number=274), row(test.MAC, 0, 0, 0, 2, 77, 4, 0, 0),
            row(test.HANDLER), row(test.COPY, value, value, 4, 0, lr=2), row('copy.ret'), row('syscall.ret'),
            row('init_receipt', tag, value, value, 4), row('_unix_syscall'), row('_getpid', 33, lr=1, number=20),
            row('syscall.ret'), row('_unix_syscall'), row('_statfs64', 33, lr=1, number=345), row('syscall.ret'),
            row('init_receipt', 107, int(value == 2), 0, 1, repeat)]


def decisions(good):
    v = 2 if good else 3
    prior = query(1, 104)[:8]+[row('_unmount', 33), row('stop.ret')]+query(v, 104)[:8]+[row('init_receipt', 105)]
    prior += query(v, 104)[:8]
    read = [row('init_receipt', 64, 6, 1), row('_unix_syscall'), row('_read', 33, lr=1, number=3),
            row('_cnread'), row('syscall.ret')]
    df = read+[row('_unix_syscall'), row('_statfs64', 33, lr=1, number=345), row('syscall.ret')]*2
    return prior+read+query(v, 106)+([row('init_receipt', 101)] if good else df+read+query(v, 106, 1)+df)


class Preflight(unittest.TestCase):
    def test_recheck_must_actually_read_four_bytes_under_pid1_then_check_md0(self):
        symbols = {'syscall.ret': 1, 'copy.ret': 2}
        for case in test.CASES:
            good = case == 'clean'
            rows = decisions(good)
            result = test.decisions(rows, symbols, case)
            self.assertEqual(result['preflight_status'], [2] if good else [3, 3])
            self.assertIs(result['allowed'], good)
            start = next(i for i, r in enumerate(rows) if r.rc == 106)-7
            for j in range(start-5, len(rows)):
                with self.subTest(case=case, removed=j), self.assertRaises(ValueError):
                    test.decisions(rows[:j]+rows[j+1:], symbols, case)
            for index, fields in ((1, (0, 26, 27, 30)), (2, (3, 4, 5, 6, 7)), (4, (0, 1, 2, 3, 30)),
                                  (6, (0,)), (7, range(8)), (9, (0, 26, 27, 30)), (10, (0,)),
                                  (12, (0, 26, 27, 30)), (13, (0,)), (14, range(8))):
                for field in fields:
                    bad = rows.copy()
                    k = start+index
                    regs = list(bad[k].regs)
                    regs[field] ^= 77
                    bad[k] = bad[k]._replace(regs=tuple(regs))
                    with self.subTest(case=case, row=index, field=field), self.assertRaises(ValueError):
                        test.decisions(bad, symbols, case)
        for forbidden in ('_reboot', '_host_reboot', '_cycle_action', '_halt_all_cpus', test.ticket.FINISH,
                          test.ticket.OUT, 'halt.spin'):
            with self.subTest(forbidden=forbidden), self.assertRaises(ValueError):
                test.decisions(decisions(False)+[row(forbidden)], symbols, 'flush')

    def test_df_needs_two_real_statfs_returns_after_a_new_console_read(self):
        symbols = {'syscall.ret': 1, 'copy.ret': 2}
        rows = decisions(False)
        at = [i for i, r in enumerate(rows) if r.key == 'init_receipt' and r.rc == 107]
        for attempt, start in enumerate(at):
            for offset, fields in ((1, (0, 2)), (3, (0, 26, 27, 30)), (5, (0,)), (7, (0, 26, 27, 30)),
                                   (8, (0,)), (10, (0, 26, 27, 30)), (11, (0,))):
                for field in fields:
                    bad = rows.copy()
                    i = start+offset
                    regs = list(bad[i].regs)
                    regs[field] ^= 1
                    bad[i] = bad[i]._replace(regs=tuple(regs))
                    with self.subTest(attempt=attempt, row=offset, field=field), self.assertRaises(ValueError):
                        test.decisions(bad, symbols, 'flush')

    def test_command_clear_requires_stopped_controller_and_busy_ticket_receipts(self):
        c, t = test.commit, test.ticket
        names = (c.BEGIN, t.IN, c.FENCE, c.STOP, c.EVENT, test.RELEASE, 'stop.ret')
        symbols = {k: i+1 for i, k in enumerate(names)}

        def pc(k):
            return f' PC={symbols[k]:016x} \n'

        nvme, ram = test.flush.NVME, test.flush.RAM
        off = nvme+'0x403\n'
        clear = ram+'0x0\n'
        start = (ram+'0x2\n'+clear+pc(c.BEGIN)+nvme+'0x407\n'+ram+'0x2\n'+pc(t.IN)+pc(c.FENCE)+pc(c.STOP)+
                 pc(c.EVENT)+test.trace.OFF+off)
        release = pc(test.RELEASE)+clear+pc(test.RELEASE)
        end = pc(c.EVENT)+pc('stop.ret')
        cpu = start+release+end
        common = [row(c.EVENT), row('_cycle_observe'), row(test.NOTIFY)]
        lr1, lr2 = (layout.BASE+off for off in layout.RELEASE_LR)
        rows = common+[row(test.RELEASE, 1, 4, 2, 1, lr=lr1), row(test.RELEASE, 2, 5, 0, 1, lr=lr2)]+common+[row('stop.ret')]
        self.assertTrue(test.revoke(cpu, rows, symbols, 'flush')['mse_disabled_before_stop_receipt'])
        self.assertFalse(test.revoke(start+end, [], symbols, 'clean')['mse_disabled_before_stop_receipt'])
        for bad in (start+end, start+end+release, start+release+release+end, start+release+end+clear,
                    start.replace(off, '')+release+off+end, start+release.replace(clear, '')+end,
                    start+release.replace(clear, ram+'0x2\n')+end, start+release.replace(clear, nvme+'0x0\n')+end,
                    cpu+'pci_nvme_read cid 339\n', cpu.replace(test.trace.OFF, ''), cpu.replace('0x407', '0x403'),
                    cpu.replace(release, release+'pci_cfg_write pci-testdev 00:05.0 @0x18 <- 0x0\n'),
                    cpu+'pci_cfg_write pci-testdev 00:06.0 @0x4 <- 0x0\n'):
            with self.assertRaises(ValueError):
                test.revoke(bad, rows, symbols, 'flush')
        for index in (3, 4):
            for field in (0, 1, 2, 3, 30):
                bad = rows.copy()
                regs = list(bad[index].regs)
                regs[field] ^= 1
                bad[index] = bad[index]._replace(regs=tuple(regs))
                with self.subTest(index=index, field=field), self.assertRaises(ValueError):
                    test.revoke(cpu, bad, symbols, 'flush')
        with self.assertRaises(ValueError):
            test.revoke(cpu, rows, symbols, 'clean')

    def test_refusal_is_not_end_of_console_or_a_shutdown(self):
        token = 'fedcba9876543210'
        tx = test.requests('flush', token)
        self.assertEqual(tx[:6], test.requests('clean', token))
        self.assertEqual(tx[6:], ['df', 'restart', 'df'])
        for case in ('eio', 'late', 'unknown'):
            with self.assertRaises(ValueError):
                test.requests(case, token)
        prompt = test.guest.trace.PROMPT
        reply = 'restart\n'+test.REFUSED+'\n'
        log = ('UEFI firmware (version test)\nTCG-TICKET: generation 0\nTCG-RNG: fixture\n'
               'TCG: PSCI power via HVC ready\n'+test.guest.trace.BANNER+'Darwin 25.5.0  arm64   PID 1 running\n'
               'service: fork + exec + pipe + wait4 OK\nCPUs: 1   page bytes: 4096   memory MiB: 512\n'+
               test.guest.trace.READY+'\n'+prompt+test.DF+'apfs  /dev/disk1s1  rw\n'+
               prompt+tx[1]+'\n'+test.fb.STAGED+'\ndisk1s1 unmounting volume TCGData, requested by: launchd.denali (pid 1)\n'
               '(numMountedAPFSVolumes 0)\nscratch unmounted; md0 visible\n'+test.fb.STATUS['eio']+'\n'+prompt+test.ROOT_DF+
               prompt+'job\nchild exited 23; boot ID verified\n'+prompt+'ticks\ncompleted sleeps: 5\n'+
               (prompt+reply+prompt+test.ROOT_DF)*2+prompt+'qemu-system-aarch64: terminating on signal 15 from pid 7 (<unknown process>)\n')
        self.assertEqual(test.serial(log.encode(), 'flush', token)[1], 5)
        for old, new in ((reply, ''), (test.REFUSED, 'power: normal restart'), ('completed sleeps: 5', 'completed sleeps: 4'),
                         ('signal 15', 'signal 9'), (test.ROOT_DF, test.DF+'apfs  /dev/disk1s1  rw\n'),
                         (test.fb.STATUS['eio'], test.fb.STATUS['clean']), ('fixture', 'MACH Reboot')):
            with self.subTest(old=old), self.assertRaises(ValueError):
                test.serial(log.replace(old, new).encode(), 'flush', token)
        with self.assertRaises(ValueError):
            test.serial(log.encode(), 'clean', token)
