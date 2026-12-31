"""Keep a published page, successful FINISH, PSCI request and an actual second entry distinct."""
import json
import os
import sys
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_handoff_el1_evidence as ev
import virt_handoff_el1_trace as trace
from virt_handoff_el1_evidence import ARMS, PILOT, build, io

REPORT = ROOT/'evidence/darwin-handoff-el1-pilot.json'
LOCAL = PILOT.is_dir() and os.geteuid() != 0


def raw(case):
    return io.unpack((PILOT/case/'cpu.zlib').read_bytes()), (PILOT/case/'uart.log').read_bytes()


def alter(cpu, name, before, after, *, last=False):
    site = f' PC={io.BASE+io.PC[name]:016x} '.encode()
    pieces = cpu.split(site)
    assert len(pieces) > 1 and before != after
    n = -1 if last else 1
    assert before in pieces[n].split(b' PC=')[0]
    pieces[n] = pieces[n].replace(before, after, 1)
    return site.join(pieces)


class HandoffEL1(unittest.TestCase):
    def test_pilot_scope_and_receipts(self):
        self.assertEqual(ev.sha(REPORT), '57395fc3381e6fe9807ac685b810a02a52eadb06414d0cb81c21623e7d2f3e5b')
        data = json.loads(REPORT.read_bytes())
        for key, value in ev.scope().items():
            self.assertEqual(data[key], value)
        self.assertTrue(data['pilot'])
        self.assertFalse(data['complete_cut_matrix'])
        self.assertFalse(data['verified_disk_qualification'])
        for k, pin in data['observers'].items():
            self.assertEqual(ev.sha(ROOT/'tools'/k), pin)
        for k, pin in data['guest_sources'].items():
            self.assertEqual(ev.sha(ROOT/k), pin)
        cases = data['cases']
        self.assertEqual(set(cases), set(ARMS))
        self.assertEqual(ev.root_hash(cases), ev.PIN)
        self.assertEqual([cases[k]['finish_w0'] for k in ARMS], [None, None, None, 1, 1, 1, 0, None])
        self.assertEqual([cases[k]['sender_command'] for k in ARMS], [2, 2, 0, 0, 0, 0, 2, 2])
        self.assertEqual([cases[k]['sender_valid_page_observed'] for k in ARMS], [False]+[True]*5+[False]*2)
        self.assertEqual([k for k in ARMS if cases[k]['receiver_validated_page']], ['reset'])
        self.assertEqual(cases['reset']['psci'], [trace.RESET, trace.OFF])
        self.assertEqual(cases['request_only']['psci'], [trace.RESET])
        self.assertEqual(cases['request_only']['files']['fixture.elf'], cases['reset']['files']['fixture.elf'])
        self.assertEqual(data['summary']['finish_success_without_psci'], ['finish_returned'])
        for k in ('command_written', 'finish_returned'):
            self.assertEqual(cases[k]['last_sender_sample_at_edge'], 24)
            self.assertGreater(cases[k]['last_edge'], 24)

    def test_transport_is_diskless_and_closed(self):
        self.assertEqual(len(io.CASES), 36)
        self.assertEqual(len(set(map(io.index, io.CASES))), 35)
        self.assertEqual(io.command('request_only'), io.command('reset')+['-no-reboot'])
        with self.assertRaises(ValueError):
            io.command('../disk')
        for name in io.CASES:
            with self.subTest(case=name):
                args = io.command(name)
                for key in ('-drive', '-blockdev', '-qmp', '-plugin', '-bios', '-append', '-netdev', '-virtfs'):
                    self.assertNotIn(key, args)
                self.assertEqual(args.count('-device'), 1)
                self.assertEqual(args[args.index('-device')+1], 'pci-testdev,addr=0x5,membar=4096,membar-backed=on')
                self.assertEqual(args[args.index('-nic')+1], 'none')
                self.assertEqual(args[args.index('-monitor')+1], 'none')
        data = zlib.compress(b'X')
        self.assertEqual(io.unpack(data), b'X')
        for malformed in (data+data, data[:-1], data+b'\0', zlib.compress(bytes(io.LIMIT+1))):
            with self.assertRaises(ValueError):
                io.unpack(malformed)

    @unittest.skipUnless(LOCAL, 'private EL1 traces')
    def test_archive_is_read_only(self):
        with (patch.object(io, 'capture', side_effect=AssertionError('no capture')),
              patch.object(build, 'prepare', side_effect=AssertionError('no build')),
              patch.object(build, 'check_tools', side_effect=AssertionError('no QEMU'))):
            self.assertEqual((json.dumps(ev.evidence(), sort_keys=True, indent=2)+'\n').encode(), REPORT.read_bytes())

    @unittest.skipUnless(LOCAL, 'private EL1 traces')
    def test_no_inference_from_other_arms_or_later_events(self):
        cpu, uart = raw('reset')
        baseline = trace.Audit(cpu).inspect('reset', uart)
        self.assertEqual(baseline['sample_sha256'][1:], [trace.fingerprint(trace.NEXT)]*2)
        for point, old, new in [('ret', b'X00=0000000000000001', b'X00=0000000000000000'),
                                ('ret', b'X30=00000000400808a0', b'X30=00000000400808a4'),
                                ('ret', b'SP=0000000043ffff70', b'SP=0000000043ffff60'),
                                ('hvc', b'X00=0000000084000009', b'X00=0000000084000008'),
                                ('hvc', b'arm_psci_call', b'bad_psci_call'),
                                ('close', b'@0x4 <- 0x0', b'@0x4 <- 0x2'),
                                ('payload', b'X21=0000000000000001', b'X21=0000000000000002'),
                                ('valid', b'X24=0000000044574d31', b'X24=0000000044574d32'),
                                ('entry', b'EL1h', b'EL0t'), ('off', b'reason=6', b'reason=4')]:
            with self.subTest(pc=point, changed=old), self.assertRaises(ValueError):
                trace.Audit(alter(cpu, point, old, new)).inspect('reset', uart)
        request, short = raw('request_only')
        trace.Audit(request).inspect('request_only', short)
        for case, bad, text in [('reset', request, uart), ('request_only', cpu, short), ('reset', cpu, short),
                                ('reset', cpu+b'pci_nvme_write\n', uart), ('reset', cpu[:-1], uart),
                                ('reset', cpu.replace(b'pci_cfg_write', b'pci_cfg_write extra\n', 1), uart)]:
            with self.assertRaises(ValueError):
                trace.Audit(bad).inspect(case, text)

    @unittest.skipUnless(LOCAL, 'private EL1 traces')
    def test_page_source_and_exact_duplicate_limits(self):
        cpu, uart = raw('valid_stored')
        baseline = trace.Audit(cpu).inspect('valid_stored', uart)
        self.assertEqual(baseline['duplicate_copy_offsets'], [])
        for old, new in [(b'X09=000000001000c000', b'X09=000000001000d000'),
                         (b'X08=0000000000000ffc', b'X08=0000000000000ff8'),
                         (b'X11=0000000000000000', b'X11=0000000000000001')]:
            with self.subTest(changed=old), self.assertRaises(ValueError):
                trace.Audit(alter(cpu, 'loaded', old, new, last=True)).inspect('valid_stored', uart)
        start = cpu.index(b' PC=00000000400801c0 ')
        end = cpu.index(b' PC=', start+1)
        duplicate = cpu[start:end]
        once = cpu[:start]+duplicate+cpu[start:]
        checked = trace.Audit(once).inspect('valid_stored', uart)
        self.assertEqual(checked['duplicate_copy_offsets'], [0])
        self.assertEqual(ev.normalized(once, checked), cpu)
        for part in (duplicate*2, duplicate.replace(b'X11=0', b'X11=1'), duplicate+b'pci_cfg_write extra\n'):
            with self.assertRaises(ValueError):
                trace.Audit(cpu[:start]+part+cpu[start:]).inspect('valid_stored', uart)
        with self.assertRaises(ValueError):
            trace.Audit(cpu).inspect('valid_stored', uart.replace(b'44574d31', b'44574d32', 1))
