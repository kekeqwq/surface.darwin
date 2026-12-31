"""No guest launch. Exercise the stored controls and reject independently changed trace fields."""
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_retained_evidence as audit


class Retained(unittest.TestCase):
    def test_scope_and_decisions(self):
        rec = json.loads(audit.OUTPUT.read_bytes())
        self.assertFalse(rec['actual_reset'] or rec['physical_device'] or rec['durable_storage_proven'])
        results = rec['guests']
        self.assertEqual(list(results), ['cut', 'request', 'open', 'busy', 'mismatch'])
        for k, row in results.items():
            self.assertEqual((row['writes'], row['flushes'], row['final_bar_command']), (0, 0, 0))
            self.assertEqual(row['data_mounted'], k in ('cut', 'request', 'open'))
            if row['data_mounted']:
                self.assertEqual((row['reads'], row['selected_xid'], row['bytes_verified']), (304, 6, 4096))
                self.assertTrue(row['controller_stopped'] and row['eof'] and row['read_only'])
        self.assertEqual(results['busy']['kernel_records'], 0)
        self.assertEqual(results['mismatch']['store_events'][0], [1, 2, 15, 292])
        self.assertEqual(results['mismatch']['page_sha256'], results['request']['page_sha256'])
        self.assertEqual(results['mismatch']['medium_before_and_after'], results['cut']['medium_before_and_after'])

    @unittest.skipUnless((audit.LEDGER/'cut/cpu.log').exists(), 'private trace')
    def test_cpu_claim_and_packet_boundaries(self):
        d = audit.LEDGER/'cut'
        cpu = (d/'cpu.log').read_text()
        rec = json.loads((d/'run.json').read_bytes())
        rows = audit.ctrl.trace.rows(cpu, *rec['inputs'][1:])
        regs, = [r.regs[:4] for r in rows if r.key == audit.build.CLAIM]
        raw = bytes(8)+struct.pack('<4Q', *regs)
        self.assertEqual(audit.controller(cpu, rows, raw, True)['reads'], 304)
        with self.assertRaises(ValueError):
            audit.controller(cpu, rows, raw[:-1]+bytes([raw[-1]^1]), True)
        pre, suffix = cpu.split(' PC=', 1)
        for line in ('pci_nvme_enqueue_req_completion cid 308 ', 'pci_nvme_rw_cb cid 5 ',
                     audit.ctrl.audit.flush.NVME+'0x403'):
            self.assertEqual(suffix.count(line), 1)
            with self.subTest(line=line), self.assertRaises(ValueError):
                audit.controller(pre+' PC='+suffix.replace(line, 'other '), rows, raw, True)
        with self.assertRaises(ValueError):
            audit.controller(cpu, rows, raw, False)

    @unittest.skipUnless((audit.LEDGER/'busy/cpu.log').exists(), 'private trace')
    def test_busy_rejection(self):
        d = audit.LEDGER/'busy'
        cpu = (d/'cpu.log').read_text()
        log = (d/'serial.log').read_bytes().decode('ascii', 'replace').replace('\r', '')
        self.assertEqual(audit.firmware(cpu, log, True)['reader'], 'Compromised Data')
        for c, l in ((cpu+' PC=0', log), (cpu, log.replace('44574D32', '44574D31')),
                     (cpu, log.replace('timeout -1', 'timeout 10')), (cpu+'pci_nvme_write', log)):
            with self.assertRaises(ValueError):
                audit.firmware(c, l, True)
