"""The QEMU volatile mailbox is not a cold recovery or rollback authority."""
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import virt_ticket as t
from virt_ticket import commit, data

SAMPLE = json.loads((ROOT/'evidence/darwin-ticket-tcg.json').read_text())
RESULT = SAMPLE['results']


class WarmRAM(unittest.TestCase):
    def test_private_device_and_public_results(self):
        raw = (json.dumps(RESULT, indent=2, sort_keys=True)+'\n').encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), SAMPLE['verified_sha256'])
        self.assertEqual(SAMPLE['device'], t.DEVICE)
        self.assertEqual(tuple(SAMPLE['order']), t.power.ROLL)
        self.assertEqual(SAMPLE['driver'], t.DRIVER)
        self.assertEqual(SAMPLE['generated'], t.GENERATED)
        self.assertEqual(SAMPLE['probes'], {k: t.sha(ROOT/'probe'/k) for k in t.PROBES})
        self.assertEqual(t.GENERATED['virt_power.inc'], hashlib.sha256(t.dispatch().encode()).hexdigest())
        self.assertFalse(any(SAMPLE[k] for k in ('host_restage', 'cold_resume', 'nvram_saved', 'surface_executed',
                                                'usb_staged', 'install_ready', 'erase_authorized')))
        self.assertTrue(SAMPLE['host_serial_commands'] and SAMPLE['host_observes_before_restart'])
        t.compare(RESULT)
        rows = [RESULT['boots'][k] for k in t.power.ROLL]
        self.assertEqual([b['reads']+b['writes']+b['flushes'] for b in rows], [593, 608, 607, 597])
        self.assertEqual([b['power']['nvram_sync'] for b in rows], ['kIOReturnNotReady']*4)
        self.assertEqual(RESULT['efi'][t.rng.LOADER], t.rng.loader_pin(True))
        self.assertNotEqual(t.rng.loader_pin(True), t.rng.loader_pin(False))

    def test_cold_failure_uses_the_same_initial_inputs(self):
        sample = json.loads((ROOT/'evidence/darwin-ticket-loss-tcg.json').read_text())
        result = sample['results']
        raw = (json.dumps(result, sort_keys=True, indent=2)+'\n').encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), sample['verified_sha256'])
        self.assertEqual(t.sha(ROOT/'evidence/darwin-ticket-tcg.json'), sample['warm_reference_sha256'])
        self.assertEqual(result['efi'], RESULT['efi'])
        first, cold = (result['boots'][k] for k in ('create', 'bad-claim'))
        self.assertNotEqual(first['qemu_pid'], cold['qemu_pid'])
        self.assertEqual(first['ticket_events'], RESULT['boots']['create']['events'][:2])
        self.assertEqual(cold['ticket_events'], [])
        self.assertEqual(cold['store_events'], [[1, 1, 15, 292], [2, 0, 0, 0], [3, 0, 0, 1]])
        self.assertEqual(first['output'], cold['input'])
        self.assertEqual(cold['input'], cold['output'])
        self.assertEqual(first['logs']['snapshot.zlib'], cold['logs']['snapshot.zlib'])
        self.assertEqual((cold['writes'], cold['flushes']), (0, 0))
        self.assertTrue(sample['host_stopped_both'])
        self.assertFalse(sample['successor_published'] or sample['cold_resume'] or sample['interrupted_during_write'])

    def test_no_missing_generation_or_stale_claim(self):
        for case in t.power.ROLL:
            for field in ('claim', 'next', 'input', 'output', 'writes', 'reads', 'controller_stopped', 'events', 'rng'):
                changed = copy.deepcopy(RESULT)
                b = changed['boots'][case]
                b[field] = 0 if field not in ('next', 'output') else b['claim' if field == 'next' else 'input']
                with self.subTest(case=case, field=field), self.assertRaises(ValueError):
                    t.compare(changed)

    def test_post_flush_scan_is_mandatory_only_in_this_variant(self):
        prefix = commit.prefix_ops()
        flush = (0, 0, 0)
        normal = prefix+prefix[:2]+[(2, 32768, 8), (2, 32776, 8)]+prefix[:2]+[(1, 32784, 8), flush]
        scan = prefix[:2]+prefix[35:]
        self.assertEqual(len(scan), 259)
        def check(ops, *, ticket=True):
            return commit.bus('reopen', '', '\n'.join(data.bus_lines(ops)), '', ticket=ticket)
        self.assertEqual(check(normal+scan), (normal+scan)[292:])
        self.assertEqual(check(normal, ticket=False), normal[292:])
        with self.assertRaises(ValueError):
            check(normal+scan, ticket=False)
        for tail in ([], scan[:-1], scan[1:], scan[2:], scan[::-1], scan+[flush], scan+[(1, 32784, 8)]):
            with self.subTest(), self.assertRaises(ValueError):
                check(normal+tail)
        with self.assertRaises(ValueError):
            check(normal[:-1]+scan+[flush])
        with self.assertRaises(ValueError):
            check(normal+scan, ticket=1)

    def test_busy_torn_and_corrupt_records_with_shared_c_parser(self):
        code = r'''
#define DENALI_TCG_TICKET 1
#include "virt_ticket.h"
#include <assert.h>
static void complement(unsigned *p) { for (int i=0;i<10;i++) p[i+10]=~p[i]; }
int main(void) {
    unsigned a[TICKET_WORDS]={0}, b[TICKET_WORDS]={0};
    assert(sizeof(a)==4096 && ticket_generation(a)==0);
    for (unsigned n=1; n<=3; ++n) {
        b[0]=TICKET_VALID; b[1]=n;
        for (unsigned i=2;i<10;i++) b[i]=n*100+i;
        complement(b);
        a[0]=TICKET_BUSY;
        assert(ticket_generation(a)<0);
        for (int j=1;j<20;++j) {
            a[j]=b[j]; assert(ticket_generation(a)<0);
        }
        a[0]=TICKET_VALID;
        assert(ticket_generation(a)==(int)n);
        for (unsigned i=0;i<TICKET_WORDS;i++) for (unsigned j=0;j<32;j++) {
            a[i]^=1U<<j; assert(ticket_generation(a)<0); a[i]^=1U<<j;
        }
    }
    a[1]=0; complement(a); assert(ticket_generation(a)<0);
    a[1]=4; complement(a); assert(ticket_generation(a)<0);
    a[1]=1; for (unsigned i=2;i<10;i++) a[i]=0;
    complement(a); assert(ticket_generation(a)<0);
    a[0]=0; assert(ticket_generation(a)<0);
}
'''
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'ticket'
            subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-I', ROOT/'probe',
                            '-xc', '-', '-o', path], input=code, text=True, check=True, timeout=30)
            subprocess.run([path], check=True, timeout=15)
