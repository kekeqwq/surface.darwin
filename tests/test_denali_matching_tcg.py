"""Public evidence and fabricated register rows only. No device or QEMU access."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import denali_matching_tcg as m
from r0 import sha


def synthetic():
    # Deliberately use distinct frames and arbitrary, non-kernel addresses.
    s = {k: (i+1)*4096 for i, k in enumerate((m.BOOT, m.PE, m.REGISTER, m.WORKER, m.ARM, m.ML,
                                             'pe.return', 'vm.return', 'root.return', 'root.registered',
                                             'candidate.return', 'enable.b'))}
    off = (0, 0, 0, 0)

    def make(k, args=off, lr=0, frame=1):
        return m.Row(k, args, frame*65536+96, lr, frame*65536, 0x3c4 if k in (m.trace.SYNC, m.trace.OBSERVE) else 0x204)

    rows = [make(k) for k in ['_processor_up']+[m.REGISTER, m.MATCH, m.JOB]*3+
            ['_load_static_trust_cache', '_OSKextRemoveKextBootstrap']]
    p = [make(k) for k in m.PREFIX]
    for i, lr in {0: s[m.BOOT]+0x374, 4: s['pe.return'], 5: s[m.PE]+0x10, 6: s['pe.return'],
                  7: s['root.return'], 8: s['root.registered'], 9: s[m.REGISTER]+0x134,
                  10: s[m.REGISTER]+0x134, 14: s['vm.return']}.items():
        p[i] = p[i]._replace(lr=lr)
    for i in (7, 8, 9, 10):
        p[i] = p[i]._replace(args=(80, 10 if i == 10 else 0, 0, 0))
    for i in (12, 14):
        p[i] = p[i]._replace(args=(1, 0, 0, 0))
    rows += p+[make(m.WORKER, frame=2), make(m.DO_MATCH, (80, 0, 0, 0), s[m.WORKER]+0x280, 2)]
    for i in range(25):
        rows += [make(k, (15, 0x9600004f, 0, 0), frame=2) for k in (m.trace.SYNC, m.trace.OBSERVE)]*5
        rows.append(make(m.CPP, (i+1, 0, 0, 0), frame=2))
    driver = (30, 31, 0, 0)
    rows += [make(m.PROBE, driver), make(m.CANDIDATE, (31, 30, 0, 0)), make(m.ARM, driver, s['candidate.return'], 3)]
    for k, site in ((m.MAP_GIC, 'map.return'), (m.DIST, 'dist.return'), (m.WAKE, 'wake.return')):
        rows += [make(k, (30, 1, 0, 0), s[m.ARM]+m.RETURNS[site][1], 4), make(site, (1, 0, 0, 0), frame=4)]
    rows += [make(m.CPU, driver, s[m.ARM]+0x2ec, 4), make('cpu.return', (1, 0, 0, 0), frame=4),
             make(m.BSD, lr=s[m.BOOT]+0x3ec), make('_bsd_bufferinit')]
    q = [make(k, frame=4) for k in m.ACTIVATE]
    for i, a in {0: (40, 0, 0, 0), 1: (40, 0, 0, 0), 2: (30, 0, 40, 0), 4: (40, 31, 0, 30),
                 9: (30, 1, 0, 0), 10: driver, 13: driver, 14: driver, 15: driver}.items():
        q[i] = q[i]._replace(args=a)
    for i, lr in {0: s[m.ARM]+0x598, 4: s[m.ARM]+0x638, 6: s[m.ARM]+0x660, 7: s[m.ML]+0x1e4,
                  10: s['enable.b'], 13: s[m.ARM]+0x6c8}.items():
        q[i] = q[i]._replace(lr=lr)
    q[-1] = make('candidate.return', (1, 0, 0, 0), frame=3)
    events = [(len(rows)+i, k) for i in (10, 17) for k in range(3)]
    return rows+q+[make('_IOKitBSDInit'), make(m.ROOT_SEARCH)], events, s


class Matching(unittest.TestCase):
    def test_evidence(self):
        doc = json.loads((ROOT/'evidence/denali-matching-tcg.json').read_bytes())
        prior = ROOT/'evidence/denali-method-tcg.json'
        self.assertEqual(sha(prior), doc['prior_method_evidence_sha256'])
        original = json.loads(prior.read_bytes())
        self.assertEqual(original['verified_sha256'], m.PRIOR_PIN)
        self.assertEqual(doc['map_sha256'], m.MAP_PIN)
        self.assertEqual(doc['fileset_sha256'], m.IMAGE_PIN)
        self.assertNotEqual(doc['field_excluded_sha256'], m.IMAGE_PIN)
        self.assertFalse(any(doc[k] for k in ('hardware_execution', 'usb_modified', 'root_mounted', 'install_ready',
                                              'erase_authorized')))
        pids = set()
        for label, run in doc['runs'].items():
            raw = (json.dumps(run['guests'], indent=2, sort_keys=True)+'\n').encode()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), run['verified_sha256'])
            self.assertEqual(set(run['guests']), set(m.CASES))
            for case, guest in run['guests'].items():
                pids.add(guest['pid'])
                self.assertEqual(guest['efi_normalized'], original['results'][case]['files_normalized'])
                check, activation = guest['matching'], guest['activation']
                order = [check[k] for k in ('lockdown', 'root_job', 'pe_return', 'root_worker_match', 'arm_start',
                                           'io_cpu_start', 'bsd_entry')]
                self.assertEqual(order, sorted(set(order)))
                self.assertEqual(check['gic_returns'], [1, 1, 1])
                if label == 'bsd_entry':
                    self.assertIsNone(activation)
                    self.assertEqual(guest['filtered_cpu_rows'], order[-1]+1)
                else:
                    self.assertEqual(label, 'root_search')
                    follow = [activation[k] for k in ('controller_entry', 'ml_entry', 'enable_entry', 'enable_return',
                                                       'ml_return', 'driver_return', 'iokit_bsd_entry', 'root_search_entry')]
                    self.assertEqual(order+follow, sorted(set(order+follow)))
                    self.assertEqual(activation['ppi27_pairs'], {'profile': 296, 'appended': 298}[case])
                    self.assertEqual(activation['pairs_inside_enable'], 1)
                    self.assertEqual(activation['driver_result'], 1)
                    self.assertEqual(activation['interrupt_action_rc'], activation['ml_rc'])
                    self.assertEqual(activation['ml_rc'], 0)
                    self.assertEqual(guest['filtered_cpu_rows'], follow[-1]+1)
        self.assertEqual(len(pids), 4)

    def test_matching(self):
        rows, events, s = synthetic()
        result = m.matching(rows, s)
        self.assertLess(result['pe_return'], result['root_worker_match'])
        self.assertEqual(result['paired_sync'], 125)
        self.assertEqual(m.activation(rows, events, s, result)['ppi27_pairs'], 2)
        for name, field, value in ((m.LOCK, 'lr', 0), (m.START, 'sp', 0), ('post.return', 'args', (1, 0, 0, 0)),
                                   (m.ROOT_NUB, 'args', (70, 0, 0, 0)), (m.DO_MATCH, 'lr', 0),
                                   (m.WORKER, 'sp', 65536), (m.DO_MATCH, 'args', (70, 0, 0, 0)),
                                   (m.PROBE, 'args', (30, 99, 0, 0)), (m.ARM, 'lr', 0), (m.WAKE, 'psr', 0),
                                   ('dist.return', 'args', (0, 0, 0, 0)), ('wake.return', 'fp', 0), (m.BSD, 'sp', 0)):
            changed = [r._replace(**{field: value}) if r.name == name else r for r in rows]
            with self.subTest(name=name, field=field), self.assertRaises(ValueError):
                m.matching(changed, s)

    def test_activation(self):
        rows, events, s = synthetic()
        summary = m.matching(rows, s)
        for name, field, value in (('handler.return', 'args', (1, 0, 0, 0)), ('ml.return', 'args', (1, 0, 0, 0)),
                                   (m.HANDLER, 'args', (40, 31, 1, 30)), (m.INIT, 'args', (30, 0, 0, 0)),
                                   (m.ENABLE, 'lr', 0), ('candidate.return', 'args', (0, 0, 0, 0)),
                                   ('candidate.return', 'fp', 0), (m.ROOT_SEARCH, 'name', '_vfs_mountroot')):
            changed = [r._replace(**{field: value}) if r.name == name else r for r in rows]
            with self.subTest(name=name, field=field), self.assertRaises(ValueError):
                m.activation(changed, events, s, summary)
        for bad in (events[:-1], events[3:], events[::-1], [(j+1, k) for j, k in events],
                    events[:3]+[(events[0][0]+2, k) for k in range(3)], events[:4]+events[5:]+events[4:5]):
            with self.subTest(events=bad), self.assertRaises(ValueError):
                m.activation(rows, bad, s, summary)

    def test_cpu_filter(self):
        def block(pc, el):
            regs = ' '.join(f'X{i:02}={i:016x}' for i in range(31))
            return f' PC={pc:016x} {regs} SP={48:016x}\nPSTATE={516:016x} ---- {el}  BTYPE=0\n'

        text = m.IRQ[0]+'\n'+block(0x4cb97488, 'EL1h')+block(8, 'EL1t')+'\n'.join(m.IRQ)+'\n'
        points = {m.ARM: 8}
        rows, events = m.records(text, points)
        self.assertEqual([x.name for x in rows], ['entry', m.ARM])
        self.assertEqual(events, [(1, 0), (1, 1), (1, 2)])
        for bad in (text.replace('EL1t', 'EL0t'), text.replace('X30=', 'X29='), text.replace('0x1b', '0x1c'),
                    text+'arm_psci_call PSCI Call\n', text+'gicv3_icc_generate_sgi\n', text+' PC=0000000000000008 '):
            with self.assertRaises(ValueError):
                m.records(bad, points)
