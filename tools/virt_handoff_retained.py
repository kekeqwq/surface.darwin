"""Fixed inputs for an offline retained-ticket experiment. No device or guest entry point.

The original runs did not dump the BAR. Reconstruct publication *only* from
that sender's X0..X3 at ticket_out, independently of the storage bytes. In
'open' this deliberately models rollback to a page already consumed once.
"""
import contextlib
import io
import json
import struct

import virt_handoff_cold_evidence as cold
import virt_preflight_host as host
from apfs import hash_bytes, substitute
from r0 import require, sha
from sources import ROOT
from virt_handoff_cold_io import CASES, WORK, chain, ctrl, cut, ro

PROBE = ROOT/'probe'
COLD_PIN = 'df123043167bf6b549b1e5796b5774711d1aa03d05a2c74617ca16ebe38b1ad7'
HOST = ROOT/'evidence/darwin-preflight-host.json'
HOST_PIN = '5cdac5f86dc8e70bf5460cde5732bdc1af97964ad4784efd305c6e3075d2ca1d'
VALID = 0x44574d31
PUBLISHED = [(1, 0, 1, 292), (2, 0, 8194, 556), (3, 0, 1, 1)]
CONSUMED = (1, 1, 2, 292)
SLOT = 'denali-retained-sha256'
STORE = 'denali-store-sha256'


def references():
    require(sha(cold.REPORT) == COLD_PIN and sha(HOST) == HOST_PIN and sha(ctrl.REFERENCE) == ctrl.PIN and
            sha(cold.capture.paired.REPORT) == cold.capture.PAIR_PIN, 'changed prior observations')
    doc = json.loads(cold.REPORT.read_bytes())
    cold.compare(doc['cases'])
    require(doc['retained_ticket_tested'] is False and doc['writable_cold_resume'] is False,
            'empty-device controls only')
    return doc


def published_page(words):
    require(type(words) is tuple and len(words) == 4 and any(words) and
            all(type(n) is int and 0 <= n < 1 << 64 for n in words), 'bad sender digest registers')
    prefix = struct.pack('<II4Q', VALID, 1, *words)
    return prefix + bytes(b ^ 0xff for b in prefix) + bytes(4096-80)


def publication(case, cpu, symbols, source):
    require(case in CASES and source['case'] == case and hash_bytes(cpu.encode('ascii')) == source['source_cpu'],
            'wrong source trace')
    records, ticket = ctrl.data.records, ctrl.ticket
    reused = case == 'open'
    require(records(cpu, symbols, ticket.EVENT) == PUBLISHED + [CONSUMED]*reused and
            [x[0] for x in records(cpu, symbols, ticket.FINISH)] == [1], 'not a single published generation')
    out, = records(cpu, symbols, ticket.OUT)
    received = records(cpu, symbols, ticket.IN)
    page = published_page(out)
    require(page[8:40].hex() == source['window_sha256'] and len(received) == 1+reused and
            received[1:] == [out]*reused, 'wrong candidate, window or prior consumption')
    return page


def archives():
    """Replay the two sender traces and the continuous no-write receiver, never the GET run."""
    doc = references()
    with contextlib.redirect_stderr(io.StringIO()):
        pair = json.loads(cut.verify.reconstruct(cut.LEDGER, rebuild=False))
    control = chain.qualify(readback=False)
    require(pair == json.loads(ctrl.REFERENCE.read_bytes())['results'] and
            control == json.loads(cold.capture.paired.REPORT.read_bytes())['control'], 'source replay drift')
    samples, rows = {}, {}
    for case in CASES:
        info, snapshot, _ = cold.capture.source(case)
        require(info == doc['cases'][case]['source'], 'different synthetic medium')
        opened = case == 'open'
        d = chain.CONTROL if opened else cut.LEDGER/case
        sender = control['sender'] if opened else pair['boots'][case]
        require(sender['controller_stopped'] and sender['bus_master_disabled'] and sender['finish_return_w0'] == 1 and
                sender['successor_published'] and sender['psci_reset_requested'] is (case != 'cut'), 'wrong publisher')
        raw = (d/'cpu.log').read_bytes()
        saved = ctrl.pre.private_bytes(d/'run.json')
        packed = ctrl.pre.private_bytes(d/'snapshot.zlib')
        expected = control['logs'] if opened else sender['logs']
        require(hash_bytes(saved) == expected['run.json'] and hash_bytes(packed) == info['compressed_sha256'] and
                hash_bytes(snapshot) == info['medium_sha256'] and len(packed) < 1 << 20, 'wrong archived inputs')
        report, symbols, _ = json.loads(saved)['inputs']
        page = publication(case, raw.decode('ascii'), symbols, info)
        rx = ctrl.pre.private_bytes(cold.location(case)/'reader/run.json')
        line = report['args'].replace(ctrl.ticket.CREATE, ctrl.ticket.RESUME).removesuffix(' tcgp=1')
        require(hash_bytes(rx) == doc['cases'][case]['reader']['logs']['run.json'] and
                json.loads(rx)['inputs'][0]['args'] == line, 'not the recorded reader and warm boot lines')
        rows[case] = {'cpu_sha256': info['source_cpu'], 'medium_sha256': info['medium_sha256'],
                      'compressed_sha256': info['compressed_sha256'], 'out_sha256': page[8:40].hex(),
                      'reconstructed_page_sha256': hash_bytes(page),
                      'publisher_reset_requested': sender['psci_reset_requested'], 'previously_consumed': opened,
                      'last_boot_stopped_controller': control['receiver']['controller_stopped'] if opened else True}
        samples[case] = (page, packed)
    require(all(len({r[key] for r in rows.values()}) == len(CASES) for key in
                ('cpu_sha256', 'medium_sha256', 'out_sha256', 'reconstructed_page_sha256')), 'spliced capture')
    return rows, samples


def reader_controller(original):
    """A separate read-only build, not a run-time mode of the warm writer."""
    require(hash_bytes(original.encode()) == ro.reader.PINS['virt_commit.cpp'], 'not the pinned read-only receiver')
    text = substitute(original, 'unsigned inspect(const uint8_t expected[32]) {',
                      '#include "virt_retained_pages.inc"\nunsigned inspect(const uint8_t expected[32]) {')
    line = '        SHA256_Update(&hash, scratch, n * 512);'
    text = substitute(text, line, '        retainedRemember(offset/8, n/8);\n'+line)
    text = substitute(text, 'sp11_nvme_read(&ctrl, First + block*8, n*8, dst)',
                      '!retainedRead(unsigned(block), n, dst)')
    text = substitute(text, f'chosen->getProperty("{STORE}")', f'chosen->getProperty("{SLOT}")')
    text = substitute(text, '!chosen->getProperty("ephemeral-storage")',
                      f'!chosen->getProperty("{STORE}") && !chosen->getProperty("ephemeral-storage")')
    require(not any(x in text for x in ('ticketConsume', 'denali_ticket_finish', 'sp11_nvme_arm_write_fence(',
                                        'sp11_nvme_write(', 'sp11_nvme_flush(')), 'writer in cold receiver')
    return text


def fragments():
    """Keep actual inspect, begin, mode, loader and queue code. Mock only host services and hardware."""
    doc = references()
    baseline = json.loads(HOST.read_bytes())
    require(all(sha(ROOT/name) == pin for name, pin in baseline['sources'].items()) and
            sha(ROOT/'tools/virt_recover.py') == doc['sources']['tools/virt_recover.py'], 'changed parent sources')
    warm = (WORK/'virt-commit/virt_commit.cpp').read_text()
    reader = ro.reader.controller((PROBE/'virt_commit.cpp').read_text())
    cold_src = reader_controller(reader)
    require(hash_bytes(warm.encode()) == host.trial.CONTROLLER and
            (ro.ROOT/'virt-commit/virt_commit.cpp').read_text() == reader, 'different controller')
    definitions = ctrl.commit.generated(WORK)
    for name, text in definitions.items():
        require(hash_bytes(text.encode()) == ro.reader.PINS[name] == host.ticket.GENERATED[name], 'fixture drift')
    bus = definitions['commit_bus.inc']
    efi = host.fragments()['host_efi.inc']
    pci = (PROBE/'test_preflight_loader.inc').read_text().split('static EFI_STATUS attempt_loader(')[0]
    require(hash_bytes(efi.encode()) == baseline['generated']['host_efi.inc'] and
            pci.endswith('#include "host_efi.inc"\n\n'), 'loader or mock changed')
    fixtures = {'commit_fixture.h': definitions['commit_fixture.h'], 'pci.inc': pci,
                'tables.inc': bus[bus.index('bool same('):bus.index('unsigned controller()')],
                'check_gpt.inc': bus[bus.index('    if (!tables())'):],
                'host_efi.inc': '#if RETAINED_READER\n'+efi[:efi.index('STATIC EFI_STATUS\nTcgWarm')]+
                                '#include "virt_retained_efi.inc"\n#else\n'+efi+'\n#endif\n'}
    end = '    qualified = true;\n    return 0;\n}'
    for name, src in [('warm', warm), ('reader', cold_src)]:
        require(src.count(end) == 1, 'ambiguous end of inspect')
        head = src[src.index('struct Locked {'):src.index(end)+len(end)]
        body = src[src.index('extern "C" unsigned denali_commit_begin('):]
        if name == 'warm':
            # Observe mode and the fence, then exit without opening or writing anything.
            body = body[:body.index('extern "C" unsigned native_ufs_store_gpt_check(')]
            head = substitute(head, '#include "virt_ticket_revoke.inc"\n', '')
        else:
            # Keep the read-only STOP; no caller for the three panic-only mutation stubs.
            body = body[:body.index('extern "C" int native_ufs_store_write(')]+body[body.index(
                'extern "C" void denali_commit_stop('):]
        fixtures[name+'.inc'] = head+'\n'+body
    return fixtures, hash_bytes(cold_src.encode())
