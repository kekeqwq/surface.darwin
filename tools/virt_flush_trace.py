"""Validate the final explicit NVMe Flush separately from all 34 data and bitmap writes."""
import re

import apfs
import virt_detach_trace as trace
import virt_flush_detach as stop
import virt_flush_io as io
from r0 import require
from virt_detach_io import commit, guest, rng, store
from virt_feedback import STAGED, STATUS
from virt_late_trace import FLUSH, READ, RETURNS, WRITE, feedback, ticket

FAIL = 0x280
PARSE = '_sp11_nvme_parse_gpt'
NVME = 'pci_cfg_write nvme 00:03.0 @0x4 <- '
RAM = 'pci_cfg_write pci-testdev 00:05.0 @0x4 <- '
# The submission and flush_ns trace NSID 1. The separate QEMU error record
# has nsid 0, unlike the read/write completions. Bind all three as emitted.
TERMINAL = ["pci_nvme_io_cmd cid 338 nsid 0x1 sqid 1 opc 0x0 opname 'NVME_NVM_CMD_FLUSH'",
            'pci_nvme_flush_ns nsid 0x1', "pci_nvme_err_aio cid 338 err 'Input/output error' status 0x280",
            'pci_nvme_enqueue_req_completion cid 338 cqid 1 dw0 0x0 dw1 0x0 status 0x280',
            'pci_nvme_err_req_status cid 338 nsid 0 status 0x280 opc 0x0']


def groups():
    ops = trace.commands('clean')[:334]
    require([(cid, n, b) for cid, (op, b, n) in enumerate(ops, 5) if not op] ==
            [(301, 0, 0), (303, 0, 0), (338, 0, 0)] and ops[-3:] == [(1, 32784, 8), (1, 32776, 8), (0, 0, 0)]
            and len(ops) == 334 and [v for v in ops if v[0] == 1] == [v for v in trace.commands('clean') if v[0] == 1],
            'wrong Flush CIDs or write set')
    good = list(trace.expected_bus('clean'))
    index = good.index(TERMINAL[0])
    require(good[index:index+3] == TERMINAL[:2]+[TERMINAL[3].replace('0x280', '0x0')], 'wrong healthy Flush')
    return ops, good[:index]+TERMINAL


def continuations(rows, at):
    gpt = ['gpt.first', 'gpt.last']
    order = (gpt+['inline']+['gpt.scan']*32+['initial.read']*257+gpt+['store.read']+
             ['write.ret', 'setup.flush']*2+gpt+['write.ret']*32+['final.flush'])
    require(len(at) == len(order) == 334 and at[-1]+1 < len(rows) and
            ['inline' if rows[i].key == PARSE else rows[i+1].key for i in at] == order and
            sum(r.key in RETURNS or r.key == 'write.ret' for r in rows) == 333, 'changed per-CID continuations')


def associate(cpu, rows, s, ops, bus):
    sections = cpu.split(' PC=')[1:]
    at = [i for i, r in enumerate(rows) if r.key in (PARSE, FLUSH, READ, WRITE)]
    continuations(rows, at)
    require(len(rows) == len(sections), 'unpaired CPU rows')
    ctrl = rows[at[0]].regs[0]
    pos = 8  # four independently checked admin commands plus completions
    for cid, (i, (op, lba, n)) in enumerate(zip(at, ops, strict=True), 5):
        entry, ret = rows[i:i+2]
        failed = cid == 338
        count = 3+int(bool(op))+2*failed
        require(entry.regs[0] == ctrl != 0 and trace.traffic(sections[i]) == bus[pos:pos+count],
                'request/completion outside driver: '+str(cid))
        pos += count
        if cid == 7:
            require((op, lba, n) == (2, 1, 1) and entry.key == PARSE and ret.key == READ and
                    ret.regs[1:3] == (2, 1), 'not the inline GPT header read')
            continue
        require(entry.key == (FLUSH, WRITE, READ)[op] and (not op or entry.regs[1:3] == (lba, n)) and
                (ret.key == 'write.ret' if op == 1 else ret.key in RETURNS and RETURNS[ret.key][1] == entry.key) and
                trace.returns(entry, ret, s[ret.key]) == (0xfffffff9 if failed else 0), 'wrong return at CID '+str(cid))
    require(pos == len(bus), 'unaccounted events')


def controller(cpu, rows, s):
    def pc(k):
        return f' PC={s[k]:016x} '
    early, body = cpu.split(pc(commit.BEGIN))
    ops, bus = groups()
    require(apfs.hash_bytes('\n'.join(trace.traffic(early)).encode()) == trace.FIRMWARE and
            early.count(trace.ON) == 1 and trace.OFF not in early and trace.traffic(body) == bus,
            'unexpected firmware, write, Flush, readback or error')
    require(body.count(trace.OFF) == 2 and body.count(trace.ON) == 1 and
            body.index(pc('_sp11_nvme_init')) < body.index(trace.OFF) < body.index(trace.ON) <
            body.index('pci_nvme_admin_cmd') and body.split(pc(ticket.IN))[0].count('pci_nvme_read ') == 292 and
            [x for x in body.splitlines() if x.startswith((NVME, RAM))] == [NVME+'0x407', RAM+'0x2', NVME+'0x403'] and
            body.index(RAM+'0x2') < body.index(pc(ticket.IN)), 'wrong takeover, ticket or PCI state')
    before, during = body.split(pc(commit.STOP))
    during, after = during.split(pc('stop.ret'))
    final, off, end = during.split(pc(commit.EVENT))
    require(before.count('pci_nvme_write ') == 34 and before.count('pci_nvme_read ') == 297 and
            before.count('pci_nvme_flush_ns ') == 2 and trace.traffic(final) == TERMINAL and
            final.index(pc(FLUSH)) < final.index(TERMINAL[0]) < final.index(TERMINAL[-1]) < final.index(pc('final.flush'))
            and off.index(trace.OFF) < off.index(NVME+'0x403') and 'pci_nvme_' not in end+after,
            'wrong final command, controller disable or I/O after STOP')
    img = (io.WORK/'virt-commit-fileset/kernel.macho').read_bytes()
    require(s[PARSE] == io.last.BASE+0x5256970 and img[0x5256a34:0x5256a38].hex() == '41008052', 'wrong GPT read')
    io.old.branch(img, 0x5256a44, 0x5256360)
    associate(cpu, rows, s, ops, bus)
    require(feedback.io_returns(rows, 'clean', s) == 34, 'failed write or bitmap publication')
    return {'commands': len(ops), 'driver_returns': len(ops)-1, 'inline_header_cid': 7, 'firmware_reads': 136,
            'submitted_writes': 34, 'completed_writes_ok': 34, 'flushes': 3, 'flushes_ok': 2, 'reads': 297,
            'reads_ok': 297, 'final_reads': 0, 'final_reads_ok': 0, 'cid296_status': 0, 'cid338_status': FAIL,
            'cid338_signed_w0': -7, 'cid597_status': None, 'cid597_signed_w0': None,
            'bus_master_disabled': True, 'controller_stopped': True}


def serial(raw, token):
    # No generic QEMU aio diagnostic on the serial stream for this opcode.
    # Only the independently validated NVMe trace identifies the failure.
    log = raw.decode('ascii', 'replace').replace('\r', '')
    term = re.search(r'qemu-system-aarch64: terminating on signal 15 from pid [1-9][0-9]* \(<unknown process>\)\n\Z', log)
    require(term and log.count('qemu-system-aarch64:') == log.count('TCG-TICKET:') == 1 and
            log.count('UEFI firmware (version ') == 1 and 'TCG-TICKET: generation 0\nTCG-RNG:' in log and
            not any(v in log for v in ('power: normal', 'panic(cpu', 'saved: 4096', 'restored: 4096', 'I/O error',
                                       'aio failed:', STATUS['clean'])), 'unexpected firmware, early error or confirmation')
    log = log[:term.start()]
    parts = log.split(guest.trace.PROMPT)
    require(len(parts) == 7 and not parts[-1] and parts[0].endswith(guest.trace.READY+'\n') and
            'Darwin 25.5.0  arm64   PID 1 running' in parts[0] and
            'CPUs: 1   page bytes: 4096   memory MiB: 512' in parts[0], 'unexpected console')
    tx = store.requests('create', token)
    df = 'df\n/  hfs  root_device  ro\n/System/Volumes/Data  '
    ticks = re.fullmatch(r'ticks\ncompleted sleeps: (\d+)\n', parts[5])
    require([v.partition('\n')[0] for v in parts[1:-1]] == tx and parts[1] == df+'apfs  /dev/disk1s1  rw\n' and
            parts[3] == df+'hfs  root_device  ro\n' and parts[4] == 'job\nchild exited 23; boot ID verified\n' and
            ticks and int(ticks[1]) >= 5 and log.count(token) == log.count(STAGED) == 1 and
            parts[2].startswith(tx[1]+'\n'+STAGED+'\n') and log.count('numMountedAPFSVolumes 0') == 1 and
            'disk1s1 unmounting volume TCGData, requested by: launchd.denali (pid 1)' in parts[2] and
            parts[2].endswith('numMountedAPFSVolumes 0)\nscratch unmounted; md0 visible\n'+STATUS['eio']+'\n') and
            [x for x in log.splitlines() if x.startswith('store: ')] == [STATUS['eio']], 'incorrect PID 1 report')
    return log, int(ticks[1])


def inspect(d, token, rec):
    log, ticks = serial((d/'serial.log').read_bytes(), token)
    cpu = io.detach.block.unique_entries((d/'cpu.log').read_text())
    report, s, pcs = rec['inputs']
    guest.trace.verify_startup(log, cpu, report, s, guest.INIT, True)
    entropy = rng.check_boot(log, cpu, report, s, ticket=True)
    rows = trace.rows(cpu, s, pcs)
    bus = controller(cpu, rows, s)
    before, after = commit.fresh(), store.read_snapshot(d/'snapshot.zlib')
    state = stop.lifecycle(cpu, rows, s, before)
    interface = stop.vfs(rows, s)
    # Only the completed write set is used for this graph. No readback is inferred.
    graph = trace.medium('clean', token, before, after)
    user = feedback.users(cpu, rows, s, pcs, token, ticks, 'eio')
    return (bus | state | interface | graph | user |
            {'rng': entropy, 'cpu_rows': len(rows), 'status_message': STATUS['eio']})
