"""Per-PC PCI/NVMe reconstruction for the two fixed warm-chain captures, not a disk interface."""
import struct

import apfs
from r0 import require
from virt_handoff_chain_io import (
    EXTRA,
    FENCE_RET,
    audit,
    commit,
    data,
    late,
    layout,
    ticket,
    trace,
)

# Ordered firmware PCI writes and NVMe events, including controller enable.
FIRMWARE = '967eda3491eee635d28eda7d4959d6676efae67aab4102625059f84ee7ca1fd5'
PARSE = audit.flush.PARSE
DRIVERS = (late.FLUSH, late.WRITE, late.READ)
STORE_READ = '_native_ufs_store_read'
STORE_WRITE = '_native_ufs_store_write'
# Logical APFS pages (not raw LBAs). Repeated metadata reads are significant.
MOUNT = (0, 1, 2, 3, 4, 4, 3, 3, 27, 28, 29, 30, 185, 186, 184, 179, 180, 178, 177, 165)
CLOSE_READ = (153, 154, 138)
CLOSE_WRITE = ((149, 2), (187, 4), (191, 2), (31, 4), (5, 1), (139, 1), (6, 1),
               (151, 2), (193, 3), (35, 4), (7, 1), (140, 1), (8, 1), (0, 1))
# Pages 151-152 and 0 were already present: no new bitmap bits on these two runs.
REUSED = (151, 0)


def receiver_plan(get):
    require(type(get) is bool, 'unknown receiver')
    prefix = commit.prefix_ops()
    gpt = ['gpt.first', 'gpt.last']
    ops = prefix + prefix[:2] + [(2, commit.FIRST+p*8, 8) for p in (0, 1)] + prefix[:2]
    returns = gpt + ['inline'] + ['gpt.scan']*32 + ['initial.read']*257 + gpt + ['store.read']*2 + gpt
    pages = MOUNT + ((176, *CLOSE_READ) if get else ())
    ops += [(2, commit.FIRST+(p+2)*8, 8) for p in pages]
    returns += ['store.read']*len(pages)
    if get:
        for page, count in CLOSE_WRITE:
            ops.append((1, commit.FIRST+(page+2)*8, count*8))
            if page not in REUSED:
                ops.append((1, commit.FIRST+8, 8))
        ops += [(0, 0, 0)] + prefix[:2] + prefix[35:]
        returns += ['write.ret']*26 + ['final.flush'] + gpt + ['final.read']*257
    require(len(ops) == len(returns) == (608 if get else 318), 'changed receiver plan')
    return ops, returns


def transactions(ops):
    """Expand each submission into its *whole* expected successful QEMU transaction."""
    lines = iter(data.bus_lines(ops))
    groups = []
    for cid in range(1, len(ops)+5):
        group = [next(lines)]
        if cid >= 5:
            group.append(next(lines))
            if ops[cid-5][0]:
                group.append(f"pci_nvme_rw_cb cid {cid} blk 'scratch'")
        group.append(f'pci_nvme_enqueue_req_completion cid {cid} cqid {int(cid >= 5)} dw0 0x0 dw1 0x0 status 0x0')
        groups.append(group)
    require(next(lines, None) is None, 'extra submission')
    return groups


def fence(rows, before, generation):
    i, = [i for i, r in enumerate(rows) if r.key == ticket.IN]
    names = [r.key for r in rows]
    seq = [ticket.IN, ticket.EVENT, commit.FENCE, FENCE_RET, commit.EVENT, '_cycle_observe', audit.NOTIFY]
    offsets = [0x5258158, 0x5258178, 0x525818c, 0x525818c, 0x5257890, 0x5257090, 0x5257090]
    segment = rows[i:i+len(seq)]
    require(i == 759 and names[i-1] == 'initial.read' and names[i:i+len(seq)] == seq and
            all(names.count(k) == 1 for k in (commit.FENCE, FENCE_RET)) and
            [r.regs[30]-layout.BASE for r in segment] == offsets and
            all(r.psr & 0x3df == 0x204 for r in segment), 'different consume, fence or caller')
    claim, consumed, start, end, receipt, observer, note = segment
    digest = struct.pack('<4Q', *claim.regs[:4])
    require(digest == ticket.window(before) and
            claim.frame == consumed.frame == start.frame == end.frame == rows[i-1].frame and
            consumed.regs[:4] == (1, generation, generation+1, 292) and
            start.regs[:4] == (rows[i-2].regs[0], 7, 0, 1) and
            trace.returns(start, end, EXTRA[FENCE_RET]) == 0 and
            receipt.regs[:4] == observer.regs[:4] == (1, generation+1, 0, 292) and observer.frame == note.frame,
            'unmatched full-window claim, write scope or fence result')
    return {'claim_row': i+1, 'consume_row': i+2, 'fence_row': i+3, 'fence_return_row': i+4,
            'fence_w0': end.rc, 'qualification_reads': 292, 'window_pages': commit.BLOCKS,
            'claim_sha256': digest.hex()}


def candidate(rows, after, generation, reads):
    i, = [i for i, r in enumerate(rows) if r.key == ticket.OUT]
    group = rows[i:i+8]
    require(len(group) == 8 and i+8 < len(rows) and
            group[1].regs[:4] == (2, generation, commit.BLOCKS, reads), 'wrong ticket read count')
    digest = struct.pack('<4Q', *group[0].regs[:4])
    require(rows[i-1].key == 'final.read' and [r.key for r in group] ==
            [ticket.OUT, ticket.EVENT]+[commit.EVENT, '_cycle_observe', audit.NOTIFY]*2 and
            [r.regs[30]-layout.BASE for r in group] ==
            [0x5258de8, 0x5258e00, 0x5258e80, 0x5257090, 0x5257090, 0x52590fc, 0x5257090, 0x5257090] and
            group[2].regs[:4] == group[3].regs[:4] and group[5].regs[:4] == group[6].regs[:4] and
            group[0].frame == group[1].frame == group[2].frame == group[5].frame == rows[i-1].frame and
            len({r.frame for r in (group[3], group[4], group[6], group[7])}) == 1 and
            all(r.psr & 0x3df == 0x204 for r in group) and rows[i+8].key == 'stop.ret' and
            digest == ticket.window(after), 'unconfirmed output, readback, caller or STOP')
    return {'candidate_row': i+1, 'stop_return_row': i+9, 'candidate_matches_snapshot': True,
            'candidate_sha256': digest.hex()}


def driver(rows, i, cid, op, continuation, controller, s):
    entry, ret = rows[i:i+2]
    code, lba, n = op
    require(entry.regs[0] == controller != 0, 'changed controller')
    if cid == 7:
        require(entry.key == PARSE and op == (2, 1, 1) and continuation == 'inline' and
                ret.key == late.READ and ret.regs[1:3] == (2, 1), 'different inline GPT path')
        return
    require(entry.key == DRIVERS[code] and ret.key == continuation and (not code or entry.regs[1:3] == (lba, n)) and
            trace.returns(entry, ret, s[continuation]) == 0, 'wrong driver call or return: '+str(cid))
    if continuation == 'store.read' or code == 1:
        store = rows[i-1]
        require(store.key == (STORE_READ if code == 2 else STORE_WRITE) and
                store.regs[:2] == ((lba-commit.FIRST)//8, n//8) and store.regs[2] == entry.regs[3] != 0,
                'wrong store geometry or buffer')
        if code == 1:
            # Only the fresh sender writes a blank bitmap and header at CIDs 300/302.
            label = {300: 'zero.ret', 302: 'header.ret'}.get(cid, 'run.ret' if lba == commit.FIRST+8 else 'bits.ret')
            require(rows[i+2].key == label and trace.returns(store, rows[i+2], s[label]) == 1,
                    'store did not acknowledge write')


def pci(section):
    return [line for line in section.splitlines() if 'pci_' in line]


def controller(cpu, rows, s, before, after, role):
    """Do not search forward to the next matching CID. Bind the event to the exact CPU packet."""
    require(role in ('sender', 'get', 'control'), 'wrong boot role')
    sender, get = role == 'sender', role == 'get'
    generation = int(not sender)
    head, *parts = cpu.split(' PC=')
    require(len(parts) == len(rows) and apfs.hash_bytes('\n'.join(pci(head)).encode()) == FIRMWARE and
            head.count('pci_cfg_write') == 272 and head.count('pci_nvme_read ') == 136 and
            head.rindex('pci_nvme_') < head.rindex(audit.flush.RAM+'0x2') < head.rindex(audit.flush.RAM+'0x0') <
            head.rindex('virtio_rng_pushed'), 'wrong firmware PCI/NVMe phase')
    require(not sender or before == commit.fresh(), 'sender did not start with a fresh medium')
    result = fence(rows, before, generation)
    names = [r.key for r in rows]
    require(names.count(ticket.OUT) == names.count(commit.STOP) == names.count('stop.ret') == int(role != 'control')
            and names.count(ticket.FINISH) == names.count('ticket.finish.ret') == int(sender),
            'unexpected candidate, STOP or FINISH')
    if role != 'control':
        result.update(candidate(rows, after, generation, 556 if sender else 581))
    at = [i for i, k in enumerate(names) if k in (*DRIVERS, PARSE)]
    if sender:
        ops, bus = late.groups('control')
        late.continuations(rows, at)
        order = ['inline' if j == 2 else rows[i+1].key for j, i in enumerate(at)]
    else:
        ops, order = receiver_plan(get)
    groups = transactions(ops)
    if sender:
        require([v for group in groups for v in group] == bus, 'sender baseline drift')
    require(len(at) == len(ops) and at[291]+2 == names.index(ticket.IN) and at[292] > names.index(FENCE_RET) and
            sum(k in layout.RETURNS or k == 'write.ret' for k in names) == len(ops)-1 and
            names.count(STORE_READ) == names.count('store.read') == order.count('store.read') and
            names.count(STORE_WRITE) == names.count('write.ret') == order.count('write.ret') and
            names.count('_sp11_nvme_init') == names.count(commit.BEGIN) == 1 and
            names.index(commit.BEGIN)+1 == names.index('_sp11_nvme_init') == at[0]-1,
            'wrong takeover, read qualification or continuation population')
    nvme, ram = audit.flush.NVME, audit.flush.RAM
    expected = {at[0]-2: [nvme+'0x407'], at[0]-1: [trace.OFF.rstrip(), trace.ON.rstrip()]+
                [v for g in groups[:4] for v in g], at[291]+1: [ram+'0x2']}
    if role != 'control':
        expected[names.index(ticket.OUT)+4] = [trace.OFF.rstrip(), nvme+'0x403']
    if sender:
        expected[names.index(ticket.FINISH)] = [ram+'0x0']
    controller_id = rows[at[0]].regs[0]
    for cid, (i, op, label) in enumerate(zip(at, ops, order, strict=True), 5):
        require(i not in expected, 'overlapping PCI transitions')
        expected[i] = groups[cid-1]
        driver(rows, i, cid, op, label, controller_id, s)
    for i, part in enumerate(parts):
        require(pci(part) == expected.get(i, []), 'unmatched PCI event, command or completion at row '+str(i+1))
    writes = [j for j, op in enumerate(ops) if op[0] == 1]
    flushes = [j for j, op in enumerate(ops) if not op[0]]
    if writes:
        j = writes[0]
        require(at[j] > names.index(FENCE_RET) and at[flushes[-1]] > at[writes[-1]] and
                at[flushes[-1]] == names.index(commit.STOP)+1 and at[-1]+2 == names.index(ticket.OUT) and
                ops[-259:] == commit.prefix_ops()[:2]+commit.prefix_ops()[35:] and
                (sender or names.index('_VFS_UNMOUNT') < at[j] <= at[writes[-1]] < names.index('unmount.ret')),
                'premature write or STOP')
        result['first_write'] = {'cid': j+5, 'lba': ops[j][1], 'sectors': ops[j][2], 'opcode': 1, 'nsid': 1,
                                 'driver_row': at[j]+1, 'return_row': at[j]+2, 'completion': 0,
                                 'driver_w0': rows[at[j]+1].rc, 'store_w0': rows[at[j]+2].rc}
    else:
        require(not flushes and before == after, 'changed no-write control')
        result['first_write'] = None
    result.update(commands=len(ops), driver_returns=len(ops)-1, inline_header_cid=7, firmware_reads=136,
                  completed_writes_ok=len(writes), reads=sum(op[0] == 2 for op in ops), flushes_ok=len(flushes),
                  flush_cids=[i+5 for i in flushes], final_readback=259 if writes else 0,
                  controller_stopped=bool(writes), bus_master_disabled=bool(writes))
    return result
