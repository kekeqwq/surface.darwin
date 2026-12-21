"""Verify every plugin record and peripheral event from UniXNU through the first C2 root search or refusal."""
import re
from collections import Counter, deque

import lease_trace
import span_capture
import span_image as s
import span_kernel
import span_window as window
from r0 import require

# Digests include every peripheral event in order, omitting only QEMU host pointers on FAT requests.
DEVICES = {'ramfb': 'b82c1e56707e3564d1c060a8d95d8577c80f841c560fcffd1968e66ec146b82d',
           'headless': 'c3de64166ece6a98a88352e3a57c1cc9b88fc260f867c98bf6395dd9b98e6421',
           'one-slot': 'ebc3f5c1129c67efeaaf953a4e85811e7d9c669663a633e1f021bf863b27bebf',
           'dirty-slot': '4860efa5f39190b4306764678b0dd5e5337ae25506dc7dfb49a4bff81586b1d4'}
FAT = re.compile(rb'virtio_blk_handle_read (vdev 0x([1-9a-f][0-9a-f]{0,15}) req 0x[1-9a-f][0-9a-f]{0,15} )'
                 rb'sector ([0-9]{1,8}) nsectors ([1-9][0-9]{0,7})')
FLASH = re.compile(rb'pflash_(io_write|data_write_block) virt.flash1: (?:data )?offset:0x[0-9a-f]+ size:4 '
                   rb'value:0x[0-9a-f]+ (?:counter:0x[0-9a-f]+|wcycle:[0-9]+)')
PSCI = re.compile(rb'arm_psci_call PSCI Call x0=0x([0-9a-f]{16}) x1=0x0{16} x2=0x0{16} x3=0x0{16} cpuid=0x0')
UART = re.compile(rb'pl011_write addr 0x0[0-9a-f]{2} value 0x[0-9a-f]{8} reg (CR|IBRD|FBRD|LCRH|RSR)')
LABEL = re.compile(rb'@[a-zA-Z_][a-zA-Z_0-9]{0,127}')
VALUE = re.compile(rb'(?:0|[1-9a-f][0-9a-f]{0,15}|[0-9a-f]{64})')
ERROR = 1 << 63
FRAME = 0x47684310
CALLER = FRAME+0x1e80
FREQ = 19200000
SCTLR = 0x30d0198d
EL1H = 0x60000205
MASKED = 0x600002c5
HASH_FIELDS = {'driver': 1, 'dispatch': 2, 'parse': 1, 'exit': 2, 'physical': 4, '_arm_init': 2, '_arm_vm_init': 1}


class Trace:
    """Strict cursor. No searching ahead for the next successful PC or discarding intervening rows."""
    def __init__(self, pc, rows):
        self.pc = pc
        self.rows = deque(rows)

    def pop(self, name, state, size):
        require(self.rows and self.rows[0][0] == name, 'missing or out-of-order checkpoint: '+name)
        _, fields = self.rows.popleft()
        if state is not None:
            require(name in self.pc and fields[:2] == (self.pc[name], state), 'PC or PSTATE: '+name)
            fields = fields[2:]
        hashes = 1 if name == '_PE_init_platform' and size == 5 else HASH_FIELDS.get(name, 0)
        require(len(fields) == size and all(isinstance(x, str) == (i >= size-hashes) for i, x in enumerate(fields)),
                'field count or type: '+name)
        return fields

    def expect(self, name, state, *values):
        require(self.pop(name, state, len(values)) == values, 'checkpoint arguments: '+name)

    def finish(self):
        require(not self.rows, 'execution after boundary')


def record(line):
    require(0 < len(line) <= 8192, 'plugin record length')
    tag, *values = line.split(b' ')
    require(LABEL.fullmatch(tag) and tag not in (b'@error', b'@mismatch') and all(VALUE.fullmatch(v) for v in values),
            'observer failure or malformed record')
    return tag[1:].decode(), tuple(v.decode() if len(v) == 64 else int(v, 16) for v in values)


def parse(events, console, case):
    require(case in s.CASES and 0 < len(events) <= span_capture.LIMIT and events.startswith(b'@vcpu 0 7\n') and
            events.endswith(b'\n') and 0 < len(console) <= span_capture.SERIAL, 'capture bounds or vCPU header')
    graphics, _ = s.CASES[case]
    refusal = case == 'dirty-slot'
    peripheral, rows, psci, serial = [], [], [], bytearray()
    fat, flash, chars, devices = Counter(), Counter(), Counter(), set()
    phase = ''
    menus = []
    for line in events[:-1].split(b'\n'):
        if line.startswith(b'@'):
            require(len(rows) < 512, 'too many checkpoints')
            rows.append(record(line))
            phase = rows[-1][0]
            if phase == 'menu_ready':
                menus.append(len(serial))
            continue
        require(0 < len(line) < 256, 'invalid peripheral event')
        if m := FAT.fullmatch(line):
            devices.add(m[2])
            fat[phase] += 1
            line = line.replace(m[1], b'', 1)
        elif m := lease_trace.DR.fullmatch(line):
            serial.append(int(m[1], 16))
            chars[phase] += 1
        else:
            require(phase == 'vcpu', 'late flash, UART configuration, PSCI, power, FAT write or unknown device')
            if m := FLASH.fullmatch(line):
                flash[m[1].decode()] += 1
            elif m := PSCI.fullmatch(line):
                psci.append(int(m[1], 16))
            else:
                require(UART.fullmatch(line) and not serial, 'unexpected firmware event')
        peripheral.append(line)
    require(psci == [0x80000000, 0x84000050] and flash == {'io_write': 2631 if graphics else 2237,
            'data_write_block': 2144 if graphics else 1824}, 'missing private flash/PSCI positive control')
    expected = {'vcpu': 32, 'driver': 8, 'request': 5}
    if not refusal:
        expected['parsed'] = 1
    require(len(devices) == 1 and fat == expected, 'unexpected media or FAT read interval')
    prefix, menu, drawn = (895, 416, 267) if graphics else (948, 1022, 786)
    counts = {'vcpu': prefix, 'driver': drawn, 'menu_ready': menu-drawn}
    counts.update({'parsed': 63, 'notice': 135} if refusal else {'allocated': len(console)-prefix-menu})
    require(serial == console and chars == counts and menus == [prefix+drawn]+([len(console)] if refusal else []),
            'UART byte, menu or phase mismatch')
    require(b'BdsDxe: starting Boot0001 "UEFI Misc Device"' in console[:prefix] and
            console[prefix:prefix+menu].startswith(b'DARWINBOOT: loader v2 installed EL1\r\n') and
            b'UNIXNU: menu: timeout, booting default 0\r\n' in console[prefix:prefix+menu] and
            console[:prefix+menu].endswith(b'UNIXNU: xnu: handing off 0 staged kext(s) to loader\r\n'), 'wrong UniXNU entry')
    tail = console[prefix+menu:]
    if refusal:
        require(tail == b'DARWINBOOT: boot refused: Compromised Data; firmware retained\r\n'
                b'UNIXNU: menu: entry 0 returned Compromised Data\r\n'
                b"UNIXNU: menu: shown 1 entries, default 0 'c2', timeout -1 ms, input yes, rotate 0 ms\r\n",
                'expected ADT refusal and a new menu with countdown off')
    else:
        require(tail.count(b'DARWINBOOT: command line: '+s.ARGS.encode()+b'\r\n') == 1 and
                b'DARWINBOOT: inputs validated; exiting boot services\r\n' in tail, 'wrong command line or validation')
    require(s.digest(b'\n'.join(peripheral)) == DEVICES[case], 'peripheral sequence, FAT extent or console drift')
    return rows, {'console_sha256': s.digest(console), 'serial_bytes': len(console), 'before_driver_flash': dict(flash),
                  'before_driver_psci': len(psci), 'post_driver_entry_flash': 0, 'post_driver_entry_psci': 0,
                  'fat_reads': sum(fat.values()), 'fat_writes': 0, 'peripheral_sha256': DEVICES[case]}


def dispatch(t, case, clean, build):
    graphic, slots = s.CASES[case]
    require(len(clean) == 14072+slots*16, 'ADT size')
    p = t.pc
    image = 0x7efe6f18 if graphic else 0x7ea65b18
    tables = (image, 0x7ffd0018, 0x476ae1d8)
    t.expect('vcpu', None, 0, 7)
    t.expect('driver', 0x20000a05, *tables, p['page_service'], p['map_service'], p['exit_service'], build['driver_text_sha256'])
    t.expect('menu_ready', 0x80000205, 0, 1, 0, 1000, p['menu_ready'], CALLER-0x450)
    t.expect('dispatch', EL1H, p['request'], CALLER, CALLER+0x698, 0x20000, p['request'], 1, 1, *(0,)*6,
             s.digest((s.ARGS+'\0').encode('utf-16-le')), build['app_text_sha256'])
    t.expect('request', 0x60000a05, *tables, FREQ, SCTLR, p['returned'], CALLER)
    t.expect('parse', 0x205, len(clean), 0, 3, s.digest(clean))
    if case == 'dirty-slot':
        offset = s.property_offset(clean, 'darwinboot-memory-excluded', 1024)
        require(clean[offset:offset+1024] == bytes(1023)+b'\x01', 'wrong refusal mutation')
        t.expect('parsed', 0x40000205, 0, p['parsed'], offset)
        for name in ('refused', 'returned'):
            t.expect(name, 0xa0000205, ERROR+33, p['returned'], CALLER)
        t.expect('notice', 0x20000205, s.APP[graphic]+0x16020, 0, ERROR+33)
        t.expect('menu_ready', 0x80000205, 0, 1, 0, (1 << 64)-1, p['menu_ready'], CALLER-0x450)
        t.expect('back', None)
    else:
        t.expect('parsed', EL1H, 1, p['parsed'], len(clean))
        t.expect('handle', 0x80000205, 0 if graphic else ERROR+3, p['handle'])
        if graphic:
            t.expect('gop', 0x80000205, 3, 1, 36, s.VIDEO[0], 3*s.MIB, 0, 800, 600, 1, 800)
            t.expect('video', 0x20000205, 0, p['video'])
        else:
            t.expect('locate', 0x80000205, ERROR+14, p['locate'])
    return image


def get_map(t, graphics, final):
    """Pair both sides of each BLR with the actual firmware service entry, including the sizing call."""
    if final:
        name, back, sp, state = 'final', 'mapped', FRAME, 0x80000205
        count, buf, capacity = (36, 0x7efe4018, 0xea0) if graphics else (34, 0x7ea5e018, 0xde0)
        args = (sp+0x690, buf, sp+0x688, sp+0x680, sp+0x1c10)
    else:
        name, back, sp, state = 'sample', 'sampled', FRAME-0x220, 0x20000205
        count, buf = (35, 0x7efe4018) if graphics else (31, 0x7e9eb018)
        capacity = (count+40)*48
        args = (sp+0x198, buf, sp+0x190, sp+0x188, sp+0x5c)
    size = count*48
    for sizing in ([False] if final else [True, False]):
        params = (args[0], 0, *args[2:]) if sizing else args
        t.expect(name, state, *params, t.pc['map_service'], sp, 0 if sizing else capacity)
        t.expect('map_service', state+0x800, *params, t.pc[back], sp)
        if sizing:
            t.expect(back, 0x80000205, ERROR+5, t.pc[back], sp, size)
    status, lr, actual_sp, length, key, stride, version, *fields = t.pop(back, 0x80000205, 7+5*count)
    require((status, lr, actual_sp, length, stride, version) == (0, t.pc[back], sp, size, 48, 1) and
            type(key) is int and key and all(type(x) is int for x in fields), 'memory map status, caller, size or stride')
    regions = window.memory_map(fields, graphics, final, buf, capacity)
    return regions, key, args, capacity, size


def allocation(t, graphic):
    p = t.pc
    t.expect('span', 0x80000205, s.SIZE, s.HEAD, p['allocated'], FRAME)
    sample, key, _, _, _ = get_map(t, graphic, False)
    sp = FRAME-0x1c0
    params = (2, 1, s.HEAD//s.PAGE, FRAME-0xa0)
    t.expect('take', 0x20000205, *params, p['page_service'], sp, s.PA)
    t.expect('page_service', 0x20000a05, *params, p['taken'], sp)
    for _ in range(2):
        t.expect('page_service', 0x20000a05, 0, 4, 1, sp-0x238, 0x7fd5a278 if graphic else 0x7fd62278, sp-0x250)
    t.expect('taken', EL1H, 0, p['taken'], sp, s.PA)
    t.expect('allocated', 0xa0000205, 0, p['allocated'], FRAME, s.PA)
    return sample, key


def services(t, case, clean, image):
    graphic, slots = s.CASES[case]
    sample, old = allocation(t, graphic)
    final, key, args, capacity, size = get_map(t, graphic, True)
    require((old, key) == ((0x486, 0x51e if slots == 1 else 0x522) if graphic else (0x3d8, 0x3fe)), 'map key history')
    layout = window.handoff(sample, final, case, clean)
    offset = s.property_offset(clean, 'darwinboot-memory-excluded', slots*16)
    t.expect('inputs', 0x205, args[1], args[0], capacity, 48, s.PA, s.SIZE, 1, FRAME+0x1b8)
    common = (args[1], size, 48, s.PA, s.SIZE)
    t.expect('outside', EL1H, *common, 65536, s.MIB, 0)
    t.expect('describe', EL1H, *common, s.HEAD, s.TREE+offset, slots)
    t.expect('described', EL1H, 1, t.pc['described'], len(layout.excluded))
    t.expect('exit', EL1H, image, key, t.pc['exit_service'], FRAME, size, key, layout.boot_sha, layout.tree_sha)
    t.expect('exit_service', 0x60000a05, image, key, t.pc['exited'], FRAME)
    t.expect('exited', 0x800002c5, 0, t.pc['exited'], FRAME)
    return layout, {'selection_descriptors': len(sample)+2, 'final_descriptors': len(final)+2, 'descriptor_stride': 48,
                    'descriptor_version': 1, 'selection_sha256': window.MAPS[graphic][0], 'final_sha256': window.MAPS[graphic][1],
                    'head_allocations': 1, 'firmware_nested_allocations': 2, 'exit_boot_services': True}


def entry(t, graphic, layout, build, trust):
    for lo, hi in window.holes(s.PA+s.HEAD, window.LIMIT, layout.excluded):
        ret = s.LOADER[graphic]+(0x3bec if hi == window.LIMIT else 0x3bb4)
        t.expect('flush', 0x200002c5, lo, hi-lo, ret, FRAME)
        t.expect('flushed', MASKED, hi, hi, ret, FRAME)
    common = (s.BOOT, s.ENTRY, s.PA, s.HEAD)
    link = s.LOADER[graphic]+0x3c18
    base, _, stride, _, height, _ = s.VIDEO if graphic else (0,)*6
    t.expect('enter', MASKED, *common, base, stride*height, link, FRAME, SCTLR, *((0,) if graphic else ()))
    disabled = SCTLR & ~0x1005
    branch = (*common, disabled, s.PA+s.HEAD, link, FRAME, disabled)
    t.expect('branch', 0x600003c5, *branch)
    t.expect('physical', 0x600007c5, *branch, *((576,) if graphic else ()), layout.boot_sha, layout.tree_sha, trust,
             build['loaded_sha256'])


def evaluate(rows, case, points, data, build, clean, files):
    t = Trace(points, rows)
    require(files == s.expected_files(case) and files[s.ADT] == s.digest(clean), 'wrong staged files or ADT')
    image = dispatch(t, case, clean, build)
    report = {'checkpoints': len(rows), 'adt_bytes': len(clean), 'input_adt_sha256': s.digest(clean)}
    actual = {}
    if case == 'dirty-slot':
        report.update(adt_rejected=True, exit_boot_services=False, root_search=False, head_allocations=0,
                      returned_to_unixnu='EFI_COMPROMISED_DATA', second_menu_countdown=False)
    else:
        layout, services_report = services(t, case, clean, image)
        graphic, slots = s.CASES[case]
        entry(t, graphic, layout, build, files['UniXNU/Payloads/kernel.macho.trustcache'])
        kernel, actual = span_kernel.verify(t, layout, data)
        report.update(services_report, **kernel, window_bytes=s.SIZE, allocated_head_bytes=s.HEAD, usable_bytes=layout.usable,
                      excluded_slots=slots, excluded_pages_by_range=[(b-a)//s.PAGE for a, b in layout.excluded],
                      conservatively_excluded_bytes=layout.extra, outside_bytes=window.total(layout.outside),
                      outside_ranges=len(layout.outside), boot_args_sha256=layout.boot_sha, handoff_adt_sha256=layout.tree_sha,
                      green_marker_pixels=576 if graphic else None, gop_aperture_bytes=3*s.MIB if graphic else 0)
    t.finish()
    return report, actual


def alterations(rows):
    """Exercise every captured checkpoint and scalar on copies, not in the guest."""
    for i, (name, values) in enumerate(rows):
        yield rows[:i]+rows[i+1:]
        yield rows[:i+1]+rows[i:]
        for j, val in enumerate(values):
            changed = val ^ 1 if isinstance(val, int) else ('1' if val[0] == '0' else '0')+val[1:]
            yield [*rows[:i], (name, (*values[:j], changed, *values[j+1:])), *rows[i+1:]]


def device_edits(events, console):
    # Move actual events across the boundary, as well as inserting otherwise well-formed forbidden requests.
    lines = events.splitlines(keepends=True)
    start = events.index(b'@dispatch ')
    for tag in (b'pflash_io_write ', b'pflash_data_write_block ', b'arm_psci_call ', b'virtio_blk_handle_read ',
                b'pl011_write addr 0x000 '):
        line = next(row for row in lines if row.startswith(tag))
        require(line in events[:start], 'missing peripheral control')
        yield events[:start].replace(line, b'', 1)+line+events[start:], console
    yield events.replace(b'virtio_blk_handle_read ', b'virtio_blk_handle_write ', 1), console
    yield events.replace(b'sector 64 nsectors 4', b'sector 65 nsectors 4', 1), console
    yield events+b'qemu_system_shutdown_request reason=1\n', console
    yield events+b'qemu_system_powerdown_request reason=1\n', console
    yield events+b'@error late\n', console
    yield events[:-1], console
    yield events, console[:-1]


def verify(events, console, case, pcs, data, build, clean, files):
    rows, devices = parse(events, console, case)
    args = (case, s.points(pcs, case), data, build, clean, files)
    report, actual = evaluate(rows, *args)
    optional = (rows.index(next(row for row in rows if row[0] == '_bsd_bufferinit'))+1
                if actual.get('late_cpp') else None)
    alternate = rows[:optional]+rows[optional+1:] if optional is not None else None
    rejected = allowed = 0
    for bad in alterations(rows):
        try:
            evaluate(bad, *args)
        except ValueError:
            rejected += 1
        else:
            require(bad == alternate, 'accepted changed mandatory span event, PC, register or digest')
            allowed += 1
    require(allowed == int(optional is not None), 'unexpected C++ scheduling control result')
    extra = 0
    for log, uart in device_edits(events, console):
        try:
            parse(log, uart, case)
        except ValueError:
            extra += 1
        else:
            raise ValueError('accepted changed device observation')
    return {**report, 'devices': devices, 'rejected_trace_edits': rejected, 'rejected_device_edits': extra}, actual
