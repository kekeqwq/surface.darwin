"""Recovery checkpoints: distinguish volatile sets from a durable write, and stopping from rebooting."""
import contextlib
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import block
import c2
import guard as g
import pair


def setter(name):
    return list(zip(g.SET_CHAIN, [(1, 2, 3), (1, 2, 3), (1, 4, name, 3), (5, 6, name, 3), (5, 7, name, 3)], strict=True))


INIT = [('_InitIOKit', ()), (g.UNPACK, ()), *setter(8), ('init_set_result', (1,)), ('_img4_interface_register', ())]
MISSING = (g.RECOVERY, (2, 0, 1))
STOP = (g.STOP, (2, 0, 1))
END = [('_panic', (81,)), ('_panic_trap_to_debugger', (81, 82, 0, 0, 0, 0)), (g.SPIN, ())]


def check(rows, *, guarded=True, case='foreign', raw=g.REASON+g.VALUE):
    with contextlib.redirect_stdout(io.StringIO()):
        return g.Monitor.check(case, guarded, rows, raw, 100)


class Guard(unittest.TestCase):
    def test_volatile_chrp_is_empty_and_single_bank(self):
        data = bytearray(8192)
        # The observed empty bank, not a second call to the production encoder.
        data[:20] = bytes.fromhex('709802006e7672616d000000000000001a07dc09')
        data[32:48] = bytes.fromhex('707d8100636f6d6d6f6e000000000000')
        data[2096:2112] = bytes.fromhex('70927d01667265650000000000000000')
        chosen = {'nvram-proxy-data': bytes(data), 'nvram-bank-size': (8192).to_bytes(4, 'little'),
                  'nvram-current-bank': bytes(4), 'nvram-bank-count': (1).to_bytes(4, 'little')}
        g.volatile_proxy(chosen)
        for i in (0, 1, 16, 32, 79, 2096, 8191):
            bad = data.copy()
            bad[i] ^= 1
            with self.assertRaises(ValueError):
                g.volatile_proxy({**chosen, 'nvram-proxy-data': bytes(bad)})
        for field in chosen:
            with self.assertRaises(ValueError):
                g.volatile_proxy({**chosen, field: (2).to_bytes(4, 'little')})

    def test_not_an_alternate_root_or_transport(self):
        with self.assertRaises(ValueError):
            c2.stage(None, None, True, recovery_guard=True)
        with self.assertRaises(ValueError):
            c2.stage(None, None, True, pair_case='match', recovery_guard=1)
        with self.assertRaises(ValueError):
            pair.exercise(None, 'match', guarded=True)
        for symbols, prefix in [({g.STOP: 1}, 'pair-guard-match'), ({g.WRITE: 1, pair.EVENT: 2}, 'pair-guard-match'),
                                ({g.WRITE: 1, g.STOP: 2, pair.EVENT: 3}, 'pair-control-match')]:
            with self.assertRaises(ValueError):
                c2.trace(None, symbols, False, prefix, 'cortex-a710', nvme=True)

    def test_firmware_flash_is_a_positive_control(self):
        first = 'pflash_io_write virt.flash1: ...\npflash_data_write_block virt.flash1: ...\n'
        calls = ['arm_psci_call PSCI Call x0=0x00000000'+x+' x1=...\n' for x in ('80000000', '84000050', '84000009')]
        start = first+calls[0]+calls[1]+' PC=1234\n'
        self.assertEqual(g.Monitor.external(start)['post_entry_flash_commands'], 0)
        for bad in (start[len(first):], start+first, start+calls[2], start+'virtio_blk_handle_write',
                    'qemu_system_shutdown_request\n'+start, start+'pflash_sector_erase_start'):
            with self.assertRaises(ValueError):
                g.Monitor.external(bad)
        for event in (first, calls[2], 'qemu_system_shutdown_request\n'):
            records = (' PC=1234\n'+event)*2
            self.assertEqual(block.unique_entries(records), records)

    def test_proxy_set_is_not_a_successful_sync(self):
        value = 100+len(g.REASON)
        actions = [MISSING, (g.WRITE, (100, value, 18)), (g.PE_INTERNAL, (100, 0, value, 18)), *setter(137),
                   (g.SYNC, (1,)), (g.SYNC_INTERNAL, (1, 0)), (g.BANK_SYNC, (5,)), (g.PACK, (5,)),
                   ('bank_sync_result', (0xe00002d8,)), ('sync_result', (0xe00002d8,)), ('property_result', (1,))]
        self.assertEqual(check(INIT+actions, guarded=False)['recovery_proxy_sync_errno'], 'kIOReturnNotReady')
        for i, args in [(-1, (0,)), (-2, (0,)), (-3, (0,)), (-4, (8,)), (1, (100, value, 19)),
                        (5, (1, 4, 8, 3)), (3, (2, 2, 3))]:
            bad = actions.copy()
            bad[i] = bad[i][0], args
            with self.assertRaises(ValueError):
                check(INIT+bad, guarded=False)
        for bad in (INIT+actions[:-1], INIT+actions+[(g.CONNECTIONS[0], ())], INIT+actions+setter(100)):
            with self.assertRaises(ValueError):
                check(bad, guarded=False)
        with self.assertRaises(ValueError):
            check(INIT+actions, guarded=False, raw=g.REASON+b'X'+g.VALUE[1:])

    def test_panic_control_requests_restart_but_does_not_prove_reset(self):
        platform = [('_ml_panic_trap_to_debugger', ()), ('_PEInitiatePanic', ()), ('_PE_panic_hook', ()),
                    ('_PEHaltRestartInternal', (7,)), ('_PEHaltRestart', (10,)), ('_PEHaltRestartInternal', (10,)),
                    ('_kdp_machine_reboot_type', (4,)), ('_PEHaltRestart', (4,)), ('_PEHaltRestartInternal', (4,)),
                    ('_PE_sync_panic_buffers', ()), ('_PE_sync_panic_buffers', ()), ('_halt_all_cpus', (1,)),
                    ('_PEHaltRestart', (1,)), ('_PEHaltRestartInternal', (1,))]
        def control(actions):
            return check(INIT+END[:2]+actions, case='match', guarded=False)
        result = control(platform)
        self.assertEqual((result['panic_buffer_syncs'], result['platform_restart_requested'], result['parked']), (2, True, False))
        for bad in (platform[:-1], platform[:9]+platform[10:], platform+[('_PESavePanicInfo', ())],
                    platform[:-3]+[('_halt_all_cpus', (0,))]+platform[-2:], platform+[END[2]]):
            with self.assertRaises(ValueError):
                control(bad)

    def test_terminal_means_no_restart_or_property_changes(self):
        self.assertTrue(check([*INIT, MISSING, STOP, *END])['parked'])
        self.assertTrue(check(INIT+END, case='match')['parked'])
        for n in (*g.NVRAM, *g.PANIC):
            with self.assertRaises(ValueError, msg=n):
                check([*INIT, MISSING, STOP, (n, (1, 0, 1)), *END])
        for bad in ([*INIT, MISSING, STOP, *END[:-1]], [*INIT, MISSING, *END], [*INIT, STOP, MISSING, *END],
                    [*INIT, MISSING, STOP, *END, ('_bsd_init', ())], [*INIT, MISSING, STOP, END[0],
                    ('_panic_trap_to_debugger', (82, 82, 0, 0, 0, 0)), END[2]]):
            with self.assertRaises(ValueError):
                check(bad)

    def test_park_registers_and_return_edge(self):
        symbols = {g.SET: 1, 'init_set_result': 2, g.STOP: 3, '_panic_trap_to_debugger': 4, g.SPIN: 5}
        def record(pc, lr, flags):
            return (f' PC={pc:016x} X00=0 X01=1\nX02=0 X03=0 X04=0\nX05=0\nX29=0 X30={lr:x}\n'
                    f'PSTATE={flags:016x} N--- EL1t  BTYPE=0\n')
        start = record(100, 0, 0)+record(1, 2, 0)+record(2, 4, 0)+record(4, 1, 0)
        good = start+record(5, 1, 0x3c4)
        g.Monitor.returns(good, symbols)
        for bad in (start, start+record(5, 1, 0x344), good+record(4, 1, 0), good.replace('X30=2', 'X30=3')):
            with self.assertRaises(ValueError):
                g.Monitor.returns(bad, symbols)
