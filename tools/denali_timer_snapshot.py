"""Build, verify, or explicitly stage the next Denali CPU0 timer diagnostic."""
import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import tempfile
import tomllib

import denali_gic_field_bundle as gic
import denali_timer_cadence_tcg as cadence
import denali_timer_clear_active_bundle as prior
import denali_timer_clear_active_usb as usb
import denali_timer_icc_tcg as icc_tcg
import denali_timer_iidr_tcg as iidr_tcg
import denali_timer_mask_tcg as pulse
import denali_timer_pair_tcg as pair
import denali_timer_period_tcg as period
import denali_timer_route_tcg as route
import denali_timer_snapshot_tcg as snapshot
import denali_timer_source_tcg as source_tcg
import denali_timer_status_tcg as status_tcg
import denali_timer_syndrome_tcg as syndrome_tcg
import denali_timer_track_tcg as track
from marker_live import (BPR_LINE, CADENCE_LINE, ECHO_LINE, ICC_LINE, PAIR_LINE, PERIOD_LINE, SOURCE_LINE,
                         STATUS_LINE, SYNDROME_LINE, TRACK_LINE,
                         audit_cadence_driver, audit_icc_driver, audit_pair_gate, audit_source_driver, audit_status_driver)
from marker_rehearsal import (BPR_MARKER_SHA, DWELL_MARKER_SHA, ECHO_MARKER_SHA, ICC_MARKER_SHA, IIDR_MARKER_SHA,
                              MASK_MARKER_SHA, PAIR_MARKER_SHA, ROUTE_MARKER_SHA, SNAPSHOT_MARKER_SHA, SYNDROME_MARKER_SHA)
from r0 import require, sha
from sources import ROOT


@dataclass(frozen=True)
class Step:
    switch: usb.MenuSwitch
    driver: str
    title: str
    marker_sha: str
    receipt_sha: str

    @property
    def name(self):
        return 'timer-'+self.switch.tag

    @property
    def files(self):
        return {usb.ACTIVE, *('EFI/UniXNU/Payloads/'+f for f in
                              (self.driver+'.efi', self.name+'.macho', self.name+'.macho.adt'))}

    @property
    def witnesses(self):
        return tuple(w.replace('GicMarker.efi', self.driver+'.efi') for w in gic.MENU_WITNESSES)

    @property
    def rollback(self):
        return Path(self.switch.backup).name


TITLE = 'Denali CPU0 PPI27 snapshot - terminal test'
SNAPSHOT = Step(usb.SNAPSHOT, 'SnapshotMarker', TITLE, SNAPSHOT_MARKER_SHA,
                '922553e03325c78aa10328ca7241b02ac1b12c5b14178e33359fe72e3d446421')
IMASK = Step(usb.MASK, 'MaskMarker', 'Denali CPU0 PPI27 IMASK - terminal test', MASK_MARKER_SHA,
             'ef111c896e09e2b46304260bcf71813fc98332c7a5ae0358635957c876a44d77')
DWELL = Step(usb.DWELL, 'DwellMarker', 'Denali CPU0 PPI27 DWELL - terminal test', DWELL_MARKER_SHA,
             'b854066613f9cbcc4a471236531827f87a4496599a64673d7cdac926af709b3a')
ROUTE = Step(usb.ROUTE, 'RouteMarker', 'Denali CPU0 PPI27 ROUTE - terminal test', ROUTE_MARKER_SHA,
             'b67e818318a398386fa20ed41fc00e45659ec02a4cf603e7e22aa6fbae55e7c7')
PAIR = Step(usb.PAIR, 'PairMarker', 'Denali CPU0 CNTV PAIR - terminal test', PAIR_MARKER_SHA,
            '3f7ef56633238f7a4b164117b1369296f9f0a4b28268d57e3213487925714f41')
CADENCE = Step(usb.CADENCE, 'CadenceMarker', 'Denali CPU0 CNTV CADENCE - terminal test', PAIR_MARKER_SHA,
               '358da9a0209a32d7b105f61bca5730c670b82c0f299af9d52cfe94a8f3d56d84')
TRACK = Step(usb.TRACK, 'TrackMarker', 'Denali CPU0 CNTV TRACK - terminal test', PAIR_MARKER_SHA,
             '5942a82c07b105a5e8e66719335e0968115621406386c0f122184b53d4f84b7d')
PERIOD = Step(usb.PERIOD, 'PeriodMarker', 'Denali CPU0 CNTV PERIOD - terminal test', PAIR_MARKER_SHA,
              '08f18105e69f2fe3bc16c1cf0837f83c3afed2b1911ac529fef6505095274222')
SOURCE = Step(usb.SOURCE, 'SourceMarker', 'Denali CPU0 PPI27 SOURCE - terminal test', ROUTE_MARKER_SHA,
              '4e4615d9a80d5d15e3a4c2b44df7875e60c5155fbdd113d4d47a616094c93f63')
STATUS = Step(usb.STATUS, 'StatusMarker', 'Denali CPU0 PPI27 STATUS - terminal test', ROUTE_MARKER_SHA,
              '87fba631bae27d9510cafbfe77a6acbf34789a1784e7fc753c3fd48a38f029be')
ICC = Step(usb.ICC, 'IccMarker', 'Denali CPU0 PPI27 ICC - terminal test', ICC_MARKER_SHA,
           '65150d4b47d4a1436dd7ea8b8edb8be4ed6f98825686e2ab2b1edb6a9e8e5135')
SYNDROME = Step(usb.SYNDROME, 'SyndromeMarker', 'Denali CPU0 PPI27 SYNDROME - terminal test', SYNDROME_MARKER_SHA,
                'd84be68f96a88cbfba80210b71764f1d13f34e2b035c0a7d96af257a3aff4a51')
BPR = Step(usb.BPR, 'BprMarker', 'Denali CPU0 PPI27 BPR - terminal test', BPR_MARKER_SHA,
           'ed33c82885400e6cc93e1e49d9d1e84f6ce735ab83d6367c0418f638e1f2c7f0')
ECHO = Step(usb.ECHO, 'EchoMarker', 'Denali CPU0 PPI27 ECHO - terminal test', ECHO_MARKER_SHA,
            'd1a04ff7b3af5261fec109668e7c982c8824083b403e0db7aec910a7bfe7192f')
IIDR = Step(usb.IIDR, 'IidrMarker', 'Denali CPU0 PPI27 IIDR - terminal test', IIDR_MARKER_SHA,
            '7ed407e37108fa5757319857cffb3c482ec168cceaafb09238d5ab83e5d35595')
PREDECESSOR = {IMASK: SNAPSHOT, DWELL: IMASK, ROUTE: DWELL, PAIR: ROUTE, CADENCE: PAIR,
               TRACK: CADENCE, PERIOD: TRACK, SOURCE: PERIOD, STATUS: SOURCE, ICC: STATUS, SYNDROME: ICC,
               BPR: SYNDROME, ECHO: BPR, IIDR: ECHO}
FAULT_REPORTERS = (SYNDROME, BPR, ECHO)
ICC_SURVEYS = (ICC, *FAULT_REPORTERS)
OBSERVERS = (CADENCE, TRACK, PERIOD)
NEW = SNAPSHOT.files
MASK_CONFIRM = 'Temporarily mask expired CNTV output and attempt restore. Manual power off required. Continue?'
DWELL_CONFIRM = 'Mask expired CNTV for timed samples (8 ms minimum), attempt restore. Manual power off. Continue?'
ROUTE_CONFIRM = 'Read GTDT, wake CPU0 redistributor if needed, survey PPIs. Manual power off. Continue?'
PAIR_CONFIRM = 'Read CNTV before and after UEFI exit. No GIC access. Manual power off. Continue?'
CADENCE_CONFIRM = 'Read six UEFI timer changes, then sample CNTV across exit. Manual power off. Continue?'
TRACK_CONFIRM = 'Track UEFI CNTV for 1.65s, then sample across exit. Manual power off. Continue?'
PERIOD_CONFIRM = 'Read DXE timer period and CNTV bounds, then sample across exit. Manual power off. Continue?'
SOURCE_CONFIRM = 'Read UEFI source enables, exit, wake CPU0 redistributor if needed and read PPIs. Manual power off. Continue?'
STATUS_CONFIRM = 'Read UEFI interrupt status codes, exit, wake CPU0 redistributor if needed and read PPIs. Manual power off. Continue?'
ICC_CONFIRM = 'Exit UEFI, wake CPU0 redistributor if needed, read PPI27 and CPU interface. Manual power off. Continue?'
SYNDROME_CONFIRM = ('Exit UEFI, wake CPU0 redistributor if needed, report ICC reads or local fault. '
                    'Manual power off. Continue?')
BPR_CONFIRM = ('Exit UEFI, wake CPU0 redistributor if needed, read ICC BPR1 and CTLR. '
               'Manual power off. Continue?')
ECHO_CONFIRM = ('Exit UEFI, wake CPU0 redistributor if needed, read ICC CTLR twice. '
                'Manual power off. Continue?')
IIDR_CONFIRM = ('Exit UEFI, wake CPU0 redistributor if needed, read GIC component IDs. '
                'Manual power off. Continue?')
CONFIRMS = {IMASK: MASK_CONFIRM, DWELL: DWELL_CONFIRM, ROUTE: ROUTE_CONFIRM, PAIR: PAIR_CONFIRM,
            CADENCE: CADENCE_CONFIRM, TRACK: TRACK_CONFIRM, PERIOD: PERIOD_CONFIRM, SOURCE: SOURCE_CONFIRM,
            STATUS: STATUS_CONFIRM, ICC: ICC_CONFIRM, SYNDROME: SYNDROME_CONFIRM, BPR: BPR_CONFIRM,
            ECHO: ECHO_CONFIRM, IIDR: IIDR_CONFIRM}


def previous(step=SNAPSHOT):
    if step in PREDECESSOR:
        predecessor = PREDECESSOR[step]
        bundle, overlay, before, change = inputs(predecessor)
        backup = predecessor.switch.backup
    else:
        require(step == SNAPSHOT, 'unknown diagnostic transition')
        bundle, overlay, before, change = usb.inputs()
        backup = usb.CLEAR_ACTIVE.backup
    receipt = bundle/'usb-readback.json'
    require(sha(receipt) == step.receipt_sha, 'wrong previous USB receipt')
    r = usb.load(receipt)
    old = r['read_only_remount_sha256']
    require(r['ejected'] is True and r['volume_uuid'] == usb.UUID and r['whole_bytes'] == usb.SIZE and
            r['before_sha256'] == before and old == before | change | {backup: before[usb.ACTIVE]} and
            len(old) == step.switch.prior_count and set(old) & step.files == {usb.ACTIVE}, 'wrong prior file set')
    return overlay, old


def menu(source, step=SNAPSHOT):
    require(step == SNAPSHOT or step in PREDECESSOR, 'unknown probe')
    prev = PREDECESSOR.get(step)
    old_id, old_driver, old_title = ((prev.name, prev.driver, prev.title) if prev else
                                     ('timer-clear-active', 'ClearActiveMarker', prior.TITLE))
    cfg = tomllib.loads(source)
    require(cfg['boot'] == {'timeout': -1, 'default': 'cpu-features'} and cfg['kits'] == {'autoload': False} and
            cfg['driver'] == [{'path': f'Payloads/{old_driver}.efi'}] and
            [e['id'] for e in cfg['entry']] == [old_id, 'cpu-features'] and
            cfg['entry'][0]['args'] == 'window-auto=0' and cfg['entry'][0]['confirm'], 'wrong prior menu')
    patched = (source.replace(old_driver+'.efi', step.driver+'.efi')
               .replace(old_id, step.name).replace(old_title, step.title))
    cfg['driver'][0]['path'] = f'Payloads/{step.driver}.efi'
    entry = cfg['entry'][0]
    entry.update(id=step.name, title=step.title, path=f'Payloads/{step.name}.macho')
    if step in PREDECESSOR:
        if prev in CONFIRMS:
            require(entry['confirm'] == CONFIRMS[prev], 'wrong prior confirmation')
        confirm = CONFIRMS[step]
        patched = patched.replace(entry['confirm'], confirm)
        entry['confirm'] = confirm
    require(tomllib.loads(patched) == cfg, 'unexpected timer menu changes')
    return patched


def verify_capture(capture, step):
    if step in PREDECESSOR:
        prev = PREDECESSOR[step]
        live = usb.load(f'evidence/denali-{prev.name}-live.json')
        require(live['hardware_execution'] is True and live['marker_sha256'] == prev.marker_sha,
                'missing matching physical input')
        if step == IIDR:
            rows = [r['decoded'] for r in live['samples']['rows']]
            obs = syndrome_tcg.decode(rows, echo=True)
            require(live['receipt_sha256'] == step.receipt_sha and live['result'] == 'green' and
                    live['photo_sha256'] == '3f6a22898ca20be4024bdd21c90d11f4668ad99fa7731224dce883b3caee7e98' and
                    live['driver_sha256'] == '1325335323c5c9ec58dfba5265ec44c0548e6193616ff34377415e84ce5a1234' and
                    'MARKER ARMED: final checks, then EBS. Expected: '+ECHO_LINE in live['observed'] and
                    live['gtdt'] == {'virtual_id': 27, 'flags': '0x4', 'non_secure_physical_id': 30, 'revision': 2} and
                    [int(r[-32:][::-1], 2) for r in rows] == [0x1fd055, 0x73fff800, 0xc1088400] and
                    obs == live['observation'] and obs['completed'] == 6 and obs['fault'] is None and
                    obs['ICC']['CTLR_low21'] == 0x88400 and obs['ICC']['CTLR_repeat_low3'] == 0 and
                    obs['ICC']['CTLR_low3_equal'] is True and
                    [(r['marker_text_offset'], r['instruction_word'], r['displayed_bits']) for r in live['reads']] ==
                    [('0x418', '0xd538cc82', '20:0'), ('0x424', '0xd538cc83', '2:0')], 'wrong ECHO readback')
            iidr_tcg.verify_capture(capture)
            return
        if step in (BPR, ECHO):
            # Identical cyan pixels on two separate boots. Bind each to
            # its own software version and the actual MRS at the saved PC.
            if prev == BPR:
                photo = '16480582f86feccab8f156ef01ca60b5dbe52a6f29fe4d1854754a39ca6f64a5'
                driver = 'c07293570acccc444d78615d7cebf32ef7907be478a955a5da221e3ad66d7f73'
                label, instruction, missing = BPR_LINE, '0xd538cc63', 'BPR1'
            else:
                photo = 'f3c97dcbd1d6e529708d03488fa665f499c8c7d2382ca89e9ee31b24d37e08a6'
                driver = '95dc81a0b21214bdd4cf455f27399e5030ba4b1c90ad5bccae38f934bdfbdf27'
                label, instruction, missing = SYNDROME_LINE, '0xd538cc42', 'HPPIR1'
            rows = [r['decoded'] for r in live['samples']['rows']]
            obs = syndrome_tcg.decode(rows, bpr=prev == BPR)
            require(live['receipt_sha256'] == step.receipt_sha and live['result'] == 'cyan' and
                    live['photo_sha256'] == photo and live['driver_sha256'] == driver and
                    'MARKER ARMED: final checks, then EBS. Expected: '+label in live['observed'] and
                    live['gtdt'] == {'virtual_id': 27, 'flags': '0x4', 'non_secure_physical_id': 30, 'revision': 2} and
                    [int(r[-32:][::-1], 2) for r in rows] == [0x1fd055, 0x02000000, 0xa173f840] and
                    obs == live['observation'] and obs['completed'] == 5 and obs['ICC'][missing] is None and
                    obs['fault'] == {'elr_offset': 64, 'marker_text_offset': 0x424, 'esr_low32': 0x02000000,
                                     'EC': 0, 'IL': 1, 'ISS': 0} and
                    live['site']['instruction_word'] == instruction and live['site']['macho_file_offset'] == '0x624' and
                    live['site']['instruction_le'] == int(instruction, 16).to_bytes(4, 'little').hex(' '),
                    'wrong ICC MRS site or prior evidence')
            syndrome_tcg.verify_capture(capture, **{step.switch.tag: True})
            return
        if step == SYNDROME:
            rows = [r['decoded'] for r in live['samples']['rows']]
            obs = icc_tcg.decode(rows)
            require(live['receipt_sha256'] == step.receipt_sha and live['result'] == 'cyan' and
                    live['photo_sha256'] == '10af3494245c76522939ed22e0fa3d636651a3c1d862141d8329f018079bfe5f' and
                    live['driver_sha256'] == '671a5c5819a5e14b17497fc82bd38728195a4398d3a7de82c5f3444eda3ca891' and
                    'MARKER ARMED: final checks, then EBS. Expected: '+ICC_LINE in live['observed'] and
                    live['gtdt'] == {'virtual_id': 27, 'flags': '0x4', 'non_secure_physical_id': 30, 'revision': 2} and
                    [int(r[-32:][::-1], 2) for r in rows] == [0x1fd055, 0x73fff800, 0xa1000000] and
                    obs == live['observation'] and obs['completed'] == 5 and obs['ICC']['HPPIR1'] is None and
                    live['fault_boundary']['exact_elr'] is None and live['fault_boundary']['esr_el1'] is None,
                    'wrong ICC exception boundary or prior evidence')
            syndrome_tcg.verify_capture(capture)
            return
        if step == ICC:
            lines = [r['decoded'] for r in live['samples']['rows']]
            obs = status_tcg.parse_lines(live['lines'])
            require(live['receipt_sha256'] == step.receipt_sha and live['result'] == 'green' and
                    live['photo_sha256'] == 'f33450eb65cacf79e254102d898bd1b35ec0e05d700d02978bea9c805c6525e9' and
                    live['driver_sha256'] == 'faf1102a86eda5775a792847911210a37dbcfc9a27a1c2191038376a18800063' and
                    'MARKER ARMED: final checks, then EBS. Expected: '+STATUS_LINE in live['observed'] and
                    live['gtdt'] == {'virtual_id': 27, 'flags': '0x4', 'non_secure_physical_id': 30, 'revision': 2} and
                    obs == live['observation'] and obs['v1']['locate_status'] == 0 and
                    [c['status'] for c in obs['v1']['calls']] == [0x8000000000000003]*6 and
                    all(c['initial'] == c['output'] for c in obs['v1']['calls']) and
                    obs['v2']['locate_status'] == 0x800000000000000e and not obs['v2']['calls'] and
                    lines == ['G10101010000010111111100000000000', '0'*11+'1'+'0'*20, '1'*16+'0'*16] and
                    live['WETMSIPA'] == lines[0][1:9] and live['readback']['PPI16_to_31_masks'] ==
                    {'pending': '0x0800', 'active': '0x0000', 'group': '0xffff', 'enable': '0x0000'},
                    'wrong STATUS photo, raw firmware codes or post-UEFI register rows')
            icc_tcg.verify_capture(capture)
            return
        if step == STATUS:
            lines = [r['decoded'] for r in live['samples']['rows']]
            obs = source_tcg.parse_lines(live['lines'])
            comparison = source_tcg.compare_sources(obs, lines)
            # The SOURCE photograph cuts off the final punctuation of ARMED.
            require(live['result'] == 'green' and live['receipt_sha256'] == step.receipt_sha and
                    live['photo_sha256'] == '5b8c9dafbeb2c8ff9aecb6c9588115932840d219dace50d903ab2714b00135bd' and
                    live['driver_sha256'] == '42231ae99277021c4982a4c1ce29686e7c01007ede2fffff3ceb7cadbd878603' and
                    'MARKER ARMED: final checks, then EBS. Expected: '+SOURCE_LINE.rstrip('.') in live['observed'] and
                    live['gtdt'] == {'virtual_id': 27, 'flags': '0x4', 'non_secure_physical_id': 30, 'revision': 2} and
                    obs == live['observation'] and obs['changes'] == 165 and obs['ticks'] == 31680000 and
                    obs['period_100ns'] == [100000]*2 and obs['offset_bounds'] == [191612, 192022] and
                    live['offset_test'] == period.offset_test(obs) and obs['compare_sum'] == 31683684 and
                    obs['interrupt_codes'] == {'A1': [6]*4, 'A2': [3]*4, 'B1': [6]*4, 'B2': [3]*4} and
                    [int(s[-32:][::-1], 2) for s in lines] == [0x1fd055, 0x800, 0xffff] and
                    live['WETMSIPA'] == lines[0][1:9] and live['comparison'] == comparison and
                    all(c['firmware_enabled'] == [None]*4 for c in comparison.values()), 'wrong SOURCE evidence')
            status_tcg.verify_capture(capture)
            return
        if step == SOURCE:
            lines = [r['decoded'] for r in live['samples']['rows']]
            readback = pair.screen_deltas(lines)
            rows = tuple(int(s[-40:][::-1], 2) for s in lines)
            obs = period.parse_lines(live['lines'])
            comparison = {'offset_test': period.offset_test(obs),
                          'exit_range': cadence.step_envelope(obs['step_min'], obs['step_max'], rows)}
            require(live['result'] == 'green' and live['receipt_sha256'] == step.receipt_sha and
                    live['photo_sha256'] == 'b1ba95e1ebb6d8e93dbfd41fa4368ea9bb13fe7b42b8d1e53c491e27a59fe8e3' and
                    live['driver_sha256'] == '44838e0d2a91495361fe9c446ad154964a99ffbdc5d3f662b38f8cb0f129ec54' and
                    'MARKER ARMED: final checks, then EBS. Expected: '+PERIOD_LINE in live['observed'] and
                    obs == live['observation'] and obs['ticks'] == 31680000 and obs['changes'] == 165 and
                    obs['period_100ns'] == [100000, 100000] and obs['offset_bounds'] == [191610, 192022] and
                    rows == (0xe20841, 0x74bb814d, 0x1d0dd4275) and readback == live['readback'] and
                    readback['compare_delta_ticks'] == 22757305 and live['comparison'] == comparison and
                    comparison['offset_test']['nominal_fits'] and not comparison['exit_range']['fits_interval'],
                    'wrong PERIOD input or PAIR comparison')
            source_tcg.verify_capture(capture)
            return
        if step == PERIOD:
            lines = [r['decoded'] for r in live['samples']['rows']]
            rows = tuple(int(s[-40:][::-1], 2) for s in lines)
            obs = track.parse_lines(live['lines'])
            readback = pair.screen_deltas(lines)
            comp = track.compare_exit(obs, rows)
            require(live['result'] == 'green' and live['receipt_sha256'] == step.receipt_sha and
                    live['photo_sha256'] == 'd2b4d81577a64924e72173de8aaf4c8e43c5eef40fddffa9a72c744e56cf85a2' and
                    live['driver_sha256'] == '2a8ae8d658cf4ec1c5a0b02cbcd9d5a16ddfabdb33a0eb2a7c81316d4bbf1b97' and
                    'MARKER ARMED: final checks, then EBS. Expected: '+TRACK_LINE in live['observed'] and
                    obs == live['observation'] and obs['ticks'] == 31680001 and obs['changes'] == 165 and
                    obs['bins'] == [[192024, 6], [192023, 65], [192022, 65]] and
                    obs['other_ticks'] == obs['other_changes'] * obs['step_min'] == 5568609 and
                    rows == (0x1f8df41, 0x78292f4d, 0x1c99eca75) and readback == live['readback'] and
                    readback['compare_delta_ticks'] == 21986492 and comp == live['comparison'] and
                    not comp['range']['fits_interval'], 'wrong TRACK input or PAIR comparison')
            period.verify_capture(capture)
            return
        if step == TRACK:
            lines = [r['decoded'] for r in live['samples']['rows']]
            readback = pair.screen_deltas(lines)
            rows = tuple(int(line[-40:][::-1], 2) for line in lines)
            obs = cadence.parse_lines(live['lines'])
            envelope = cadence.step_envelope(min(obs['compare_steps']), max(obs['compare_steps']), rows)
            require(live['result'] == 'green' and live['receipt_sha256'] == step.receipt_sha and
                    live['photo_sha256'] == '699ba94dab137000fcd66f7a911b0ebeb548cd559c2ba1c6ccc53f625edaf9cb' and
                    live['close_photo_sha256'] == 'a5cc84c00e07b66deada4edd7c1bf4823b4396da8624710168652d9cee98529e' and
                    live['driver_sha256'] == 'e95394b8fe7e222311d3b3c215af170ec1940c489ac8814bc0c329c7723e59b1' and
                    'MARKER ARMED: final checks, then EBS. Expected: '+CADENCE_LINE in live['observed'] and
                    [r['decoded'] for r in live['samples']['close']] == [s[:-10] for s in lines] and
                    obs == live['observation'] and obs['compare_steps'] == [192023, 192022]*3 and
                    obs['ticks'] == 970702 and readback == live['readback'] and
                    rows == (0x26eb141, 0x76264f4d, 0x1d9b93075) and readback['compare_delta_ticks'] == 23143472 and
                    envelope == live['analysis']['step_envelope'] and not envelope['fits_interval'],
                    'wrong CADENCE photos, lines, PAIR or exit comparison')
            track.verify_capture(capture)
            return
        if step == CADENCE:
            # The same PAIR renderer is intentional. Bind to the old driver,
            # photo and receipt too, not just the hash of the renderer.
            observation = pair.screen_deltas([r['decoded'] for r in live['samples']['rows']])
            require(live['result'] == 'green' and live['receipt_sha256'] == step.receipt_sha and
                    live['photo_sha256'] == 'cba601e8a5d02c80bc4f84d935d7cdd54fa3dbc5c27c94d739a790570c6115d1' and
                    live['driver_sha256'] == '7ceeaf45d98dbbb8cb3911c7c0469f581f89a9d3c629e329bf911c5124e45e40' and
                    live['readback'] == observation and observation['accepted_attempt'] == 1 and
                    observation['CNTV_CTL_normalized'] == [1, 5] and observation['counter_span_ticks'] == 30396281 and
                    observation['pre_count_minus_compare_ticks'] == -94020 and
                    observation['compare_delta_ticks'] == 22564173, 'wrong PAIR evidence')
            cadence.verify_capture(capture)
            return
        require(live['WETMSIPA'] == pulse.OBSERVED, 'unexpected PPI input')
        if step == PAIR:
            info = live['readback']
            require(live['result'] == 'green' and live['receipt_sha256'] == PAIR.receipt_sha and
                    live['photo_sha256'] == '871d2fbc2bd2cd932e656ae49651466b617f4070f9bd5c6ccd0bb8fcdc026b6a' and
                    live['gtdt']['virtual_id'] == 27 and live['gtdt']['flags'] == '0x4' and
                    info['CNTV_CTL_EL0_low3'] == 5 and info['GICD_CTLR_low8'] == '0xd0' and
                    info['GICD_TYPER_low16'] == '0x001f' and info['PPI16_to_31_masks'] ==
                    {'pending': '0x0800', 'active': '0x0000', 'group': '0xffff', 'enable': '0x0000'},
                    'wrong ROUTE photo, receipt or state')
            pair.verify_capture(capture)
            return
        if step == ROUTE:
            require(live['result'] == 'yellow' and live['result_code'] == 3 and
                    live['restoration_checks_passed'] is True and
                    live['masked_pending_27'] == '1'*8 and live['ppi16_to_31_high_low_high'] == '0'*16 and
                    live['min_elapsed_us'] == [0, 125, 250, 500, 1000, 2000, 4000, 8000], 'wrong DWELL evidence')
            route.verify_capture(capture)
            return
        if step == DWELL:
            obs = live['inferred_from_marker']
            require(live['result'] == 'yellow' and live['result_code'] == 3 and
                    obs['masked_ISPENDR0_bit27_high_reads'] == 64 and obs['CNTV_CTL_EL0_reads'] == [5, 7, 5] and
                    obs['restored_CVAL_equals_entry'] is True and obs['restored_pending_seen'] is True,
                    'unverified IMASK result or restoration')
        pulse.verify_capture(capture, dwell=step == DWELL)
    else:
        require(step == SNAPSHOT, 'unknown probe')
        snapshot.verify_capture(capture)


def build(genfw, capture, step=SNAPSHOT):
    verify_capture(capture, step)
    source, old = previous(step)
    work = Path(tempfile.mkdtemp(prefix=step.name+'-bundle-', dir=ROOT/'build'))
    print(work, flush=True)
    overlay = work/'overlay'
    dest = overlay/'EFI/UniXNU/Payloads'
    dest.mkdir(parents=True)
    old_page = tomllib.loads((source/usb.ACTIVE).read_text())['entry'][0]['path']
    adt = source/'EFI/UniXNU'/(old_page+'.adt')
    gic.inspect_adt(adt)
    if step == PAIR or step in OBSERVERS:
        flags = {'pair': True, **{s.switch.tag: step == s for s in OBSERVERS}}
    else:
        flags = dict(wake=True, snapshot=True, mask=step in (IMASK, DWELL), dwell=step == DWELL,
                     route=step in (ROUTE, SOURCE, STATUS, IIDR, *ICC_SURVEYS), iidr=step == IIDR,
                     icc=step in ICC_SURVEYS, syndrome=step in FAULT_REPORTERS, bpr=step == BPR, echo=step == ECHO,
                     source_probe=step == SOURCE, status_probe=step == STATUS)
    efi = prior.build_driver(work, genfw, step.driver, step.marker_sha, **flags)
    if step == SOURCE:
        audit_source_driver(efi)
    if step == STATUS:
        audit_status_driver(efi)
    if step == IIDR:
        check_iidr_driver(source, efi, work/'marker.macho')
    if step in ICC_SURVEYS:
        audit_icc_driver(efi, syndrome=step in FAULT_REPORTERS, bpr=step == BPR, echo=step == ECHO)
    if step in FAULT_REPORTERS:
        check_syndrome_delta(source, efi, work/'marker.macho', step)
    if step in OBSERVERS:
        audit_cadence_driver(efi, track=step == TRACK, period=step == PERIOD)
    shutil.copyfile(efi, dest/efi.name)
    shutil.copyfile(work/'marker.macho', dest/(step.name+'.macho'))
    shutil.copyfile(adt, dest/(step.name+'.macho.adt'))
    shutil.copyfile(source/usb.ACTIVE, work/step.rollback)
    (overlay/usb.ACTIVE).write_text(menu((work/step.rollback).read_text(), step))
    gic.rehearse(work, overlay, step.witnesses)
    report = {'files': {name: sha(overlay/name) for name in sorted(step.files)},
              'tcg_capture': str(capture.relative_to(ROOT)), 'tcg_sha256': sha(capture/'verified.json'),
              'prior_menu_sha256': old[usb.ACTIVE], 'rollback': step.rollback, 'prior_receipt_sha256': step.receipt_sha,
              'genfw_sha256': sha(genfw), 'menu_witnesses': step.witnesses, 'usb_staged': False, 'field_runtime': False}
    (work/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2), '\nmanifest:', sha(work/'verified.json'))


def check_iidr_driver(source, driver, page):
    prior = source/'EFI/UniXNU/Payloads'
    audit_icc_driver(driver, iidr=True)
    iidr_tcg.check_driver_delta((prior/'EchoMarker.efi').read_bytes(), driver.read_bytes(),
                                (prior/'timer-echo.macho').read_bytes(), page.read_bytes())


def check_syndrome_delta(source, driver, page, step=SYNDROME):
    prior = source/'EFI/UniXNU/Payloads'
    prev = PREDECESSOR[step]
    syndrome_tcg.check_driver_delta((prior/(prev.driver+'.efi')).read_bytes(), driver.read_bytes(),
                                    (prior/(prev.name+'.macho')).read_bytes(), page.read_bytes(),
                                    bpr=step == BPR, echo=step == ECHO)


def inputs(step=SNAPSHOT):
    require(step == SNAPSHOT or step in PREDECESSOR, 'unknown probe')
    evidence = usb.load('evidence/denali-'+step.name+'-tcg.json')
    bundle = (ROOT/evidence['field_bundle']).resolve(strict=True)
    require(bundle.parent == ROOT/'build' and bundle.name.startswith(step.name+'-bundle-') and
            sha(bundle/'verified.json') == evidence['manifest_sha256'], 'wrong timer manifest')
    manifest = usb.load(bundle/'verified.json')
    capture = (ROOT/manifest['tcg_capture']).resolve(strict=True)
    require(capture == ROOT/evidence['tcg_capture'] and
            sha(capture/'verified.json') == manifest['tcg_sha256'] == evidence['tcg_sha256'], 'capture drift')
    verify_capture(capture, step)
    gic.observe_menu((bundle/'menu-serial.log').read_bytes(), step.witnesses)
    source, old = previous(step)
    overlay, new = bundle/'overlay', manifest['files']
    require(set(new) == step.files and manifest['prior_receipt_sha256'] == step.receipt_sha and
            manifest['rollback'] == step.rollback and sha(bundle/step.rollback) == old[usb.ACTIVE] == manifest['prior_menu_sha256'],
            'wrong timer transition')
    usb.verify(overlay, new, overlay.stat().st_dev)
    payloads = overlay/'EFI/UniXNU/Payloads'
    page = payloads/(step.name+'.macho')
    gic.inspect_adt(payloads/(step.name+'.macho.adt'))
    require(sha(page) == step.marker_sha and (payloads/(step.driver+'.efi')).read_bytes().count(page.read_bytes()) == 1
            and (overlay/usb.ACTIVE).read_text() == menu((source/usb.ACTIVE).read_text(), step), 'wrong timer page or menu')
    if step == IIDR:
        driver = payloads/'IidrMarker.efi'
        check_iidr_driver(source, driver, page)
        require(sha(driver) == evidence['field_driver_sha256'] and sha(page) == evidence['field_marker_sha256'],
                'wrong IIDR driver or page')
    if step in FAULT_REPORTERS:
        driver = payloads/(step.driver+'.efi')
        audit_icc_driver(driver, syndrome=True, bpr=step == BPR, echo=step == ECHO)
        check_syndrome_delta(source, driver, page, step)
        require(sha(driver) == evidence['field_driver_sha256'] and sha(page) == evidence['field_marker_sha256'],
                'wrong '+step.name+' driver or page')
    if step == ICC:
        driver = payloads/'IccMarker.efi'
        audit_icc_driver(driver)
        require(sha(driver) == evidence['field_driver_sha256'] != old['EFI/UniXNU/Payloads/StatusMarker.efi'] and
                sha(page) != old['EFI/UniXNU/Payloads/timer-status.macho'], 'wrong ICC page or driver')
    if step in (SOURCE, STATUS):
        driver = payloads/(step.driver+'.efi')
        (audit_status_driver if step == STATUS else audit_source_driver)(driver)
        base = SOURCE if step == STATUS else ROUTE
        require(sha(driver) == evidence['field_driver_sha256'] and
                sha(page) == old[f'EFI/UniXNU/Payloads/{base.name}.macho'] and
                sha(driver) != old[f'EFI/UniXNU/Payloads/{base.driver}.efi'], 'wrong survey driver or ROUTE page')
    if step == ROUTE:
        raw = (payloads/'RouteMarker.efi').read_bytes()
        for label in ('GTDT: virtual=%u flags=0x%x physical=%u rev=%u\n', 'GTDT: unavailable code=%u\n',
                      'MARKER LIVE: M within 30s', 'PPI27 ROUTE: entry CTLR TYPER / pending active / group enable.'):
            require(raw.count(label.encode('utf-16le')) == 1, 'missing route console line')
    if step in OBSERVERS:
        driver = payloads/(step.driver+'.efi')
        prev = PREDECESSOR[step]
        audit_pair_gate(bundle/'denali_marker_gate.obj')
        audit_cadence_driver(driver, track=step == TRACK, period=step == PERIOD)
        require(sha(driver) == evidence['field_driver_sha256'] and
                sha(page) == old[f'EFI/UniXNU/Payloads/{prev.name}.macho'] and
                sha(driver) != old[f'EFI/UniXNU/Payloads/{prev.driver}.efi'], 'wrong observer driver or PAIR page')
    if step == PAIR:
        audit_pair_gate(bundle/'denali_marker_gate.obj')
        raw = (payloads/'PairMarker.efi').read_bytes()
        require(sha(payloads/'PairMarker.efi') == evidence['field_driver_sha256'] and
                all(raw.count(line.encode('utf-16le')) == 1 for line in
                    ('MARKER LIVE: M within 30s', 'MARKER ARMED: final checks, then EBS. Expected: '+PAIR_LINE)) and
                'PPI27 ROUTE'.encode('utf-16le') not in raw and 'EFI PAIR: virt'.encode('utf-16le') not in raw,
                'missing PAIR console gate or wrong driver')
    return bundle, overlay, old, new


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    variant = parser.add_mutually_exclusive_group()
    variant.add_argument('--imask', action='store_true', help='select the 64-read output mask test')
    variant.add_argument('--dwell', action='store_true', help='select the timed eight-sample output mask test')
    variant.add_argument('--route', action='store_true', help='select the GTDT and raw PPI register survey')
    variant.add_argument('--pair', action='store_true', help='select the CNTV comparison across ExitBootServices')
    variant.add_argument('--cadence', action='store_true', help='observe six UEFI CVAL changes before PAIR')
    variant.add_argument('--track', action='store_true', help='track UEFI CVAL over 1.65 seconds before PAIR')
    variant.add_argument('--period', action='store_true', help='read DXE timer period around CNTV offset bounds')
    variant.add_argument('--source', action='store_true', help='compare UEFI source enable reports with ROUTE')
    variant.add_argument('--status', action='store_true', help='read raw UEFI source statuses before ROUTE')
    variant.add_argument('--icc', action='store_true', help='read GIC CPU interface after handoff, without ACK')
    variant.add_argument('--syndrome', action='store_true', help='show the site and ESR of a local ICC fault')
    variant.add_argument('--bpr', action='store_true', help='read BPR1 instead of HPPIR1, retain local fault report')
    variant.add_argument('--echo', action='store_true', help='repeat ICC_CTLR at the previous BPR1 read site')
    variant.add_argument('--iidr', action='store_true', help='read GICD_IIDR and CPU0 GICR_IIDR, no ICC access')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--build', nargs=2, type=Path, metavar=('GENFW', 'CAPTURE'), help='local build and menu rehearsal only')
    mode.add_argument('--deploy', action='store_true', help='only the verified external DENALIP2, after local validation')
    args = parser.parse_args()
    require(os.geteuid() != 0, 'non-root only')
    os.umask(0o077)
    step = next((step for step in PREDECESSOR if getattr(args, step.switch.tag)), SNAPSHOT)
    if args.build:
        build(*(p.resolve(strict=True) for p in args.build), step=step)
    elif args.deploy:
        usb.deploy(*inputs(step), switch=step.switch)
    else:
        inputs(step)
        print(f'{step.name}, prior {step.switch.prior_count}-file receipt and TCG controls verified locally. No USB access.')


if __name__ == '__main__':
    main()
