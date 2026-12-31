"""Build only: manually armed Denali synthetic EBS marker. Never export or deploy here."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import denali_shadow as shadow
import efi
import marker_rehearsal as dry
from denali_shadow import replace
from r0 import require, sha
from sources import ROOT, check

DRY_SOURCE = '4d9ad30616a4b95d1db8afb47e78fd2c0a5b39a285346229bda06c5b467a6ffc'
SIMD_DRY_SOURCE = 'e411138c1418e8c74ac52ed666c713e135b7f892da3d28f18fd587ca4bdc2e73'
GIC_DRY_SOURCE = '1e1d3e37da01d1bb0a6b0c67c49676bdba6873f88f365466a94dd7b126882a36'
TIMER_DRY_SOURCE = '842516f508664943c86e819cf72b86354db5961fd5af436432083b6f3eb074f0'
PROBE_DRY_SOURCE = 'd03e7b18ae4b24e7e50c64325cf3c46f4b9722a8e0054f0e4642f32a28822803'
WAKE_DRY_SOURCE = 'c64dd61fd0b1a3eedf77b798503528dd46dc029bfcf2a6be025f3dbb60cc79c0'
CLEAR_DRY_SOURCE = 'e015d549d51fef6290764ad3adce6e050f62538c917f6396b455468f3d843928'
CLEAR_ACTIVE_DRY_SOURCE = 'fff144c477d5138af1c742cad3d4fe6be9ca3f571f1482db2a6f36bcffd5eeb4'
SNAPSHOT_DRY_SOURCE = 'a9110fe5c7352516f1b037b753e65666d87168a911c3c937f870ac475a6c5adb'
MASK_DRY_SOURCE = 'e94a4c934c6a87a319b75ea6bf3fb237e51eaba4fa2655d2aeb8e40fee982f5f'
DWELL_DRY_SOURCE = '7c2a3d9eda7bdec9dadec8b1dea4ad27262a62c47e6d233b66645991c440de0c'
ROUTE_DRY_SOURCE = 'c33224348ae470feaeaf3f8a9dfef1dc10b59a602df5b1127a294673fc965b28'
GTDT_HEADER_SHA = 'b53089ee69e7f130dabbb6f797bc8d84aa60d2dc4da03dc40fff30a3d9a0d2a0'
PAIR_DRY_SOURCE = 'e97b5fa5dedae6447e5b2a27c6ec800f9ddb2c3d276d8203722f8f56143ba556'
PAIR_HEADER_SHA = '68b3b9eaaae522afdcec2b35c2db0a72038af95d6c94042cc2b20e59c05dbf72'
PAIR_GATE_SHA = '06976d68729377aaaf0b850795b4930ce6b61a5cbb3c1dee393d7b72afa84cd6'
PAIR_LINE = 'CNTV PAIR: PRE / POST / SPAN (flags + ticks).'
CADENCE_LINE = 'CNTV CADENCE + PAIR: PRE / POST / SPAN.'
CADENCE_HEADER_SHA = '02d378cf541a0ce988fb90b60f6d230ed74caa09d39bf9787793760e41e0fee3'
TRACK_LINE = 'CNTV TRACK + PAIR: PRE / POST / SPAN.'
TRACK_HEADER_SHA = 'da8c3924e63d2a60f6a8d0900371f080bbb7707326154096fa1e8a480618b3d2'
PERIOD_LINE = 'CNTV PERIOD + PAIR: PRE / POST / SPAN.'
SOURCE_LINE = 'PPI27 SOURCE + ROUTE: status / pending active / group enable.'
STATUS_LINE = 'PPI27 STATUS + ROUTE: status / pending active / group enable.'
ICC_LINE = 'PPI27 ICC: entry CTLR TYPER / priority PMR RPR / HPPIR1 flags.'
SYNDROME_LINE = 'PPI27 SYNDROME: cyan=entry / ESR / ELR offset+flags; else ICC.'
ICC_INTRO = 'MARKER LIVE: survey CPU0 GIC interface after EBS; terminal, NOT XNU'
IIDR_INTRO = 'MARKER LIVE: read CPU0 GIC identifiers after EBS; terminal, NOT XNU'
IIDR_LINE = 'PPI27 IIDR: entry CTLR TYPER / GICD_IIDR / GICR_IIDR on CPU 0.'
IIDR_DRY_SOURCE = '476c74fe5c7dd4dfdd1dd68f93fc1161af9b353ecd7c766ea75fc3d588b6f14b'
ECHO_LINE = 'PPI27 ECHO: entry / priority PMR RPR / CTLR x 2; cyan=ESR+ELR.'
ECHO_DRY_SOURCE = 'fa6ba01380c91ff75e4ffb5f5754d409ad0d020969b94454460017b17ad1071d'
BPR_LINE = 'PPI27 BPR: entry / priority PMR RPR / CTLR BPR1; cyan=ESR+ELR.'
BPR_DRY_SOURCE = '979604e71fd07f466322d5bddf88b05a0135a03c137dc5aed0f354b4b4f4cafa'
SYNDROME_DRY_SOURCE = 'd0d49ac1d38dd66b06e850f384d2c504174bed31170966f24d816fe98083fb76'
ICC_DRY_SOURCE = 'a7de33de6abbd1f1b422da937600df1ae908fed4d1ecaf1cc4988ec5108adcf2'
STATUS_HEADER_SHA = 'b26a44430d89c38fd1188c8b85fccdeba9dacaaabb87ee3a480b098f9f0c58da'
SOURCE_HEADER_SHA = 'ce66605c9466d778f4e0310f010a7e34042f82c8cddf4b25edfacdfe63d96a04'
INTERRUPT_HEADERS = {'HardwareInterrupt.h': '02e53f93db0fb97eb5aaffd6b4ef544e6d47b6d67498b62c3a92ecdddb6b673d',
                     'HardwareInterrupt2.h': '8f84fe9e10f0ec143f92a81101c3e6266cc15ba6e74c7b6d511e52c8c27bf777'}
PERIOD_HEADER_SHA = 'a23f5a7a3935d885a011835d93cc8bf80e213b7897466ad02c1131dd5fc81832'
TIMER_PROTOCOL_SHA = 'bb7f8e25df36f8b80ba8cbf82817affd70f27089ea1f77ebc3c21174e1b0129a'
ENTRY = '75b59a2a47bbf0576f1390bf2657367cd6473551ad1ed638f227b5006145604d'


def overlay(src, *, simd=False, gic=False, timer=False, probe=False, wake=False, clear=False,
            clear_active=False, snapshot=False, mask=False, dwell=False, route=False, icc=False,
            syndrome=False, bpr=False, echo=False, iidr=False, pair=False):
    expected = (SIMD_DRY_SOURCE if simd else GIC_DRY_SOURCE if gic else TIMER_DRY_SOURCE if timer else
                PAIR_DRY_SOURCE if pair else ECHO_DRY_SOURCE if echo else
                BPR_DRY_SOURCE if bpr else SYNDROME_DRY_SOURCE if syndrome else
                ICC_DRY_SOURCE if icc else IIDR_DRY_SOURCE if iidr else ROUTE_DRY_SOURCE if route else
                DWELL_DRY_SOURCE if dwell else MASK_DRY_SOURCE if mask else
                SNAPSHOT_DRY_SOURCE if snapshot else
                CLEAR_ACTIVE_DRY_SOURCE if clear_active else CLEAR_DRY_SOURCE if clear else WAKE_DRY_SOURCE if wake else PROBE_DRY_SOURCE if probe else DRY_SOURCE)
    require(hashlib.sha256(src.encode()).hexdigest() == expected, 'not the pinned dry derivative')
    src = replace(src, src[src.index('STATIC UINTN RehearsalCalls;'):src.index('\n}', src.index('STATIC UINTN RehearsalCalls;'))+2],
                  '#include "denali_marker_dispatch.h"\n#include "denali_marker_confirm.h"')
    src = replace(src, '  UINTN                           GateResult = 99;\n  RehearsalCalls = 0;', '')
    src = replace(src, '  BOOLEAN                         ShadowValidated = FALSE;', '')
    src = replace(src, 'inputs validated; projection only, no EBS', 'MARKER LIVE: synthetic only, NOT XNU')
    src = replace(src, '  for (Attempt = 0; Attempt < 3; Attempt++) {\n    MapSize = Capacity;', r'''  if (Print (L"MARKER LIVE: M within 30s = exit UEFI and halt. Other key cancels.\n") == 0 ||
      !MarkerConfirmed (gST->ConIn, gBS->Stall)) {
    Status = EFI_ABORTED; ShadowLine = __LINE__; goto Fail;
  }
  Print (L"MARKER ARMED: final checks, then EBS. Expected: top-left checkerboard.\n");
  for (Attempt = 0; Attempt < 3; Attempt++) {
    MapSize = Capacity;''')
    if simd:
        src = replace(src, 'Expected: top-left checkerboard.', 'Expected: top-left checkerboard and status tile.')
    if gic:
        src = replace(src, 'Expected: top-left checkerboard.', 'Expected: top-left checkerboard and 3 GIC readout rows.')
    if timer:
        src = replace(src, 'Expected: top-left checkerboard.', 'Expected: top-left checkerboard and timer-line status tile.')
    if pair:
        require(sha(ROOT/'probe/denali_timer_pair.h') == PAIR_HEADER_SHA and
                sha(ROOT/'probe/denali_marker_gate.c') == PAIR_GATE_SHA, 'unreviewed PAIR exit path')
        src = replace(src, 'Expected: top-left checkerboard.', 'Expected: '+PAIR_LINE)
        src = replace(src, 'MARKER LIVE: synthetic only, NOT XNU',
                      'MARKER LIVE: sample CNTV before/after EBS; terminal, NOT XNU')
    elif route:
        require(sha(ROOT/'probe/denali_timer_gtdt.h') == GTDT_HEADER_SHA, 'unreviewed GTDT observer')
        src = replace(src, '#include "denali_marker_confirm.h"', '''#include "denali_marker_confirm.h"
#define DENALI_GTDT_EFI 1
#include "denali_timer_gtdt.h"''')
        # Only report firmware metadata. Never derive a register address or enable mask from a table.
        prompt = '  if (Print (L"MARKER LIVE: M within 30s'
        src = replace(src, prompt, '''  {
    struct timer_gtdt TimerInfo;
    UINT32 Rc = denali_efi_gtdt (gST, Map, Capacity, &TimerInfo);
    if (Rc == GTDT_OK) {
      Print (L"GTDT: virtual=%u flags=0x%x physical=%u rev=%u\\n",
             TimerInfo.virtual_id, TimerInfo.flags, TimerInfo.physical_id, TimerInfo.revision);
    } else {
      Print (L"GTDT: unavailable code=%u\\n", Rc);
    }
  }
''' + prompt)
        if icc or iidr:
            survey_line = survey_label(syndrome, bpr, echo, iidr)
            src = replace(src, 'Expected: top-left checkerboard.', 'Expected: '+survey_line)
            src = replace(src, 'MARKER LIVE: synthetic only, NOT XNU', IIDR_INTRO if iidr else ICC_INTRO)
        else:
            src = replace(src, 'Expected: top-left checkerboard.', 'Expected: PPI27 ROUTE: entry CTLR TYPER / pending active / group enable.')
    elif dwell:
        src = replace(src, 'MARKER LIVE: synthetic only, NOT XNU',
                      'MARKER LIVE: timed mask of expired CNTV output, attempt restore, NOT XNU')
        src = replace(src, 'Expected: top-left checkerboard.', 'Expected: PPI27 DWELL: entry / timed pending / PPI16-31.')
    elif mask:
        src = replace(src, 'MARKER LIVE: synthetic only, NOT XNU',
                      'MARKER LIVE: temporarily mask and restore expired CNTV output, NOT XNU')
        src = replace(src, 'Expected: top-left checkerboard.', 'Expected: PPI27 IMASK: result, entry W E T M S I P A.')
    elif snapshot:
        src = replace(src, 'Expected: top-left checkerboard.', 'Expected: PPI27 snapshot: status, W E T M S I P A.')
    elif clear_active:
        src = replace(src, 'Expected: top-left checkerboard.', 'Expected: top-left checkerboard and PPI27 clear-active v2: status, P, A.')
    elif clear:
        src = replace(src, 'Expected: top-left checkerboard.', 'Expected: top-left checkerboard and PPI27 clear tile.')
    elif wake:
        src = replace(src, 'Expected: top-left checkerboard.', 'Expected: top-left checkerboard and PPI27 wake tile.')
    elif probe:
        src = replace(src, 'Expected: top-left checkerboard.', 'Expected: top-left checkerboard and PPI27 precondition tile.')
    src = replace(src, '  /* Deliberately return after replaying the final-map publication; there is no EBS path. */', '')
    a = src.index('    CONST struct marker_request Rehearsal')
    b = src.index('    Status = EFI_ABORTED;', src.index('    ShadowValidated = TRUE;', a))
    src = replace(src, src[a:b], '''    CONST struct marker_request Live = {
      mImage, gBS->GetMemoryMap, gBS->ExitBootServices, Map, Capacity, Address, Allocated,
      ArgsAddress, Address + (Kernel.Entry - Kernel.Base), Args, ShadowGop
    };
    denali_marker_dispatch (&Live);
    // Only a pre-attempt refusal can return here.
''')
    src = replace(src, 'Status = Released; ShadowValidated = FALSE;', 'Status = Released;')
    src = replace(src, '  if (ShadowValidated) { Print (L"DENALI-SHADOW projection accepted; no EBS\\n"); }', '')
    src = replace(src, ' || ShadowValidated)', ')')
    src = replace(src, src[src.index('  Print (L"MARKER-DRY'):src.index('  if (gBS->Stall != NULL) {')], '')
    require(src.count('->ExitBootServices') == src.count('denali_marker_dispatch (') == 1 and
            not any(s in src for s in ('SimulatedLeave', 'ShadowValidated', 'GateResult', 'RehearsalCalls', 'MARKER-DRY')),
            'unexpected transfer path')
    return src


def cadence_overlay(src, *, track=False, period=False):
    require(not (track and period), 'conflicting observers')
    require(sha(ROOT/'probe/denali_timer_cadence.h') == CADENCE_HEADER_SHA, 'unreviewed CADENCE observer')
    if track or period:
        require(sha(ROOT/'probe/denali_timer_track.h') == TRACK_HEADER_SHA, 'unreviewed TRACK observer')
    if period:
        require(sha(ROOT/'probe/denali_timer_period.h') == PERIOD_HEADER_SHA and
                sha(check('edk2')/'MdePkg/Include/Protocol/Timer.h') == TIMER_PROTOCOL_SHA, 'unreviewed PERIOD observer')
        observer, intro, line = 'period', 'read DXE period, CNTV bounds', PERIOD_LINE
    elif track:
        observer, intro, line = 'track', 'track UEFI CNTV for 1.65s', TRACK_LINE
    else:
        observer, intro, line = 'cadence', 'read UEFI CNTV cadence', CADENCE_LINE
    call = observer+'_before_map ('
    arguments = 'gST->ConOut, gBS' if period else 'gST->ConOut'
    src = replace(src, '#include "denali_marker_confirm.h"',
                  f'#include "denali_marker_confirm.h"\n#include "denali_timer_{observer}.h"')
    src = replace(src, 'sample CNTV before/after EBS; terminal, NOT XNU',
                  intro+' and exit pair; terminal, NOT XNU')
    src = replace(src, 'Expected: '+PAIR_LINE, 'Expected: '+line)
    prompt = '  Print (L"MARKER ARMED:'
    src = replace(src, prompt, '  if (!'+call+arguments+''')) {
    Status = EFI_ABORTED; ShadowLine = __LINE__; goto Fail;
  }
''' + prompt)
    require(src.count(call) == 1 and
            src.index('!MarkerConfirmed (') < src.index(call) < src.index(prompt) <
            src.index('  for (Attempt = 0; Attempt < 3; Attempt++) {\n    MapSize = Capacity;') <
            src.index('denali_marker_dispatch (&Live)'), 'wrong CADENCE sampling point')
    return src


def audit_cadence_driver(image, *, track=False, period=False):
    # DarwinBoot.obj is LTO bitcode. Check the executable .text in the linked
    # PE instead. The entire exit gate matches the deployed PAIR at RVA 1000.
    raw = image.read_bytes()
    pe, = struct.unpack_from('<I', raw, 60)
    opt, = struct.unpack_from('<H', raw, pe+20)
    section, _, va, size, offset = struct.unpack_from('<8sIIII', raw, pe+24+opt)
    text = raw[offset:offset+size]
    require(section.rstrip(b'\0') == b'.text' and va == 0x1000 and len(text) == size and
            hashlib.sha256(text[:0x644]).hexdigest() ==
            '280f52639cde3c14ea4a233f131df60cbaa5187fe3431ceab9e1a03d32ba3819', 'unreviewed PAIR exit gate')
    require(not (track and period), 'conflicting observer audits')
    if period:
        require(hashlib.sha256(text).hexdigest() ==
                'e32e2cabf5d7b1048df31ceedcd1ac6d19f69603122c628ae689b611107ecce1' and
                hashlib.sha256(text[0x4548:0x461c]).hexdigest() ==
                'fcef808a481a9d50a98f642354963634cdae54e4cd7b98963514ec6165074941' and
                hashlib.sha256(text[0x461c:0x481c]).hexdigest() ==
                '599f5978ed4b2f62fb9cadd5c62a595d928e9d90af5e6749983a9eb72554ae32' and
                raw.count(bytes.fromhex('b3ccba26426fd411bce70080c73c8881')) == 1, 'unreviewed PERIOD driver')
        collect, emit, context = '561c', '581c', '5518'
        labels = ('PERIOD T DT GAP SKIP DAIF N', 'PERIOD D', 'PERIOD P', 'PERIOD STOP')
    elif track:
        require(hashlib.sha256(text).hexdigest() ==
                'eb291a4f6ba075cd87eb4354c00ccfccc05506efa1f71952aa93faef9363f9da' and
                hashlib.sha256(text[0x44b0:0x4714]).hexdigest() ==
                'a6df0398283cef4ca02160dcd54c3bff67ed3a8a63f9af37ba3392de665b7f47', 'unreviewed TRACK driver')
        collect, emit, context = '54b0', '5714', '5800'
        labels = ('TRACK T DT GAP SKIP DAIF N', 'TRACK D', 'TRACK H', 'TRACK STOP')
    else:
        require(hashlib.sha256(text[0x4450:0x461c]).hexdigest() ==
                '07014761e8428ad10ba759f1dbbc34e0437fc2030c01d1722d67be43afbabd36', 'unreviewed CADENCE collector')
        collect, emit, context = '5450', '561c', '5708'
        labels = ('CADENCE HEX DT GAP SKIP DAIF S', 'CADENCE D', 'CADENCE L', 'CADENCE STOP')
    asm = subprocess.check_output([efi.LLVM/'llvm-objdump', '-d', '--no-show-raw-insn', image],
                                  text=True, timeout=10)
    regs = ['CNTV_CTL_EL0', 'CNTV_CVAL_EL0', 'CNTVCT_EL0', 'CNTV_CVAL_EL0', 'CNTV_CTL_EL0']
    calls = [collect, emit, emit, emit, emit, '1644', context, context]
    if period:
        calls = [context, '5548', collect, emit, context, '5548', emit, emit, emit, '1644']
        getter = asm[asm.index('    5548:'):asm.index('    561c:')]
        loop = asm[asm.index('    561c:'):asm.index('    581c:')]
        # BootServices.LocateProtocol, then Timer.GetTimerPeriod (not SetTimerPeriod).
        require(re.findall(r'\bldr\s+x8, \[x0, #(0x\w+)\]', getter) == ['0x140', '0x10'] and
                re.findall(r'\bblr\s+(x\d+)', getter) == ['x8', 'x8'] and
                not re.search(r'\b(?:bl|blr|br|msr)\b', loop), 'unexpected PERIOD callback or loop')
    require(re.findall(r'\bmrs\s+x\d+, (CNTV\w+)', asm) == regs*3 and
            re.findall(r'\bmsr\s+([^\n]+)', asm) == ['DAIFSet, #0xf']*3 + ['SCTLR_EL1, x4'] and
            [target for target in re.findall(r'\bbl\s+0x(\w+)\b', asm) if target in calls] == calls and
            not re.search(r'\b(?:smc|hvc|svc|eret)\b', asm), 'unexpected observer system access or call')
    armed = PERIOD_LINE if period else TRACK_LINE if track else CADENCE_LINE
    for line in (*labels, 'MARKER LIVE: M within 30s', 'MARKER ARMED: final checks, then EBS. Expected: '+armed):
        require(raw.count(line.encode('utf-16le')) == 1, 'missing observer console line')


def source_overlay(src, *, status=False):
    headers = {'denali_timer_source.h': SOURCE_HEADER_SHA, 'denali_timer_period.h': PERIOD_HEADER_SHA,
               'denali_timer_track.h': TRACK_HEADER_SHA, 'denali_timer_cadence.h': CADENCE_HEADER_SHA,
               'denali_timer_pair.h': PAIR_HEADER_SHA, 'denali_marker_gate.c': PAIR_GATE_SHA}
    if status:
        headers['denali_timer_status.h'] = STATUS_HEADER_SHA
    edk = check('edk2')
    require(all(sha(ROOT/'probe'/name) == digest for name, digest in headers.items()) and
            sha(edk/'MdePkg/Include/Protocol/Timer.h') == TIMER_PROTOCOL_SHA and
            all(sha(edk/'EmbeddedPkg/Include/Protocol'/p) == h for p, h in INTERRUPT_HEADERS.items()),
            'unreviewed interrupt observer')
    observer = 'status' if status else 'source'
    intro = 'read UEFI interrupt status codes' if status else 'read UEFI source enables'
    call = observer+'_before_map ('
    src = replace(src, '#include "denali_marker_confirm.h"',
                  f'#include "denali_marker_confirm.h"\n#include "denali_timer_{observer}.h"')
    src = replace(src, 'MARKER LIVE: synthetic only, NOT XNU',
                  'MARKER LIVE: '+intro+', then survey PPIs; terminal, NOT XNU')
    src = replace(src, 'Expected: PPI27 ROUTE: entry CTLR TYPER / pending active / group enable.',
                  'Expected: '+(STATUS_LINE if status else SOURCE_LINE))
    prompt = '  Print (L"MARKER ARMED:'
    src = replace(src, prompt, '  if (!'+call+'''gST->ConOut, gBS)) {
    Status = EFI_ABORTED; ShadowLine = __LINE__; goto Fail;
  }
''' + prompt)
    require(src.count(call) == 1 and
            src.index('denali_efi_gtdt (') < src.index('!MarkerConfirmed (') < src.index(call) <
            src.index(prompt) < src.index('  for (Attempt = 0; Attempt < 3; Attempt++) {\n    MapSize = Capacity;') <
            src.index('denali_marker_dispatch (&Live)'), 'wrong source observation order')
    return src


def audit_source_driver(image):
    # SOURCE returns to the ROUTE gate, NOT PAIR. Pin the full linked .text,
    # the non-LTO exit gate and the same 512-byte collector as PERIOD.
    raw = image.read_bytes()
    pe, = struct.unpack_from('<I', raw, 60)
    opt, = struct.unpack_from('<H', raw, pe+20)
    section, _, va, size, offset = struct.unpack_from('<8sIIII', raw, pe+24+opt)
    text = raw[offset:offset+size]
    require(section.rstrip(b'\0') == b'.text' and va == 0x1000 and len(text) == size and
            hashlib.sha256(text).hexdigest() == '85f8546253e10127bc015aecfcef5131d4c292e627b94721809976bb408693a4' and
            hashlib.sha256(text[:0x368]).hexdigest() ==
            'b3df1116cc0d5bef8d81efbc592b0ff9e3b6605e9ff56ecee1eac588ad90f4c6' and
            hashlib.sha256(text[0x4918:0x4b18]).hexdigest() ==
            '599f5978ed4b2f62fb9cadd5c62a595d928e9d90af5e6749983a9eb72554ae32', 'wrong SOURCE executable')
    # Timer, interrupt v1 and v2 GUIDs followed by the fixed four source IDs.
    require(raw.count(bytes.fromhex('b3ccba26426fd411bce70080c73c8881 eab390283d054316ad0cd64808da3ff1 '
                                   '22838932a12d4a47baaaf3f7cf569470 1a1b1d1e')) == 1, 'wrong protocol or IDs')
    asm = subprocess.check_output([efi.LLVM/'llvm-objdump', '-d', '--no-show-raw-insn', image],
                                  text=True, timeout=10)
    getters = asm[asm.index('    572c:'):asm.index('    5918:')]
    loop = asm[asm.index('    5918:'):asm.index('    5b18:')]
    # LocateProtocol + GetTimerPeriod / LocateProtocol + GetInterruptSourceState.
    calls = ['56fc', '572c', '5800', '5800', '56fc', '5918', '5b18', '56fc', '5800', '5800',
             '572c', '56fc', '5b18', '5b18', '5b18', '5b18', '1368']
    require(re.findall(r'\bldr\s+x8, \[x(?:0|20), #(0x\w+)\]', getters) ==
            ['0x140', '0x10', '0x140', '0x18', '0x18'] and
            re.findall(r'\bblr\s+(x\d+)', getters) == ['x8']*4 and
            not re.search(r'\b(?:bl|blr|br|msr)\b', loop) and
            [t for t in re.findall(r'\bbl\s+0x(\w+)\b', asm) if t in calls] == calls and
            re.findall(r'\bmrs\s+x\d+, (CNTV\w+)', asm) ==
            ['CNTV_CTL_EL0', 'CNTV_CVAL_EL0', 'CNTVCT_EL0', 'CNTV_CVAL_EL0', 'CNTV_CTL_EL0'] and
            re.findall(r'\bmsr\s+([^\n]+)', asm) == ['DAIFSet, #0xf']*2+['SCTLR_EL1, x4'] and
            not re.search(r'\b(?:smc|hvc|svc|eret)\b', asm), 'unexpected SOURCE calls or register accesses')
    for line in ('GTDT: virtual=%u flags=0x%x physical=%u rev=%u\n', 'GTDT: unavailable code=%u\n',
                 'SOURCE T DT GAP SKIP DAIF N', 'SOURCE D', 'SOURCE P', 'SOURCE I 26 27 29 30 A1 A2 B1 B2',
                 'SOURCE STOP', 'MARKER LIVE: M within 30s', 'MARKER ARMED: final checks, then EBS. Expected: '+SOURCE_LINE):
        require(raw.count(line.encode('utf-16le')) == 1, 'missing SOURCE console line')


def audit_status_driver(image):
    raw = image.read_bytes()
    pe, = struct.unpack_from('<I', raw, 60)
    opt, = struct.unpack_from('<H', raw, pe+20)
    section, _, va, size, offset = struct.unpack_from('<8sIIII', raw, pe+24+opt)
    text = raw[offset:offset+size]
    require(section.rstrip(b'\0') == b'.text' and va == 0x1000 and len(text) == size and
            hashlib.sha256(text).hexdigest() == 'b7f8691a81bd0d6cc7f9a207fa85f75b983c708580927a3eeb4ef86a26222ced' and
            hashlib.sha256(text[:0x368]).hexdigest() ==
            'b3df1116cc0d5bef8d81efbc592b0ff9e3b6605e9ff56ecee1eac588ad90f4c6' and
            hashlib.sha256(text[0x4700:0x48e0]).hexdigest() ==
            '11f35fb01bc0660e3bb87557c43a7111d494b0b2a766cbe3db8f722cfdf4e1e7' and
            raw.count(bytes.fromhex('eab390283d054316ad0cd64808da3ff1 22838932a12d4a47baaaf3f7cf569470 '
                                    '1a1b1d1e1b1b')) == 1, 'unreviewed STATUS executable')
    asm = subprocess.check_output([efi.LLVM/'llvm-objdump', '-d', '--no-show-raw-insn', image],
                                  text=True, timeout=10)
    get = asm[asm.index('    5700:'):asm.index('    58e0:')]
    calls = ['56d0', '5700', '56d0', '5700', '56d0'] + ['58e0']*6 + ['1368']
    require(re.findall(r'\bldr\s+x[89], \[x(?:0|19), #(0x\w+)\]', get) == ['0x140', '0x18', '0x18'] and
            re.findall(r'\bblr\s+(x\d+)', get) == ['x8', 'x9'] and
            not re.search(r'\b(?:bl|br|mrs|msr)\b', get) and
            [t for t in re.findall(r'\bbl\s+0x(\w+)\b', asm) if t in calls] == calls and
            re.findall(r'\bmsr\s+([^\n]+)', asm) == ['DAIFSet, #0xf']*2+['SCTLR_EL1, x4'] and
            not re.search(r'\b(?:smc|hvc|svc|eret|CNTV\w+)\b', asm), 'unexpected STATUS register or helper access')
    for line in ('GTDT: virtual=%u flags=0x%x physical=%u rev=%u\n', 'GTDT: unavailable code=%u\n',
                 'STATUS L V1 V2 CODE SUM', 'STATUS A1', 'STATUS B1', 'STATUS A2', 'STATUS B2', 'STATUS STOP',
                 'MARKER LIVE: M within 30s', 'MARKER ARMED: final checks, then EBS. Expected: '+STATUS_LINE):
        require(raw.count(line.encode('utf-16le')) == 1, 'missing STATUS console line')


def survey_label(syndrome, bpr, echo, iidr):
    require(sum((bpr, echo)) <= int(syndrome) and not (iidr and syndrome), 'ambiguous survey')
    return IIDR_LINE if iidr else ECHO_LINE if echo else BPR_LINE if bpr else SYNDROME_LINE if syndrome else ICC_LINE


def audit_icc_driver(image, *, syndrome=False, bpr=False, echo=False, iidr=False):
    survey = survey_label(syndrome, bpr, echo, iidr)
    # The EFI driver contains the page as data; the new ICC reads must not
    # occur in the driver or in the firmware's ExitBootServices path.
    raw = image.read_bytes()
    pe, = struct.unpack_from('<I', raw, 60)
    opt, = struct.unpack_from('<H', raw, pe+20)
    section, _, va, size, offset = struct.unpack_from('<8sIIII', raw, pe+24+opt)
    text = raw[offset:offset+size]
    require(section.rstrip(b'\0') == b'.text' and va == 0x1000 and len(text) == size and
            hashlib.sha256(text).hexdigest() == 'd029df2bf07e3862368673223d7b758c3cb7df61f3aa309b07f9319ce3a3fd4f' and
            hashlib.sha256(text[:0x368]).hexdigest() ==
            'b3df1116cc0d5bef8d81efbc592b0ff9e3b6605e9ff56ecee1eac588ad90f4c6', 'unreviewed ICC executable')
    asm = subprocess.check_output([efi.LLVM/'llvm-objdump', '-d', '--no-show-raw-insn', image],
                                  text=True, timeout=10)
    require(re.findall(r'\bmsr\s+([^\n]+)', asm) == ['DAIFSet, #0xf']*2+['SCTLR_EL1, x4'] and
            not re.search(r'\b(?:smc|hvc|svc|eret|ICC_\w+|CNTV\w+)\b', asm, re.I), 'ICC access before handoff')
    require(all(version.encode('utf-16le') not in raw for version in (IIDR_LINE, ECHO_LINE, BPR_LINE, SYNDROME_LINE, ICC_LINE)
                if version != survey), 'mixed ICC driver version')
    for line in ('GTDT: virtual=%u flags=0x%x physical=%u rev=%u\n', 'GTDT: unavailable code=%u\n',
                 IIDR_INTRO if iidr else ICC_INTRO,
                 'MARKER LIVE: M within 30s', 'MARKER ARMED: final checks, then EBS. Expected: '+survey):
        require(raw.count(line.encode('utf-16le')) == 1, 'missing ICC console line')


def audit_pair_gate(obj):
    asm = subprocess.check_output([efi.LLVM/'llvm-objdump', '-d', '--no-show-raw-insn', obj],
                                  text=True, timeout=10)
    block = asm.split('<pair_leave>:', 1)[1].split('Disassembly of section', 1)[0]
    events = re.findall(r'^\s*[0-9a-f]+:\s+(mrs|msr|blr|isb|cbnz|eret|smc|hvc)\b([^\n]*)', block, re.M)
    actual = [a.split(',')[-1].strip().lower() if op == 'mrs' else
              'msr '+a.strip().lower() if op == 'msr' else op for op, a in events]
    reads = ['isb', 'cntv_ctl_el0', 'cntv_cval_el0', 'isb', 'cntvct_el0', 'isb',
             'cntv_cval_el0', 'cntv_ctl_el0', 'isb']
    # Specialised for the reviewed fixed driver: eight non-stack stores to
    # 0x880007000..0x88000703f. Publication of the magic is the final store.
    stores = [a.strip() for a in re.findall(r'^\s*[0-9a-f]+:\s+st\w+\s+([^\n]*)', asm, re.M)
              if '[sp' not in a and '[x29' not in a]
    require(actual == reads + ['blr', 'cbnz', 'msr daifset, #0xf'] + reads and
            stores == ['x21, [x11, #0x8]', 'x0, [x11, #0x10]', 'x8, [x11, #0x18]', 'x9, [x11, #0x20]',
                       'x10, [x11, #0x28]', 'x8, [x11, #0x30]', 'x9, [x11, #0x38]', 'x8, [x11]'] and
            all(s in block for s in ('x11, #0x7000', 'x11, #0x8000, lsl #16', 'x11, #0x8, lsl #32')) and
            not re.search(r'\b(?:br|eret|smc|hvc|svc)\s', asm) and
            len(re.findall(r'\bblr\s+x', asm)) == 2 and len(re.findall(r'\bmsr\s+', asm)) == 1 and
            len(re.findall(r'\bmrs\s+x\d+, CNTV', asm)) == 10 and
            not subprocess.check_output([efi.LLVM/'llvm-nm', '--undefined-only', obj], timeout=10).strip(),
            'unexpected PAIR callbacks, timer reads or system writes')


def build(work, *, simd=False, gic=False, timer=False, probe=False, wake=False, clear=False,
          clear_active=False, snapshot=False, mask=False, dwell=False, route=False, pair=False,
          cadence=False, track=False, period=False, source_probe=False, status_probe=False, icc=False, syndrome=False,
          bpr=False, echo=False, iidr=False):
    require(sum((bpr, echo)) <= int(syndrome) and (not syndrome or icc) and
            sum((cadence, track, period, source_probe, status_probe, icc, iidr)) <= 1,
            'conflicting survey observers')
    if source_probe or status_probe or icc or iidr:
        require(route and wake and snapshot and not any((pair, clear, clear_active, simd, gic, timer, mask, dwell)),
                'survey requires the ROUTE access guards')
    observer = cadence or track or period
    pair = pair or observer  # same gate and renderer, different pre-map EFI observer
    pinned, make, flags, includes = shadow.build_inputs()
    src = shadow.field_overlay(shadow.overlay((pinned/'DarwinBoot.c').read_text()))
    src = shadow.attr_overlay(replace(src, 'SHADOW-FIELD line=', 'SHADOW-TAIL-COMPARE line='))
    source = work/'DarwinBoot.c'
    variant = {'simd': simd, 'gic': gic, 'timer': timer, 'probe': probe, 'wake': wake,
               'clear': clear, 'clear_active': clear_active, 'snapshot': snapshot, 'mask': mask, 'dwell': dwell, 'route': route,
               'icc': icc, 'syndrome': syndrome, 'bpr': bpr, 'echo': echo, 'iidr': iidr, 'pair': pair}
    src = overlay(dry.overlay(src, work, replace, **variant), **variant)
    if source_probe or status_probe:
        includes.append('-I'+str(check('edk2')/'EmbeddedPkg/Include'))
        src = source_overlay(src, status=status_probe)
    source.write_text(cadence_overlay(src, track=track, period=period) if observer else src)
    entry = shadow.MODULE/'OUTPUT/Entry.obj'
    require(sha(entry) == ENTRY, 'entry object changed')
    pe = work/('SimdMarker.dll' if simd else 'GicMarker.dll' if gic else 'TimerMarker.dll' if timer else
               'PeriodMarker.dll' if period else 'TrackMarker.dll' if track else
               'CadenceMarker.dll' if cadence else 'PairMarker.dll' if pair else
               'StatusMarker.dll' if status_probe else 'SourceMarker.dll' if source_probe else
               'IidrMarker.dll' if iidr else 'EchoMarker.dll' if echo else 'BprMarker.dll' if bpr else
               'SyndromeMarker.dll' if syndrome else 'IccMarker.dll' if icc else
               'RouteMarker.dll' if route else 'DwellMarker.dll' if dwell else
               'MaskMarker.dll' if mask else
               'SnapshotMarker.dll' if snapshot else
               'ClearActiveMarker.dll' if clear_active else
               'ClearMarker.dll' if clear else 'WakeMarker.dll' if wake else 'ProbeMarker.dll' if probe else 'MarkerLive.dll')
    raw, layout, _ = shadow.link_driver(pe, source, make, flags, includes,
        ['-DDENALI_FIELD_HEAD=1', '-DDENALI_FIELD_TAIL=1'] + (['-DDENALI_TIMER_PAIR=1'] if pair else []),
        [ROOT/'probe/denali_marker_gate.c', ROOT/'probe/denali_marker_dispatch.c'], [entry])
    if pair:
        audit_pair_gate(work/'denali_marker_gate.obj')
    if icc or iidr:
        audit_icc_driver(pe, syndrome=syndrome, bpr=bpr, echo=echo, iidr=iidr)
    if status_probe:
        audit_status_driver(pe)
    if source_probe:
        audit_source_driver(pe)
    if observer:
        audit_cadence_driver(pe, track=track, period=period)
    require(all(x in layout for x in ('denali_marker_gate', 'denali_marker_dispatch', 'DarwinEnter')) and
            'SimulatedLeave' not in layout and (work/'marker.macho').read_bytes() in raw and
            'MARKER LIVE: M within 30s'.encode('utf-16le') in raw, 'missing transfer components')
    return sha(pe)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--simd', action='store_true', help='bind the separate Denali SIMD marker')
    parser.add_argument('--gic', action='store_true', help='bind the separate Denali GIC survey marker')
    parser.add_argument('--timer', action='store_true', help='bind the separate Denali timer-line marker')
    parser.add_argument('--probe', action='store_true', help='bind the separate read-only PPI27 precondition probe')
    parser.add_argument('--wake', action='store_true', help='bind the PPI27 wake-and-poll precondition probe')
    parser.add_argument('--clear', action='store_true', help='bind the PPI27 wake-and-clear precondition probe')
    parser.add_argument('--clear-active', action='store_true', help='bind the PPI27 wake+clear+clear-active precondition probe')
    parser.add_argument('--snapshot', action='store_true', help='wake if necessary and report independent timer/PPI bits')
    pulse = parser.add_mutually_exclusive_group()
    pulse.add_argument('--imask', action='store_true', help='guarded, temporary output mask of already expired CNTV')
    pulse.add_argument('--dwell', action='store_true', help='measure PPI pending at eight timed IMASK samples')
    pulse.add_argument('--route', action='store_true', help='read GTDT before EBS and survey PPI16..31 after wake')
    pulse.add_argument('--pair', action='store_true', help='read CNTV across EBS, no GIC access')
    pulse.add_argument('--cadence', action='store_true', help='read six UEFI CVAL changes, then run PAIR')
    pulse.add_argument('--track', action='store_true', help='track UEFI CVAL for 1.65 seconds, then run PAIR')
    pulse.add_argument('--period', action='store_true', help='read the DXE period around CNTV offset bounds before PAIR')
    pulse.add_argument('--source', action='store_true', help='query UEFI source enables, then run ROUTE')
    pulse.add_argument('--status', action='store_true', help='capture raw source statuses and run ROUTE')
    pulse.add_argument('--icc', action='store_true', help='survey CPU0 interrupt interface after EBS')
    pulse.add_argument('--syndrome', action='store_true', help='report ESR and site on a local ICC exception')
    pulse.add_argument('--bpr', action='store_true', help='read BPR1 and expanded CTLR instead of HPPIR1')
    pulse.add_argument('--echo', action='store_true', help='repeat the CTLR read at the BPR fault site')
    pulse.add_argument('--iidr', action='store_true', help='read GICD_IIDR and CPU0 GICR_IIDR after EBS')
    args = parser.parse_args()
    require(os.geteuid() != 0, 'non-root build only')
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='marker-live-', dir=ROOT/'build'))
    print(work, flush=True)
    flags = {'simd': args.simd, 'gic': args.gic, 'timer': args.timer, 'probe': args.probe,
             'wake': args.wake or args.clear or args.clear_active or args.snapshot or args.imask or args.dwell or args.route,
             'clear': args.clear or args.clear_active, 'clear_active': args.clear_active,
             'snapshot': args.snapshot or args.imask or args.dwell or args.route, 'mask': args.imask or args.dwell,
             'dwell': args.dwell, 'route': args.route, 'pair': args.pair, 'cadence': args.cadence, 'track': args.track,
             'period': args.period}
    syndrome = args.syndrome or args.bpr or args.echo
    if args.source or args.status or args.icc or syndrome or args.iidr:
        flags.update(wake=True, snapshot=True, route=True, source_probe=args.source, status_probe=args.status,
                     icc=args.icc or syndrome, syndrome=syndrome, bpr=args.bpr, echo=args.echo, iidr=args.iidr)
    digest = build(work, **flags)
    with tempfile.TemporaryDirectory() as other:
        require(build(Path(other).resolve(), **flags) == digest, 'marker driver rebuild mismatch')
    print('Raw link only, no firmware execution:', digest)
