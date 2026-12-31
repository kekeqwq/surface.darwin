"""Compare the diskless driver with the two single-core Denali candidates. Never open a device."""
import hashlib
import json
import re
import struct
import subprocess

import denali_armcpu_capacity as driver
import denali_armcpu_gic_tcg as run
import denali_prematch_evidence as next_menu
import denali_text_hint_evidence as current
from denali_matching_tcg import ARM, DIST, ENABLE, MAP_GIC, PROBE, WAKE, trace
from denali_prematch_tcg import build, layout
from r0 import require, sha
from sources import ROOT

IO_DESC = '__ZN18IOMemoryDescriptor19withPhysicalAddressEyyj'
NAMES = (PROBE, ARM, MAP_GIC, DIST, WAKE, ENABLE)
TREE = build.field.TREE
ARCHIVE = TREE/'build/armcpu/libArmCpu.a'
OBJECT = '35babe43d04a754a17e1e03530484253133d4232324a8f3b3e43588e6432be75'
LIBRARY = 'ba48c799dcec2f6f96f31d01ad8145289c4c95bbe38d4c8679a94b482cd1bb01'
DIST_SHA = '969557c9aaf01713540457a98e4d1765462e9f531afe1cfbf02491a6f0cbfa72'
NORMAL = '6fbaa6545bf79c4d41cd7337719212295f2af2d534a6fb5da375f98f80f27abc'
GIC = ROOT/'evidence/denali-gic-field-live.json'
IIDR = ROOT/'evidence/denali-timer-iidr-live.json'
PINS = {current.CANDIDATE: '2eba6842cd024a98cb4c4668c3a34ff10a46da01be7c5b64a9aa628a38e86d58',
        next_menu.CANDIDATE: '789b942db169eb5204dbbe5e320b920b061bf8de5ff7c8bace1dd8f50757d454',
        GIC: '7f9c2f4f39db30faf388f5bff6969a10b30ac14c8929d52fd123dfb01ec28959',
        IIDR: '0a8a70fd5511c6bae555cd729acd3fdfde2993df2d78b6abea4049345efb0adc'}


def digest(value):
    return hashlib.sha256(value).hexdigest()


def check_code(data, offsets):
    a, ver, dist = (offsets[k] for k in (ARM, MAP_GIC, DIST))
    for pc, key in ((a+0x414, MAP_GIC), (a+0x420, DIST), (a+0x434, WAKE), (ver+0x4e8, IO_DESC), (ver+0x4fc, IO_DESC)):
        layout.branch(data, pc, offsets[key])
    for off in (0x418, 0x424, 0x438):
        require(struct.unpack_from('<I', data, a+off)[0] == (0x34000000 | ((0x6e0-off) << 3)),
                'no longer exits on false')
    require(data[a+0x6e0:a+0x6fc] == bytes.fromhex(
            'fd7b52a9 f44f51a9 f65750a9 f85f4fa9 fc6f4ea9 ffc30491 ff0f5fd6'), 'changed return')
    require(data[ver+0x604:ver+0x624] == bytes.fromhex(
           'e06e00f9 08fd9f52 0800088b 080140b9 080d1c12 1fc10071 81040054 e06240f9')
           and data[ver+0x6ac:ver+0x6b0] == bytes.fromhex('13008052'), 'changed version read, mask or branch')
    require(digest(data[dist:dist+0x124]) == DIST_SHA, 'different distributor code')


def linkage(path, image, map_pin, image_pin):
    require(sha(path) == map_pin and sha(image) == image_pin, 'wrong map or collection')
    text = path.read_text(errors='replace')
    archives = [(owner, value) for owner, value in re.findall(r'^\[ *(\d+)\] (.+)$', text, re.MULTILINE)
                if 'libArmCpu.a(' in value]
    require(len(archives) == 1 and archives[0][1] == str(ARCHIVE)+'(ArmCpu.o)', 'other CPU library')
    data = image.read_bytes()
    entries = {}
    for pos, length, owner, key in re.findall(r'^0x([A-F0-9]+)\s+0x([A-F0-9]+)\s+\[ *(\d+)\] (\S+)$', text, re.MULTILINE):
        if key not in (*NAMES, IO_DESC):
            continue
        start, size = int(pos, 16)+0x4648000-trace.BASE, int(length, 16)
        require(key not in entries and (key == IO_DESC or owner == archives[0][0]) and
                0 < start < start+size <= len(data), 'symbol ambiguity or owner')
        entries[key] = start, size, digest(data[start:start+size])
    require(set(entries) == {*NAMES, IO_DESC} and tuple(entries[k][1] for k in NAMES) ==
            (0x234, 0x728, 0x6d4, 0x124, 0x218, 0x13c), 'different CPU layout')
    offsets = {key: row[0] for key, row in entries.items()}
    check_code(data, offsets)
    return {'image': image_pin, 'symbols': {k: [hex(off), n, h] for k, (off, n, h) in entries.items()},
            'version_load_kc': hex(offsets[MAP_GIC]+0x610), 'first_dist_store_kc': hex(offsets[DIST]+0x14)}


def field(module):
    b = module.bundle
    files = json.loads(module.CANDIDATE.read_bytes())['manifest']['files']
    overlay = module.WORK/'overlay'
    require(set(files) == b.FILES and all(sha(overlay/k) == h for k, h in files.items()) and
            files[b.PAYLOAD+b.STEM] == module.tcg.IMAGE and (overlay/b.usb.ACTIVE).read_text() == b.menu(),
            'wrong overlay')
    blob = (overlay/b.PAYLOAD/(b.STEM+'.adt')).read_bytes()
    require(digest(b.old.fixed_tree(blob)) == NORMAL and
            run.input_tree(blob) == (0x17000000, 0x10000, 0x17080000, 0x300000, 0x40000), 'other CPU or GIC geometry')
    pins = next_menu.tcg.MAPS if module is next_menu else dict(zip(current.tcg.FIELDS, (
        'aae8f0b2cc1be03cd8c2148f6535cd2436530d015f969bbdfed8b21c85825e52',
        '5ec24cfcc3af5b022ab67f60db33f6db4b247fb4852df709b5e23ae0836c3cd9'), strict=True))
    twins = [linkage(d/module.tcg.PROFILE/'mach.development.map', layout.fileset(d),
                     pins[d], module.tcg.IMAGE) for d in module.tcg.FIELDS]
    require(len(twins) == 2 and twins[0] == twins[1], 'inconsistent twins')
    return twins[0]


def disable_words(typer):
    """Static bounds of initDistributor's loop, assuming both waitClear calls succeed."""
    require(type(typer) is int and 0 <= typer < 1 << 32, 'not a distributor TYPER')
    return [0x180+intid//8 for intid in range(32, min(1020, ((typer & 31)+1)*32), 32)]


def verify():
    require(all(sha(k) == h for k, h in PINS.items()) and sha(ARCHIVE) == LIBRARY and
            sha(ARCHIVE.parent/'ArmCpu.o') == OBJECT and sha(ARCHIVE.parent/'compile-command.json') == driver.RECORD_SHA and
            sha(TREE/'drivers/ArmCpu/ArmCpu.cpp') == driver.SOURCE_SHA, 'other driver, candidate or hardware reading')
    obj = subprocess.check_output(['/usr/bin/ar', '-p', ARCHIVE, 'ArmCpu.o'], timeout=10)
    require(digest(obj) == OBJECT, 'unexpected library member')
    observed = [read for log in (GIC, IIDR) for read in json.loads(log.read_bytes())['reads']]
    require([int(rec['address'], 16) for rec in observed] ==
            [0x17000004, 0x17080008, 0x170c0008, 0x17000008, 0x17080004], 'other field readings')
    first = observed[0]
    offsets = disable_words(int(first['value'], 16))
    require(first['register'] == 'GICD_TYPER' and first['ITLinesNumber'] == len(offsets) == 31 and
            offsets[-1] == 0x1fc, 'unexpected TYPER or last SPI block')
    return {'static_only': True, 'library': LIBRARY, 'object': OBJECT, 'source': driver.SOURCE_SHA,
            'inputs': {k.name: h for k, h in PINS.items()}, 'normalized_field_adt': NORMAL,
            'c2': linkage(run.base.MAP, run.base.IMAGE, run.base.MAP_PIN, run.base.IMAGE_PIN),
            'text_hint': field(current), 'pre_match': field(next_menu), 'field_dist': '0x17000000',
            'field_redist': '0x17080000', 'field_stride': '0x40000', 'version_address_if_mapped': '0x1700ffe8',
            'required_mask_and_value': ['0xf0', '0x30'], 'same_init_distributor_body': DIST_SHA,
            'prior_survey_addresses': [r['address'] for r in observed], 'field_version_known': False,
            'field_typer_observed': first['value'],
            'if_version_and_both_ctl_waits_pass': {'disable_words': len(offsets),
                'first_offset': hex(offsets[0]), 'last_offset': hex(offsets[-1]), 'observed_on_board': False},
            'field_matching_observed': False, 'safe_to_enable_irq_established': False}
