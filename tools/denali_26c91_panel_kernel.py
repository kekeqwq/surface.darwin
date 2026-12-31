"""Link the 26C91 recovery volume and Denali firmware display. No deployment."""
import json
import os
from denali_26c91_ipsw import sha
from denali_protection_evidence import record
from sources import ROOT
import subprocess
import sys

import denali_26c91_panel as panel
import denali_26c91_pivot as pivot
from denali_26c91_pivot import rk, one, require, EXTRA, PROFILE

INITIAL = 142802944


def sources(end):
    return add_display_info(pivot.sources(end), 6)


def add_display_info(out, rows):
    require(rows in (6, 7), 'unexpected status area')
    cpu = one(out['ArmCpu.cpp'], f'bytes={rows}*width*4*rows;', f'bytes={rows+1}*width*4*rows;')
    cpu = one(cpu, 'static void log_rows(uintptr_t base) {', '''
extern "C" {
    extern volatile int native_mobile_graphics_load_status, native_legacy_surface_status;
    extern volatile uint32_t native_legacy_stage, native_legacy_dt_attached, native_legacy_start_result;
}
static void log_rows(uintptr_t base) {''')
    marker = ('    render(base+5*width*4*rows,extra,false);' if rows == 6 else
              '    render(base+6*width*4*rows,line,false);')
    out['ArmCpu.cpp'] = one(cpu, marker, marker+'''
    char line_gop[80]=" GOP               STAGE             SURFACE           DT START";
    hex(line_gop+10,(unsigned)native_mobile_graphics_load_status);
    hex(line_gop+28,native_legacy_stage);
    hex(line_gop+46,(unsigned)native_legacy_surface_status);
    hex(line_gop+64,(native_legacy_dt_attached << 16) | native_legacy_start_result);
    render(base+%d*width*4*rows,line_gop,false);''' % rows)
    return out


def members(dest, env):
    return pivot.storage(dest, env)+panel.compile_objects(dest, env)


def check_panel(folder, *, cover=False, aes=False):
    d = folder/PROFILE
    args = json.loads((d/'bsd_init.argv.json').read_text())
    require('XNU_NATIVE_LEGACY_DISPLAY=1' in args and 'XNU_SHENG_PMGR=0' in args, 'GOP driver not selected')
    imports = json.loads((d/'display.json').read_bytes())
    report = json.loads((folder/(PROFILE+'-fileset')/'verified.json').read_bytes())
    require(imports['functions'] == 212 and report['branches'] == 212+(69 if cover else 0)+(10 if aes else 0) and
            imports['slots'] == 483 and
            imports['abstract_implemented'] == 9, 'wrong display interface')
    syms = set(subprocess.check_output(['xcrun','nm','-gUj',d/'mach.development.bcm2837'],
                                       text=True, timeout=30).splitlines())
    require({'_native_legacy_display_probe', '_native_legacy_display_late_probe',
             '_native_legacy_gop_mapping_observed', '_denali_recovery_read'} <= syms and
            not {'_native_gop_presenter_create', '_denali_gop_report', '_native_ufs_dpu_map'} & syms,
            'offline or direct display code linked')
    require(('_sheng_software_aes_probe' in syms) == aes and (not aes or cover), 'unexpected AES configuration')
    pivot.check_formats(folder)


def linked(folder):
    check_panel(folder)
    target = folder/(PROFILE+'-fileset')
    report = json.loads((target/'verified.json').read_bytes())
    image = target/'kernel.macho'
    require(report['sha256'] == sha(image) and report['bytes'] == image.stat().st_size == INITIAL
            and report['native_sha256'] == sha(folder/PROFILE/'mach.development.bcm2837')
            and report['missing'] == report['stubbed'] == 0 and report['members'] == 80
            and report['closure'] == 87 and report['trust_sha256'] == sha(target/'kernel.macho.trustcache'),
            'incomplete GOP collection')
    for name, text in (sources(INITIAL) | panel.sources()).items():
        require((folder/PROFILE/name).read_text() == text, 'changed display source '+name)
    return {'version': '27.3.1', 'build': '26C91', 'panel': [2880, 1920], 'row_bytes': 11520,
            'class': 'IOMobileFramebufferLegacy', 'display_functions': 212, 'display_slots': 483,
            **{k: report[k] for k in ('bytes', 'sha256', 'trust_sha256', 'missing', 'stubbed', 'members', 'closure')},
            'base_mount': 'Z00', 'cross_linked_only': True, 'usb_deployed': False,
            'surface_display_observed': False, 'window_server_observed': False}


if __name__ == '__main__':
    os.umask(0o077)
    if sys.argv[1:] == ['--record']:
        result = linked(ROOT/'build/gop-kernel-s5ru2eu7')
        record(ROOT/'evidence/denali-26c91-panel-link.json', result)
    else:
        require(sys.argv[1:] == ['--build'], 'only link and inspect the display collection')
        work = rk.build(INITIAL, generate=sources, extra_units=EXTRA, tag='gop', storage_inputs=members, denali_gop=True)
        print('Display collection', work.name, linked(work)['sha256'])
