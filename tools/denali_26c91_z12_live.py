"""Corroborate IMG_0332 against Z12, including the whole-disk and query samples."""
import json

import denali_26c91_panel_read as panel
from denali_26c91_z07_live import LOG, PROFILE, ROOT, check_user_path, record, require, sha

IMAGE = ROOT/'build/y91-photo-UjxnmWxh/source.HEIC'
WORK = ROOT/'build/z12-kernel-kr56dnwo'
OUT = ROOT/'evidence/denali-26c91-z12-live.json'
DEPLOYMENT = 'a1b6fbbfd342e62155ea47e994bd1b36ecf87d2c5c229a862961664751779f85'
SOURCE = 'c422c8ec6069fa14c701b98d43490cf62dba04cc3f8c28926ccebf0449360120'


def fields(text):
    return tuple(int(text[start:start+8],16) for start in (10,28,46,64))


def observed():
    data = check_user_path('Z12',WORK,DEPLOYMENT,LOG)
    require(sha(IMAGE)==SOURCE, 'different photo')
    capture = panel.read(IMAGE,17)
    packet, rows = capture['packet'], capture['text']
    require(capture['source_sha256']==SOURCE and packet['words']==['d3800011','5000005a','fff0dbee'] and
            packet['step']==240 and packet['phase']==15 and packet['completions_mod_8388608']==17 and
            rows[0].split()=='S240 USER STARTUP SAMPLE IO 00000011 IRQ 000159C4 INFO 5000005A'.split(),
            'unexpected D3 sample')
    require([int(token,16) for row in rows[3:5] for token in row.split()[1:]]==LOG and
            fields(rows[6])==(0xffffffff,0,0xd3b932,0xd3b967), 'unexpected APFS log')
    require(fields(rows[9])==(0x20010000,40,1,0) and
            fields(rows[10])==(90,52,0x2000007c,0xcaffff) and
            fields(rows[11])==(0x01e30001,0x0126000c,0,0) and fields(rows[12])==(0x08000000,0x640064,100,6)
            and fields(rows[14])==(0,0,0x01000000,80791), 'different user and scheduler samples')
    # One I was indistinct at the two fixed optical thresholds. Keep the
    # optical transcript separate from the manual reading of the photograph.
    name = 'SECURITY.MAC.IMG4.IGNITION_BLOB'
    require(rows[13][8:] in (name,'SECURITY.MAC.IMG4.?GNITION_BLOB'), 'different registered name')
    build = json.loads((ROOT/'evidence/denali-26c91-z12-build.json').read_bytes())
    require(build['kernel_sha256']==data['kernel_sha256'] and fields(rows[15])==(1,1,1,1) and
            dict(zip(('SSD','WHOLE','BSD','ACCESS'),fields(rows[16]),strict=True))==build['media_display'],
            'different software or disk observation')
    disk = (WORK/PROFILE/'DenaliRecoveryDisk.cpp').read_text()
    require('reportWriteProtection(bool *ro) override { *ro=true;' in disk and
            'if (buffer->getDirection()!=kIODirectionIn) return kIOReturnNotWritable;' in disk and
            'denali_media_write' not in disk, 'unexpected Samsung service')
    return data | {'IMG_0332':packet | {'source_sha256':SOURCE},'panel_rows_except_reserved_line':rows[:1]+rows[2:],
                   'manual_registered_name':name,'sample_seconds':90,'userspace_observed':True,
                   'pid1_bsd_entries':40,'svc_entries':52,'query_phase':8,'query_count':6,
                   'in_handler_thread_block_entries':80791,'thread_block_hint':0,
                   'software_aes_selftests_and_registration_observed':True,
                   'samsung_whole_media_observed':True,'sectors':2000409264,'logical_block_size':512,
                   'samsung_bsd_properties_observed':True,'samsung_writable':False,
                   'other_user_process_observed':False,'presented_frame_observed':False,
                   'disk_utility_observed':False,'installer_ui_observed':False,
                   'limits':'The query has not returned at the sample. Scheduling counts alone do not identify its dependency. Service registration does not establish use by AppleImage4.'}


if __name__=='__main__':
    record(OUT,observed())
