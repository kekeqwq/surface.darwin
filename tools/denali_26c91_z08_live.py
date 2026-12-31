"""Correlate IMG_0330 with the 26C91 SVC sample and the deployed syscall table."""
import re

from denali_26c91_z07_live import LOG, PROFILE, ROOT, XNU, check_user_path, photo, record, require, sha

IMAGE = ROOT/'build/y91-photo-pGmQEhXf/source.HEIC'
WORK = ROOT/'build/z08-kernel-38j7uf2_'
OUT = ROOT/'evidence/denali-26c91-z08-live.json'
DEPLOYMENT = 'd19d3ae85e3bd897caa68dca26d9dec8f6629a6b7e110fd9272e71f9645d3ae8'


def syscall_names():
    table = (XNU/'bsd/kern/syscalls.master').read_text()
    expected = {202:'sysctl', 244:'posix_spawn', 294:'shared_region_check_np', 483:'csrctl'}
    for number, name in expected.items():
        require(re.search(r'^'+str(number)+r'\s+.*\b'+name+r'\(',table,re.M), 'BSD call mismatch')
    return {str(n):s for n,s in expected.items()}


def observed():
    data = check_user_path('Z08', WORK, DEPLOYMENT, LOG)
    require(sha(IMAGE)=='2fdaa28144de85611d371b634421bc432447bf0d61eaa31c7938bb0d39e7a57b', 'different photo')
    frame = photo(IMAGE,isolate=True)
    require(frame['words']==['d380004e','5000000f','fff05846'] and frame['step']==240 and
            frame['phase']==15, 'S240 sample not corroborated')
    cpu = (WORK/PROFILE/'ArmCpu.cpp').read_text()
    calls = (WORK/PROFILE/'systemcalls.c').read_text()
    require('d91_note(240,0x50000000U|sec);' in cpu and
            '__atomic_store_n(&last_bsd,(number<<16)|0xffffU' in cpu and
            calls.index('denali_bsd_enter(syscode);') < calls.index('error = (*(callp->sy_call))') <
            calls.index('denali_bsd_result(syscode, (unsigned)error);') and
            'if (number==244)' in cpu, 'unexpected SVC fields')
    return data | {'IMG_0330':frame, 'manual_transcription':{
            'header':'S240 USER STARTUP SAMPLE IO 0000004E IRQ 000029C6 INFO 5000000F',
            'apfs':'SEEN 000000FF FOUND 0000009F COUNT 0000005D MEDIA 001DFC61',
            'detail':'BASE 00000001 DEFAULT FFFFFFFF NAMED FFFFFFFF FLAGS 04101001',
            'sectors':'LBA MISS FFFFFFFF SECTORS 00000000 FIRST 00D3B932 SECOND 00D3B967',
            'display':'GOP 00000000 STAGE 0000000A SURFACE 00000000 DT START 00010001',
            'input':'SAM BUS 00000001 PID1 00000005 PROBE 01010001 PM 04000000',
            'user':'EXEC 20010000 CALLS 00000028 ROLES 00000001 FRAMES 00000000',
            'activity':'SAMPLE 0000000F SVC 00000034 OTHER EC 2000007C PID1 BSD 00CAFFFF',
            'services':'LAST ERR 01E30001 REGION 0126000C SPAWN 00000000 SP ERR 00000000',
            'log_offsets':[f'{v:08x}' for v in LOG]}, 'syscall_names':syscall_names(),
            'sample_seconds':15,'pid1_bsd_entries':40,'svc_entries':52,'exec_errno':0,
            'pid1_last_call':202,'pid1_last_low16':'ffff','last_completed_error':[483,1],
            'last_region_call':[294,12], 'observed_successful_posix_spawn':0,
            'limits':'FFFF can denote an outstanding call or internal return. The preceding errors alone do not establish a cause.',
            'userspace_observed':True, 'other_user_process_observed':False,
            'presented_frame_observed':False,'disk_utility_observed':False,'installer_ui_observed':False}


if __name__=='__main__':
    record(OUT,observed())
