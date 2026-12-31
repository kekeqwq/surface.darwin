"""Correlate IMG_0331 with the 26C91 SVC sample and the deployed syscall table."""
from denali_26c91_z07_live import LOG, PROFILE, ROOT, check_user_path, photo, record, require, sha
from denali_26c91_z08_live import syscall_names


IMAGE = ROOT/'build/y91-photo-Q7QyjH08/source.HEIC'
WORK = ROOT/'build/z09-kernel-964u55jv'
OUT = ROOT/'evidence/denali-26c91-z09-live.json'
DEPLOYMENT = 'f708520f4aa9d46a4432701e962e27a8a73033c7bc929cf34c74193765771cce'


def observed():
    data = check_user_path('Z09', WORK, DEPLOYMENT, LOG)
    require(sha(IMAGE)=='8f7078be7ea9b28d7ffd732d88c5ff0257f2edcf592b36ffff044c613d50b509', 'different photo')
    frame = photo(IMAGE,isolate=True)
    require(frame['words']==["d3800011","5000000a","fff0ab7a"] and frame['step']==240 and
            frame['phase']==15 and frame['completions_mod_8388608']==17 and
            frame['info_hex']=='5000000a', 'S240 sample not corroborated')
    cpu = (WORK/PROFILE/'ArmCpu.cpp').read_text()
    calls = (WORK/PROFILE/'systemcalls.c').read_text()
    require('d91_note(240,0x50000000U|sec);' in cpu and
            '__atomic_store_n(&last_bsd,(number<<16)|0xffffU' in cpu and
            calls.index('denali_bsd_enter(syscode);') < calls.index('error = (*(callp->sy_call))') <
            calls.index('denali_bsd_result(syscode, (unsigned)error);') and
            'if (number==244)' in cpu, 'unexpected SVC fields')
    sysctl = (WORK/PROFILE/'kern_newsysctl.c').read_text()
    require(sysctl.index('denali_query_event(8,0);') < sysctl.index('i = oid_handler(oid, name + indx,') <
            sysctl.index('i = oid_handler(oid, oid->oid_arg1,') < sysctl.index('denali_query_event(9,(unsigned)i);') and
            'denali_query_event(10,(unsigned)error);' in sysctl and
            'h.readable_geometry()' in cpu and 'submit(1,1,' not in cpu and 'h.gpt()' not in cpu,
            'different query or Samsung driver')
    return data | {'IMG_0331':frame, 'manual_transcription':{
            'header':'S240 USER STARTUP SAMPLE IO 00000011 IRQ 00002184 INFO 5000000A',
            'apfs':'SEEN 000000FF FOUND 0000009F COUNT 0000005D MEDIA 001DFC61',
            'detail':'BASE 00000001 DEFAULT FFFFFFFF NAMED FFFFFFFF FLAGS 04101001',
            'sectors':'LBA MISS FFFFFFFF SECTORS 00000000 FIRST 00D3B932 SECOND 00D3B967',
            'display':'GOP 00000000 STAGE 0000000A SURFACE 00000000 DT START 00010001',
            'input':'SAM BUS 00000001 PID1 00000005 PROBE 01010001 PM 04000000',
            'user':'EXEC 20010000 CALLS 00000028 ROLES 00000001 FRAMES 00000000',
            'activity':'SAMPLE 00000006 SVC 00000034 OTHER EC 2000007C PID1 BSD 00CAFFFF',
            'services':'LAST ERR 01E30001 REGION 0126000C SPAWN 00000000 SP ERR 00000000',
            'query':'QUERY 08000000 MIB 00640064 NODE 00000064 QUERIES 00000006',
            'log_offsets':[f'{v:08x}' for v in LOG]}, 'syscall_names':syscall_names(),
            'sample_seconds':6, 'pid1_bsd_entries':40, 'svc_entries':52,
            'query_phase':8, 'matched_mib':[100,100],
            'node_label':None, 'query_count':6,
            'reading':"The photo catches a refresh. The header and D3 already show 10 seconds, the lower row still shows 6. Query 6 reached handler dispatch. No return was observed in this sample. Auto number 100 alone does not identify the handler.",
            'other_user_process_observed':False, 'presented_frame_observed':False, 'independent_samsung_probe_passed':True,
            'userspace_observed':True,'disk_utility_observed':False,'installer_ui_observed':False}


if __name__=='__main__':
    record(OUT,observed())
