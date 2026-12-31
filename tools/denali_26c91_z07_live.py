"""Correlate the Z07 panel with the deployed user SVC path and the XNU progress meter."""
import json
import mmap

from denali_26c91_recovery_photo import photo
from denali_26c91_mount import PROFILE, owner, require, sha, ROOT, XNU
from denali_26c91_z05_live import FORMATS, LOG
from denali_protection_evidence import record

OUT = ROOT/'evidence/denali-26c91-z07-live.json'
IMAGE = ROOT/'build/y91-photo-4XhlLGi5/source.HEIC'
DEPLOYMENT = '36c7cd5d4e3ad2e39e3ad71409b675924928620f13096978284526659093eac6'
WORK = ROOT/'build/z07-kernel-8ey_d70v'


def check_user_path(tag, work, deployment, log):
    usb = ROOT/f'evidence/denali-26c91-{tag.lower()}-usb.json'
    kernel = work/(PROFILE+'-fileset')/'kernel.macho'
    spec = json.loads(usb.read_bytes())
    report = json.loads(kernel.with_name('verified.json').read_bytes())
    require(sha(usb)==deployment and spec['manual_entries']==1 and spec['ejected'] and
            not spec['internal_writes_enabled'] and spec['files_sha256'][f'EFI/UniXNU/Payloads/{tag}Kernel.macho']
            == report['sha256'] == sha(kernel), 'unexpected deployed user image')
    with kernel.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as b:
        for offset in log:
            require(owner(b,offset,b'__TEXT')=='com.apple.filesystems.apfs' and b[offset-1]==0 and
                    FORMATS[offset].encode() in b[offset:offset+180].split(bytes(1))[0], 'APFS format mismatch')
        require(b[0xd3b932:0xd3b93e]==b'Root Volume\0' and b[0xd3b967:0xd3b972]==b'BaseSystem\0',
                'root labels')
    d = work/PROFILE
    exc, calls, cpu, launch, bsd = ((d/f).read_text() for f in
                                   ('sleh.c','systemcalls.c','ArmCpu.cpp','kern_exec.c','bsd_init.c'))
    inputs = (d/'link.filelist').read_text().splitlines()
    args = json.loads((d/'kern_exec.argv.json').read_bytes())
    require(all(str(d/f) in inputs for f in ['sleh.o','systemcalls.o','kern_exec.o','bsd_init.o']) and
            'DEVELOPMENT' in args and 'DEBUG' not in args and 'launchdsuffix=' not in spec['args'] and
            '"/usr/appleinternal/sbin/launchd.development",\n#endif\n\t"/sbin/launchd",' in launch and
            'denali_exec_stage(0x20000000U | attempt | ((unsigned)error & 65535U));' in launch and
            'denali_init_stage(4);\n    load_init_program(p);\n    denali_init_stage(5);' in bsd and
            exc.index('case ESR_EC_SVC_64:\n\t\tif (!is_saved_state64(state) || !is_user)') <
            exc.index('\t\thandle_svc(state);') < exc.index('unix_syscall(state, thread, p);') and
            calls.index('pid = proc_pid(proc);') < calls.index('if (pid == 1 && denali_launch_active())') <
            calls.index('denali_user_roles(1);') < calls.index('error = (*(callp->sy_call))') and
            '__atomic_add_fetch(&launch_calls,1U,__ATOMIC_RELAXED)' in cpu and
            'hex(user+28,__atomic_load_n(&launch_calls,__ATOMIC_RELAXED));' in cpu,
            'unexpected EL0 launch observation path')
    return {'version':'27.3.1','build':'26C91','menu':spec['title'],'deployment_sha256':deployment,
            'kernel_sha256':report['sha256'], 'apfs_format_offsets_checked':len(log),
            'internal_writes_enabled':False}


def meter():
    vc = XNU/'osfmk/console/video_console.c'
    code = vc.read_text()
    require('kProgressMeterMax    = 1024' in code and 'kProgressMeterEnd    = 512' in code and
            'vc_progress_meter_end   = kProgressMeterEnd;' in code and
            'vc_progressmeter_count += incr[(pos * 8) / kProgressMeterEnd];' in code and
            'thread_call_enter_delayed(&vc_progressmeter_call, vc_progressmeter_deadline);' in code and
            'rectY   = (94 * vinfo.v_height) / 100 - 34 * vc_uiscale - (barHeight / 2);' in code and
            '/video_console.o' in (WORK/PROFILE/'link.filelist').read_text(), 'different progress meter')
    return {'source_sha256':sha(vc), 'max':1024, 'kernel_end':512,
            'limits':'Timed kernel meter. Its length does not establish installer progress.'}


def observed():
    data = check_user_path('Z07', WORK, DEPLOYMENT, LOG)
    require(sha(IMAGE)=='dd7a719957c96d42637bff3f190ee123c871d5d6e89b4d5a2f6c3266b89abb19','other Z07 photo')
    frame = photo(IMAGE, isolate=True)
    require(frame['words']==['d380004e','00000000','ffedb6a4'] and frame['step']==237 and frame['phase']==15,
            'different early packet')
    return data | {'IMG_0329':frame, 'manual_transcription':{
            'header':'S240 INIT EXEC RETURNED IO 0000004E IRQ 000009BC INFO 00000005',
            'apfs':'SEEN 000000FF FOUND 0000009F COUNT 0000005D MEDIA 001DFC61',
            'detail':'BASE 00000001 DEFAULT FFFFFFFF NAMED FFFFFFFF FLAGS 04101001',
            'sectors':'LBA MISS FFFFFFFF SECTORS 00000000 FIRST 00D3B932 SECOND 00D3B967',
            'display':'GOP 00000000 STAGE 0000000A SURFACE 00000000 DT START 00010001',
            'input':'SAM BUS 00000001 PID1 00000005 PROBE 01010001 PM 04000000',
            'user':'EXEC 20010000 CALLS 00000028 ROLES 00000001 FRAMES 00000000',
            'log_offsets':[f'{v:08x}' for v in LOG]}, 'boot_meter':meter(),
            'exec_path':'/sbin/launchd','exec_errno':0,'pid1_bsd_entries_at_least':0x28,
            'userspace_observed':True,'other_user_process_observed':False,
            'window_server_observed':False,'presented_frame_observed':False,
            'disk_utility_observed':False,'installer_ui_observed':False,
            'limits':'The count includes dyld in PID 1. Only the photographed sample is known.'}


if __name__=='__main__':
    record(OUT,observed())
