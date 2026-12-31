"""Correlate a Z16 read-only startup failure with an unchanged software provider."""
from denali_26c91_z15_live import (
    ROOT, PROFILE, WORK as PRIOR, early_capture, fields, panic, record, require, service_counts, service_logs, sha,
)
from denali_26c91_service_result import verify

WORK = ROOT/'build/z16-kernel-khv2bweq'
DEPLOYMENT = 'd53ef3e063aea098353bd313ec5e098b7ffdd6e1547a7bc6a7be9b1537aa2b2a'
OUT = ROOT/'evidence/denali-26c91-z16-live.json'
IMAGE = ROOT/'build/y91-photo-ZVFFQVSI/source.HEIC'
SOURCE = '82e044efee8503cb8e8cb1009776bef00699a1186ba5e724dcf1162bbec4c2ce'


def observed():
    data,packet,rows = early_capture('Z16',WORK,DEPLOYMENT,IMAGE,SOURCE)
    report = verify(WORK)
    require(data['kernel_sha256']==report['sha256'] and
            all(sha(WORK/PROFILE/name)==sha(PRIOR/PROFILE/name)
                for name in ('NativeAES.cpp','NativeAES.late.o','DenaliRecoveryDisk.cpp','DenaliRecoveryStorage.cpp')),
            'unexpected provider or collection change')
    detail = panic(WORK,rows[1])
    stats = service_counts(WORK,rows[12],fields(rows[15]))
    logs = service_logs(WORK,rows[13])
    require(detail['category']=='encryption failed' and rows[1][58:63]=='UNSUP' and
            rows[12][37:43]=='NON SW' and rows[12][55:63]=='NEW DENY','different failure fields')
    unsupported = int(rows[1][65:73],16)
    _,_,non_software,rejected = fields(rows[12])
    require(all('?' not in row for row in rows) and rows[1].split()[2:5]==['025A9204','FORMAT','004EA169'] and
            unsupported==non_software==rejected==stats['other_denied']==1 and stats['other_done']==0 and
            fields(rows[18])==(0x04000000,1,0x04000019,238) and len(logs)==7 and
            all(v=={'component':'com.apple.security.Image4','format_offset':'00C850E2'} for v in logs),
            'inconsistent Z16 evidence')
    stats['unsupported_non_software_type_since_reset'] = bool(non_software)
    detail['matched_kIOReturnUnsupported'] = bool(unsupported)
    return data | {'IMG_0337':packet,'panel_rows':rows,'panic':detail,'software_service':stats,
                   'image_log_format_offsets':[v['format_offset'] for v in logs],
                   'provider_object_same_as_z15':True,'samsung_media_sample_available':False,
                   'system_cache_miss_observed':False,'userspace_observed':False,
                   'installer_ui_observed':False,'disk_utility_observed':False,
                   'limits':'The driver statistic is aggregate. It identifies neither a specific key nor a hardware component. No successful installation or boot to the recovery UI was observed.'}


if __name__=='__main__':
    record(OUT,observed())
