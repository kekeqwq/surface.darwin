"""Decode Surface startup counters with the deployed driver's self-test included."""
import mmap

from denali_26c91_accelerator import software_only
from denali_26c91_start_status import FORMAT, LABELS, MESSAGE, STRING, SECTIONS, PROFILE, require, owner
import denali_26c91_panel_read as panel
from denali_26c91_z07_live import LOG, ROOT, check_user_path, record, sha
from denali_26c91_z12_live import fields

IMAGE = ROOT/'build/y91-photo-F69KARWb/source.HEIC'
OUT = ROOT/'evidence/denali-26c91-z15-live.json'
SOURCE = 'c5794ea7021a426a3b1b755a56d47ddf47815d57e9bc6bca5633c2f4e1749da3'
DEPLOYMENT = '6fd51a0fd4f14e893c88dd4261f3d672b975b5d1600a7eee27ab7f819f8f7a48'
WORK = ROOT/'build/z15-kernel-fhznjgb2'


def service_counts(folder, row, startup):
    # KAT + interface success imply three successful descriptor I/Os, one
    # unsupported operation, and one out-of-bounds request (uncounted).
    src = folder/PROFILE/'NativeAES.cpp'
    require(sha(src)=='c82b3c97891cb302f232cd47035e28690d801ee1ef8bb810a2dadab513be3a7a' and
            src.read_text()==software_only() and startup==(1,1,1,1),'software driver or KAT changed')
    expect = src.read_text().split('static bool knownAnswerTest(')[1].split('native_aes_interface_status =')[0]
    require(expect.count('provider->performAES(')==5 and expect.count('!provider->performAES(')==3 and
            expect.count('== kIOReturnUnsupported')==expect.count('== kIOReturnBadArgument')==1,'unexpected self-test')
    require(row.split()[0:2]==['AES','DONE'] and row[19:25]=='DENIED','no early service sample')
    completed, denied = int(row[10:18],16),int(row[28:36],16)
    require(completed>=3 and denied>=1,'incomplete self-test counts')
    return {'done':completed,'denied':denied,'self_test_done':3,'self_test_denied':1,
            'other_done':completed-3,'other_denied':denied-1,
            'scope':'Aggregate counts for this software driver. Client and request type are not identified.'}


def panic(folder, row):
    cols = row.split()[:7]
    require(len(cols)==7 and cols[0:2]==['PANIC','CALL'] and cols[3]=='FORMAT','not a classified panic')
    call, fmt, value = (int(cols[i],16) for i in (2,4,6))
    with (folder/(PROFILE+'-fileset')/'kernel.macho').open('rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as buf:
        issuer = owner(buf,call,b'__TEXT_EXEC')
        require(owner(buf,fmt,b'__TEXT')==issuer,'unexpected panic origin')
        if fmt==STRING:
            require(issuer=='com.apple.security.AppleImage4' and buf[fmt-1:fmt+3]==b'\0%s\0' and
                    cols[5]=='REASON' and 0<=value<=len(LABELS),'unknown string panic')
            return {'member':issuer,'display':'REASON','index':value,
                    'category':LABELS[value-1] if value else None}
        require(fmt==FORMAT and issuer=='com.apple.security.Image4' and buf[fmt:fmt+len(MESSAGE)]==MESSAGE and
                cols[5]=='STATUS','unexpected numeric error')
        return {'member':issuer,'display':'STATUS','unsigned_error':value}


def service_logs(folder, row):
    if row.split()==['PATH']:
        return []
    require(row.startswith(' ILOG'),'unexpected early path row')
    tokens = [int(val,16) for val in row.split()[1:]]
    result = []
    with (folder/(PROFILE+'-fileset')/'kernel.macho').open('rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as buf:
        for token in tokens:
            members = ['com.apple.security.'+cls for cls,start,end in SECTIONS if start<=token<end]
            require(members==[owner(buf,token,b'__TEXT')],'unexpected format offset')
            result.append({'component':members[0],'format_offset':f'{token:08X}'})
    return result


def early_capture(tag,work,deployment,image,source,*,local=False,glare=False):
    data = check_user_path(tag,work,deployment,LOG)
    require(sha(image)==source,'different photo')
    capture = panel.read(image,19,local=local,glare=glare)
    packet, rows = capture['packet'],capture['text']
    require(capture['source_sha256']==source and packet['words']==['d3800011','00000000','ffed0699'] and
            packet['step']==237 and packet['phase']==15 and packet['completions_mod_8388608']==17 and
            rows[0].split()[:6]==['S237','BSD','INIT','COMPLETE','IO','00000011'] and
            rows[2].split()[:5]==['APFS','SEEN','000000FF','FOUND','000000FF'], 'unexpected startup panel')
    require([int(row[i:i+8],16) for row in rows[3:5] for i in range(7,77,10)]==LOG and
            fields(rows[6])==(0xffffffff,0,0xd3b932,0xd3b967) and
            fields(rows[8])==(1,0,0x01010001,0x04000000) and
            all(fields(rows[i])==(0,0,0,0) for i in (9,10,11,14,16)) and
            fields(rows[17])==(1,2,1,4) and fields(rows[18])[2]==0x04000019, 'unexpected observations')
    return data, packet | {'source_sha256':source}, rows


def observed():
    data,packet,rows = early_capture('Z15',WORK,DEPLOYMENT,IMAGE,SOURCE)
    reason = panic(WORK,rows[1])
    stats = service_counts(WORK,rows[12],fields(rows[15]))
    logs = service_logs(WORK,rows[13])
    require(all('?' not in line for line in rows) and rows[1].split()[2:5]==['025A9204','FORMAT','004EA169'] and
            reason['category']=='encryption failed' and stats['other_done']==0 and stats['other_denied']==1 and
            fields(rows[18])==(0x04000000,1,0x04000019,243) and len(logs)==7 and
            all(v=={'component':'com.apple.security.Image4','format_offset':'00C850E2'} for v in logs),
            'different Z15 observation')
    return data | {'IMG_0336':packet,'panel_rows':rows,'panic':reason,'software_service':stats,
                   'image_log_format_offsets':[v['format_offset'] for v in logs],
                   'image4_thread_aes_match':True,'system_cache_miss_observed':False,
                   'samsung_media_sample_available':False,'userspace_observed':False,
                   'installer_ui_observed':False,'disk_utility_observed':False,
                   'limits':'One rejection beyond self-test. An unsupported operation and an unsupported key type increment the same counter. Z15 cannot distinguish them.'}


if __name__=='__main__':
    record(OUT,observed())
