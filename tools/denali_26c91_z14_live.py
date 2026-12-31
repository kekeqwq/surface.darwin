"""Match IMG_0334 to the changed Preboot presence bits and AppleImage4 panic site."""
import mmap

import denali_26c91_panel_read as panel
from denali_26c91_z07_live import LOG, PROFILE, ROOT, check_user_path, owner, record, require, sha
from denali_26c91_z12_live import fields
from denali_26c91_z13_live import WORK

IMAGE = ROOT/'build/y91-photo-pzhANfiA/source.HEIC'
OUT = ROOT/'evidence/denali-26c91-z14-live.json'
SOURCE = '4af1a033d0d97b5270059a2caf65d3318410a6ed67d5fadedb5f3e6f8c49ecb6'
DEPLOYMENT = '96e8b3e931aeb331f2a28184db63305a4e1ec1db67e44205df69885bcaded2fc'
CALL, FORMAT = 0x025a9204, 0x004ea169


def observed():
    data = check_user_path('Z14',WORK,DEPLOYMENT,LOG)
    require(sha(IMAGE)==SOURCE,'different photo')
    capture = panel.read(IMAGE,19,local=True,glare=True)
    packet, rows = capture['packet'],capture['text']
    require(capture['source_sha256']==SOURCE and packet['words']==['d3800011','00000000','ffed0699'] and
            packet['step']==237 and packet['phase']==15 and packet['completions_mod_8388608']==17 and
            rows[0].split()[:6]==['S237','BSD','INIT','COMPLETE','IO','00000011'] and
            rows[1].split()[:5]==['PANIC','CALL',f'{CALL:08X}','FORMAT',f'{FORMAT:08X}'] and
            rows[2].split()[:5]==['APFS','SEEN','000000FF','FOUND','000000FF'], 'unexpected panel')
    require([int(row[i:i+8],16) for row in rows[3:5] for i in range(7,77,10)]==LOG and
            fields(rows[6])==(0xffffffff,0,0xd3b932,0xd3b967) and
            fields(rows[8])==(1,0,0x01010001,0x04000000) and
            all(fields(rows[i])==(0,0,0,0) for i in (9,10,11,12,14,16)), 'unexpected startup sample')
    require(fields(rows[15])==(1,1,1,1) and fields(rows[17])==(1,2,1,4) and
            rows[18][46:54]=='04000019' and rows[18][64:72]=='000000F6','unexpected service state')
    kernel = WORK/(PROFILE+'-fileset')/'kernel.macho'
    with kernel.open('rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as buf:
        module = owner(buf,CALL,b'__TEXT_EXEC')
        require(module==owner(buf,FORMAT,b'__TEXT')=='com.apple.security.AppleImage4' and
                buf[FORMAT-1:FORMAT+3]==b'\0%s\0','different panic site')
    return data | {'IMG_0334':packet | {'source_sha256':SOURCE},'panel_rows':rows,
                   'panic_member':module,'format_string':'%s','dynamic_message_visible':False,
                   'properties_seen':255,'properties_found':255,'system_cache_miss_observed':False,
                   'apple_image4_start_returned_success':True,'image4_start_entered':True,
                   'image4_start_return_observed':False,'image4_thread_aes_match':True,
                   'samsung_media_sample_available':False,'userspace_observed':False,
                   'installer_ui_observed':False,'disk_utility_observed':False,
                   'limits':'Question marks are unread cells and excluded from assertions. Registry presence cannot establish acceptance of the metadata. The format alone gives no failure reason.'}


if __name__=='__main__':
    record(OUT,observed())
