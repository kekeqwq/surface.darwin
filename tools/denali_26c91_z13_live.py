"""Match the Z13 S237 panic and the original Image4 member of the deployed kernel."""
import mmap

import denali_26c91_panel_read as panel
from denali_26c91_z07_live import LOG, PROFILE, ROOT, check_user_path, owner, record, require, sha
from denali_26c91_z12_live import fields

IMAGE = ROOT/'build/y91-photo-79z6zecR/source.HEIC'
WORK = ROOT/'build/z13-kernel-_ibj4230'
OUT = ROOT/'evidence/denali-26c91-z13-live.json'
SOURCE = 'd7894fe818a10632e1c8b802eeca08d517b5e6dce508b0a9b32b1793b775d0fe'
DEPLOYMENT = 'c1ca63a6a71189671326cc6dc16b2d3b2213f127e23ea86c340107ff04061d2d'
CALL, FORMAT = 0x0451597c, 0x00c82569


def observed():
    data = check_user_path('Z13',WORK,DEPLOYMENT,LOG)
    require(sha(IMAGE)==SOURCE,'different photo')
    capture = panel.read(IMAGE,19)
    packet, rows = capture['packet'],capture['text']
    require(capture['source_sha256']==SOURCE and packet['words']==['d3800011','00000000','ffed0699'] and
            packet['step']==237 and packet['phase']==15 and packet['completions_mod_8388608']==17 and
            rows[0].split()=='S237 BSD INIT COMPLETE IO 00000011 IRQ 0000068F INFO 00000000'.split() and
            rows[1].split()==['PANIC','CALL',f'{CALL:08X}','FORMAT',f'{FORMAT:08X}'],'unexpected panel')
    require([int(token,16) for row in rows[3:5] for token in row.split()[1:]]==LOG and
            fields(rows[6])==(0xffffffff,0,0xd3b932,0xd3b967) and
            fields(rows[8])==(1,0,0x01010001,0x04000000) and
            all(fields(rows[i])==(0,0,0,0) for i in (9,10,11,12,14,16)), 'unexpected startup sample')
    require(fields(rows[15])==(1,1,1,1) and fields(rows[17])==(1,2,1,4) and
            fields(rows[18])==(0x04000000,1,0x04000000,198),'unexpected service state')
    kernel = WORK/(PROFILE+'-fileset')/'kernel.macho'
    with kernel.open('rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as buf:
        module = owner(buf,CALL,b'__TEXT_EXEC')
        text = buf[FORMAT:FORMAT+96].split(b'\0',1)[0].decode('ascii')
        require(module==owner(buf,FORMAT,b'__TEXT')=='com.apple.security.Image4' and
                text=='"Image4: unable to initialize magazine: %u" @%s:%d','different panic site')
    return data | {'IMG_0333':packet | {'source_sha256':SOURCE},'panel_rows':rows,
                   'panic_member':module,'format_string':text,'numeric_error_visible':False,
                   'defaults_count':1,'apple_image4_start_returned_success':True,
                   'image4_start_entered':True,'image4_start_return_observed':False,
                   'aes_match_observed':True,'samsung_media_sample_available':False,
                   'userspace_observed':False,'installer_ui_observed':False,'disk_utility_observed':False,
                   'limits':'Zero disk fields precede the sampler. The format string alone gives neither the numeric error nor the missing input.'}


if __name__=='__main__':
    record(OUT,observed())
