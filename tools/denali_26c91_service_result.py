"""Z16 read-only Surface capability check for the existing software AES driver.

Read a boolean from the driver's existing unsupported-request statistic after
it clears its self-test state. Never display a selector or read request data.
Classify a known public IOReturn in the existing panic path. No changes to
service code, supported capabilities, caller results or boot policy.
"""
import os
import sys

import denali_26c91_start_status as previous
from denali_26c91_start_status import INITIAL, EXTRA, PROFILE, loader, one, require, rk, members
from denali_26c91_accelerator import software_only
from denali_26c91_mount import XNU, sha


def sources(end):
    out = previous.sources(end)
    require(previous.LABELS[3]=='encryption failed','different category order')
    pos = '					status = j + 1;'
    out['debug.c'] = one(out['debug.c'],pos,pos+'''
                    /* kIOReturnUnsupported as printed by the long hex format. */
                    if (status == 4) {
                        static const char *const suffix[] = {
                            ": 0xe00002c7", ": 0xffffffffe00002c7"
                        };
                        for (unsigned n = 0; n < 2; ++n) {
                            unsigned p = 0;
                            while (suffix[n][p] && i + k + p < 128 &&
                                message[i+k+p] == suffix[n][p]) ++p;
                            if (!suffix[n][p] && i+k+p < 128) {
                                char next = message[i+k+p];
                                if (!((next >= '0' && next <= '9') ||
                                    (next >= 'a' && next <= 'f') ||
                                    (next >= 'A' && next <= 'F'))) matched = 3;
                            }
                        }
                    }''')
    pos = '    extern volatile uint32_t native_aes_completed, native_aes_unsupported_key;'
    cpu = one(out['ArmCpu.cpp'],pos,pos+'''
    extern volatile uint32_t native_aes_last_unsupported_selector;''')
    pos = '        char io[80]=" AES DONE          DENIED";'
    cpu = one(cpu,pos,'''        char io[80]=" AES DONE          DENIED            NON SW            NEW DENY";''')
    pos = '        hex(io+28,__atomic_load_n(&native_aes_unsupported_key,__ATOMIC_RELAXED));'
    cpu = one(cpu,pos,'''        unsigned denied=__atomic_load_n(&native_aes_unsupported_key,__ATOMIC_RELAXED);
        hex(io+28,denied);
        bool ready=native_aes_registered==1 && native_aes_interface_status==1 && native_aes_kat_status==1;
        hex(io+46,ready ? unsigned(__atomic_load_n(&native_aes_last_unsupported_selector,__ATOMIC_RELAXED)!=0) : ~0U);
        hex(io+64,ready && denied ? denied-1U : ~0U);''')
    pos = '        hex(text+48,status);'
    out['ArmCpu.cpp'] = one(cpu,pos,pos+'''
        if (matched>=2 && status==4) {
            memcpy(text+58,"UNSUP",5);
            hex(text+65,matched==3 ? 1U : 0U);
        }''')
    return out


def verify(work, *, generate=sources):
    report = previous.verify(work,generate=generate)
    driver = work/PROFILE/'NativeAES.cpp'
    code = driver.read_text()
    flag = 'native_aes_last_unsupported_selector'
    require(sha(driver)=='c82b3c97891cb302f232cd47035e28690d801ee1ef8bb810a2dadab513be3a7a' and
            code==software_only() and code.count(flag)==3 and
            code.index('knownAnswerTest(this)') < code.index('__atomic_store_n(&'+flag+', 0,') <
            code.index('native_aes_registered = 1;') < code.index('registerService();') and
            'if (key->selector) __atomic_store_n(&'+flag in code, 'driver statistics changed')
    defs = ' '.join((XNU/'iokit/IOKit/IOReturn.h').read_text().split())
    require('sys_iokit err_system(0x38)' in defs and 'sub_iokit_common err_sub(0)' in defs and
            'kIOReturnUnsupported iokit_common_err(0x2c7)' in defs and (0x38<<26)|0x2c7==0xe00002c7,
            'unexpected IOReturn constants')
    return report


if __name__=='__main__':
    os.umask(0o077)
    require(sys.argv[1:]==['--build'],'only build Z16')
    import denali_26c91_service_result as driver
    work = rk.build(INITIAL,generate=driver.sources,extra_units=EXTRA,tag='z16',storage_inputs=members,
                    denali_gop=True,denali_cover=True,denali_aes=True,image4_pair=True)
    loader.package(work,driver.sources,'Z16')
