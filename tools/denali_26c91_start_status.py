"""Display bounded startup error categories and offsets of Image4 log formats only.

Only two verified formats are eligible. Show an unsigned error or the ID
of a fixed phrase. No raw runtime messages, buffers or addresses are exposed.
Preserve the original va_list and all driver, I/O and policy decisions.
"""
import mmap
import os
import sys

import denali_26c91_image_services as services
from denali_26c91_image_services import INITIAL, EXTRA, PROFILE, loader, one, require, rk, members
from denali_26c91_y93_live import owner

FORMAT = 0x00c82569
MESSAGE = b'"Image4: unable to initialize magazine: %u" @%s:%d\0'
STRING = 0x004ea169
# Fixed labels for this release, in diagnostic order. Never display the
# remainder of the message, which can include device-specific values.
LABELS = (
    'failed to match crypto accelerator', 'failed to allocate memory descriptor',
    'failed to prepare memory descriptor', 'encryption failed', 'failed to complete memory descriptor',
    'failed to get chosen node', 'failed to get options node', 'failed to get defaults node',
    'failed to get product node', 'failed to get manifest properties', 'failed to read property',
    'failed to parse uuid string', 'failed to init ignition blob', 'failed to get secure boot level',
    'failed to get secure boot', 'could not resolve chip for environment', 'failed to query expert',
    'failed to resolve expert for runtime', 'expert boot failed', 'invalid secure boot state',
    'non-sensical crypto hash method', 'invalid secure boot level', 'failed to allocate mutex',
    'failed to allocate thread', 'insufficient memory for platform', 'IOAESAccelerator',
    'MAC policy init failed', 'critical trust evaluation failure', 'unreachable case',
)
SECTIONS = (('AppleImage4',0x4ea02c,0x4f0897), ('Image4',0xc82508,0xc85ed5))


def sources(end):
    out = services.sources(end)
    original = '''	extern void denali_panic_line(uintptr_t, uintptr_t);
	denali_panic_line(panic_caller, (uintptr_t)panic_format_str);'''
    names = ',\n\t\t\t'.join('"'+item+'"' for item in LABELS)
    out['debug.c'] = one(out['debug.c'],original,'''
	extern void denali_panic_line(uintptr_t, uintptr_t, unsigned, unsigned);
	unsigned matched = 0, status = 0;
	if ((uintptr_t)panic_format_str == 0xfffffff007004000ULL + 0x00c82569ULL && panic_args) {
		va_list copy;
		va_copy(copy, *panic_args);
		status = va_arg(copy, unsigned);
		va_end(copy);
		matched = 1;
	} else if ((uintptr_t)panic_format_str == 0xfffffff007004000ULL + 0x004ea169ULL && panic_args) {
		static const char *const labels[] = {
			'''+names+'''
		};
		va_list copy;
		va_copy(copy, *panic_args);
		const char *message = va_arg(copy, const char *);
		va_end(copy);
		matched = 2;
		for (unsigned i = 0; message && i < 96 && message[i] && !status; ++i) {
			for (unsigned j = 0; j < sizeof(labels) / sizeof(labels[0]); ++j) {
				unsigned k = 0;
				while (labels[j][k] && i + k < 128 && message[i + k] == labels[j][k]) {
					++k;
				}
				if (!labels[j][k]) {
					status = j + 1;
					break;
				}
			}
		}
	}
	denali_panic_line(panic_caller, (uintptr_t)panic_format_str, matched, status);''')
    cpu = one(out['ArmCpu.cpp'],'denali_panic_line(uintptr_t,uintptr_t);',
              'denali_panic_line(uintptr_t,uintptr_t,unsigned,unsigned);')
    cpu = one(cpu,'denali_panic_line(uintptr_t pc,uintptr_t fmt) {',
              'denali_panic_line(uintptr_t pc,uintptr_t fmt,unsigned matched,unsigned status) {')
    pos = '    hex(text+30,fmt-origin<0x9000000UL ? unsigned(fmt-origin) : 0xffffffffU);'
    cpu = one(cpu,pos,pos+'''
    if (matched) {
        memcpy(text+40,matched==1?"STATUS":"REASON",6);
        hex(text+48,status);
    }''')
    pos = '    extern volatile int sheng_software_aes_state;'
    cpu = one(cpu,pos,pos+'\n    extern volatile uint32_t native_aes_completed, native_aes_unsupported_key;')
    pos = '    render(base+12*width*4*rows,q,false);'
    cpu = one(cpu,pos,'''    if (!__atomic_load_n(&init_stage,__ATOMIC_ACQUIRE)) {
        char io[80]=" AES DONE          DENIED";
        hex(io+10,__atomic_load_n(&native_aes_completed,__ATOMIC_RELAXED));
        hex(io+28,__atomic_load_n(&native_aes_unsupported_key,__ATOMIC_RELAXED));
        render(base+12*width*4*rows,io,false);
    } else {
        render(base+12*width*4*rows,q,false);
    }''')
    pos = 'static unsigned log_slots[16];'
    cpu = one(cpu,pos,pos+'''
static unsigned image_count, image_slots[8];''')
    pos = '    if (relative<0xd13700U || relative>=0xd69c02U) return;'
    check = ' ||\n        '.join(f'(relative>={a:#x}U && relative<{b:#x}U)' for _,a,b in SECTIONS)
    cpu = one(cpu,pos,'''    if ('''+check+''') {
        unsigned i=__atomic_fetch_add(&image_count,1U,__ATOMIC_RELAXED);
        __atomic_store_n(&image_slots[i&7U],unsigned(relative),__ATOMIC_RELEASE);
        return;
    }
'''+pos)
    pos = '    render(base+13*width*4*rows,path,false);'
    out['ArmCpu.cpp'] = one(cpu,pos,'''    unsigned seen=__atomic_load_n(&image_count,__ATOMIC_ACQUIRE);
    if (seen && !__atomic_load_n(&init_stage,__ATOMIC_ACQUIRE)) {
        char image[80]=" ILOG";
        for (unsigned j=0;j<7;++j) {
            if (seen>=7-j) hex(image+7+10*j,__atomic_load_n(&image_slots[(seen-7+j)&7U],__ATOMIC_ACQUIRE));
        }
        render(base+13*width*4*rows,image,false);
    } else {
        render(base+13*width*4*rows,path,false);
    }''')
    return out


def verify(work, *, generate=sources):
    report = services.verify(work,generate=generate)
    kernel = work/(PROFILE+'-fileset')/'kernel.macho'
    with kernel.open('rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as buf:
        require(buf[FORMAT-1:FORMAT+len(MESSAGE)]==b'\0'+MESSAGE and
                owner(buf,FORMAT,b'__TEXT')=='com.apple.security.Image4', 'startup message moved')
        require(buf[STRING-1:STRING+3]==b'\0%s\0' and
                owner(buf,STRING,b'__TEXT')=='com.apple.security.AppleImage4','different string site')
        for cls,first,end in SECTIONS:
            require(owner(buf,first,b'__TEXT')==owner(buf,end-1,b'__TEXT')=='com.apple.security.'+cls,
                    'log region changed')
    return report


if __name__=='__main__':
    os.umask(0o077)
    require(sys.argv[1:]==['--build'],'only build Z15')
    import denali_26c91_start_status as driver
    work = rk.build(INITIAL,generate=driver.sources,extra_units=EXTRA,tag='z15',storage_inputs=members,
                    denali_gop=True,denali_cover=True,denali_aes=True,image4_pair=True)
    loader.package(work,driver.sources,'Z15')
