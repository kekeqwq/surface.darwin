"""Link the real Type Cover bus and IOHIDDevice adapters after the SP11 display."""
import json
import os
import subprocess
import sys

import denali_26c91_cover as cover
import denali_26c91_ramfile as ram
from denali_26c91_ramfile import rk, loader, require, one, PROFILE, sha, EXTRA
from denali_26c91_panel_kernel import check_panel
from objects import load_target

INITIAL = ram.INITIAL + 32768
ARGUMENTS = ('offline-legacy-gop=1 offline-legacy-pm=1 offline-legacy-validate=1 offline-legacy-transfer=1 '
             'offline-legacy-cpu-present=1 offline-legacy-retire=1 sp11-sam-hid=1 sam-legacy-mouse=1')


def sources(end):
    out = ram.sources(end)
    anchor = '    d91_note(232, 0x80000000U);'
    out['bsd_init.c'] = one(out['bsd_init.c'], anchor, anchor+'''
    /* No reports or keystrokes are logged. Only the bus attach result is
     * displayed. The HID driver starts its own thread after this request. */
    {
        extern volatile uint32_t native_legacy_stage;
        extern int sp11_sam_service_attach(void);
        extern void sp11_sam_hid_device_probe(void);
        extern void denali_cover_status(unsigned);
        if (native_legacy_stage == 10) {
            d91_note(232, 0xe0000000U);
            int attached=sp11_sam_service_attach();
            denali_cover_status((unsigned)attached);
            if (attached==1) sp11_sam_hid_device_probe();
            d91_note(232, 0xf0000000U);
        }
    }''')
    pos = 'static void log_rows(uintptr_t base) {'
    cpu = one(out['ArmCpu.cpp'], pos, '''static unsigned cover_status=0xfffffffeU;
extern "C" void denali_cover_status(unsigned);
extern "C" void denali_cover_status(unsigned status) {
    __atomic_store_n(&cover_status,status,__ATOMIC_RELEASE);
}
'''+pos)
    cpu = one(cpu, '        case 13:return "MATCH RAM IMAGE VOLUME";', '''        case 13:return "MATCH RAM IMAGE VOLUME";
        case 14:return "START TYPE COVER BUS";
        case 15:return "TYPE COVER BUS RESULT";''')
    cpu = one(cpu, 'bytes=8*width*4*rows;', 'bytes=9*width*4*rows;')
    pos = '    render(base+7*width*4*rows,line_gop,false);'
    out['ArmCpu.cpp'] = one(cpu, pos, pos+'''
    char input[80]=" SAM BUS";
    hex(input+10,__atomic_load_n(&cover_status,__ATOMIC_ACQUIRE));
    render(base+8*width*4*rows,input,false);''')
    bsd = one(out['bsd_init.c'], 'bsdinit_task(void)\n{', '''bsdinit_task(void)
{
    extern void denali_init_stage(unsigned);
    denali_init_stage(1);''')
    bsd = one(bsd, '\tvm_init_before_launchd();', '''    denali_init_stage(2);
    vm_init_before_launchd();
    denali_init_stage(3);''')
    out['bsd_init.c'] = one(bsd, '\tload_init_program(p);', '''    denali_init_stage(4);
    load_init_program(p);
    denali_init_stage(5);''')
    cpu = one(out['ArmCpu.cpp'], 'static unsigned cover_status=0xfffffffeU;', '''
static unsigned cover_status=0xfffffffeU, init_stage;
extern "C" {
    extern volatile uint32_t native_legacy_probe_match, native_legacy_registration_calls, native_legacy_pm_stage;
    extern volatile uint64_t native_legacy_gop_bytes;
    extern volatile int native_legacy_pm_status;
    void denali_init_stage(unsigned);
    void denali_init_stage(unsigned n) {
        __atomic_store_n(&init_stage,n,__ATOMIC_RELEASE);
        d91_note(240,n);
    }
}''')
    cpu = one(cpu, '    char input[80]=" SAM BUS";',
              '    char input[80]=" SAM BUS           PID1              PROBE             PM";')
    pos = '    render(base+8*width*4*rows,input,false);'
    cpu = one(cpu, pos, '''    hex(input+28,__atomic_load_n(&init_stage,__ATOMIC_ACQUIRE));
    hex(input+46,(native_legacy_probe_match<<24) | ((native_legacy_gop_bytes!=0)<<16)
                 | (native_legacy_registration_calls&0xffff));
    hex(input+64,(native_legacy_pm_stage<<24) | (unsigned(native_legacy_pm_status)&0xffffffU));
'''+pos)
    cpu = one(cpu, 'n==232 || n==238 || n==249',
              'n==232 || n==237 || n==238 || n==240 || n==247 || n==249')
    out['ArmCpu.cpp'] = one(cpu, '    case 240:return "INIT PROGRAM";', '''    case 240:
        switch (info) {
        case 1:return "PID 1 THREAD";
        case 2:return "PREPARE VM";
        case 3:return "VM READY";
        case 4:return "LOAD LAUNCHD";
        case 5:return "INIT EXEC RETURNED";
        default:return "INIT PROGRAM";
        }''')
    return out


def members(dest, env):
    objects = ram.members(dest, env)
    functions, addresses, summary = cover.qualify()
    require(summary == json.loads(cover.REPORT.read_bytes()), 'different HID interface')
    (dest/'cover.json').write_text(json.dumps(summary,indent=2)+'\n')
    target = load_target()
    sdk = subprocess.check_output(['xcrun','--sdk','macosx','--show-sdk-path'], text=True).strip()
    for kind, source in (('bindings',functions),('addresses',addresses)):
        path = dest/('hid-'+kind+'.S')
        path.write_text(source)
        obj = path.with_suffix('.o')
        subprocess.run(['xcrun','clang','-target',target.TRIPLE,'-mkernel','-isysroot',sdk,
                        '-c',path,'-o',obj], env=env, check=True, timeout=45)
        target.check_object(obj.read_bytes(), obj.name)
        objects.append(obj)
    return objects+list(cover.OBJECTS)


def verify(work, *, generate=sources):
    ram.late.check(work)
    folder = work/PROFILE
    image = work/(PROFILE+'-fileset')/'kernel.macho'
    report = json.loads(image.with_name('verified.json').read_bytes())
    generated = generate(report['bytes'])
    aes = 'NativeAES.cpp' in generated
    check_panel(work, cover=True, aes=aes)
    require(report['sha256'] == sha(image) and image.stat().st_size == report['bytes']
            and report['branches'] == (291 if aes else 281) and report['missing']==report['stubbed']==0
            and report['members']==80 and report['closure']==87
            and report['native_sha256'] == sha(folder/'mach.development.bcm2837')
            and report['trust_sha256'] == sha(image.with_name('kernel.macho.trustcache')), 'Type Cover link')
    symbols = set(subprocess.check_output(['xcrun','nm','-gUj',folder/'mach.development.bcm2837'],
                                          text=True, timeout=30).splitlines())
    require({'_sp11_sam_service_attach','_sp11_sam_hid_device_probe','_sp11_sam_register_hid_sink',
             '_sam_kbd_decode','_sam_ptp_decode','_denali_cover_status','_denali_ramfile_attach'} <= symbols and
            not {'_cover_report','_denali_hid_witness','_denali_base_disk'} & symbols, 'unexpected input provider')
    for name, content in (generated | cover.panel.sources()).items():
        require((folder/name).read_text()==content, 'changed source '+name)
    funcs, values, summary = cover.qualify()
    require(json.loads((folder/'cover.json').read_bytes()) == summary and
            (folder/'hid-bindings.S').read_text()==funcs and (folder/'hid-addresses.S').read_text()==values,
            'HID binding mismatch')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:]==['--build'], 'only build Z06')
    import denali_26c91_cover_kernel as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=EXTRA, tag='z06', storage_inputs=members,
                    denali_gop=True, denali_cover=True)
    loader.package(work, driver.sources, 'Z06')
