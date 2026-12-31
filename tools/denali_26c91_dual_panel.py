"""Cross-link the SP11 GOP driver after both Apple roots have authenticated."""
import json
import os
import sys

import denali_26c91_panel_kernel as display
import denali_26c91_late_media as late
import denali_26c91_two_stage as dual
from denali_26c91_two_stage import EXTRA, loader, one, pivot, require, rk
from denali_26c91_panel_kernel import PROFILE, panel, sha
from denali_protection_evidence import record
from sources import ROOT

INITIAL = 142819328
BOOT_ARGUMENTS = 'offline-mobile-graphics-load=1 offline-legacy-register=1 offline-legacy-phase=4'
GATE = '#if (DEVELOPMENT || DEBUG) && defined(XNU_NATIVE_LEGACY_DISPLAY) && XNU_NATIVE_LEGACY_DISPLAY'


def after_pivot(bsd):
    early = '\tnative_mobile_graphics_load_probe();\n'
    late = '\tnative_legacy_display_late_probe();'
    bsd = one(bsd, early, '')
    start = bsd.index(GATE)
    stop = bsd.index('#endif\n', start)+len('#endif\n')
    require(late in bsd[start:stop] and 'IOKitBSDInit();' in bsd[start-100:start],
            'changed display startup')
    bsd = one(bsd, bsd[start:stop], '')
    anchor = '\t/* Initialize signal state for process 0. */'
    bsd = one(bsd, anchor, GATE+'''
    /* IOBSD is published and both System and BaseSystem have authenticated. */
    extern void native_legacy_display_late_probe(void);
    d91_note(232, 0x60000000U);
    native_mobile_graphics_load_probe();
    d91_note(232, 0x70000000U);
    native_legacy_display_late_probe();
    d91_note(232, 0x80000000U);
#endif

'''+anchor)
    require(bsd.count('native_mobile_graphics_load_probe();') == 1 and
            bsd.count('native_legacy_display_late_probe();') == 1 and
            bsd.index('int switch_error = denali_pivot_recovery();') <
            bsd.index('native_mobile_graphics_load_probe();') <
            bsd.index('native_legacy_display_late_probe();') < bsd.index(anchor) and
            bsd.count('FSIOC_KERNEL_ROOTAUTH') == 2, 'display precedes Recovery pivot')
    return bsd


def sources(end):
    out = display.add_display_info(late.apply(dual.sources(end)), 7)
    out['bsd_init.c'] = after_pivot(out['bsd_init.c'])
    ready = '        case 5:return "RECOVERY ROOT READY";'
    out['ArmCpu.cpp'] = one(out['ArmCpu.cpp'], ready, ready+'''
        case 6:return "LOAD MOBILE GRAPHICS";
        case 7:return "START SP11 PANEL";
        case 8:return "PANEL CALL RETURNED";''')
    return out


def verify(work, *, generate=sources):
    display.check_panel(work)
    late.check(work)
    target = work/(PROFILE+'-fileset')
    report = json.loads((target/'verified.json').read_bytes())
    image = target/'kernel.macho'
    require(report['sha256'] == sha(image) and report['bytes'] == image.stat().st_size and
            report['native_sha256'] == sha(work/PROFILE/'mach.development.bcm2837') and
            report['missing'] == report['stubbed'] == 0 and report['members'] == 80 and
            report['closure'] == 87 and report['trust_sha256'] == sha(target/'kernel.macho.trustcache'),
            'incomplete two-volume display collection')
    for name, content in (generate(report['bytes']) | panel.sources()).items():
        require((work/PROFILE/name).read_text() == content, 'changed source '+name)
    return report


def candidate():
    """Validate the local package without mounting a drive or modifying the USB."""
    import denali_26c91_recovery_update as u
    work = ROOT/'build/z04-kernel-wh2bgjxb'
    dest = rk.recovery.WORK/'boot-hsujyr41'
    bundle = '42babbd6d6f07fe0d92835646359e76339c4ac02498164eb4cbf4db6ef0e49de'
    previous = ROOT/'evidence/denali-26c91-z03-usb.json'
    old = u.base(previous, rk.recovery.WORK/'boot-axof5vo6/usb-readback.json',
                 '0edf6fe8db3864a4b064e52d1e33a6e0eb6b308645a90eb4a058c8410c4c0960')
    report = verify(work)
    overlay = u.validated(dest, bundle, 'Z04', old)
    package = json.loads((dest/'bundle.json').read_bytes())
    key = loader.PAYLOAD+loader.STEM.replace('Y91', 'Z04')
    require(package['kernel_folder'] == work.name and
            package['kernel_report'] == sha(work/(PROFILE+'-fileset')/'verified.json') and
            overlay[key] == report['sha256'] and loader.arguments('Z04').endswith(' '+BOOT_ARGUMENTS) and
            ('"'+loader.arguments('Z04')+'"') in (dest/'DarwinBoot.c').read_text(), 'mismatched candidate')
    return {'version': '27.3.1', 'build': '26C91', 'candidate': 'Z04',
            'base_receipt_sha256': sha(previous), 'bundle_sha256': bundle,
            'panel': [2880, 1920], 'row_bytes': 11520, 'driver': 'IOMobileFramebufferLegacy',
            'display_slots': 483, 'display_functions': report['branches'],
            'start_after_authenticated_pivot': True, 'system_read_only': True, 'internal_read_only': True,
            'publish_recovery_after_system_auth': True, 'media_quiesce_limit_seconds': 30,
            'apfs_kind_labels_checked': len(late.LABELS)-1, 'vfs_basesystem_result_unchanged': True,
            'verified_overlay_files': len(overlay), 'status_rows': 8, 'efi_head_bytes': package['geometry']['head'],
            **{key: report[key] for key in ('bytes','sha256','trust_sha256','missing','stubbed','members','closure')},
            'offline_package_check_only': True, 'surface_display_observed': False, 'window_server_observed': False}


if __name__ == '__main__':
    os.umask(0o077)
    if sys.argv[1:] == ['--record']:
        record(ROOT/'evidence/denali-26c91-dual-panel.json', candidate())
    else:
        require(sys.argv[1:] in (['--build'], ['--package']), 'use --build, --package or --record')
        import denali_26c91_dual_panel as driver
        work = rk.build(INITIAL, generate=driver.sources, extra_units=EXTRA+(late.EXTRA,), tag='z04',
                        storage_inputs=display.members, denali_gop=True)
        print('Dual display collection', work.name, verify(work)['sha256'])
        if sys.argv[1:] == ['--package']:
            loader.package(work, driver.sources, 'Z04')
