"""Recheck the local diagnostic by default. Only --deploy opens the fixed external DENALIP2."""
import argparse
import json
import os
import stat

import denali_reason_bundle as bundle
import denali_timer_clear_active_usb as usb
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/panic-reason-bundle-g9djz95u'
MANIFEST = '420f47f6dc3f4ba2388c8ac8bbf7e0f263b9be1da764b74e8ac12a5d79cb7449'


def inputs():
    for folder, pin in ((WORK, MANIFEST), (bundle.CONTROL, bundle.CONTROL_PIN)):
        require(folder.resolve(strict=True) == folder and folder.stat().st_uid == os.geteuid() != 0 and
                stat.S_IMODE(folder.stat().st_mode) == 0o700 and sha(folder/'verified.json') == pin,
                'wrong package, controls or permissions')
    manifest = json.loads((WORK/'verified.json').read_bytes())
    overlay = WORK/'overlay'
    files = manifest['files']
    old = bundle.previous()
    bundle.qualify()
    require(set(files) == bundle.FILES and manifest['prior'] == bundle.RECEIPT and
            files[bundle.PAYLOAD+bundle.STEM] == bundle.REASON_IMAGE and
            files[bundle.PAYLOAD+bundle.STEM+'.trustcache'] == bundle.span.CACHE and
            (overlay/usb.ACTIVE).read_text() == bundle.menu() and sha(WORK/'menu-serial.log') == manifest['menu_log'] and
            sha(WORK/'VmDisplay.dll') == manifest['raw'] and files[bundle.PAYLOAD+bundle.DRIVER] == sha(WORK/bundle.DRIVER),
            'reason menu or payload drift')
    for folder in (overlay, WORK/'synthetic'):
        usb.verify(folder, files, folder.stat().st_dev)
    uart = (WORK/'menu-serial.log').read_bytes()
    bundle.gic.observe_menu(uart, bundle.WITNESSES)
    require(b'XNU ENTRY:' not in uart and b'XNU ENTRY ARMED:' not in uart, 'unexpected selection')
    return WORK, overlay, old, files


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--deploy', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    data = inputs()
    if args.deploy:
        usb.deploy(*data, usb.PANIC_REASON)
    else:
        print('Verified local panic reason observer, original trust cache, TCG controls, menu and prior receipt. No device opened.')
