"""Recheck the local diagnostic by default. Only --deploy opens the fixed external DENALIP2."""
import argparse
import json
import os
import stat

import denali_ec0_bundle as bundle
import denali_ec0_control as control
import denali_timer_clear_active_usb as usb
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/ec0-record-bundle-_icy43v6'
TEST = ROOT/'build/ec0-field-control-mbthb_qs'
MANIFEST = '99a75e368ca6a499d4a2ec07b6ce1cc3c2a59573b3e78d2d63d05ae5d7f348d4'
TEST_PIN = '25d77ccab6d2269072102d1e8a53479cba8383be500bf0898857706fb40b906a'


def inputs():
    for folder, pin in ((WORK, MANIFEST), (TEST, TEST_PIN)):
        require(folder.resolve(strict=True) == folder and folder.stat().st_uid == os.geteuid() != 0 and
                stat.S_IMODE(folder.stat().st_mode) == 0o700 and sha(folder/'verified.json') == pin,
                'wrong package, controls or permissions')
    report = json.loads((TEST/'verified.json').read_bytes())
    for n in ('a', 'b'):
        require(sha(TEST/(n+'.elf')) == report['elf'] and control.verify((TEST/(n+'.uart')).read_bytes()) == report['cases'],
                'observer controls changed')
    manifest = json.loads((WORK/'verified.json').read_bytes())
    overlay = WORK/'overlay'
    files = manifest['files']
    old = bundle.previous()
    bundle.qualify()
    require(set(files) == bundle.FILES and manifest['prior'] == bundle.RECEIPT and
            files[bundle.PAYLOAD+bundle.STEM] == bundle.FIELD_IMAGE and
            files[bundle.PAYLOAD+bundle.STEM+'.trustcache'] == bundle.span.CACHE and
            (overlay/usb.ACTIVE).read_text() == bundle.menu() and sha(WORK/'menu-serial.log') == manifest['menu_log'] and
            sha(WORK/'VmDisplay.dll') == manifest['raw'] and files[bundle.PAYLOAD+bundle.DRIVER] == sha(WORK/bundle.DRIVER),
            'EC0 menu or payload drift')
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
        usb.deploy(*data, usb.EC0_RECORD)
    else:
        print('Verified local EC0 observer, original trust cache, TCG controls, menu and prior receipt. No device opened.')
