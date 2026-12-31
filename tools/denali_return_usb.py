"""Offline S046 verification by default. --deploy only supports the prior 115-file DENALIP2."""
import argparse
import json
import os

import denali_return_bundle as bundle
import denali_timer_clear_active_usb as usb
from r0 import require, sha
from sources import ROOT

WORK = ROOT/'build/return-code-bundle-zf6vj9y4'
MANIFEST = '1f1616bdd1d5d7e60349359bcd4e8fa5029ce2c6f8ad1e9d8d2181d9180e7576'


def inputs():
    require(os.geteuid() and bundle.sim.cal.private(WORK) and sha(WORK/'verified.json') == MANIFEST,
            'wrong S046 manifest or permissions')
    data = json.loads((WORK/'verified.json').read_bytes())
    require(data['prior'] == bundle.live.RECEIPT and data['early_vm'] == bundle.VM_PIN and
            data['control'] == bundle.CONTROL_PIN and data['sim'] == bundle.SIM_PIN and
            data['menu_log'] == sha(WORK/'menu-serial.log') and
            not any(data[k] for k in ('usb_staged', 'field_runtime', 'install_ready', 'erase_authorized')),
            'unqualified release')
    bundle.qualify()
    bundle.check_files(WORK, data['files'])
    return WORK, WORK/'overlay', bundle.previous(), data['files']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--deploy', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    prepared = inputs()
    if args.deploy:
        usb.deploy(*prepared, usb.RETURN_CODE)
    else:
        print('Verified S046 field pair, early VM, diskless controls, original trust cache and manual menu. No device opened.')
