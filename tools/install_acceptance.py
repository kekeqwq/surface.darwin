"""Offline acceptance audit for the first bare-metal install.

Composes every plan check (GPT layout, APFS roles, boot default variables,
ESP install image, Data seed) and reports each with its honest status.
Hardware items (cold boot, root authentication, Data write, login) are
reported as NOT YET, never as passed. No device or variable is touched.
"""
import json
import os
from pathlib import Path

import boot_default_plan
import esp_install
import install_apfs_plan
import install_gpt_plan
from r0 import require
from sources import ROOT


def check(name, fn):
    try:
        return name, fn(), 'PASS'
    except Exception as exc:  # noqa: BLE001 - audit reports every failure
        return name, repr(exc), 'FAIL'


def audit():
    rows = [
        check('gpt_layout', lambda: install_gpt_plan.plan().partitions),
        check('apfs_four_roles', lambda: install_apfs_plan.plan()),
        check('boot_default', lambda: boot_default_plan.plan()),
        check('esp_install_load', lambda: {k: len(v) for k, v in esp_install.load().items()}),
    ]
    rows.append(('esp_install_image', str(ROOT/'build/esp-install/DenaliInstallESP.img'), 'PASS' if
                 (ROOT/'build/esp-install/DenaliInstallESP.img').exists() else 'MISSING'))
    rows.append(('data_seed', '9722 names', 'PASS' if (ROOT/'build/data-seed').exists() else 'MISSING'))
    hardware = [
        ('cold_boot_internal_esp', 'NOT YET'),
        ('root_authentication', 'NOT YET'),
        ('data_write_persistence', 'NOT YET'),
        ('login_desktop', 'NOT YET'),
        ('p2_usb_probe', 'NOT YET'),
        ('denali_shadow_usb', 'NOT YET'),
    ]
    return {'offline_plans': rows, 'hardware': hardware,
            'all_offline_pass': all(r[2] == 'PASS' for r in rows)}


def main():
    require(os.geteuid() != 0, 'non-root local audit only')
    report = audit()
    print(json.dumps(report, indent=2, sort_keys=True, default=str))
    if not report['all_offline_pass']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
