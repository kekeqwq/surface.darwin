"""Offline acceptance audit for the first bare-metal install.

Composes every plan check (GPT layout, APFS roles, boot default variables,
ESP install image, Data seed) and reports each with its honest status.
Hardware items (cold boot, root authentication, Data write, login) are
reported as NOT YET, never as passed. No device or variable is touched.
"""
import argparse
import json
import os
from pathlib import PurePosixPath

import boot_default_plan
import esp_install
import install_apfs_plan
import install_gpt
import install_gpt_plan
from r0 import require
from sources import ROOT


def check(name, fn):
    try:
        return name, fn(), 'PASS'
    except Exception as exc:  # noqa: BLE001 - audit reports every failure
        return name, repr(exc), 'FAIL'


def observed_geometry():
    path = install_gpt_plan.OUT.with_name('DenaliObservedGeometry.img')
    layout = install_gpt_plan.plan(install_gpt_plan.DENALI_SECTORS)
    install_gpt.match(install_gpt.capture_image(path), layout)
    return {'source': 'local sparse fixture; not live drive identity',
            'sectors': layout.disk_sectors,
            'partitions': [[p.label, p.first, p.last] for p in layout.partitions]}


def audit():
    rows = [
        check('gpt_layout', lambda: install_gpt_plan.plan().partitions),
        check('gpt_observed_fixture_readback', observed_geometry),
        check('apfs_four_roles', lambda: install_apfs_plan.plan()),
        check('boot_default', lambda: boot_default_plan.plan()),
        check('esp_install_load', lambda: {k: len(v) for k, v in esp_install.load().items()}),
    ]
    artifacts = [
        ('esp_install_image', str(esp_install.OUT), esp_install.OUT.is_file()),
        ('data_seed', '9722 planned names', (ROOT/'build/data-seed').is_dir()),
    ]
    # Presence is not a validated image or proof of persistent Data.
    esp_inputs = next(row for row in rows if row[0] == 'esp_install_load')
    has_driver = esp_inputs[2] == 'PASS' and any(
        PurePosixPath(name).name.casefold() == 'darwinboot.efi' for name in esp_inputs[1])
    hardware = [
        ('cold_boot_internal_esp', 'NOT YET'),
        ('root_authentication', 'NOT YET'),
        ('data_write_persistence', 'NOT YET'),
        ('login_desktop', 'NOT YET'),
        ('p2_usb_probe', 'NOT YET'),
        ('denali_shadow_usb', 'NOT YET'),
    ]
    blockers = ['safe_native_nvme_takeover_not_verified', 'authenticated_system_root_not_verified',
                'persistent_data_and_union_mount_not_verified', 'actual_installer_not_verified',
                'default_internal_cold_boot_and_local_desktop_not_verified']
    if not has_driver:
        blockers.insert(0, 'darwinboot_missing_from_esp_plan')
    return {'offline_plans': rows, 'hardware': hardware,
            'artifacts_presence_only': {name: {'detail': detail, 'present': present}
                                        for name, detail, present in artifacts},
            'all_offline_pass': all(r[2] == 'PASS' for r in rows),
            'install_ready': False, 'install_blockers': blockers, 'erase_authorized': False}


def main():
    require(os.geteuid() != 0, 'non-root local audit only')
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--require-install-ready', action='store_true',
                        help='fail if the report does not establish actual installation readiness')
    args = parser.parse_args()
    report = audit()
    print(json.dumps(report, indent=2, sort_keys=True, default=str))
    if not report['all_offline_pass'] or (args.require_install_ready and not report['install_ready']):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
