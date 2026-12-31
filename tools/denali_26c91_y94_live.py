"""Attribute the repeated S228 under Y94. Presence in the file does not prove lookup by APFS."""
import hashlib
import json

import adt
import denali_26c91_recovery as recovery
import denali_26c91_y93_live as previous
from denali_26c91_recovery_photo import photo
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

USB = ROOT/'evidence/denali-26c91-y94-usb.json'
OUT = ROOT/'evidence/denali-26c91-y94-live.json'
DEPLOYMENT = '6fb53ec9bcc10e995a74a04d9c26185ea37dbc578c2fc42c97b4749545d5f90a'
LEFT = ROOT/'build/y91-photo-XdgUUf9m/source.HEIC'
FULL = ROOT/'build/y91-photo-39NfByDH/source.HEIC'


def observed():
    require(sha(USB) == DEPLOYMENT and
            sha(previous.OUT) == '489dacc293300cbbf4355237021f21a972c2ce846283affde2c61a51cb22f199' and
            sha(LEFT) == '693cd5ca43ef0ff2f5188eca2f0e758e1685d63ac369c3e6309bd207cd3d9e1d' and
            sha(FULL) == '9015d6dd934f07cf28f0ada917e79d6f9a2e82a3299c7a813e3ea03568634e2c', 'other inputs')
    info = json.loads(USB.read_bytes())
    old = json.loads(previous.OUT.read_bytes())
    frame = photo(FULL, isolate=True)
    require(frame['words'] == ['d380004e', '03000000', 'ffe4556c'] and frame['step'] == 228,
            'unexpected upper packet')
    file = 'EFI/UniXNU/Payloads/Y94Kernel.macho'
    tree = recovery.WORK/'boot-upodqj1d/overlay'/(file+'.adt')
    require(info['files_sha256'][file] == old['kernel_sha256'] == previous.KERNEL and
            info['files_sha256'][file+'.adt'] == sha(tree) and info['ejected'] and
            not info['internal_writes_enabled'], 'different inputs or protection')
    node = adt.decode(tree.read_bytes())['/chosen']
    _, payload, _ = recovery.metadata(full_record=True)
    require(node['system-volume-auth-blob'] == node['base-system-volume-auth-blob'] == payload and
            node['osenvironment'] == b'recoveryos\0', 'missing Apple volume data')
    return {'version': '27.3.1', 'build': '26C91', 'menu': info['title'], 'deployment_sha256': DEPLOYMENT,
            'kernel_sha256': previous.KERNEL, 'device_tree_sha256': sha(tree),
            'volume_record_bytes': len(payload), 'volume_record_sha256': hashlib.sha256(payload).hexdigest(),
            'IMG_0316': frame, 'manual_transcription': {'IMG_0315_sha256': sha(LEFT),
                'both': 'S228 MOUNT BASESYSTEM PANIC CALL 047A5258',
                'IMG_0316': 'FORMAT 00D3CC0C IO 0000004E IRQ 000000E4 INFO 03000000'},
            'same_kernel_and_panic_site_as_y93': True, 'call_and_format_owner': old['call_and_format_owner'],
            'volume_record_in_deployed_tree': True, 'volume_record_consumption_verified': False,
            'root_selection_observed': True, 'root_mount_observed': False, 'pid1_observed': False,
            'disk_utility_observed': False, 'installer_ui_observed': False, 'internal_media_write': False}


if __name__ == '__main__':
    record(OUT, observed())
