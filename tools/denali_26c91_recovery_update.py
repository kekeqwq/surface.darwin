"""Stage manual Recovery on the identified SanDisk. Retire old boot packages after readback."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import struct

from denali_26c91_recovery_usb import media, prior, usb, connect, idle, store, sha, require, switch, release
from denali_26c91_recovery_usb import DISK, MOUNT, RESULT as FIRST, REPORT as Y91
import denali_26c91_recovery_boot as boot
from denali_protection_evidence import record
from sources import ROOT


def base(report, receipt, pin):
    require(sha(report) == pin, 'unrecognized previous deployment')
    info = json.loads(report.read_bytes())
    require(info['ejected'] and not info['internal_writes_enabled'] and
            info['readback_sha256'] == sha(receipt) and info['evidence_sha256'] == media.CHECK and
            sha(media.recovery.REPORT) == media.CHECK, 'wrong previous USB receipt')
    r = json.loads(receipt.read_bytes())
    full = r['expected_all_sha256']
    require(r['ejected'] and len(full) == info['paths_checked'] and full[DISK] == media.recovery.DIGEST and
            all(full[p] == h for p, h in info['files_sha256'].items()), 'previous files')
    return full


def verification(previous, session):
    return media.WORK/f'base-{sha(previous)[:16]}-{session.stem}.json'


def snapshot(previous, session, dev):
    media.check_usb(dev)
    st = media.DEST.lstat()
    state = {'previous': sha(previous), 'attachment': sha(session), 'bytes': st.st_size,
             'mtime': st.st_mtime_ns, 'sha256': media.recovery.DIGEST}
    # Bind a previously deployed and verified cache to the same attachment.
    # Z02 did not carry this file yet, so the initial stage still checks it.
    cache = 'SYSTEM01.BIN'
    digest = json.loads(previous.read_bytes())['files_sha256'].get(cache)
    if digest:
        prior.inventory([cache], dev)
        st = (MOUNT/cache).lstat()
        state['system'] = {'file': cache, 'mtime': st.st_mtime_ns, 'bytes': st.st_size, 'sha256': digest}
    return state


def returning_images(report, receipt, start):
    """Identify a returning, unchanged pair. The EFI loader verifies both complete images on Surface."""
    if 'system' not in start or report.name < 'denali-26c91-z07-usb.json':
        return False
    # base() has already checked the public receipt, its private readback
    # digest, and the expected inventory. Follow the pinned snapshot from
    # that readback, never a free-standing manifest selected by mtime.
    prior_data = json.loads(receipt.read_bytes())
    prev = json.loads(report.read_bytes())['previous_receipt_sha256']
    for path in media.WORK.glob(f'base-{prev[:16]}-*.json'):
        if (path.is_symlink() or not path.is_file() or path.stat().st_size>4096 or
                sha(path) != prior_data['base_before_switch']):
            continue
        old = json.loads(path.read_bytes())
        return old.get('previous') == prev and all(old.get(k) == start[k] for k in
                                                   ('bytes', 'mtime', 'sha256', 'system'))
    return False


def check_base(report, receipt, pin):
    old = base(report, receipt, pin)
    whole, part, session, guard = connect()
    dev = switch(whole, part, guard, False)
    guard()
    path = verification(report, session)
    prior.inventory(old, dev)
    usb.verify(MOUNT, {usb.ACTIVE: old[usb.ACTIVE]}, dev)
    start = snapshot(report, session, dev)
    if os.path.lexists(path):
        require(json.loads(path.read_bytes()) == start, 'changed shared image')
        return
    reused = returning_images(report, receipt, start)
    if not reused:
        print('Checking complete Recovery images on the returning SanDisk.', flush=True)
        media.check_usb(dev, verify=True)
        if 'system' in start:
            cache = start['system']['file']
            usb.verify(MOUNT, {cache: old[cache]}, dev)
    guard()
    require(snapshot(report, session, dev) == start and usb.mounted(whole, part, False) == dev,
            'recovery file changed')
    store(path, start)
    print('Prior receipt and image metadata match. Full checks on Surface.' if reused else
          'Apple BaseSystem verified on host.', flush=True)


def compare_y97(overlay, old, new):
    """Constrain this comparison to moving one Apple payload into its ARM boot node."""
    import adt

    def name(key, tag):
        return boot.PAYLOAD+key.replace('Y91', tag)
    for key in (boot.STEM, boot.TRUST):
        require(new[name(key, 'Y97')] == old[name(key, 'Y96')], 'changed Y97 kernel or trust cache')
    prior_tree = media.WORK/VERSIONS['Y96'][4]/'overlay'/name(boot.TREE, 'Y96')
    require(sha(prior_tree) == old[name(boot.TREE, 'Y96')], 'missing prior ADT')
    tree = adt.decode(prior_tree.read_bytes())
    key = 'system-volume-auth-blob'
    payload = tree['/chosen'].pop(key)
    child = '/chosen/secure-boot-hashes'
    require(len(payload) == 208 and child not in tree, 'different prior volume record')
    tree[child] = {'name': b'secure-boot-hashes\0', key: payload}
    blob = (overlay/name(boot.TREE, 'Y97')).read_bytes()
    require(len(blob) == 12284 and adt.decode(blob) == tree and
            boot.arguments('Y97') == boot.arguments('Y96'), 'unexpected Y97 change')


def validated(dest, bundle, tag, old):
    require(dest.resolve(strict=True) == dest and dest.parent == media.WORK and
            re.fullmatch('boot-[a-z0-9_]{8}', dest.name) and sha(dest/'bundle.json') == bundle,
            'wrong private package')
    doc = json.loads((dest/'bundle.json').read_bytes())
    overlay = dest/'overlay'
    names = {key: boot.PAYLOAD+key.replace('Y91', tag)
             for key in (boot.DRIVER, boot.STEM, boot.TREE, boot.TRUST)}
    new = doc['files']
    require(new.keys() == set(names.values()) | {usb.ACTIVE} and
            new.keys() & old.keys() == {usb.ACTIVE} and doc['input'] == media.CHECK and
            sha(dest/'DarwinBoot.c') == doc['loader_source'] and
            (overlay/usb.ACTIVE).read_text() == boot.variant(tag), 'unexpected recovery package')
    usb.verify(overlay, new, overlay.stat().st_dev)
    if tag == 'Y97':
        compare_y97(overlay, old, new)
    g = doc['geometry']
    geometry = boot.rk.memory
    if tag >= 'Z03':
        import denali_26c91_two_boot as dual
        geometry = dual.dual.memory
        raw = (overlay/names[boot.DRIVER]).read_bytes()
        require(dual.FILE.encode('utf-16le') in raw and bytes.fromhex(dual.inputs()['sha256']) in raw,
                'missing System cache pin')
        if tag >= 'Z08':
            src = (dest/'DarwinBoot.c').read_text()
            require('if (!hash_ok(data,(unsigned)Size,RecoveryHash)) return EFI_COMPROMISED_DATA;' in src and
                    '!hash_ok(data,(unsigned)Size,DenaliSystemHash)) return EFI_COMPROMISED_DATA;' in src and
                    'Status = Y91LoadRecovery(' in src and 'Status=DenaliLoadSystem(' in src,
                    'Surface must verify both complete images before handoff')
        _, base, _ = media.recovery.metadata(full_record=True)
        standard = boot.recovery_tree(tag, record=base)
        expected_tree = dual.tree(standard, g['end'], base)
        if tag in boot.PREBOOT_TAGS:
            import denali_26c91_preboot as preboot
            expected_tree = preboot.extend(expected_tree)
        require((overlay/names[boot.TREE]).read_bytes() == expected_tree, 'different System/Recovery identities')
    require(g['end'] == (overlay/names[boot.STEM]).stat().st_size and
            (g['used'], g['head']) == geometry(g['end'])[:2] and
            (overlay/names[boot.TRUST]).stat().st_size == boot.rk.TRUST_BYTES, 'bad memory geometry')
    raw = (overlay/names[boot.DRIVER]).read_bytes()
    pe = struct.unpack_from('<I', raw, 60)[0]
    require(raw[:2] == b'MZ' and raw[pe:pe+6] == b'PE\0\0\x64\xaa' and
            struct.unpack_from('<H', raw, pe+24+68)[0] == 11 and
            DISK.encode('utf-16le') in raw and (tag+': Press M').encode('utf-16le') in raw and
            all(bytes.fromhex(v) in raw for v in [media.recovery.DIGEST,
                *(new[names[k]] for k in (boot.STEM, boot.TREE, boot.TRUST))]), 'unqualified driver')
    return new


def unused_files(target, dev):
    """List only the retired Denali files on this specific FAT boot volume."""
    import stat
    require(set(target) >= {DISK, usb.ACTIVE, 'EFI/BOOT/BOOTAA64.EFI'} and
            len(target) == 7+int('SYSTEM01.BIN' in target) and MOUNT.stat().st_dev == dev and os.path.ismount(MOUNT),
            'unexpected boot inventory')
    found = {}
    for directory in ('', 'EFI', 'EFI/BOOT', 'EFI/UniXNU', 'EFI/UniXNU/Payloads'):
        parent = MOUNT/directory
        require(parent.resolve(strict=True) == parent and parent.stat().st_dev == dev, 'foreign path')
        for path in parent.iterdir():
            rel = str(path.relative_to(MOUNT))
            if rel in target:
                continue
            # Include pre-inventory experiments and Finder companions of retired files.
            name = path.name.removeprefix('._')
            if str(Path(directory)/name) in target:
                continue
            retired = ((directory == 'EFI/UniXNU/Payloads' and
                        re.fullmatch(r'[\w-]+\.(?:efi|macho(?:\.adt|\.trustcache)?|adt|trustcache|bin)', name, re.I))
                       or (directory == 'EFI/UniXNU' and re.fullmatch(r'unixnu\.before-[\w.-]+\.toml', name))
                       or (not directory and re.fullmatch(r'[A-Z0-9-]+\.BAK', name)))
            if not retired:
                continue
            st = path.lstat()
            require(st.st_dev == dev and stat.S_ISREG(st.st_mode) and
                    path.resolve(strict=True) == path, 'foreign retirement path')
            found[rel] = (st.st_size, st.st_mtime_ns)
    return found


def prune(whole, part, guard, dev, before, session, state, obsolete, expected, checked, sw):
    # A failed stage or readback never removes the previously bootable files.
    prior.inventory(expected, dev)
    usb.verify(MOUNT, checked, dev)
    guard()
    require(snapshot(before, session, dev) == state and usb.mounted(whole, part, False) == dev,
            'changed staged SanDisk')
    plan = unused_files(expected, dev)
    require(all(p in plan or not os.path.lexists(MOUNT/p) for p in obsolete), 'unexpected prior filename')
    if plan:
        print('Removing retired payloads, menus and backups:', len(plan), flush=True)
        try:
            dev = switch(whole, part, guard, True)
            guard()
            require(snapshot(before, session, dev) == state and usb.mounted(whole, part, True) == dev,
                    'changed target during cleanup')
            prior.inventory(expected, dev)
            usb.verify(MOUNT, {usb.ACTIVE: expected[usb.ACTIVE]}, dev)
            for i, rel in enumerate(sorted(plan, key=lambda n: (n == sw.backup, '/._' not in n, n))):
                if i % 32 == 0:
                    guard()
                    require(MOUNT.stat().st_dev == dev, 'changed mount')
                path = MOUNT/rel
                if not os.path.lexists(path) and path.name.startswith('._'):
                    continue
                prior.inventory([rel], dev)
                st = path.lstat()
                require((st.st_size, st.st_mtime_ns) == plan[rel] and rel not in expected, 'changed old file')
                path.unlink()
        finally:
            dev = switch(whole, part, guard, False)
    guard()
    require(snapshot(before, session, dev) == state and usb.mounted(whole, part, False) == dev
            and not unused_files(expected, dev) and not any(os.path.lexists(MOUNT/p) for p in obsolete),
            'incomplete retirement')
    print('SanDisk free bytes after cleanup:', shutil.disk_usage(MOUNT).free, flush=True)
    return dev


def update(settings, action):
    tag, before, receipt, pin, folder, bundle = settings
    if action == 'check-base':
        return check_base(before, receipt, pin)
    dest = media.WORK/folder
    old = base(before, receipt, pin)
    new = validated(dest, bundle, tag, old)
    sw = usb.MenuSwitch(tag.lower(), len(old))
    original = {usb.ACTIVE: old[usb.ACTIVE]}
    compact = tag >= 'Z02'
    carry = {'EFI/BOOT/BOOTAA64.EFI': old['EFI/BOOT/BOOTAA64.EFI']}
    if compact:
        system = {}
        if tag >= 'Z03':
            from denali_26c91_bootstrap import FILE, inputs
            system[FILE] = inputs()['sha256']
            require(old.get(FILE, system[FILE]) == system[FILE], 'unexpected System sector cache')
        checked = carry | new | system
        expected = checked | {DISK: old[DISK]}
        obsolete = (old.keys() | {sw.backup}) - expected.keys()
        require(len(expected) == 7+len(system) and len(obsolete) == len(old)-2-len(system.keys() & old.keys()),
                'unexpected compact inventory')
    else:
        carry.update({boot.PAYLOAD+f: old[boot.PAYLOAD+f] for f in
                      ('CpuFeatures.efi', 'SsdGpt.efi', 'SsdRead.efi', 'SsdNs7.efi')})
        checked = carry | new | {sw.backup: old[usb.ACTIVE]}
        expected = old | checked
        require(len(expected) == len(old)+5 and len(checked) == 11, 'unexpected inventory')
    transfer, menu, result = (dest/n for n in ('handoff.json', 'previous.toml', 'usb-readback.json'))
    if action != 'publish':
        require(action in ('deploy', 'resume-staging', 'finish-readback') and not os.path.lexists(result),
                'already completed')
        whole, part, session, guard = connect()
        dev = switch(whole, part, guard, False)
        path = verification(before, session)
        header = {'bundle': bundle, 'attachment': sha(session), 'previous': pin, 'base': sha(path),
                  'backup': old[usb.ACTIVE]}
        state = json.loads(path.read_bytes())
        guard()
        require(snapshot(before, session, dev) == state, 'base needs verification')
        if action in ('deploy', 'resume-staging'):
            require(shutil.disk_usage(MOUNT).free > (384 << 20), 'insufficient space')
            prior.inventory(old, dev)
            if compact and system:
                if 'system' in state:
                    require(system == {state['system']['file']: state['system']['sha256']},
                            'different preverified System cache')
                else:
                    usb.verify(MOUNT, system, dev)
            usb.preflight(MOUNT, dev, original | carry, new, sw)
            idle()
            original_text = (MOUNT/usb.ACTIVE).read_bytes()
            require(sha(MOUNT/usb.ACTIVE) == old[usb.ACTIVE], 'wrong initial menu')
            if action == 'deploy':
                require(not os.path.lexists(transfer) and not os.path.lexists(menu), 'already started')
                with menu.open('xb') as f:
                    f.write(original_text)
                    f.flush()
                    os.fsync(f.fileno())
                require(sha(menu) == old[usb.ACTIVE], 'wrong backup')
                store(transfer, header)
            else:
                # Preflight above still requires the untouched original inventory.
                require(transfer.resolve(strict=True) == transfer and menu.resolve(strict=True) == menu and
                        json.loads(transfer.read_bytes()) == header and sha(menu) == old[usb.ACTIVE] and
                        menu.read_bytes() == original_text, 'incompatible pre-write journal')
            try:
                dev = switch(whole, part, guard, True)
                guard()
                require(state == snapshot(before, session, dev), 'different medium')
                prior.inventory(old, dev)
                print('Saving previous menu and staging', tag, flush=True)
                actual = usb.stage(MOUNT, dev, dest/'overlay', original, new, original_text, sw)
                require(actual == new | {sw.backup: old[usb.ACTIVE]}, 'menu update failed')
            finally:
                dev = switch(whole, part, guard, False)
        guard()
        require(header == json.loads(transfer.read_bytes()) and sha(menu) == old[usb.ACTIVE] and
                snapshot(before, session, dev) == state and usb.mounted(whole, part, False) == dev
                and not os.path.lexists(MOUNT/sw.pending), 'unexpected readback state')
        if compact:
            # The static cache is never staged. Check every staged byte
            # before retiring old boot files. Read
            # the entire cache again on the final read-only remount below.
            staged = checked if 'system' not in state else {k: v for k, v in checked.items() if k not in system}
            dev = prune(whole, part, guard, dev, before, session, state, obsolete, expected, staged, sw)
        print('Read-only verification', len(expected), 'paths,', len(checked), 'full digests.', flush=True)
        prior.inventory(expected, dev)
        usb.verify(MOUNT, checked, dev)
        release('eject', whole, guard)
        require(not os.path.ismount(MOUNT), 'not ejected')
        store(result, {'handoff': sha(transfer), 'expected_all_sha256': expected,
                       'read_only_remount_sha256': checked, 'base_before_switch': sha(path),
                       'ejected': True, 'surface_run': False})
        print(tag, 'ejected', flush=True)
    data = json.loads(result.read_bytes())
    handoff = json.loads(transfer.read_bytes())
    require(data == {'handoff': sha(transfer), 'expected_all_sha256': expected,
                     'read_only_remount_sha256': checked, 'base_before_switch': handoff['base'],
                     'ejected': True, 'surface_run': False} and handoff['previous'] == pin and
            handoff['bundle'] == bundle and handoff['backup'] == sha(menu) == old[usb.ACTIVE], 'receipt mismatch')
    record(ROOT/f'evidence/denali-26c91-{tag.lower()}-usb.json',
           {'build': '26C91', 'release': '27.3.1', 'title': boot.TITLE.replace('Y91', tag),
            'args': boot.arguments(tag), 'previous_receipt_sha256': pin, 'evidence_sha256': media.CHECK,
            'bundle_sha256': bundle, 'files_sha256': checked, 'readback_sha256': sha(result),
            **({'shared_expected_sha256': {DISK: media.recovery.DIGEST},
                'surface_full_image_digests_required': [DISK, 'SYSTEM01.BIN'],
                'host_readback_scope': 'New boot files, menu, EFI entry and System cache. BaseSystem pinned separately.'}
               if tag >= 'Z08' else {'shared_before_switch_sha256': {DISK: media.recovery.DIGEST}}),
            'paths_checked': len(expected), 'digests_reread': len(checked),
            **({'retired_inventory_paths': len(obsolete), 'manual_entries': 1} if compact else {}),
            'ejected': True, 'autoboot': False, 'internal_writes_enabled': False,
            'installer_ui_observed': False, 'surface_boot_observed': False})


VERSIONS = {
    'Y92': ('Y92', Y91, FIRST, '191337ba17a086851978391d8a26c66d8e89c7ab5c7a5a9443b02b40bc595f91',
            'boot-2onffifk', 'b59a465183002a632cff048ac045869430fda7eae4b748a9bb845a22ecc3ce38'),
    'Y93': ('Y93', ROOT/'evidence/denali-26c91-y92-usb.json', media.WORK/'boot-2onffifk/usb-readback.json',
            '405a8f16087673631a446b86721764edfe081cb0d3064f9cc3570df6ad3cc310',
            'boot-pvvddwxx', '6eb6271a2b406df0d182b3ca476dc4d07d72ef389600ee3d9da6c41c7e5369ba'),
    'Y94': ('Y94', ROOT/'evidence/denali-26c91-y93-usb.json', media.WORK/'boot-pvvddwxx/usb-readback.json',
            'b36f2d47d5c8ded069a9c0707e2814ca8476ec5e4a248b190fd7eaefbd072d39',
            'boot-upodqj1d', '66f1e5250071f58e0f03a17a4d30ecc0f142468753c035b323c2f4702c0f4174'),
    'Y95': ('Y95', ROOT/'evidence/denali-26c91-y94-usb.json', media.WORK/'boot-upodqj1d/usb-readback.json',
            '6fb53ec9bcc10e995a74a04d9c26185ea37dbc578c2fc42c97b4749545d5f90a',
            'boot-5cbh12qv', '3fc02aed23eaeeaeffbe9f153e49fbb213459c2f252977d05a64687167ac7017'),
    'Y96': ('Y96', ROOT/'evidence/denali-26c91-y95-usb.json', media.WORK/'boot-5cbh12qv/usb-readback.json',
            'adb51522668c6fa752cb6871a5394a8a943c4a98d8df602ee9bea5983c226759',
            'boot-gx1_bo44', '14be2d35e5e193c2e40299bd83658adca20f7fda52bba1aba3dc09a847389705'),
    'Y97': ('Y97', ROOT/'evidence/denali-26c91-y96-usb.json', media.WORK/'boot-gx1_bo44/usb-readback.json',
            'da595e64f442ab8977ec5ec91b43a35c7d21783888ac65bba0a61ef7412b45e1',
            'boot-p9yen85l', 'c83e5a1f81ee5d62f8a24c21018098745de1c79724e3068915c41652c3bb15d0'),
    'Y98': ('Y98', ROOT/'evidence/denali-26c91-y97-usb.json', media.WORK/'boot-p9yen85l/usb-readback.json',
            'b4658f714847807d1b3675a052dae60638478a99be4d142df8193a60d90db2a5',
            'boot-1wl1rnxc', '8324bb389c5f8052234365e7cbfac176ce95d474fd1556bbd603831dccd49968'),
    'Y99': ('Y99', ROOT/'evidence/denali-26c91-y98-usb.json', media.WORK/'boot-1wl1rnxc/usb-readback.json',
            '6eb7578bdde20bf3d80737f5840f0a97bcb85d093c81c83beb2421b95d803e93',
            'boot-nl697yx4', '535d9eb087d5d28174d10059015abd864acc8f646abff2a7f50b65c1459ea426'),
    'Z00': ('Z00', ROOT/'evidence/denali-26c91-y99-usb.json', media.WORK/'boot-nl697yx4/usb-readback.json',
            '20f6d562fdf6aef606afb292f0bcb0d159de93443ba1aa73d0dd1c7276f9cf71',
            'boot-rafewrhh', '3931c52bfcac80fa3a8caff21faecd8a498c341393b30ce98b04a94fe8d98d9e'),
    'Z01': ('Z01', ROOT/'evidence/denali-26c91-z00-usb.json', media.WORK/'boot-rafewrhh/usb-readback.json',
            'ea2d1c0c5a5a3035adeb8d978f0eac0a326cec713f03fc1b16ebe984b2f96833',
            'boot-5_s96_mg', '9b6abc46cf22cc33f60697808531db7bee1661d29cc29bee9d991404349ec97c'),
    'Z02': ('Z02', ROOT/'evidence/denali-26c91-z01-usb.json', media.WORK/'boot-5_s96_mg/usb-readback.json',
            '4be61e0edb6800653cb4bcc2ef16c3732073ba973554f59f4d6862a8322b70d4',
            'boot-1oo9mdos', '79c349fea8ec5fdcbb5236edfa546ed8723597eea940c0c969b4709873b58c25'),
    'Z03': ('Z03', ROOT/'evidence/denali-26c91-z02-usb.json', media.WORK/'boot-1oo9mdos/usb-readback.json',
            '86c43762e94d4f6930bd431a6d2bb7ce2754b1a00e89bd1439089375ddc08955',
            'boot-axof5vo6', '311dc2b86699c247d1385614efc5a9bdb55a862e96fff972426f7edb9cf4e3d8'),
    'Z04': ('Z04', ROOT/'evidence/denali-26c91-z03-usb.json', media.WORK/'boot-axof5vo6/usb-readback.json',
            '0edf6fe8db3864a4b064e52d1e33a6e0eb6b308645a90eb4a058c8410c4c0960',
            'boot-hsujyr41', '42babbd6d6f07fe0d92835646359e76339c4ac02498164eb4cbf4db6ef0e49de'),
    'Z05': ('Z05', ROOT/'evidence/denali-26c91-z04-usb.json', media.WORK/'boot-hsujyr41/usb-readback.json',
            '2452ae1d9daf78762c3e32498543acffdf91f81f002c6886b8d6d7f1aa773551',
            'boot-7x44cnuw', 'f9cfa92088ec6c44ea2d217e4aa763dc75f537ced4c4ecc60f2e0ad07e46a611'),
    'Z06': ('Z06', ROOT/'evidence/denali-26c91-z05-usb.json', media.WORK/'boot-7x44cnuw/usb-readback.json',
            '1e36bfad536edfb007d0761e9219cbfbb983029511a8d2adaec53fa89fbfcf86',
            'boot-kukvv5ya', '37843a9c5ea3f9ae5c9a67751f3fc27e7fe9c95d2179d770c58a86232a8f44f5'),
    'Z07': ('Z07', ROOT/'evidence/denali-26c91-z06-usb.json', media.WORK/'boot-kukvv5ya/usb-readback.json',
            '3789a7d62cabb0bc32fdad5eea263a106fc7688b975de0a2339768bf2d1daa59',
            'boot-9b_8x70v', '4f4a9214f1eb219d9f41e86431b0747ddd2b4b9fc89c7bf00268912910845f06'),
    'Z08': ('Z08', ROOT/'evidence/denali-26c91-z07-usb.json', media.WORK/'boot-9b_8x70v/usb-readback.json',
            '36c7cd5d4e3ad2e39e3ad71409b675924928620f13096978284526659093eac6',
            'boot-rzgori5v', '37d46003a21029d0ca9517eb23d5515c0408c2945ea7ffa83edd520cc92dfbe3'),
    'Z09': ('Z09', ROOT/'evidence/denali-26c91-z08-usb.json', media.WORK/'boot-rzgori5v/usb-readback.json',
            'd19d3ae85e3bd897caa68dca26d9dec8f6629a6b7e110fd9272e71f9645d3ae8',
            'boot-96br2o5m', '1a0a80d9466c58fab83650b1616b1323956b022b23930c868aa798229a102a4e'),
    'Z10': ('Z10', ROOT/'evidence/denali-26c91-z09-usb.json', media.WORK/'boot-96br2o5m/usb-readback.json',
            'f708520f4aa9d46a4432701e962e27a8a73033c7bc929cf34c74193765771cce',
            'boot-quqj90v4', 'e657c13f88b363365706a0933420a1950aa7e8a56d677aede1cde6398b714bff'),
    # Both builds start from the returned Z10. Z12 includes the Z11 provider.
    'Z11': ('Z11', ROOT/'evidence/denali-26c91-z10-usb.json', media.WORK/'boot-quqj90v4/usb-readback.json',
            '2eca9d3471bf21f0f1eb82c57572ddb231804830b00c39dd556f190dfb0b9dbe',
            'boot-b8qarm70', '91db609e4de61cc878ff911d08cd37e449727a57d7965ca0ed4392f0cd8ebbe2'),
    'Z12': ('Z12', ROOT/'evidence/denali-26c91-z10-usb.json', media.WORK/'boot-quqj90v4/usb-readback.json',
            '2eca9d3471bf21f0f1eb82c57572ddb231804830b00c39dd556f190dfb0b9dbe',
            'boot-ht56dayy', '934b6a4c1a491a0b73649bc4f6fbefffb35c2fce1c079bd972c1b8f69e9167f2'),
    'Z13': ('Z13', ROOT/'evidence/denali-26c91-z12-usb.json', media.WORK/'boot-ht56dayy/usb-readback.json',
            'a1b6fbbfd342e62155ea47e994bd1b36ecf87d2c5c229a862961664751779f85',
            'boot-_rkolb5n', 'c4610df7f231138583a8d680da6132a6841f45e7cf5913081f75c205964594ad'),
    'Z14': ('Z14', ROOT/'evidence/denali-26c91-z13-usb.json', media.WORK/'boot-_rkolb5n/usb-readback.json',
            'c1ca63a6a71189671326cc6dc16b2d3b2213f127e23ea86c340107ff04061d2d',
            'boot-1zhiz51g', '1d470a03be9150020e9ac7a07bd49ec225d521ce8bdf8fd4c422c7e34ed873aa'),
    'Z15': ('Z15', ROOT/'evidence/denali-26c91-z14-usb.json', media.WORK/'boot-1zhiz51g/usb-readback.json',
            '96e8b3e931aeb331f2a28184db63305a4e1ec1db67e44205df69885bcaded2fc',
            'boot-1stqgkxw', 'b6c728082c9d5afdf011fd0dce9f30643615ff7e0f36061959f088adcae7e8a7'),
    'Z16': ('Z16', ROOT/'evidence/denali-26c91-z15-usb.json', media.WORK/'boot-1stqgkxw/usb-readback.json',
            '6fd51a0fd4f14e893c88dd4261f3d672b975b5d1600a7eee27ab7f819f8f7a48',
            'boot-pc9358vt', '05f6ad8f0dc054be064a813dde93723a589b1e8553fd21de4fd68e14e077e910'),
    'Z17': ('Z17', ROOT/'evidence/denali-26c91-z16-usb.json', media.WORK/'boot-pc9358vt/usb-readback.json',
            'd53ef3e063aea098353bd313ec5e098b7ffdd6e1547a7bc6a7be9b1537aa2b2a',
            'boot-mvobd76w', '1d8e59fe0aa0cd687f98bfb7cc031cdd1de0417e7862393a9f7274b31a53f09c'),
    'Z18': ('Z18', ROOT/'evidence/denali-26c91-z17-usb.json', media.WORK/'boot-mvobd76w/usb-readback.json',
            '38f4a970789e85c6aeb1e8cd9c9602407b27c6d3293f262bf480148bd35d182d',
            'boot-8w4fl8ou', '091e189415de4d621b111fafa15a1968b4089d3f664ff4c23a3c12724cd50e43'),
    'Z19': ('Z19', ROOT/'evidence/denali-26c91-z18-usb.json', media.WORK/'boot-8w4fl8ou/usb-readback.json',
            '90c7eb887ffeba790be5d6eb6d767dd68b0ac65fa48384c2be3b5e97bc43f0f3',
            'boot-u0h2pgst', 'b4fbfc7f4d32d0412863f8a01fe8664681f6a4178f00d4dd8c7c2caf912eaee6'),
    'Z20': ('Z20', ROOT/'evidence/denali-26c91-z19-usb.json', media.WORK/'boot-u0h2pgst/usb-readback.json',
            '53c1cd1db403b022fe458298313d35962c045df50e93f69c7798720b7af2a5af',
            'boot-h__pdjk8', 'fefd71db3078312e26109dfe485116bb668a3eb1da79187de71ad284904e5ada'),
    'Z21': ('Z21', ROOT/'evidence/denali-26c91-z20-usb.json', media.WORK/'boot-h__pdjk8/usb-readback.json',
            'b51c3060a06d0cadce1b38a0257d69ee70eea03fffdbe5cfbb911a18ec104cf2',
            'boot-3lb79w6m', '01db82f924d46cc04cec303f3471b4286c688b602d4c7e096ae8911251690b22'),
    'Z22': ('Z22', ROOT/'evidence/denali-26c91-z21-usb.json', media.WORK/'boot-3lb79w6m/usb-readback.json',
            'a34e1251c4122a75e999b5c6b9ce902050427fa91ffdba7f5eee862f58705a7f',
            'boot-g1tqbxas', 'bb1cc9eb88c2b78e5bed61e41a91019b015309bb0514a6978f8ac199f55009c0'),
    'Z23': ('Z23', ROOT/'evidence/denali-26c91-z22-usb.json', media.WORK/'boot-g1tqbxas/usb-readback.json',
            'cb32ee569a05eaf4949ec2bd41ed57912b0064402e6170996ce9884796e7804e',
            'boot-fqtmi5sv', '1680a84672929b16f1aa7f31d89360d2f2389c2eda155f5ec37e6536c602e76e'),
    'Z24': ('Z24', ROOT/'evidence/denali-26c91-z23-usb.json', media.WORK/'boot-fqtmi5sv/usb-readback.json',
            'd37875fcfe32b351a1f08813c573d0055c246c91f36df8b77e5804a524f8a257',
            'boot-771s6boe', '28219f63c5fddf1643596f9eebcb34084bdd588f61bd6550dc6469a160cc4744'),
    'Z25': ('Z25', ROOT/'evidence/denali-26c91-z24-usb.json', media.WORK/'boot-771s6boe/usb-readback.json',
            '0efa30d493e5a96732aeb50a3f9655ce0a35f2a77cb399429e8c13ec46cbcad3',
            'boot-8hho5iom', 'bce20948e9add3adcf756ec4c14b0d95dc4cb59d7a40ae649cea4f52fd75451e'),
    'Z26': ('Z26', ROOT/'evidence/denali-26c91-z25-usb.json', media.WORK/'boot-8hho5iom/usb-readback.json',
            '2c7590fbeb673b9118b688305dd410b9c60402d9c83932d1c05473aef26e50d9',
            'boot-qniy_4_y', '04cf218070cf2dcead5c23a0f0b6529f24e3b8ed5b797a6de91dfddc362873dc'),
    'Z27': ('Z27', ROOT/'evidence/denali-26c91-z26-usb.json', media.WORK/'boot-qniy_4_y/usb-readback.json',
            '4626fa995ed8759c42b38293527cf8ad78dc7128ff60b69fc6fc6001335e2fac',
            'boot-lkea2086', '8b18687fa5b465b0498317906342f1f446e0754dd67e987834340468a8592b77'),
    'Z28': ('Z28', ROOT/'evidence/denali-26c91-z27-usb.json', media.WORK/'boot-lkea2086/usb-readback.json',
            'c2d728ad12f77fed7b5b39b8f56ceffec91dea0bce36d17b1700071b9876277b',
            'boot-lw02p58d', '61c0559a684689b4e2b9dbfd9c7789e56b4e9375698c5a9fde32fc1cedf21b8d'),
    'Z29': ('Z29', ROOT/'evidence/denali-26c91-z28-usb.json', media.WORK/'boot-lw02p58d/usb-readback.json',
            '4c47e57f9f1e4586ae6d63a8f9bd1443fa3376b8b73a9d1cf3853e7def28471e',
            'boot-l3d_dz82', 'fc25e0a7b5213643688e1d370d23e13deebe47a109e499d3bd4e7a76693c111f'),
    'Z30': ('Z30', ROOT/'evidence/denali-26c91-z29-usb.json', media.WORK/'boot-l3d_dz82/usb-readback.json',
            '8a92694d3391f15ed203b95903e7ff559cee8c05557d5cd7a62fd792ba3178ea',
            'boot-qrxmviy4', 'bd93790aef2f7de428b5c8e353cf756a145c3e676f401ad1f5a41fe5b88cf0c4'),
}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('version', choices=VERSIONS)
    parser.add_argument('action', choices=('check-base', 'deploy', 'resume-staging', 'finish-readback', 'publish'))
    args = parser.parse_args()
    os.umask(0o077)
    with (media.WORK/'media.lock').open('a') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        update(VERSIONS[args.version], args.action)
