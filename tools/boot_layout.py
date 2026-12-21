"""Static boot contract and offline macOS namespace projection. No guest, attachment, seed creation or launch."""
import argparse
import ast
import json
import os
import sys
from collections import Counter
from pathlib import Path

import apfs
import boot_contract
import boot_media
import boot_view
import collection
import cryptex
import os_catalog
import os_startup
import os_volume
import restore_member
import triad_fixture
import volume_files
import volume_seal
import volumes
from boot_view import DATA, DIR, LINK, POINT, PREBOOT, REG, TEMPLATE, Node
from r0 import CORE, require, sha, toml
from sources import ROOT, check

EVIDENCE = ROOT/'evidence/boot-layout.json'
CACHE = '/System/Library/dyld/'+volume_files.CACHE
OLD = '/System/Library/Caches/com.apple.dyld'
JSC = '/'+volume_seal.PATHS['SystemOS']
CRYP = '/System/Cryptexes/OS'
SAFARI = '/Applications/Safari.app/Contents/Info.plist'
AUX = '/System/Cryptexes/App'
LIBRARIES = ('libsystem_kernel.dylib', 'libsystem_platform.dylib', 'libsystem_pthread.dylib')
NO_DATA_TARGET = {'/System/Library/CoreServices/CoreTypes.bundle/Contents/Library/_.bundle',
                  '/System/Library/Caches/com.apple.factorydata', '/private/etc/resolv.conf'}
NO_SYSTEM_TARGET = {'/usr/lib/'+name for name in ('libstdc++.6.dylib', 'libstdc++.dylib', 'libhunspell-1.2.0.dylib',
                    'libhunspell-1.2.dylib')} | {'/System/iOSSupport/Helpers',
                    '/System/iOSSupport/System/Library/PrivateFrameworks/SafariShared.framework/XPCServices',
                    '/System/iOSSupport/System/Library/Frameworks/AuthenticationServices.framework/XPCServices'}


def seed_recipe():
    # Only read literals. Never import the upstream account tooling, run its script, or access a host mount.
    text = (CORE/'scripts/make-macos-data-seed.py').read_text()
    expected = {'KEEP': boot_view.KEEP, 'READONLY': boot_view.READONLY, 'TEMPLATE': TEMPLATE[1:]}
    seen = {}
    for node in ast.parse(text).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            key = node.targets[0].id
            if key in expected:
                require(key not in seen, 'duplicate seed constant')
                seen[key] = ast.literal_eval(node.value)
    require(seen == expected, 'different Data copy policy')
    boot_contract.ordered(text, ['copy_template(template, scratch)', 'link_template_directories(scratch)',
                                 'link_template_files(scratch)', "with new_volume(raw, '512m') as mount:",
                                 'packed_ramdisk.pack(raw, base)'])


def recipe_links(lower):
    samples = os_startup.Samples(lower.catalog, lower.read)
    raw = samples.file(os_startup.FIRMLINKS)
    os_startup.firmlinks(lower.catalog, raw)
    sources = [line.split('\t')[0] for line in raw.decode().splitlines()]
    return [path for path in sources if path != '/AppleInternal']


def shadows(view, lower, upper):
    """Compare all pathname collisions without following a lower symlink into its upper replacement."""
    counts, compared, sizes = Counter(), Counter(), Counter()
    different = []
    for path, _, inode, kind in upper.tree.walk():
        view.expect(path, 'SystemOS', kind, inode=inode, follow=False)
        item = lower.tree.raw(path)
        if not item:
            continue
        base, original = item
        if original == kind == DIR:
            counts['shared_directories'] += 1
        elif original == LINK and kind == DIR:
            require('/System/Cryptexes/OS/' in lower.tree.links[base], 'shadowed link not a cryptex path')
            counts['covered_os_symlinks'] += 1
        else:
            require(original == kind == REG and lower.catalog.inodes[base][72:82] == upper.catalog.inodes[inode][72:82],
                    'unexpected collision or ownership disagreement')
            a, b = lower.fingerprint(base), upper.fingerprint(inode)
            sizes['OS'] += a[0]
            sizes['SystemOS'] += b[0]
            group = 'dylib' if path.endswith('.dylib') else 'metallib' if path.endswith('.metallib') else 'plist'
            require(group != 'plist' or path.endswith('.plist'), 'unknown overlapping regular file')
            counts['regular_pairs'] += 1
            compared[group+('_equal' if a == b else '_different')] += 1
            if a != b:
                different.append(path)
    require(counts == {'shared_directories': 105, 'covered_os_symlinks': 36, 'regular_pairs': 30} and
            all('/usr/lib/system/'+name in different for name in LIBRARIES) and
            compared == {'dylib_different': 3, 'plist_equal': 2, 'metallib_equal': 21, 'metallib_different': 4},
            'wrong union overlap or shared system library')
    return {**counts, 'logical_bytes_compared': dict(sizes), 'size_and_sha256': dict(compared),
            'upper_takes_precedence': True, 'different_system_libraries': list(LIBRARIES)}


def check_data(view, plan, firms):
    absent, direct, indirect = set(), 0, 0
    for path, (action, inode, kind) in plan.items():
        expected = Node('Data', inode, kind)
        require(view.get(DATA+path, follow=False) == expected, 'template projection missing from mounted Data')
        routed = any(path == src or path.startswith(src+'/') for src in firms)
        require((view.get(path, follow=False) == expected) == routed, 'wrong firmlink visibility: '+path)
        if not routed:
            require(kind == DIR, 'template file has no firmlink')
            indirect += 1
            continue
        direct += 1
        if kind == LINK:
            dest = view.get(path)
            require(dest == view.get(DATA+path), 'inconsistent logical and Data link parents')
            if action in ('bundle_link', 'file_link'):
                require(dest == Node('OS', inode, DIR if action == 'bundle_link' else REG), 'wrong template link destination')
            elif dest is None:
                absent.add(path)
    require(absent == NO_DATA_TARGET and indirect == 12, 'unreviewed unresolved Data path')
    return {'through_firmlinks': direct, 'directories_only_via_data_mount': indirect,
            'unresolved_preserved_symlinks': sorted(absent)}


def original_path(catalog, inode):
    names = []
    while inode != 2:
        require(len(names) < 256 and inode in catalog.inodes, 'lost OS link parent')
        raw = catalog.inodes[inode]
        names.append(os_catalog.inode_name(raw))
        inode = volume_seal.u64(raw, 0)
    return '/'+'/'.join(reversed(names))


DOUBLE = '/System/iOSSupport/System/Library/PrivateFrameworks/'
DOUBLE_LINKS = {DOUBLE+name+'.framework' for name in ('WebCore', 'WebGPU', 'WebKitLegacy')}


def upper_redirect(path, target):
    """Pin the literal spellings too. Only three covered links contain doubled path separators."""
    prefix, suffix = '/'.join(['..']*(path.count('/')-1)), path
    if path in DOUBLE_LINKS:
        prefix = '../..//../../..'
        if path == DOUBLE+'WebGPU.framework':
            suffix = path.replace('/iOSSupport/', '/iOSSupport//')
    require(target == prefix+CRYP+suffix, 'unexpected SystemOS redirect')
    return path in DOUBLE_LINKS


def consumers(view, lower, plan):
    """Demand backing identity, not just an object with the final basename. Three App links move with Data."""
    counts, seen, doubled, roots = Counter(), set(), set(), set()
    for inode, target in lower.tree.links.items():
        if '/Cryptexes/' not in target:
            continue
        path = original_path(lower.catalog, inode)
        if path.startswith('/System/Cryptexes/'):
            label = path.removeprefix('/System/Cryptexes/')
            require(target == '../..'+POINT+'/'+label and label not in roots, 'wrong Preboot alias')
            view.expect(path, 'OS', LINK, inode=inode, follow=False)
            roots.add(label)
            continue
        require(lower.tree.raw(path) == (inode, LINK), 'wrong symlink name')
        if '/System/Cryptexes/OS/' in target:
            if upper_redirect(path, target):
                doubled.add(path)
            node = view.expect(path, 'SystemOS', DIR)
            view.expect(CRYP+path, 'Bound', DIR, inode=node.inode)
            counts['SystemOS'] += 1
        else:
            source = 'OS'
            if path.startswith(TEMPLATE+'/'):
                path = path[len(TEMPLATE):]
                source = 'Data'
                require(plan[path] == ('symlink', inode, LINK), 'projected App link not preserved')
            view.expect(path, source, LINK, inode=inode, follow=False)
            node = view.get(path)
            suffix = target.partition('/System/Cryptexes/App')[2]
            expected = {'/Applications/Safari.app': '/System/Applications/Safari.app',
                        '/usr/bin/safarimcp': '/usr/bin/safaridriver'}.get(path, path)
            require(node and node.volume == 'App' and suffix == expected and view.trees['App'].raw(suffix) == node[1:],
                    'wrong App destination')
            counts[source+'_to_App'] += 1
            seen.add(node)
    require(roots == {'App', 'OS', 'ExclaveOS', 'Rosetta'} and
            counts == {'SystemOS': 36, 'OS_to_App': 15, 'Data_to_App': 3} and len(seen) == 17 and
            view.get('/usr/bin/safaridriver') == view.get('/usr/bin/safarimcp') is not None, 'incomplete cryptex consumers')
    require(doubled == DOUBLE_LINKS, 'covered link spellings changed')
    return {**counts, 'distinct_app_targets': len(seen), 'preboot_aliases': sorted(roots),
            'covered_links_with_doubled_separator': len(doubled)}


def auxiliaries(view):
    counts, missing, bound_missing = Counter(), set(), set()
    for label in ('SystemOS', 'App'):
        tree = view.trees[label]
        for path, _, inode, kind in tree.walk():
            visible = path if label == 'SystemOS' else AUX+path
            view.expect(visible, label, kind, inode=inode, follow=False)
            counts[label] += 1
            if label == 'SystemOS':
                view.expect(CRYP+path, 'Bound', kind, inode=inode, follow=False)
                if kind == LINK:
                    one, two = view.get(path), view.get(CRYP+path)
                    if one is None:
                        missing.add(path)
                    if two is None:
                        bound_missing.add(path)
                    if one and two:
                        require(one.volume == 'SystemOS' and two.volume == 'Bound' and one[1:] == two[1:], 'different link targets')
                    elif one:
                        require(one.volume == 'OS', 'wrong fallback origin')
            else:
                view.expect(POINT+'/App'+path, 'App', kind, inode=inode, follow=False)
        require(counts[label] == len(tree.dirs)-2, 'unreachable auxiliary directory entry')
    require(missing == NO_SYSTEM_TARGET and bound_missing == missing | {'/usr/lib/libruby.dylib'}, 'unreviewed SystemOS links')
    return {'names_checked_twice': dict(counts), 'unresolved_systemos_links_in_union': sorted(missing),
            'additional_missing_in_systemos_binding': sorted(bound_missing-missing)}


def cache_sources(view):
    """Check the complete pinned cache set through both views, including the two non-numbered sidecars."""
    tree = view.trees['SystemOS']
    directory = CACHE.rsplit('/', 1)[0]
    folder = view.expect(directory, 'SystemOS', DIR)
    view.expect(CRYP+directory, 'Bound', DIR, inode=folder.inode)
    names = set()
    for (parent, name), (inode, kind) in tree.dirs.items():
        if parent == folder.inode:
            path = directory+'/'+name
            require(kind == REG and name.startswith(volume_files.CACHE), 'unexpected dyld item')
            view.expect(path, 'SystemOS', REG, inode=inode)
            view.expect(CRYP+path, 'Bound', REG, inode=inode)
            names.add(name[len(volume_files.CACHE):])
    require(len(names) == 84 and {'', '.atlas', '.map'} <= names and
            {s.split('.')[1] for s in names-{'', '.atlas', '.map'} if s.startswith('.')} == {f'{i:02}' for i in range(1, 82)},
            'incomplete cache projections')


def staged(sources, root_uuid):
    lower, upper, app = (sources[label] for label in triad_fixture.LABELS)
    seed_recipe()
    data, plan, info = boot_view.project(lower.tree, lower.catalog)
    firms = recipe_links(lower)
    view = boot_view.View(lower.tree, upper.tree, app.tree, data)
    require(not any(view.get(p) for p in ('/private/preboot', TEMPLATE+'/private/preboot', POINT, CACHE, JSC, SAFARI)) and
            not upper.tree.raw(OLD), 'unexpected standalone mount, cache or target')
    startup = {path: view.expect(path, 'OS', REG) for path in (*os_startup.PROGRAMS.values(), os_startup.SKY+'Resources/WindowServer')}
    view.union()
    require(all(view.get(p) == n for p, n in startup.items()), 'union masked a startup file')
    duplicates = shadows(view, lower, upper)
    normal = view.expect(JSC, 'SystemOS', REG)
    view.expect(CACHE, 'SystemOS', REG)
    view.expect(os_startup.FIRMLINKS, 'OS', REG)
    require(not view.get(CRYP+JSC) and not view.get('/private/etc') and not view.get('/Applications/Safari.app'),
            'root union alone unexpectedly sufficient')
    view.data_mount(firms)
    for path in ('/var', '/etc', '/tmp', '/Users/Shared', '/private/var/db/dslocal/nodes/Default/users'):
        view.expect(path, 'Data', DIR)
    view.expect('/Applications/Safari.app', 'Data', LINK, follow=False)
    require(not view.get('/private/preboot') and not view.get(SAFARI), 'missing Preboot should prevent Safari lookup')
    view.extra_volumes()
    view.show_preboot()
    require(not view.get(CRYP+JSC) and not view.get(SAFARI), 'mount points alone are not cryptex contents')
    view.bind_system()
    view.expect(CRYP+JSC, 'Bound', REG, inode=normal.inode)
    require(not view.get(SAFARI) and not view.get(CRYP+'/usr/lib/dyld') and not view.get(CRYP+TEMPLATE),
            'App or lower system leaked into bounded SystemOS')
    view.attach_app()
    safari = view.expect(SAFARI, 'App', REG)
    require(view.get(DATA+SAFARI) == safari and not view.get(TEMPLATE+SAFARI) and
            app.tree.raw('/'+volume_seal.PATHS['App']) == safari[1:] and len(view.over) == 25, 'Safari resolution chain')
    cache_sources(view)
    require(all(view.get(p) == n for p, n in startup.items()), 'startup file no longer resolves to its OS inode')
    for path in ('/System/Volumes/Hardware', '/System/Volumes/VM'):
        view.expect(path, 'Data', DIR)
    absent = ('/private/preboot', OLD, '/usr/lib/libSystem.B.dylib', PREBOOT+'/'+root_uuid,
              POINT+'/Incoming/OS', '/System/Cryptexes/Rosetta', '/System/Cryptexes/ExclaveOS')
    require(not any(view.get(path) for path in absent), 'unexpected additional boot tree')
    require(lower.catalog.attrs[lower.tree.raw(CRYP)[0]][os_catalog.ALT][4:] == (POINT+'/Incoming/OS').encode(),
            'unexpected alternate link')
    info.update(check_data(view, plan, firms), modeled_additional_directories=-data.synthetic)
    return {'data': info, 'collisions': duplicates, 'links': consumers(view, lower, plan), 'auxiliary': auxiliaries(view),
            'firmlinks': len(firms), 'additional_firmlinks': ['Hardware', 'VM'], 'lookup_only': True,
            'nonunion_cache_directory_exists': False, 'private_preboot_exists': False, 'preboot_uuid_directory_exists': False,
            'missing_optional_views': ['Incoming/OS', 'Rosetta', 'ExclaveOS'], 'standalone_libsystem_exists': False,
            'sources': {'startup_programs': {key: 'OS' for key in os_startup.PROGRAMS}, 'dyld_shared_cache': 'SystemOS',
                        'JavaScriptCore': 'SystemOS', 'JavaScriptCore_via_Preboot': 'SystemOS binding', 'Safari': 'App'},
            'absent_until': {'JavaScriptCore_direct': 'root union', 'private_etc': 'Data firmlinks',
                             'JavaScriptCore_via_Preboot': 'SystemOS binding', 'Safari_plist': 'App attachment'}}


def audit(out):
    require(os.geteuid() and out.resolve(strict=True) == out, 'non-root and direct workspace required')
    restore_member.room(volumes.ARTIFACTS, 1536 << 20)
    for name in ('sp11', 'core', 'sheng', 'VerifiedRoot'):
        check(name)
    apfs.storage_inputs(out)
    _, headers, records = triad_fixture.references()
    old = json.loads(boot_contract.TRIAD.read_text())
    refs = [sha(os_volume.EVIDENCE), sha(cryptex.EVIDENCE)]
    require(old['reference_audits'] == refs, 'changed volume evidence since triad')
    build = boot_contract.audit(out, headers)
    print('checked', len(build['translation_units']), 'translation units; generated OS/SystemOS/App UUIDs match, startup off')
    profile = toml(collection.PROFILE)
    chosen = profile['adt']['chosen']['string']
    require(chosen['boot-uuid'] == chosen['apfs-preboot-uuid'] == profile['root']['os_volume_uuid'], 'profile preboot selector')
    with boot_media.catalogs(headers, records) as sources:
        layout = staged(sources, chosen['apfs-preboot-uuid'])
    return {'build': collection.CACHE.name, 'contract': build, 'layout': layout, 'triad_sha256': sha(boot_contract.TRIAD),
            'reference_audits': refs, 'host_only': True, 'boot_root_authenticated': False, 'mounted': False,
            'userspace': False, 'scope': 'Rechecked fixed original media, compilers and prior refusal. Exact-spelling lookup '
            'projection only. No installation, root authorization, mount, seed, account, dyld execution or access-control proof.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    sys.path.insert(0, str(CORE/'scripts'))
    report = audit(args.workspace/'out')
    text = json.dumps(report, indent=2, sort_keys=True)+'\n'
    if args.record:
        with EVIDENCE.open('x') as dest:
            dest.write(text)
    require(EVIDENCE.read_text() == text, 'boot layout evidence drift')
    print('PASS: host projection only:', report['layout']['links'], report['layout']['collisions']['size_and_sha256'])
    print('No real Data seed, joint mount or user execution; retained triad EAUTH=80')


if __name__ == '__main__':
    main()
