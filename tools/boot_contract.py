"""Read the actual DEVELOPMENT build contract. Preprocess only the existing commands, never enable startup."""
import hashlib
import json
import re
import subprocess
import uuid
from pathlib import Path

import bootstrap
import collection
import guard
import triad_build
from r0 import CORE, SP, require, sha, toml
from sources import ROOT

from probe import run

TRIAD = ROOT/'evidence/triad-tcg.json'
BASE = 'bsd_init.o'
EXEC = 'kern_exec.o'
IO = guard.OBJECT
COMMON = ('BINDFS', 'CONFIG_FIRMLINKS', 'CONFIG_UNION_MOUNTS', 'CONFIG_SECURE_BSD_ROOT', 'CONFIG_IMAGEBOOT',
          'XNU_TARGET_OS_OSX', 'XNU_PLATFORM_iPhoneOS', 'DEVELOPMENT', '__arm64__')
DISABLED = ('OWNER_CACHE_MOUNT', 'OWNER_CACHE_STARTUP', 'OWNER_BOOT_MANIFEST', 'OWNER_DATA_MOUNT',
            'NATIVE_RAM_BLOCK', 'OWNER_CRYPTEX_FILES', 'OWNER_UNION_SYSTEMOS')
VOLUMES = {'CACHE': 'SystemOS', 'ROOT': 'OS', 'APP': 'App'}
# SHA-256 of the original NUL-delimited argv (private workspace and repository prefixes normalized).
# No arbitrary command from a compile database can be passed to the preprocessor.
COMMANDS = {
    BASE: '72405362c77cca2e85f294be78817a9c4219456832c03c0edba800fdd4cd8639',
    EXEC: '71120aba80f3094b97d9c74cb11e415d6cac4f99e9339d903cf41da7de5e9c78',
    IO: '0ac28deb2096887adadd6dcf273e8d906102eeae5746cd85f195531b11198405',
    'vfs_cache.o': 'eced9d6bfed0916cd1dd92b9189e1e0a2f7feac95a65e384c8639002f4729746',
    'vfs_lookup.o': 'e89204109f52f5bf25ab4bb0d6591ae19faf527debe9d14842c1bb6ad255fd88',
    'vfs_syscalls.o': '1093d53c0d5cfd18407a04503627c298936873b96b1465b1443c1b7f0a8d84ea',
    'vfs_conf.o': '66c3aae3daf512b11ab22706951cc8b1ea41b91204334839852af61572450c96',
    'bind_vfsops.o': 'd37b7847dbd007eac1fd66c41a812ad77a55fbea1b912e0f473b411d0664e5fd',
    'triad/'+BASE: '90b3e44c0c079313d7cb376f0adcac8c6ba3ccb8c4821437039a8015fab42906',
    'guard/'+IO: '63c4f302bef54cb5606fec57245d4517b835866b8dbaba3b464822e70ac952a0',
}
VFS = {'vfs_lookup.o': ('error = lookup_traverse_union(tdp, &dp, ctx);', 'counter_inc(&native_union_below_path);'),
       'vfs_cache.o': ('\nvnode_setasfirmlink(vnode_t vp, vnode_t target_vp)\n',),
       'vfs_syscalls.o': ('if (!(flags & 0x00000020)) {',),
       'bind_vfsops.o': ('struct vfsops bindfs_vfsops = {',),
       'vfs_conf.o': ('.vfc_vfsops = &bindfs_vfsops,', '.vfc_name = "bindfs",')}


def ordered(text, steps):
    pos = -1
    for step in steps:
        require(text.count(step) == 1 and text.index(step) > pos, 'missing, duplicate or reordered boot step: '+step)
        pos = text.index(step)


def identities(root, headers):
    ids = {role: uuid.UUID(root[label.lower()+'_volume_uuid']) for role, label in VOLUMES.items()}
    require(len(set(ids.values())) == 3 and all(v.int and v.bytes == headers[VOLUMES[k]][40:56] for k, v in ids.items()),
            'profile/checked volume identity mismatch')
    return {'XNU_OWNER_'+role+'_VOLUME_UUID': '"'+str(v).upper()+'"' for role, v in ids.items()}


def macros(name, text, expected_ids):
    wanted = {k: '1' for k in COMMON}
    if name.endswith(BASE):
        wanted.update(XNU_OWNER_ROOT_AUDIT=str(int(name == 'triad/'+BASE)), XNU_OWNER_ROOT_TRUST='0')
    elif name == EXEC:
        wanted.update({'XNU_'+k: '0' for k in DISABLED}, **expected_ids)
    elif name.endswith(IO):
        wanted['XNU_OWNER_BOOT_MANIFEST'] = '0'
    found = {}
    for line in text.splitlines():
        if not line.startswith('#define '):
            continue
        _, key, value = line.split(' ', 2)
        if key in COMMON or key.startswith('XNU_OWNER_') or key == 'XNU_NATIVE_RAM_BLOCK':
            require(key not in found, 'duplicate selected macro')
            found[key] = value
    require(found == wanted, 'unexpected effective feature or UUID: '+name)


def root_path(text, triad):
    startup = ['native_source_storage_start();'] if triad else []
    audited = ['native_owner_root_checkpoint(autherr, owner, device);', 'denali_triad_stop();'] if triad else []
    limit = ['denali_triad_limit();'] if triad else []
    ordered(text, ['vfsinit();', *startup, 'err = vfs_mountroot()', 'IOSecureBSDRoot(rootdevice);',
                   'VFS_ROOT(mountlist.tqh_first, &init_rootvnode, vfs_context_kernel())', 'set_rootvnode(init_rootvnode);',
                   'if (!bsd_rooted_ramdisk())', 'require_rootauth = !imageboot_desired();', 'if (require_rootauth)',
                   'int autherr = VNOP_IOCTL(rootvnode,', 'int owner_authorized = 0;', *audited,
                   'if (autherr && !owner_authorized)', '"rootvp not authenticated after mounting"',
                   *limit, 'devfs_kernel_mount(mounthere);', 'load_init_program(p);'])
    require(text.count('owner_authorized =') == 1 and 'native_owner_root_accepted_checkpoint(autherr,' not in text and
            ('native_source_storage_start(' in text) == triad and ('denali_triad_' in text) == triad,
            'changed root decision or unexpected storage path')


def preprocessor(args, workspace, name):
    require(all(isinstance(x, str) and not any(c in x for c in ('\0', '$W', '$ROOT')) for x in args), 'invalid argument')
    normalized = b'\0'.join(x.replace(str(workspace), '$W').replace(str(ROOT), '$ROOT').encode() for x in args)
    require(hashlib.sha256(normalized).hexdigest() == COMMANDS[name] and args.count('-c') == args.count('-o') == 1 and
            args[0] == '/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang' and
            args[args.index('-arch')+1] == 'arm64e' and args.count('--target=arm64e-apple-ios27.0.0') == 1,
            'changed argv: '+name)
    cmd = args.copy()
    cmd.remove('-c')
    pos = cmd.index('-o')
    del cmd[pos:pos+2]
    return [*cmd, '-E']


def observe(cmd, directory, mode):
    p = subprocess.run([*cmd, mode], cwd=directory, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       timeout=45, check=True, env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'})
    warnings = p.stderr.splitlines()
    require(len(warnings) == 2 and all(w.startswith('clang: warning: no such include directory: ') and
            w.endswith('/'+suffix+"' [-Wmissing-include-dirs]") for w, suffix in zip(warnings, ('iBoot', 'AppleFeatures'), strict=True)),
            'unexpected preprocessor diagnostics: '+p.stderr[:300])
    return p.stdout


def compiled(out, key, expected_ids):
    name = key.split('/')[-1]
    tree = out/'tree'
    directory = tree/bootstrap.OBJ/('iokit' if name == IO else 'bsd')/'DEVELOPMENT'
    rec = json.loads((directory/(name+'.json')).read_text().strip().rstrip(','))
    src, obj, args = Path(rec['file']), directory/name, rec['arguments']
    require(Path(rec['directory']) == directory and rec['output'] == name and src.is_relative_to(tree/'.cache/xnu-work'),
            'wrong compilation record')
    if '/' in key:
        dest = out/('virt-'+key.split('/')[0])
        src, obj = dest/src.name, dest/name
        args = json.loads((dest/(name+'.argv.json')).read_text())
    cmd = preprocessor(args, out.parent, key)
    require(cmd.count(str(src)) == 1 and directory/args[args.index('-o')+1] == obj and src.resolve(strict=True) == src and
            obj.resolve(strict=True) == obj and directory.resolve(strict=True) == directory, 'object/source mismatch')
    if name == EXEC:
        header = tree/'build/xnu/owner-data-volume.h'
        require([cmd[i+1] for i, v in enumerate(cmd) if v == '-include'] == ['meta_features.h', str(header)] and
                str(header) in (directory/'kern_exec.d').read_text(), 'missing forced volume header')
    macros(key, observe(cmd, directory, '-dM'), expected_ids)
    text = observe(cmd, directory, '-P')
    imports = set(run('xcrun', 'nm', '-arch', 'arm64e', '-uj', obj).splitlines())
    symbols = bootstrap.defined_symbols(obj)
    if name == BASE:
        triad = key != name
        root_path(text, triad)
        require({'_vfsinit', '_vfs_mountroot', '_VFS_ROOT', '_IOSecureBSDRoot', '_VNOP_IOCTL', '_imageboot_desired',
                 '_load_init_program'} <= imports and all((s in imports) == triad for s in ('_native_source_storage_start',
                 '_native_verified_block_root_authorized', '_denali_triad_limit')), 'wrong root imports')
    elif name == EXEC:
        require('_load_init_program' in symbols and not {'_mount', '_native_ram_block_volume_seed', '_vnode_setasfirmlink',
                '_native_owner_publish_boot_manifest', '_native_verified_block_volume_device', '_native_bindfs_boot_mount'} & imports and
                'load_init_program_at_path(p,' in text and '"/sbin/launchd"' in text and
                not any(x in text for x in ('native_owner_cache_prepare(', 'native_owner_macos_data_prepare(',
                'native_owner_macos_app_cryptex(', 'native_owner_publish_boot_manifest(')), 'owner startup in original exec object')
    elif name == IO:
        require({'_IOGetBootObjectsPath', '_IOGetBootManifestHash', '_IOFindBSDRoot'} <= symbols and
                'native_owner_publish_boot_manifest(' not in text and '_native_owner_publish_boot_manifest' not in symbols and
                '_native_verified_block_manifest_sha384' not in imports, 'unexpected manifest publication')
    else:
        ordered(text, VFS[name])
        if name == 'vfs_conf.o':
            require('_bindfs_vfsops' in imports, 'no bindfs registration')
    return obj, {'source_sha256': sha(src), 'object_sha256': sha(obj), 'normalized_argv_sha256': COMMANDS[key]}


def source_contract(out, ids):
    tree = out/'tree'
    config, header = out/'.config', tree/'build/xnu/owner-data-volume.h'
    require(sha(config) == 'aed4598bf58bee78cbe205b06bfddef84fd194599907255036577d3ea4604efe' and
            sha(collection.PROFILE) == 'c2b2b644f6b022190ceba6708e8810d4e11088632ececf8f17a21cd705d0cb21', 'config/profile drift')
    for path in (config, SP/'configs/sp11_macos_defconfig'):
        lines = path.read_text().splitlines()
        require(all(lines.count('CONFIG_XNU_'+flag+'=n') == 1 for flag in
                ('SOURCE_STORAGE', 'OWNER_ROOT_AUDIT', 'OWNER_ROOT_TRUST', *DISABLED[:-1])) and
                'CONFIG_XNU_OWNER_DATA_VOLUME_UUID="00000000-0000-0000-0000-000000000000"' in lines, 'board startup configuration')
    require(header.read_text() == '/* Scratch Data IOKit selection disabled. */\n'+
            ''.join(f'#define {key} {value}\n' for key, value in ids.items()), 'generated header not bound to all three volumes')
    scripts = {'build-xnu-4k-baseline.sh': '490e362dd26283584d98bdded562b4b7060b1f941afe1cf23e833176816e6ac5',
               'unixnu/kernel.py': '591ab8f97bacbc449f42f208fa2e1b26bd8f73e9568d525fc9e11417f00f7363',
               'make-macos-data-seed.py': 'ab740ecd05b85eaf891113721cc925c2ea250e588dd9a5b5bff10f09c74cd66a'}
    require(all(sha(tree/'scripts'/s) == pin == sha(CORE/'scripts'/s) for s, pin in scripts.items()), 'kernel or seed recipe drift')
    xnu = tree/'.cache/xnu-work'
    source = (xnu/'bsd/kern/kern_exec.c').read_text()
    require(sha(xnu/'bsd/kern/kern_exec.c') == '4fb6cab801bd0f98a542e561c31514ebc78a1f7347176865a97019f16f43ef65' and
            sha(xnu/'bsd/kern/bsd_init.c') == 'd204162174eb22df967aef18177a13d92fdd0fa1b3f9b2bc0acdb142c70cadbe' and
            sha(xnu/'iokit/bsddev/IOKitBSDInit.cpp') == guard.SOURCE, 'startup source drift')
    ordered(source, ['const char *mountpoint = "/";', 'const char *mountpoint = "/private/preboot";',
                     'DYLD_SHARED_CACHE_DIR=/private/preboot/System/Library/Caches/com.apple.dyld',
                     'request.flags |= MNT_UNION;', 'native_owner_publish_boot_manifest(root_device,',
                     '#define NATIVE_OWNER_DATA_MOUNT_POINT "/System/Volumes/Data"', 'if (!has_private) error = ENOENT;',
                     'if (!error) error = native_owner_data_firmlinks(vfs_context_current());',
                     'if (!error) native_owner_macos_hardware_volume(p, scratch);', 'if (!error) native_owner_macos_vm_volume(p, scratch);',
                     'if (!error) native_owner_macos_cryptex_view(p, scratch);', 'if (!error) native_owner_macos_app_cryptex(p, scratch);',
                     'int cache_error = native_owner_cache_prepare(', 'if (cache_error) panic(',
                     'int data_error = native_owner_macos_data_prepare(', 'if (data_error) panic('])
    manifest = (xnu/'iokit/bsddev/IOKitBSDInit.cpp').read_text()
    ordered(manifest, ['static const char domain[] = "VerifiedRoot.OwnerBootSet.v1";',
                       'uint8_t rootRole = 1, cacheRole = 2;', 'if (rootDevice == cacheDevice ||',
                       '!native_verified_block_manifest_sha384(rootDevice, rootUUID, rootDigest)',
                       '!native_verified_block_manifest_sha384(cacheDevice, cacheUUID, cacheDigest)',
                       'if (chosen->getProperty("boot-manifest-hash") || chosen->getProperty("owner-boot-manifest-domain"))',
                       'bool tagged = tag && chosen->setProperty("owner-boot-manifest-domain", tag);',
                       'bool published = tagged && value && chosen->setProperty("boot-manifest-hash", value);',
                       'bool result = published && IOGetBootManifestHash('])
    generator = (tree/'scripts/build-xnu-4k-baseline.sh').read_text()
    ordered(generator, ['if [ "$OWNER_CACHE_MOUNT" = 1 ] && [ "$OWNER_ROOT_TRUST" != 1 ];',
                        'if [ "$OWNER_CACHE_STARTUP" = 1 ] && [ "$OWNER_CACHE_MOUNT" != 1 ];',
                        'if [ "$OWNER_BOOT_MANIFEST" = 1 ] && [ "$OWNER_CACHE_STARTUP" != 1 ];',
                        'if [ "$OWNER_DATA_MOUNT" = 1 ] && [ "$OWNER_BOOT_MANIFEST" != 1 ];'])
    defaults = re.findall(r'#define XNU_OWNER_CACHE_VOLUME_UUID "([0-9A-F-]{36})"', source)+re.findall(
        r"^cache = '([0-9A-F-]{36})'$", generator, re.MULTILINE)
    require(len(defaults) == 2 and len({*defaults, ids['XNU_OWNER_CACHE_VOLUME_UUID'].strip('"')}) == 3, 'check UUID fallbacks')
    runtime = toml(SP/'board.toml')['payload']['runtime']
    require(runtime['build'] == collection.CACHE.name and runtime['data_gib'] == 64 and
            not any(runtime[k] for k in ('gpu_addon', 'skip_setup', 'boot_shims')), 'other runtime layout')
    return {'config_sha256': sha(config), 'header_sha256': sha(header), 'recipe_sha256': scripts,
            'generated_uuid_matches': list(VOLUMES.values()), 'unused_cache_uuid_fallbacks_differ': len(defaults),
            'data_uuid_selected': False, 'data_gib_requested': runtime['data_gib'], 'startup_compiled': False,
            'disabled_in_exec': list(DISABLED), 'vfs_build_features': list(COMMON),
            'preprocessor_missing_include_warnings': ['iBoot', 'AppleFeatures'],
            'source_only': {'manifest_roles': ['OS', 'SystemOS'], 'manifest_is_personalization': False,
                            'fatal_on_cache_or_data_error': True, 'required_firmlink': '/private',
                            'separate_nonfatal_status': ['Hardware', 'VM', 'cryptex_view', 'App']}}


def refusal(report):
    match, bad = report['cases']
    require(report['profile'] == 'virt-triad' and report['owner_root_audit'] and not report['owner_root_trust'] and
            not report['userspace'] and not report['hardware'] and not report['boot_root_authenticated'] and
            match['case'] == 'match' and match['published'] == ['SystemOS', 'App', 'OS'] and
            match['read_only_apfs_root'] and match['device_and_verified_provider_match'] and not match['accepted'] and
            match['fs_ioc_kernel_rootauth_errno'] == 80 and bad['case'] == 'bad-table' and not bad['published'] and
            bad['fs_ioc_kernel_rootauth_errno'] is None, 'expected prior refusal, not startup authorization')
    return {'root_auth_errno': 80, 'verified_provider_match': True, 'root_accepted': False,
            'profile': report['profile'], 'kernel_sha256': report['kernel'], 'fileset_sha256': report['fileset']}


def audit(out, headers):
    require(out.name == 'out' and out.resolve(strict=True) == out and re.fullmatch(r'/private/tmp/denali-[a-z0-9_]{8}',
            str(out.parent)), 'private kernel workspace required')
    ids = identities(toml(collection.PROFILE)['root'], headers)
    result = source_contract(out, ids)
    old = json.loads(TRIAD.read_text())
    result['observed_in_prior_tcg'] = refusal(old)
    require(all(old[k] == v for k, v in triad_build.audit(out).items()), 'triad binary or sources changed')
    objects, records = {}, {}
    for key in COMMANDS:
        objects[key], records[key] = compiled(out, key, ids)
    base = out/'tree'/bootstrap.OBJ
    dest = out/'virt-triad'
    require(sha(objects['guard/'+IO]) == sha(dest/IO) == old['guard_objects'][IO], 'different IOKit object')
    original = [Path(s) for s in (base/'link.filelist').read_text().splitlines()]
    actual = [Path(s) for s in (dest/'link.filelist').read_text().splitlines()]
    subs = {objects[BASE]: objects['triad/'+BASE], objects[IO]: dest/IO,
            base/'osfmk/DEVELOPMENT/debug.o': dest/'debug.o'}
    require(len(original) == len(set(original)) == 1088 and all(objects[k] in original for k in COMMANDS if '/' not in k) and
            subs.keys() <= set(original) and [subs.get(p, p) for p in original] == actual, 'triad substitutions')
    symbols = bootstrap.defined_symbols(dest/'mach.development.bcm2837')
    require({'_bindfs_vfsops', '_vnode_setasfirmlink', '_lookup_traverse_union', '_load_init_program',
             '_native_source_storage_start', '_denali_triad_limit'} <= symbols and not any(s.startswith((
             '_native_owner_cache_', '_native_owner_data_', '_native_owner_boot_manifest_', '_native_owner_publish_boot_manifest',
             '_native_owner_app_cryptex_')) for s in symbols), 'linked VFS or startup features')
    return dict(result, translation_units=records, unchanged_direct_members=len(original)-len(subs),
                base_storage_call=False, triad_storage_call=True, root_trust_override=False, owner_boot_manifest_publisher=False)
