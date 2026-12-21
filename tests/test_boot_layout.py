"""Synthetic names, identities, command records and prior outcomes; no XNU build, host mounts or IPSW required."""
import copy
import hashlib
import struct
import sys
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import boot_contract as contract
import boot_layout as layout
import boot_media as media
import boot_view as model
import os_catalog
import volume_files as files
from boot_view import DATA, DIR, LINK, POINT, PREBOOT, REG, Node


def tree(folders=(), files=(), links=None):
    result = model.Tree({}, {})
    def insert(path, kind):
        parent = 2
        names = model.parts(path)
        for i, name in enumerate(names, 1):
            item = result.dirs.setdefault((parent, name), (len(result.dirs)+3, kind if i == len(names) else DIR))
            parent = item[0]
        return parent
    for path in folders:
        insert(path, DIR)
    for path in files:
        insert(path, REG)
    for path, target in (links or {}).items():
        result.links[insert(path, LINK)] = target
    return result


FIRMS = ('/private', '/Applications')
FRAMEWORK = '/System/Library/Frameworks/Example.framework'
SAMPLE = FRAMEWORK+'/Resources/Info.plist'
APP = '/System/Applications/Safari.app'


def tables():
    os = tree((*FIRMS, DATA, PREBOOT, '/System/Volumes/VM', '/System/Volumes/Hardware'),
              ('/sbin/launchd', '/usr/lib/dyld', '/usr/lib/both', '/System/Library/OS-only'),
              {'/etc': 'private/etc', FRAMEWORK: '../../../System/Cryptexes/OS'+FRAMEWORK,
               layout.AUX: '../..'+POINT+'/App', layout.CRYP: '../..'+POINT+'/OS'})
    upper = tree(files=('/usr/lib/both', SAMPLE), links={'/usr/lib/alias': 'dyld'})
    app = tree(files=(APP+'/Contents/Info.plist',))
    data = tree(('/private/var/db', '/private/var/vm', '/private/etc'),
                links={'/Applications/Safari.app': '../System/Cryptexes/App'+APP})
    return model.View(os, upper, app, data)


def mounted():
    view = tables()
    view.union()
    view.data_mount(FIRMS)
    return view


class Composition(unittest.TestCase):
    def test_each_stage_has_its_own_dependencies(self):
        v = tables()
        for name in (layout.SAFARI, SAMPLE, '/etc', POINT):
            self.assertIsNone(v.get(name))
        v.union()
        item = v.expect(SAMPLE, 'SystemOS', REG)
        self.assertIsNone(v.get(layout.CRYP+SAMPLE))
        self.assertIsNone(v.get('/etc'))
        v.data_mount(FIRMS)
        v.expect('/etc', 'Data', DIR)
        self.assertIsNone(v.get(layout.SAFARI))
        v.extra_volumes()
        for leaf in ('Hardware', 'VM'):
            v.expect('/System/Volumes/'+leaf, 'Data', DIR)
        v.show_preboot()
        self.assertIsNone(v.get(layout.CRYP+SAMPLE))
        self.assertIsNone(v.get(layout.SAFARI))
        v.bind_system()
        v.expect(layout.CRYP+SAMPLE, 'Bound', REG, inode=item.inode)
        self.assertIsNone(v.get(layout.SAFARI))
        v.attach_app()
        safari = v.expect(layout.SAFARI, 'App', REG)
        self.assertEqual(safari, v.get(DATA+layout.SAFARI))
        self.assertEqual(safari, v.get(POINT+'/App'+APP+'/Contents/Info.plist'))
        self.assertEqual(v.get('/Applications/Safari.app', follow=False).kind, LINK)

    def test_firmlink_parent_does_not_lead_to_data_root(self):
        v = mounted()
        v.show_preboot()
        v.bind_system()
        v.attach_app()
        v.expect(DATA+layout.SAFARI, 'App', REG)
        v.parents.clear()
        self.assertIsNone(v.get(DATA+layout.SAFARI))
        v.expect(layout.SAFARI, 'App', REG)

    def test_union_is_not_recursively_applied_to_bindings(self):
        v = mounted()
        v.show_preboot()
        v.bind_system()
        v.expect('/sbin/launchd', 'OS', REG)
        v.expect('/usr/lib/both', 'SystemOS', REG)
        for name in ('/usr/lib/dyld', '/System/Library/OS-only', '/usr/lib/alias'):
            v.expect(name, 'OS', REG)
            self.assertIsNone(v.get(layout.CRYP+name))
        self.assertIsNone(v.get(FRAMEWORK+'/absent'))
        self.assertIsNone(v.get('/usr/lib/both/absent'))
        self.assertIsNone(v.trees['OS'].raw(SAMPLE))
        with self.assertRaises(ValueError):
            v.expect('/usr/lib/both', 'OS', REG)
        with self.assertRaises(ValueError):
            v.expect(SAMPLE, 'SystemOS', REG, inode=999)

    def test_wrong_order_missing_or_colliding_directories(self):
        with self.assertRaises(ValueError):
            tables().data_mount(FIRMS)
        for names in (('/Applications',), (*FIRMS, '/private'), (*FIRMS, '/System/Volumes/VM')):
            v = tables()
            v.union()
            with self.assertRaises(ValueError):
                v.data_mount(names)
        for plane in ('OS', 'Data'):
            v = tables()
            v.trees[plane].dirs.pop((2, 'private'))
            v.union()
            with self.assertRaises(ValueError):
                v.data_mount(FIRMS)
        v = mounted()
        with self.assertRaises(ValueError):
            v.attach_app()
        v.trees['Data'].add('/private/var/ngpu')
        with self.assertRaisesRegex(ValueError, 'pre-existing'):
            v.show_preboot()
        v = mounted()
        v.trees['OS'].add(PREBOOT+'/conflict')
        with self.assertRaisesRegex(ValueError, 'nonempty'):
            v.show_preboot()

    def test_wrong_device_wrong_directory_or_duplicate_attachment(self):
        for node in (Node('App', 2, DIR), Node('Data', 9, DIR), Node('Data', 2, REG), Node('OS', 2, DIR)):
            v = tables()
            v.union()
            with self.assertRaises(ValueError):
                v.attach(DATA, 'OS', node)
        v = mounted()
        with self.assertRaises(ValueError):
            v.attach(DATA, 'OS', Node('Data', 2, DIR))
        with self.assertRaises(ValueError):
            v.attach('/System/Volumes/VM', 'OS', v.get('/private/etc'), firm=True)
        v.show_preboot()
        with self.assertRaises(ValueError):
            v.attach(POINT+'/OS/usr', 'Preboot', Node('Bound', v.get('/System').inode, DIR))
        with self.assertRaises(ValueError):
            v.attach(POINT+'/OS/usr', 'Preboot', v.get('/usr'))

    def test_names_and_link_limits(self):
        for path in ('', 'a', '/.', '/..', '//a', '/a/', '/a\0', '/a/../b', '/'+('é'*128), '/a'*512):
            with self.assertRaises(ValueError):
                model.parts(path)
        for bad in ('a', 'b', '../../etc', '/a\0', 'x'*256):
            os = tree(links={'/a': bad, '/b': 'a'})
            view = model.View(os, tree(), tree(), tree())
            with self.assertRaises(ValueError):
                view.get('/a')
        with self.assertRaises(ValueError):
            list(model.Tree({(2, 'self'): (2, DIR)}, {}).walk())
        with self.assertRaises(ValueError):
            list(model.Tree({(2, 'a/b'): (4, REG)}, {}).walk())

    def test_xattr_and_covered_redirect_spellings(self):
        record = bytes(81)+b'\xa0'
        def catalog(attr):
            sample = SimpleNamespace(inodes={2: record}, attrs={2: {os_catalog.LINK: attr}})
            return model.catalog_tree({}, sample)
        self.assertEqual(catalog(b'\x06\0\x02\0a\0').links[2], 'a')
        for bad in (None, b'\x02\0\x02\0a\0', b'\x06\0\x02\0a!', b'\x06\0\x03\0a\0', b'\x06\0\x03\0a\0\0'):
            with self.assertRaises(ValueError):
                catalog(bad)
        gpu = layout.DOUBLE+'WebGPU.framework'
        raw = '../..//../../..'+layout.CRYP+gpu.replace('/iOSSupport/', '/iOSSupport//')
        self.assertTrue(layout.upper_redirect(gpu, raw))
        for wrong in (raw.replace('//', '/'), raw.replace('WebGPU', 'WebCore'), '../'+raw, raw+'/..'):
            with self.assertRaises(ValueError):
                layout.upper_redirect(gpu, wrong)
        with self.assertRaises(ValueError):
            layout.upper_redirect(FRAMEWORK, '../../..//System/Cryptexes/OS'+FRAMEWORK)

    def test_data_copy_boundaries(self):
        for folder in model.READONLY:
            self.assertEqual(model.projection_action(folder, DIR), 'bundle_link')
            self.assertEqual(model.projection_action(folder+'/file', REG), 'inside_bundle')
            self.assertEqual(model.projection_action(folder+'2/file', REG), 'file_link')
            with self.assertRaises(ValueError):
                model.projection_action(folder, LINK)
        for keep in model.KEEP:
            self.assertEqual(model.projection_action(keep+'file', REG), 'keep')
            self.assertEqual(model.projection_action(keep+'link', LINK), 'symlink')
            self.assertEqual(model.projection_action(keep[:-1]+'-old/file', REG), 'file_link')
        with self.assertRaises(ValueError):
            model.projection_action('private/../item', REG)
        with self.assertRaises(ValueError):
            model.projection_action('/private/file', REG)


    def test_every_cache_name_must_reach_the_same_backing_item(self):
        v = mounted()
        names = ['', '.atlas', '.map', *(f'.{i:02}' for i in range(1, 82))]
        system = tree(folders=('/usr',), files=[layout.CACHE+n for n in names])
        v.trees['SystemOS'] = v.trees['Bound'] = system
        v.show_preboot()
        v.bind_system()
        layout.cache_sources(v)
        folder, _ = system.raw('/System/Library/dyld')
        item = system.dirs.pop((folder, files.CACHE+'.51'))
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            layout.cache_sources(v)
        system.dirs[folder, files.CACHE+'.82'] = item
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            layout.cache_sources(v)
        system.dirs[folder, files.CACHE+'.51'] = system.dirs.pop((folder, files.CACHE+'.82'))
        v.trees['Bound'] = copy.deepcopy(system)
        v.trees['Bound'].dirs[folder, files.CACHE+'.51'] = (999, REG)
        with self.assertRaisesRegex(ValueError, 'wrong source'):
            layout.cache_sources(v)


class LogicalStreams(unittest.TestCase):
    def source(self, label, stored, size, *, kind=None, pages=1):
        # Real stream fields and actual chunk readers; literal chunks need no native decompressor.
        raw = bytearray(108 if kind else 152)
        raw[81] = 0x80
        struct.pack_into('<Q', raw, 8, 7)
        struct.pack_into('<QHHBBH', raw, 84, size if kind else 0, 1 if kind else 2, 8 if kind else 48, 4, 2, 2)
        attrs = {}
        if kind:
            raw[100] = 65
            attrs[files.DECMP] = struct.pack('<HH4sIQ', 2, 16, b'fpmc', kind, size)
            if kind == 9:
                attrs[files.DECMP] += b'\xcc'+stored
            else:
                attrs[files.FORK] = struct.pack('<HH3Q24x', 1, 48, 7, len(stored), pages*files.PAGE)
        else:
            raw[100:104] = b'\x08\0\x28\0'
            raw[104] = 65
            struct.pack_into('<QQ', raw, 112, size, pages*files.PAGE)
        catalog = SimpleNamespace(inodes={7: raw}, attrs={7: attrs})
        def read(i):
            return stored[(i-1)*files.PAGE:i*files.PAGE].ljust(files.PAGE, b'\0')
        with patch('boot_media.os_startup.decoder', return_value=self.fail), patch('boot_media.volume_files.decoder', return_value=self.fail):
            return media.Source(label, read, {}, catalog, {7: [(1, pages)]})

    def test_bounded_hash_and_changed_bytes(self):
        raw = b'abc'*24000
        source = self.source('OS', raw, len(raw), pages=18)
        self.assertEqual([len(p) for p in source.logical(7)[1]], [files.CHUNK, len(raw)-files.CHUNK])
        self.assertEqual(source.fingerprint(7), (len(raw), hashlib.sha256(raw).digest()))
        other = self.source('SystemOS', raw[:-1]+b'!', len(raw), pages=18)
        self.assertNotEqual(source.fingerprint(7), other.fingerprint(7))
        other.catalog.inodes[7][81] = 0x40
        with self.assertRaisesRegex(ValueError, 'regular'):
            other.fingerprint(7)
        source.read = lambda _: b'abc'
        with self.assertRaisesRegex(ValueError, 'short'):
            source.fingerprint(7)

    def test_literal_streams_tail_and_preallocated_pages(self):
        for label, kind, marker in (('OS', 8, b'\x06'), ('SystemOS', 14, b'\xff')):
            data = struct.pack('<II', 8, 12)+marker+b'abc'
            item = self.source(label, data, 3, kind=kind, pages=2 if label == 'OS' else 1)
            self.assertEqual(item.fingerprint(7), (3, hashlib.sha256(b'abc').digest()))
            for bad in (data[:-1], data+b'a', data[:4]+struct.pack('<I', 11)+data[8:]):
                with self.assertRaises(ValueError):
                    self.source(label, bad, 3, kind=kind).fingerprint(7)
            with self.assertRaises(ValueError):
                self.source(label, data, 3, kind=22-kind).fingerprint(7)
        for bad in (self.source('OS', b'abc', 3, kind=9), self.source('OS', b'', 0), self.source('OS', b'abc!', 3),
                    self.source('OS', b'a', 1, pages=2), self.source('OS', b'a', files.PAGE+1)):
            with self.assertRaises(ValueError):
                bad.fingerprint(7)


class Contract(unittest.TestCase):
    def test_all_identities_and_macro_replacements(self):
        labels = contract.VOLUMES.values()
        uuids = {label: uuid.UUID(int=i) for i, label in enumerate(labels, 1)}
        root = {label.lower()+'_volume_uuid': str(u) for label, u in uuids.items()}
        headers = {label: bytes(40)+u.bytes for label, u in uuids.items()}
        ids = contract.identities(root, headers)
        macros = {key: '1' for key in contract.COMMON}
        macros.update({'XNU_'+k: '0' for k in contract.DISABLED}, **ids)
        raw = '\n'.join(f'#define {key} {value}' for key, value in macros.items())+'\n'
        contract.macros(contract.EXEC, raw, ids)
        for line in raw.splitlines(keepends=True):
            for changed in (raw.replace(line, ''), raw+line, raw.replace(line, line.rstrip()+'0\n')):
                with self.assertRaises(ValueError):
                    contract.macros(contract.EXEC, changed, ids)
        for name in ('OS', 'App', 'SystemOS'):
            with self.assertRaises(ValueError):
                contract.identities(root, {**headers, name: bytes(56)})
        with self.assertRaises(ValueError):
            contract.macros(contract.EXEC, raw+'#define XNU_OWNER_DATA_VOLUME_UUID "bogus"\n', ids)

    def test_preprocess_only_exact_record(self):
        compiler = '/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang'
        args = [compiler, '-xc', '/tmp/a/code.c', '-o', 'member.o', '-c', '-arch', 'arm64e', '--target=arm64e-apple-ios27.0.0']
        digest = hashlib.sha256('\0'.join(args).replace('/tmp/a', '$W').encode()).hexdigest()
        with patch.dict(contract.COMMANDS, {'test': digest}):
            def command(argv):
                return contract.preprocessor(argv, Path('/tmp/a'), 'test')
            self.assertEqual(command(args), [*args[:3], *args[6:], '-E'])
            for bad in (args+['-o', 'other'], args+['-c'], args+['@response'], args+['-MF', 'headers'],
                        [*args[:2], '$W/code.c', *args[3:]], ['clang', *args[1:]]):
                with self.assertRaises(ValueError):
                    command(bad)

    def test_fatal_refusal_not_inferred_from_provider(self):
        match = {'case': 'match', 'published': ['SystemOS', 'App', 'OS'], 'read_only_apfs_root': True,
                 'device_and_verified_provider_match': True, 'accepted': False, 'fs_ioc_kernel_rootauth_errno': 80}
        bad = {'case': 'bad-table', 'published': [], 'fs_ioc_kernel_rootauth_errno': None}
        record = {'profile': 'virt-triad', 'owner_root_audit': True, 'owner_root_trust': False, 'userspace': False,
                  'hardware': False, 'boot_root_authenticated': False, 'cases': [match, bad], 'kernel': 'test', 'fileset': 'mock'}
        self.assertFalse(contract.refusal(record)['root_accepted'])
        for obj in (record, match, bad):
            for k, value in obj.items():
                if k in ('kernel', 'fileset'):
                    continue
                with patch.dict(obj, {k: not value}):
                    if k == 'cases':
                        obj[k] = [bad, match]
                    with self.assertRaises(ValueError):
                        contract.refusal(record)

    def test_root_order_and_audit_limit(self):
        steps = ['vfsinit();', 'native_source_storage_start();', 'err = vfs_mountroot()', 'IOSecureBSDRoot(rootdevice);',
                 'VFS_ROOT(mountlist.tqh_first, &init_rootvnode, vfs_context_kernel())', 'set_rootvnode(init_rootvnode);',
                 'if (!bsd_rooted_ramdisk())', 'require_rootauth = !imageboot_desired();', 'if (require_rootauth)',
                 'int autherr = VNOP_IOCTL(rootvnode,', 'int owner_authorized = 0;',
                 'native_owner_root_checkpoint(autherr, owner, device);', 'denali_triad_stop();', 'if (autherr && !owner_authorized)',
                 '"rootvp not authenticated after mounting"', 'denali_triad_limit();', 'devfs_kernel_mount(mounthere);',
                 'load_init_program(p);']
        raw = '\n'.join(steps)
        contract.root_path(raw, True)
        contract.root_path('\n'.join(s for i, s in enumerate(steps) if i not in {1, 11, 12, 15}), False)
        with self.assertRaises(ValueError):
            contract.root_path(raw, False)
        for i, step in enumerate(steps):
            altered = copy.copy(steps)
            altered[i], altered[i-1] = altered[i-1], altered[i]
            for changed in (raw.replace(step, ''), raw+'\n'+step, '\n'.join(altered)):
                with self.assertRaises(ValueError):
                    contract.root_path(changed, True)


if __name__ == '__main__':
    unittest.main()
