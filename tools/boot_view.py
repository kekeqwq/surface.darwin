"""Exact-spelling, in-memory path model for the fixed macOS catalogs. No host pathname resolution.

This is a projection of lookup dependencies, not an APFS mount or an emulation of all namei flags.
A node includes its volume: inode numbers alone are not identities across mounts.
"""
import struct
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from typing import NamedTuple

import os_catalog
import os_startup
import volume_files
from r0 import require

DIR, REG, LINK = 4, 8, 10
TEMPLATE = os_startup.TEMPLATE
DATA = '/System/Volumes/Data'
PREBOOT = '/System/Volumes/Preboot'
POINT = PREBOOT+'/Cryptexes'
SCRATCH = '/private/var/ngpu/preboot'
KEEP = ('private/', 'Users/', 'Library/Preferences/', 'Library/Keychains/')
READONLY = ('Library/Apple', 'Library/Application Support/Apple', 'Library/Documentation', 'Library/WebServer')


class Node(NamedTuple):
    volume: str
    inode: int
    kind: int


def parts(path, *, link=False):
    require(path and '\0' not in path and len(path.encode()) < 1024 and (link or path.startswith('/')), 'invalid lookup path')
    if path == '/':
        return []
    names = path.removeprefix('/').split('/')
    require(all(s and len(s.encode()) <= 255 and (link or s not in ('.', '..')) for s in names), 'invalid component')
    return names


@dataclass
class Tree:
    dirs: dict
    links: dict
    root: int = 2
    synthetic: int = 0

    def raw(self, path):
        """Do not follow a link, even when it occurs in the middle of a name."""
        found = self.root, DIR
        for name in parts(path):
            if found is None or found[1] != DIR:
                return None
            found = self.dirs.get((found[0], name))
        return found

    def add(self, path):
        """Only model the missing directories under a projected Data root, never existing children."""
        parent, _, name = path.rpartition('/')
        directory = self.raw(parent)
        require(directory and directory[1] == DIR and not self.raw(path), 'missing parent or pre-existing synthetic path')
        self.synthetic -= 1
        self.dirs[directory[0], name] = (self.synthetic, DIR)

    def walk(self, start=None):
        """Iterate catalog names, never following links. Only root and private-dir have parent 1."""
        children = defaultdict(list)
        for (parent, name), (inode, kind) in self.dirs.items():
            children[parent].append((name, inode, kind))
        seen = set()
        def visit(parent, prefix):
            require(parent not in seen and len(prefix.encode()) < 1024, 'directory alias, cycle or depth')
            seen.add(parent)
            for name, inode, kind in children.get(parent, ()):
                require(name not in ('', '.', '..') and '/' not in name and '\0' not in name and kind in (DIR, REG, LINK),
                        'invalid directory item')
                path = prefix+'/'+name
                yield path, parent, inode, kind
                if kind == DIR:
                    yield from visit(inode, path)
        yield from visit(self.root if start is None else start, '')


def catalog_tree(dirs, files):
    links = {}
    for inode, raw in files.inodes.items():
        attr = files.attrs.get(inode, {}).get(os_catalog.LINK)
        require((raw[81] >> 4 == LINK) == (attr is not None), 'missing or misplaced symlink xattr')
        if attr is not None:
            require(len(attr) >= 6 and attr[:2] == b'\x06\x00' and attr[-1] == 0 and b'\0' not in attr[4:-1] and
                    int.from_bytes(attr[2:4], 'little') == len(attr)-4, 'malformed symlink xattr')
            links[inode] = attr[4:-1].decode('utf-8')
    return Tree(dirs, links)


def projection_action(name, kind):
    require(not name.startswith('/') and kind in (REG, DIR, LINK), 'invalid template item')
    parts('/'+name)
    if name in READONLY:
        require(kind == DIR, 'wrong bundle root type')
        return 'bundle_link'
    if any(name.startswith(folder+'/') for folder in READONLY):
        return 'inside_bundle'
    if kind != REG:
        return 'directory' if kind == DIR else 'symlink'
    return 'keep' if name.startswith(KEEP) else 'file_link'


def project(os_tree, catalog):
    """Count all names, including hidden descendants. No ditto, sudo, account setup or disk images."""
    root, kind = os_tree.raw(TEMPLATE)
    require(kind == DIR, 'missing template root')
    data = Tree({}, {}, root)
    actions, sizes, restricted, protected, other = (Counter() for _ in range(5))
    regular, directories, plan = set(), set(), {}
    for path, parent, inode, kind in os_tree.walk(root):
        action = projection_action(path[1:], kind)
        actions[action] += 1
        raw = catalog.inodes[inode]
        attrs = catalog.attrs.get(inode, {})
        flags, uid, gid, mode = struct.unpack_from('<IIIH', raw, 68)
        require(mode >> 12 == kind, 'template type drift')
        if flags & 0x80000:
            restricted[action] += 1
        if b'com.apple.rootless' in attrs:
            protected[action] += 1
        if uid or gid:
            other[action] += 1
        if kind == REG:
            require(inode not in regular, 'recheck template hard links')
            regular.add(inode)
            empty = raw[92] == 1 and volume_files.DECMP not in attrs
            sizes[action] += 0 if empty else volume_files.file_info(raw, attrs, os_volume=True)[-1]
        if action == 'inside_bundle':
            continue
        if action == 'bundle_link':
            directories.add(path[1:])
        if action in ('file_link', 'bundle_link'):
            kind = LINK
            data.links[inode] = TEMPLATE+path
            parts(data.links[inode])
        elif kind == LINK:
            data.links[inode] = os_tree.links[inode]
        data.dirs[parent, path.rsplit('/', 1)[1]] = inode, kind
        plan[path] = action, inode, kind
    require(directories == set(READONLY) and len(plan) == len(data.dirs) and len(regular) == 13551 and
            sum(actions.values()) == 19502, 'incomplete Data template')
    return data, plan, {'template_names': sum(actions.values()), 'projected_names': len(plan), 'actions': dict(actions),
                        'logical_regular_bytes': dict(sizes), 'restricted_flag': dict(restricted), 'rootless_xattr': dict(protected),
                        'nonzero_uid_or_gid': dict(other), 'metadata_preservation_proven': False, 'seed_created': False}


class View:
    """Read-only union *lookup model*. Data entries remain a distinct tree even if sourced from the template."""
    def __init__(self, os_tree, system, app, data):
        self.trees = {'OS': os_tree, 'SystemOS': system, 'App': app, 'Data': data, 'Preboot': data, 'Bound': system}
        self.root = Node('OS', os_tree.root, DIR)
        self.over = {}
        self.parents = {}

    def union(self):
        require(self.root.volume == 'OS' and not self.over, 'root union must precede Data')
        self.root = Node('SystemOS', self.trees['SystemOS'].root, DIR)

    def _step(self, directory, lower, name):
        require(directory.kind == DIR, 'not a directory')
        volume = directory.volume
        item = self.trees[volume].dirs.get((directory.inode, name))
        below = self.trees['OS'].dirs.get((lower, name)) if lower is not None else None
        if item is None:
            # MNT_UNION only at the upper root. The System and usr bindings must not fall back.
            return (Node('OS', *below) if below else None), None
        next_lower = below[0] if below and below[1] == item[1] == DIR else None
        return Node(volume, *item), next_lower

    def _walk(self, path, follow=True):
        pending = deque(parts(path))
        stack = [(self.root, self.trees['OS'].root if self.root.volume == 'SystemOS' else None)]
        log = []
        while pending:
            name = pending.popleft()
            current, lower = stack[-1]
            if current.kind != DIR:
                return None, log
            if name == '..':
                # XNU follows the *source* parent when walking up from a firmlink target, even via /System/Volumes/Data.
                if current in self.parents:
                    stack = self.parents[current].copy()
                else:
                    require(len(stack) > 1, 'link escaped namespace root')
                    stack.pop()
                continue
            if name == '.':
                continue
            node, below = self._step(current, lower, name)
            if node is None:
                return None, log
            if node.kind == LINK and (pending or follow):
                target = self.trees[node.volume].links.get(node.inode)
                require(target and len(log) < 32 and len(target.encode())+sum(len(s.encode())+1 for s in pending) < 1024,
                        'invalid, looping or overlong link')
                log.append(node)
                if target.startswith('/'):
                    stack = stack[:1]
                pending.extendleft(reversed(parts(target, link=True)))
                continue
            if node in self.over:
                node = self.over[node]
                below = None
            stack.append((node, below))
        return stack, log

    def get(self, path, *, follow=True):
        stack, _ = self._walk(path, follow)
        return stack[-1][0] if stack else None

    def expect(self, path, volume, kind, *, inode=None, follow=True):
        node = self.get(path, follow=follow)
        require(node and (node.volume, node.kind) == (volume, kind) and (inode is None or node.inode == inode),
                'wrong source, type or identity: '+path)
        return node

    def attach(self, path, source, target, *, firm=False):
        stack, links = self._walk(path, False)
        require(stack and len(stack) > 1 and not links, 'missing or indirect attachment point')
        node = stack[-1][0]
        require(node.volume == source and node.kind == target.kind == DIR and target.volume in self.trees and
                node.volume != target.volume and node not in self.over and node not in self.over.values() and
                target not in self.over and target not in self.over.values(), 'wrong or reused attachment')
        require(not any(p == node.inode for p, _ in self.trees[source].dirs), 'nonempty attachment point')
        if firm:
            relative = {'/System/Volumes/Hardware': '/private/var/db/hardware-volume',
                        '/System/Volumes/VM': '/private/var/vm'}.get(path, path)
            require(source == 'OS' and target.volume == 'Data' and self.trees['Data'].raw(relative) == target[1:],
                    'firmlink must reach the corresponding Data directory')
            self.parents[target] = stack[:-1]
        else:
            routes = {DATA: ('OS', 'Data', '/'), PREBOOT: ('OS', 'Preboot', SCRATCH),
                      POINT+'/OS/System': ('Preboot', 'Bound', '/System'), POINT+'/OS/usr': ('Preboot', 'Bound', '/usr'),
                      POINT+'/App': ('Preboot', 'App', '/')}
            route = routes.get(path)
            require(route and route[:2] == (source, target.volume) and self.trees[target.volume].raw(route[2]) == target[1:],
                    'unexpected mount source or destination')
        self.over[node] = target

    def data_mount(self, firms):
        require(self.root.volume == 'SystemOS' and len(set(firms)) == len(firms) and '/private' in firms and
                all(not p.startswith('/System/Volumes/') for p in firms),
                'need upper root and distinct firmlinks including /private')
        self.attach(DATA, 'OS', Node('Data', self.trees['Data'].root, DIR))
        for path in firms:
            target = self.expect(DATA+path, 'Data', DIR, follow=False)
            self.attach(path, 'OS', target, firm=True)
            require(self.get(path) == target, 'inconsistent firmlink')

    def extra_volumes(self):
        self.expect('/private/var/db', 'Data', DIR)
        self.trees['Data'].add('/private/var/db/hardware-volume')
        for name, path in (('Hardware', '/private/var/db/hardware-volume'), ('VM', '/private/var/vm')):
            self.attach('/System/Volumes/'+name, 'OS', self.expect(path, 'Data', DIR, follow=False), firm=True)

    def show_preboot(self):
        self.expect('/private/var', 'Data', DIR)
        data = self.trees['Data']
        for path in ('/private/var/ngpu', SCRATCH, SCRATCH+'/Cryptexes', SCRATCH+'/Cryptexes/OS',
                     SCRATCH+'/Cryptexes/OS/System', SCRATCH+'/Cryptexes/OS/usr'):
            data.add(path)
        self.attach(PREBOOT, 'OS', Node('Preboot', self.expect(SCRATCH, 'Data', DIR).inode, DIR))

    def bind_system(self):
        for path in ('/System', '/usr'):
            directory = self.expect(path, 'SystemOS', DIR, follow=False)
            self.attach(POINT+'/OS'+path, 'Preboot', Node('Bound', directory.inode, DIR))

    def attach_app(self):
        self.expect(POINT, 'Preboot', DIR)
        self.trees['Data'].add(SCRATCH+'/Cryptexes/App')
        self.attach(POINT+'/App', 'Preboot', Node('App', self.trees['App'].root, DIR))
