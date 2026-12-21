"""Open the three fixed RAW inputs for read-only layout checks. No mounts, arbitrary paths or extracted files."""
import hashlib
import json
import os
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

import boot_view
import canonical_db
import collection
import cryptex
import os_catalog
import os_startup
import os_volume
import restore_member as archive
import runtime
import triad_fixture as fixed
import volume_auth
import volume_files
import volume_seal
import volumes
from r0 import require, toml


class Source:
    def __init__(self, label, read, dirs, catalog, runs):
        self.label, self.read, self.catalog, self.runs = label, read, catalog, runs
        self.tree = boot_view.catalog_tree(dirs, catalog)
        self.decode = os_startup.decoder() if label == 'OS' else volume_files.decoder()

    def logical(self, inode):
        """A fresh, bounded, page-verified iterator for a non-inline regular file."""
        raw = self.catalog.inodes[inode]
        require(raw[81] >> 4 == boot_view.REG, 'expected regular file')
        kind, stream, stored, allocation, size = volume_files.file_info(raw, self.catalog.attrs.get(inode, {}),
                                                                       os_volume=self.label == 'OS')
        require(kind in ('lzvn', 'lzbitmap', 'plain') and stream in self.runs and size, 'unsupported comparison stream')
        runs = canonical_db.data_runs(self.read, self.runs[stream], kind, stored, allocation)
        parts = volume_files.chunks(self.read, runs, stored, size, self.decode if kind != 'plain' else None, lzvn=kind == 'lzvn')
        return size, parts

    def fingerprint(self, inode):
        size, blocks = self.logical(inode)
        total, digest = 0, hashlib.sha256()
        for block in blocks:
            total += len(block)
            digest.update(block)
        require(total == size, 'short comparison file')
        return total, digest.digest()


def verified(label, file, table, identity, expected, report):
    read = volume_seal.page_reader(file, table)
    if label == 'OS':
        catalog, apfs = os_catalog.inspect(read, identity)
        samples = os_startup.Samples(catalog, read)
        require(apfs == report['apfs'] and samples.inspect() == report['layout'] and
                all(row == report['files'][path] for path, row in samples.samples.items()), 'changed lower catalog or layout')
        return Source(label, read, catalog.dirs, catalog, catalog.runs)
    apfs, dirs, catalog, extents = volume_seal.verified_catalog(file, table, label, identity, expected)
    require(apfs == report['apfs'], 'changed auxiliary catalog: '+label)
    runs, _ = volume_files.extent_index(extents, len(table)//32)
    return Source(label, read, dirs, catalog, runs)


@contextmanager
def catalogs(headers, records):
    """Hold all three checked inodes until after the last lookup; verify each complete policy sequentially."""
    cache = volumes.ARTIFACTS
    require(os.geteuid() and cache.resolve(strict=True) == cache and tuple(headers) == fixed.LABELS, 'fixed private inputs only')
    archive.room(cache, 1536 << 20)
    profile = toml(collection.PROFILE)
    metadata, roots = volume_auth.audit(profile, False)
    lower = json.loads(os_volume.EVIDENCE.read_text())
    aux = json.loads(cryptex.EVIDENCE.read_text())
    require(metadata == aux['metadata'] and lower['metadata_sha256'] == {s: metadata[s]['sha256'] for s in ('OS', 'Canonical')},
            'wrong volume metadata')
    with ExitStack() as stack, tempfile.TemporaryDirectory(dir=cache, prefix='catalogs-') as work:
        tmp = Path(work)
        lib, provider = runtime.host_provider(tmp)
        signed, anchor = runtime.reference_headers(lib)
        require(all(rep['provider'] == provider and rep['reference_anchor_sha256'] == anchor for rep in (lower, aux)),
                'wrong original provider or anchor')
        sources = {}
        for label, path, size in zip(fixed.LABELS, fixed.IMAGES, fixed.SIZES, strict=True):
            archive.room(cache, 768 << 20)
            record = records[label]
            modes = cryptex.APP_MODES if label == 'App' else (0o400,)
            file = stack.enter_context(archive.checked_file(path, size, modes))
            result, artifacts = cryptex.verified_blocks(tmp, profile, lib, signed, label, path, file)
            require(result == {k: v for k, v in record.items() if k != 'apfs'} and result['table_sha256'] ==
                    headers[label][88:120].hex(), 'changed block report: '+label)
            cryptex.policies(tmp, artifacts, False, os_volume=label == 'OS')
            table = artifacts[label+'.vroot']
            del artifacts
            sources[label] = verified(label, file, table, headers[label][40:56], roots[label], lower if label == 'OS' else record)
            print('catalog:', label, len(sources[label].tree.dirs), 'names including internal entries')
        archive.room(cache, 512 << 20)
        yield sources
        archive.room(cache, 128 << 20)
