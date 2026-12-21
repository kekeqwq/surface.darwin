"""OS only: verify the original image, reference block policy, current APFS trees and startup samples on the host."""
import argparse
import json
import os
import sys
import tempfile
import uuid
from pathlib import Path

import collection
import cryptex
import os_canonical
import os_catalog
import os_codes
import os_spool
import os_startup
import restore_member as archive
import runtime
import volume_auth
import volume_seal
import volumes
from r0 import CORE, require, sha, toml
from sources import ROOT, check

EVIDENCE = ROOT/'evidence/OS-volume.json'


def inspect(file, table, identity, *, canonical=False):
    require(len(table) == os_catalog.COUNT*32, 'OS table length')
    read = volume_seal.page_reader(file, table)
    catalog, apfs = os_catalog.inspect(read, identity)
    samples = os_startup.Samples(catalog, read)
    layout = samples.inspect()
    programs = os_codes.inspect(samples)
    require(len(samples.samples) == 16 and len(programs) == 6, 'OS sample coverage')
    result = {'apfs': apfs, 'layout': layout, 'files': samples.samples, 'chunks': dict(samples.totals), 'programs': programs}
    if canonical:
        result['canonical'] = os_canonical.verify(catalog, read)
    return result


def audit(profile, prepare, *, canonical=False):
    require(not (canonical and prepare), 'canonical audit uses the existing verified OS policy only')
    cache = volumes.ARTIFACTS
    require(os.geteuid() != 0 and cache.resolve(strict=True) == cache and os_spool.RAW.parent == cache, 'OS cache or user')
    archive.room(cache, (1280 if canonical else 768 if prepare else 512) << 20)
    item = volumes.metadata(profile, False)['OS']
    metadata, _ = volume_auth.audit(profile, False)
    identity = uuid.UUID(profile['root']['os_volume_uuid']).bytes
    with tempfile.TemporaryDirectory(dir=cache, prefix='os-block-') as work:
        tmp = Path(work)
        lib, provider = runtime.host_provider(tmp)
        signed, anchor = runtime.reference_headers(lib)
        require(signed['OS']['image_bytes'] == os_spool.LENGTH == os_catalog.COUNT*4096, 'OS image size')
        with archive.checked_file(os_spool.RAW, os_spool.LENGTH) as file:
            result, artifacts = cryptex.verified_blocks(tmp, profile, lib, signed, 'OS', os_spool.RAW, file)
            exported = os_spool.description(item, result['image_and_erase_sha384'])
            require(result['image_sha256'] == exported['image_sha256'] and
                    os_spool.REPORT.read_text() == json.dumps(exported, sort_keys=True, indent=2)+'\n', 'OS export mismatch')
            archive.room(cache, 128 << 20)
            report = inspect(file, artifacts['OS.vroot'], identity, canonical=canonical)
        cryptex.policies(tmp, artifacts, prepare, os_volume=True)
        archive.room(cache, 0)
    return {'build': collection.CACHE.name, 'host_only': True, 'image': result, **report,
            'provider': provider, 'reference_anchor_sha256': anchor,
            'upstream_verifier_sha256': sha(check('VerifiedRoot')/'tools/verify_image.py'),
            'static_cache_sha256': collection.MEMBERS['StaticTrustCache'][1], 'export_sha256': sha(os_spool.REPORT),
            'metadata_sha256': {label: metadata[label]['sha256'] for label in ('OS', 'Canonical')},
            'personalized_seal_verified': False, 'boot_root_authenticated': False, 'cms_verified': False, 'userspace': False,
            'scope': 'Fixed OS RAW only. Reference RSA and all blocks, current catalog and extent ownership, selected files, '
                     'arm64e CodeDirectory slots and static cache membership. No mounted volume, canonical reconstruction, '
                     'CMS verification, AMFI decision, personalization, installation authorization or execution.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', action='store_true', help='publish missing OS table and policy after full verification')
    parser.add_argument('--canonical', action='store_true', help='also verify all external file digests, never change OS-volume.json')
    parser.add_argument('--record', action='store_true', help='record a complete fresh host verification')
    args = parser.parse_args()
    for name in ('core', 'sheng', 'VerifiedRoot'):
        check(name)
    sys.path.insert(0, str(CORE/'scripts'))
    report = audit(toml(collection.PROFILE), args.prepare, canonical=args.canonical)
    extended = report.pop('canonical') if args.canonical else None
    text = json.dumps(report, sort_keys=True, indent=2)+'\n'
    if args.record and not args.canonical:
        EVIDENCE.write_text(text)
    require(EVIDENCE.read_text() == text, 'OS volume evidence drift')
    if args.canonical:
        extended.update(build=report['build'], os_volume_sha256=sha(EVIDENCE))
        text = json.dumps(extended, sort_keys=True, indent=2)+'\n'
        if args.record:
            os_canonical.EVIDENCE.write_text(text)
        require(os_canonical.EVIDENCE.read_text() == text, 'OS canonical evidence drift')
        print('PASS: canonical restore metadata:', extended['file_digests'], 'no seal or boot authorization')
    print('PASS: OS', report['image']['blocks_verified_c'], 'blocks,', report['apfs']['metadata_tree_records'],
          'catalog entries,', len(report['files']), 'files,', len(report['programs']), 'arm64e CodeDirectories; unsealed, host only')


if __name__ == '__main__':
    main()
