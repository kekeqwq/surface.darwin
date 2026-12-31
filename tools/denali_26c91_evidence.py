"""Release inputs verified locally. Publish digests and prelink status only."""
import json
from pathlib import Path

import denali_26c91 as release
import denali_26c91_images as images
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

FAIL = ROOT/'build/release-26c91-tsli9htl/denali-vm-split-tcg-fileset/failed.json'


def qualification():
    spec, kc, items = release.inputs()
    report = json.loads(FAIL.read_bytes())
    require(report['inputs']['kernelcache_sha256'] == sha(kc) == spec['kernelcache_sha256'] and
            not report['stubbed'] and not any(report[k] for k in
            ('loadable', 'candidate_written', 'runtime_qualified', 'mapping_complete')),
            'other failed build')
    missing = {provider: sum(sites.values()) for provider, sites in report['missing'].items()}
    require(missing == {'com.apple.driver.AppleMobileFileIntegrity': 3,
                        'com.apple.driver.FairPlayIOKit': 2}, 'different ABI result')
    files = {}
    for key in (images.APP, images.SYSTEM, 'OS'):
        path = images.BASE/(items[key]['path'] if key == images.APP else images.LABELS[key]+'.raw.dmg')
        if key == 'OS' and not path.exists():
            continue
        files[key] = images.verify(path, items[key])
    return {
        'version': images.VERSION, 'build': images.BUILD, 'source': images.URL,
        'identity': 'Customer Erase Install (IPSW)',
        'product': release.profile()['ipsw']['product'],
        'device_class': release.profile()['ipsw']['device_class'],
        'manifest_sha256': images.PLIST, 'member_index_sha256': images.INDEX,
        'input_sha256': release.PINS, 'kernelcache_sha256': sha(kc),
        'images_compared_to_manifest_sha384': files,
        'earlier_compatibility_attempt': {
            'native_sha256': report['inputs']['native_sha256'],
            'matching_version_profile': False, 'unresolved_references': missing,
            'candidate_written': False, 'loadable': False, 'stubbed': 0},
        'deployed_to_surface': False, 'installed': False, 'boot_verified': False}


if __name__ == '__main__':
    result = qualification()
    suffix = '-images' if 'OS' in result['images_compared_to_manifest_sha384'] else ''
    record(ROOT/('evidence/denali-26c91'+suffix+'.json'), result)
