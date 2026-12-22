"""Offline two-core Denali topology controls. Reports only; emits no field ADT or EFI."""
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
import tomllib

import adt
import denali_prevm_bounds as bounds
import denali_single
from denali_shadow_stage import OMIT, encode
from r0 import require
from sources import ROOT
from span_image import property_offset

PAIRS = {1: 'same-cluster', 4: 'cross-cluster'}
FIELD_BASE = ROOT/'build/vm-live-_6ig91j0/unixnu.toml'


def boot_args(config):
    """Describe the reviewed pair profile; never modify or generate a loader config."""
    entries = config.get('entry')
    require(isinstance(entries, list) and len(entries) == 1 and entries[0].get('type') == 'xnu' and
            entries[0].get('args') == 'window-auto=0', 'reviewed single-core boot args changed')
    # The exact two CPUs are selected by the ADT. A cpus/cpumask override
    # activates XNU's topology-modified path and is not part of this test.
    # Initial self-IPI lets XNU's real handler clear SIGPdisabled; don't
    # replace it with a software flag or count it as cross-core delivery.
    return {'baseline': entries[0]['args'],
            'required_pair_args': 'window-auto=0 armcpu-self-ipi=1 armcpu-spi-ipi=0 smp-gic=0',
            'cpu_selection': 'exact ADT members; no cpus/cpumask override', 'emit_field_config': False}


def validate(single, full, projected, secondary):
    require(secondary in PAIRS, 'only the two reviewed topology controls are allowed')
    denali_single.validate_full(full)
    path = f'/cpus/cpu{secondary}'
    require(all(single[k] == full[k] for k in ('/cpus/cpu0', '/arm-io/intc')) and
            {k for k in single if k.startswith('/cpus/')} == {'/cpus/cpu0'} and '/psci' not in single,
            'reference CPU0, GIC, or single-core topology drift')
    require(projected == single | {path: full[path], '/psci': full['/psci']},
            'two-core variant changes more than the selected secondary and PSCI')
    chosen = projected['/chosen']
    for key in OMIT:
        require(key not in chosen and key not in projected['/chosen/memory-map'], 'unexpected loader ownership property')
    require(projected['/chosen/memory-map']['TrustCache'] == bytes(16), 'changed TrustCache placeholder')
    aff, = struct.unpack('<I', projected[path]['reg'])
    return {'kind': PAIRS[secondary], 'cpu_names': ['cpu0', f'cpu{secondary}'], 'secondary_affinity': aff,
            'psci_conduit': 'smc', 'runtime_qualified': False}


def main():
    require(os.geteuid() != 0 and len(os.sys.argv) == 1, 'non-root and no input paths')
    baseline = ROOT/'build/c2-dry-f_e41byx/c2.macho.adt'
    single = adt.decode(bounds.field_adt(baseline.read_bytes()))
    with tempfile.TemporaryDirectory(prefix='denali-smp-pairs-') as path:
        _, full = denali_single.full_projection(Path(path))
    full = adt.decode(full)
    result = []
    for cpu in PAIRS:
        key = f'/cpus/cpu{cpu}'
        projection = single | {key: full[key], '/psci': full['/psci']}
        blob = encode(projection)
        row = validate(single, full, adt.decode(blob), cpu)
        require(all(k.encode().ljust(32, b'\0') not in blob for k in OMIT), 'unsafe loader property in serialized tree')
        offsets = {key: property_offset(blob, key, width) for key, width in (
            ('dram-base', 8), ('dram-size', 8), ('darwinboot-memory-size', 8), ('TrustCache', 16))}
        require(offsets == {'dram-base': 700, 'dram-size': 744, 'darwinboot-memory-size': 9136, 'TrustCache': 10296},
                'unexpected header layout for topology-only substitution')
        row.update(normalized_tree_sha256=hashlib.sha256(blob).hexdigest(), tree_bytes=len(blob),
                   tree_allocation_bytes=(len(blob)+4095)&-4096, property_offsets=offsets)
        result.append(row)
    print(json.dumps({'scope': 'Host-only, normalized zero-entropy templates; no usable field payload emitted',
                      'boot_args_contract': boot_args(tomllib.loads(FIELD_BASE.read_text())),
                      'controls': result}, indent=2))


if __name__ == '__main__':
    main()
