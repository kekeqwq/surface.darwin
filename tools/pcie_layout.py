"""Cross-check fixed public Linux DTS and SP11 source for the PCIe6a DMA knowledge boundary.

Offline. Parses only three pinned cached public source files and the pinned SP11 checkout.
Does not use /sys, a physical or guest device, an ACPI dump, or firmware services.
"""
import argparse
import hashlib
import json
import os
import re

from r0 import require, sha
from sources import ROOT, check

REVISION = 'b6a9fa34ce4187cb69d3c588a4bbffc31ce5db8f'
CACHE = ROOT/'build'/('pcie-linux-'+REVISION[:8])
EVIDENCE = ROOT/'evidence/pcie-layout.json'
PINS = {
    'hamoa.dtsi': 'd5bb1f7ce37c721d75fb5b4cffc8f58bed4d3ef9786a231a0deca05e917529e0',
    'x1-microsoft-denali.dtsi': 'afbea2d7b48c1725b34a742b4c34432015ac237e6c390e94458551fb4213a239',
    'x1e80100-microsoft-denali-oled.dts': 'd936576f711043f1407a5319bcfa9135d4e64b31fd64bed9d0d5b72443a40ed3',
}
SELECT = ('parf', 'dbi', 'elbi', 'atu', 'config', 'mhi')


def source(path):
    require(path.parent == CACHE and path.resolve(strict=True) == path and path.is_file() and
            0 < path.stat().st_size < 400000, 'unexpected public DTS file')
    with path.open('rb') as file:
        data = file.read(400000)
    require(hashlib.sha256(data).hexdigest() == PINS[path.name] and len(data) < 400000, 'unrecognized public DTS content')
    return data.decode('utf-8')


def node(text, label):
    keys = list(re.finditer(r'^\s*'+re.escape(label)+r'\s*\{', text, re.MULTILINE))
    require(len(keys) == 1, 'missing or ambiguous node: '+label)
    i = keys[0].end()
    depth = 1
    # Fixed DTS source only. Strip comments before finding node bounds.
    for j, char in enumerate(text[i:], i):
        depth += (char == '{') - (char == '}')
        if not depth:
            require(text[j+1:j+2] == ';', 'unterminated node')
            return text[i:j]
    raise ValueError('missing closing node: '+label)


def prop(text, key):
    values = re.findall(r'^\s*'+re.escape(key)+r'\s*=\s*([^;]+);', text, re.MULTILINE)
    require(len(values) == 1, 'missing or ambiguous property: '+key)
    return values[0]


def registers(text):
    reg = prop(text, 'reg')
    groups = re.findall(r'<((?:\s*(?:0x[0-9a-f]+|[0-9]+)\s*){4})>', reg)
    require(groups and re.sub(r'<[^<>]+>|,|\s', '', reg) == '' and reg.count('<') == len(groups), 'malformed reg cells')
    out = []
    for row in groups:
        hi, lo, length_hi, length_lo = (int(n, 0) for n in row.split())
        require(all(0 <= n < 1 << 32 for n in (hi, lo, length_hi, length_lo)), '32-bit cell overflow')
        base, size = hi << 32 | lo, length_hi << 32 | length_lo
        require(0 < size < (1 << 64)-base, 'invalid resource extent')
        out.append((base, size))
    return out


def validate(hamoa, denali, oled, board, constants):
    h, d, o, b = (re.sub(r'/\*.*?\*/|//[^\n]*', '', text, flags=re.DOTALL) for text in (hamoa, denali, oled, board))
    root = node(h, 'pcie6a: pcie@1bf8000').split('pcie6a_port0:')[0]
    iommu = node(h, 'pcie_smmu: iommu@15400000')
    overlays = (node(d, '&pcie6a'), node(d, '&pcie6a_phy'))
    nvme = node(b, 'pcie6a_nvme: pcie-ecam@70000000')
    vendor_smmu = node(b, 'pcie_smmu: iommu@15400000')
    names = tuple(re.findall(r'"([a-z]+)"', prop(root, 'reg-names')))
    regions = registers(root)
    require(names == SELECT and len(regions) == len(names) and prop(root, 'linux,pci-domain') == '<6>' and
            prop(nvme, 'linux,pci-domain') == '<6>' and prop(root, 'bus-range') == '<0x00 0xff>' and
            prop(root, 'num-lanes') == '<4>' and prop(root, 'status') == '"disabled"' and
            all(prop(x, 'status') == '"okay"' for x in overlays) and '#include "x1-microsoft-denali.dtsi"' in o and
            'microsoft,denali-oled' in o, 'unexpected Linux/SP11 PCIe6a identity or board enablement')
    overlay = node(d, '&pcie6a_port0')
    require(prop(overlay, 'reset-gpios') == '<&tlmm 152 GPIO_ACTIVE_LOW>' and
            prop(overlay, 'wake-gpios') == '<&tlmm 154 GPIO_ACTIVE_LOW>', 'board-specific endpoint wiring')
    dbi, elbi, atu, config = (regions[names.index(k)] for k in ('dbi', 'elbi', 'atu', 'config'))
    (ecam,) = registers(nvme)
    require(ecam == (0x70000000, 0x200000) and dbi == (ecam[0], 0xf20) and elbi == (ecam[0]+0xf40, 0xa8) and
            atu == (ecam[0]+0x1000, 0x1000) and config == (ecam[0]+0x100000, 0x100000) and
            prop(nvme, 'status') == '"disabled"', 'DBI/ELBI/ATU/config are not a simple ECAM view')
    require(prop(iommu, 'status') == '"reserved"' and prop(vendor_smmu, 'status') == '"disabled"' and
            registers(iommu) == registers(vendor_smmu) == [(0x15400000, 0x80000)] and
            not re.search(r'\b(?:iommus|iommu-map(?:-mask)?|dma-ranges)\b', root+'\n'.join(overlays)) and
            re.search(r'^\s*dma-coherent;', root, re.MULTILINE) and 'Controlled by Gunyah.' in hamoa, 'unexpected DMA context')
    msi = re.fullmatch(r'<0x0 &gic_its (0x[0-9a-f]+) (0x[0-9a-f]+)>', prop(root, 'msi-map'))
    require(msi is not None and tuple(int(s, 0) for s in msi.groups()) == (0xe0000, 0x10000) and
            len(re.findall(r'^#define SP11_NVME_STREAM_ID_BASE\s+UINT32_C\(0x00060000\)$', constants, re.MULTILINE)) == 1,
            'changed ITS map or vendor stream claim')
    return {'linux_split_windows': dict(zip(names, (size for _, size in regions), strict=True)),
            'linux_config_span_bytes': config[1], 'vendor_ecam_bytes': ecam[1], 'linux_segment': 6,
            'linux_phy_and_port_enabled_by_board': True, 'linux_dma_coherent_annotated': True,
            'linux_iommu_map_present_for_port': False, 'linux_dma_ranges_present_for_port': False,
            'linux_pcie_smmu_status': 'reserved', 'vendor_pcie_smmu_status': 'disabled',
            'its_base_distinct_from_vendor_stream_base': int(msi[1], 0) != 0x60000,
            'stream_id_verified': False, 'device_mapping_verified': False, 'old_dma_drained': False}


def audit():
    sp = check('sp11')/'unixnu/sp11'
    linux = [source(CACHE/name) for name in PINS]
    board, header = sp/'dts/sp11_denali.dts', sp/'include/sp11_hw_map.h'
    return {'scope': 'Pinned DTS source only, not the effective DT or a Surface firmware observation.',
            'linux_revision': REVISION, 'linux_inputs': PINS,
            'sp11_inputs': {p.name: sha(p) for p in (board, header)},
            **validate(*linux, board.read_text(), header.read_text())}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    require(os.geteuid() != 0 and EVIDENCE.resolve() == EVIDENCE and
            not (args.record and os.path.lexists(EVIDENCE)), 'local non-overwriting audit only')
    data = (json.dumps(audit(), indent=2, sort_keys=True)+'\n').encode()
    if args.record:
        with EVIDENCE.open('xb') as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
    require(EVIDENCE.read_bytes() == data, 'PCIe layout evidence drift')
    print('PASS: documented PCIe6a windows differ; Linux labels its SMMU reserved; no device DMA ownership established')


if __name__ == '__main__':
    main()
