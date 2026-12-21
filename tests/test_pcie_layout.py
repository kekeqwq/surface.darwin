"""Small synthetic controls for the source-only PCIe topology comparison."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import pcie_layout as p

SOC = '''
pcie6a: pcie@1bf8000 {
  reg = <0 0x1bf8000 0 0x3000>, <0 0x70000000 0 0xf20>,
        <0 0x70000f40 0 0xa8>, <0 0x70001000 0 0x1000>,
        <0 0x70100000 0 0x100000>, <0 0x1bfb000 0 0x1000>;
  reg-names = "parf", "dbi", "elbi", "atu", "config", "mhi";
  linux,pci-domain = <6>;
  bus-range = <0x00 0xff>;
  num-lanes = <4>;
  dma-coherent;
  msi-map = <0x0 &gic_its 0xe0000 0x10000>;
  status = "disabled";
  pcie6a_port0: pcie@0 {
    reg = <0 0 0 0 0>;
  };
};
pcie_smmu: iommu@15400000 {
  reg = <0 0x15400000 0 0x80000>;
  status = "reserved"; /* Controlled by Gunyah. */
};
'''
DENALI = '''
&pcie6a {
  status = "okay";
};
&pcie6a_phy {
  status = "okay";
};
&pcie6a_port0 {
  reset-gpios = <&tlmm 152 GPIO_ACTIVE_LOW>;
  wake-gpios = <&tlmm 154 GPIO_ACTIVE_LOW>;
};
'''
OLED = '#include "x1-microsoft-denali.dtsi"\n/ { compatible = "microsoft,denali-oled"; };'
VENDOR = '''
pcie6a_nvme: pcie-ecam@70000000 {
  reg = <0 0x70000000 0 0x200000>;
  linux,pci-domain = <6>;
  status = "disabled";
};
pcie_smmu: iommu@15400000 {
  reg = <0 0x15400000 0 0x80000>;
  status = "disabled";
};
'''
CLAIM = '#define SP11_NVME_STREAM_ID_BASE     UINT32_C(0x00060000)'


class Layout(unittest.TestCase):
    def test_compare_for_reference_not_runtime(self):
        result = p.validate(SOC, DENALI, OLED, VENDOR, CLAIM)
        self.assertEqual(result['linux_split_windows'],
                         {'parf': 12288, 'dbi': 3872, 'elbi': 168, 'atu': 4096, 'config': 1048576, 'mhi': 4096})
        self.assertTrue(result['its_base_distinct_from_vendor_stream_base'])
        self.assertEqual(result['linux_pcie_smmu_status'], 'reserved')
        self.assertEqual(result['vendor_pcie_smmu_status'], 'disabled')
        self.assertFalse(result['device_mapping_verified'] or result['old_dma_drained'] or result['stream_id_verified'])

    def test_conflicting_source_data_fails(self):
        for a, old, new in ((0, '"elbi", "atu"', '"atu", "elbi"'), (0, '0x100000>', '0x200000>'),
                            (0, 'status = "reserved"', 'status = "okay"'), (0, 'dma-coherent;', 'dma-ranges = <0>;'),
                            (0, 'dma-coherent;', 'dma-coherent;\n  iommu-map = <0 &pcie_smmu 0 1>;'),
                            (0, '0xe0000', '0x60000'), (1, '"okay"', '"disabled"'),
                            (1, '152 GPIO_ACTIVE_LOW', '152 GPIO_ACTIVE_HIGH'), (2, 'denali-oled', 'denali-lcd'),
                            (3, '0x200000', '0x100000'), (4, '0x00060000', '0x000e0000')):
            data = [SOC, DENALI, OLED, VENDOR, CLAIM]
            changed = data[a].replace(old, new, 1)
            self.assertNotEqual(changed, data[a])
            data[a] = changed
            with self.subTest(index=a, field=old), self.assertRaises(ValueError):
                p.validate(*data)

    def test_fixed_parser_no_unknown_cells(self):
        for row in ('<0 &alias 0 0x100>', '<0 1 0 0>, <0 1 0 1>', '<0 1 0 1 x>', '<0x100000000 0 0 1>',
                    '<0xffffffff 0xffffffff 0 1>', '<0 1 0 1> junk'):
            with self.subTest(row=row), self.assertRaises(ValueError):
                p.registers('reg = '+row+';')
        self.assertEqual(p.registers('reg = <1 0 0 256>;'), [(1 << 32, 256)])

    def test_duplicate_node_property_or_unclosed_tree_fails(self):
        for bad in (SOC+SOC, SOC.replace('num-lanes = <4>;', 'num-lanes = <4>;\n  num-lanes = <4>;'),
                    SOC.replace('};', '}', 2)):
            with self.assertRaises(ValueError):
                p.validate(bad, DENALI, OLED, VENDOR, CLAIM)


if __name__ == '__main__':
    unittest.main()
