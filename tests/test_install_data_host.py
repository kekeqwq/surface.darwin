from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from install_data_host import group_identity


class GroupIdentity(unittest.TestCase):
    def test_readback_matches_exact_members(self):
        records = [{'Role': 'Data', 'DiskUUID': 'data'}, {'Role': 'System', 'DiskUUID': 'system'}]
        self.assertEqual(group_identity({'APFSVolumeGroupUUID': 'data', 'Volumes': records},
                                        {'D': 'data', 'S': 'system'}), 'data')
        for volumes in (records[:1], records+[records[0]], records[::-1][:1]+[{'Role': 'Data', 'DiskUUID': 'foreign'}]):
            with self.assertRaises(ValueError):
                group_identity({'APFSVolumeGroupUUID': 'data', 'Volumes': volumes}, {'D': 'data', 'S': 'system'})
