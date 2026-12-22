from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from install_data_host import group_identity, seed_inventory, seed_summary


class GroupIdentity(unittest.TestCase):
    def test_readback_matches_exact_members(self):
        records = [{'Role': 'Data', 'DiskUUID': 'data'}, {'Role': 'System', 'DiskUUID': 'system'}]
        self.assertEqual(group_identity({'APFSVolumeGroupUUID': 'data', 'Volumes': records},
                                        {'D': 'data', 'S': 'system'}), 'data')
        for volumes in (records[:1], records+[records[0]], records[::-1][:1]+[{'Role': 'Data', 'DiskUUID': 'foreign'}]):
            with self.assertRaises(ValueError):
                group_identity({'APFSVolumeGroupUUID': 'data', 'Volumes': volumes}, {'D': 'data', 'S': 'system'})

    def test_seed_does_not_follow_links_or_accept_nonempty_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root/'dir').mkdir()
            (root/'dir/empty').touch()
            (root/'alias').symlink_to('dir', target_is_directory=True)
            self.assertEqual(seed_inventory(root), [('alias', 'link', 'dir'), ('dir', 'dir', ''), ('dir/empty', 'empty', '')])
            original = seed_summary(seed_inventory(root))
            (root/'alias').unlink()
            (root/'alias').symlink_to('missing')
            self.assertNotEqual(original['namespace_sha256'], seed_summary(seed_inventory(root))['namespace_sha256'])
            (root/'dir/empty').write_bytes(b'changed')
            with self.assertRaises(ValueError):
                seed_inventory(root)
