"""Exercise the actual probe behind an instrumented mock, never a disk device."""
import os
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from test_disk import Part, denali, fixture, flip, guid, snapshot

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from host import CFLAGS


def window():
    return fixture().geometry, (Part(1, guid(107), guid(7), 32768, 65535, 'C2Root'),)


class ReadOnly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        cls.binary = Path(work.name) / 'ro'
        cc = os.environ.get('CC', '/usr/bin/clang' if sys.platform == 'darwin' else 'cc')
        cls.root_binary = Path(work.name) / 'window'
        for path, flags in [(cls.binary, []), (cls.root_binary, ['-DDENALI_TCG_ROOT=1'])]:
            subprocess.run([cc, *CFLAGS, *flags, '-I', ROOT/'probe', ROOT/'tests/nvme_ro.c', ROOT/'probe/nvme_ro.c',
                            '-o', path], check=True, timeout=30)

    def scan(self, media, count=0, status=0):
        g = media.geometry
        subprocess.run([self.binary, str(g.block), str(g.lbas), str(status), str(count)],
                       input=media.primary+media.backup, check=True, timeout=10)

    def test_geometry_commands_failure_and_quarantine(self):
        self.scan(snapshot(*denali()), 2)
        for b in (512, 4096):
            plan = fixture(b)
            self.scan(snapshot(plan.geometry, plan.parts), 7)

    def test_bad_headers_and_tables(self):
        g, parts = denali()
        m = snapshot(g, parts)
        for bad in [replace(m, primary=flip(m.primary, 16)), replace(m, backup=flip(m.backup, -1)),
                    replace(m, backup=snapshot(replace(g, guid=guid(92)), parts).backup)]:
            self.scan(bad, status=8)
        for bad in [replace(m, primary=flip(m.primary, 512)), replace(m, backup=flip(m.backup, 20)),
                    replace(m, backup=snapshot(g, parts[:1]).backup)]:
            self.scan(bad, status=9)

    def test_window_wrap_shutdown_identity_and_range(self):
        g, (p,) = window()

        def exercise(media, status):
            subprocess.run([self.root_binary, '512', str(g.lbas), str(status), '0'],
                           input=media.primary+media.backup, check=True, timeout=10)

        exercise(snapshot(g, (p,)), 0)
        for changes in [{'guid': guid(8)}, {'kind': guid(108)}, {'name': 'C2Root '}, {'attributes': 1},
                        {'number': 2}, {'first': 32760}, {'last': 65543}]:
            exercise(snapshot(g, (replace(p, **changes),)), 10)
        exercise(snapshot(replace(g, guid=guid(991)), (p,)), 10)
        exercise(snapshot(g, (p, replace(p, number=2, guid=guid(8), first=8*16, last=8*17-1))), 10)
        exercise(snapshot(g, fixture().parts), 10)
        exercise(snapshot(*denali()), 8)

    def test_all_128_entries(self):
        plan = fixture()
        g = plan.geometry
        extra = Part(128, guid(93), guid(128), 65536, 65543, 'synthetic')
        self.scan(snapshot(g, (*plan.parts, extra)), 8)
        for invalid in [replace(extra, first=65535), replace(extra, last=g.lbas-1),
                        replace(extra, guid=guid(1)), replace(extra, guid=g.guid), replace(extra, kind=bytes(16))]:
            self.scan(snapshot(g, (*plan.parts, invalid)), status=10)
