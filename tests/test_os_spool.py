"""Exercise OS export bounds without downloading an archive, launching diskutil or allocating a disk image."""
import hashlib
import io
import os
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import os_spool as s


class Spool(unittest.TestCase):
    def test_stored_member_and_neighbor(self):
        class Stream:
            def seek(self, offset):
                self.at = offset

            def tell(self):
                return self.at

            def read(self, n):
                self.at += n
                return self.header[:n]
        source = Stream()
        source.header = s.local_header()
        self.assertEqual((len(source.header), s.OFFSET+len(source.header)), (71, 4790822099))
        entry = SimpleNamespace(header_offset=s.OFFSET, CRC=s.CRC, flag_bits=0, compress_type=0,
                                file_size=s.STORED, compress_size=s.STORED)
        neighbor = SimpleNamespace(header_offset=4790822099+s.STORED)
        z = SimpleNamespace(getinfo={s.NAME: entry}.__getitem__, infolist=lambda: [entry, neighbor])
        src = SimpleNamespace(zip=z, stream=source)
        with patch.object(s.volume_auth, 'identities') as ids:
            self.assertIs(s.member(src), entry)
            ids.assert_called_once_with(src)
            for target, field in [(entry, 'flag_bits'), (entry, 'CRC'), (entry, 'file_size'), (entry, 'compress_type'),
                                  (entry, 'header_offset'), (neighbor, 'header_offset')]:
                with patch.object(target, field, getattr(target, field)+1), self.assertRaises(ValueError):
                    s.member(src)
            source.header = source.header[:-1]+b'!'
            with self.assertRaises(ValueError):
                s.member(src)

    def test_independent_ranges(self):
        data = b'AEA1'+bytes(range(255))
        idx = hashlib.sha256(b''.join(hashlib.sha256(data[i:i+16]).digest() for i in range(0, len(data), 16))).hexdigest()
        with patch.multiple(s, STORED=len(data), QUANTUM=16, INDEX_256=idx, STORED_256=hashlib.sha256(data).hexdigest(),
                            STORED_384=hashlib.sha384(data).hexdigest(), CRC=zlib.crc32(data)):
            s.readback(io.BytesIO(data))
            for bad in (b'BAD!'+data[4:], data[:-1], data+b'!', data[:17]+b'!'+data[18:]):
                with self.assertRaises(ValueError):
                    s.readback(io.BytesIO(bad))
            with patch.object(s, 'INDEX_256', '0'*64), self.assertRaises(ValueError):
                s.readback(io.BytesIO(data))

    def test_progress_and_conservative_window(self):
        self.assertIsNone(s.progress(b'\r[10% comp'))
        self.assertEqual(s.progress(b'[42% completed][43% completed][42% completed]'), 43)
        for log in (b'[101% completed]', b'[50% completed][48% completed]', b'[100% completed][99% completed]',
                    bytes(32769)):
            with self.assertRaises(ValueError):
                s.progress(log)
        last = s.QUANTUM
        for p in range(101):
            end = s.retire_limit(p)
            self.assertTrue(last <= end < s.STORED and end % s.QUANTUM == 0)
            left = s.STORED-end
            if end > s.QUANTUM:
                self.assertGreaterEqual(left-s.PAD, (s.LENGTH*(100-p)+99)//100)
            self.assertLess(s.LENGTH*p//100+left+s.QUANTUM, s.LENGTH+(640 << 20))
            last = end
        self.assertEqual(last, s.retire_limit(98))
        for p in (-1, 101, 10.1, True):
            with self.assertRaises(ValueError):
                s.retire_limit(p)

    def test_only_exclusive_spool(self):
        with tempfile.TemporaryDirectory() as root, patch.multiple(s, ARTIFACTS=Path(root).resolve(), STORED=5, LENGTH=5):
            folder = s.ARTIFACTS/'os-export-test'
            folder.mkdir(mode=0o700)
            slot = folder/s.SLOT
            dest = folder/s.RAW.name
            with slot.open('x+b') as scratch:
                fd = scratch.fileno()
                fresh = os.fstat(fd)
                scratch.write(b'cache')
                scratch.flush()
                slot.chmod(0o600)
                s.cache_identity(folder, fd, fresh)
                os.link(slot, dest)
                with self.assertRaises(ValueError):
                    s.cache_identity(folder, fd, fresh)
                with self.assertRaises(ValueError):
                    s.output(folder, fresh)
                dest.unlink()
                dest.symlink_to(slot)
                with self.assertRaises(ValueError):
                    s.output(folder, fresh)
                with self.assertRaises(ValueError), patch.object(s.subprocess, 'Popen', side_effect=AssertionError):
                    s.convert(folder, scratch, fresh)
                dest.unlink()
                slot.rename(dest)
                slot.write_bytes(b'other')
                slot.chmod(0o600)
                with self.assertRaises(ValueError):
                    s.cache_identity(folder, fd, fresh)
                with self.assertRaises(ValueError):
                    s.output(folder, fresh)
                folder.chmod(0o755)
                with self.assertRaises(ValueError):
                    s.private(folder)

    def test_abort_only_after_cache_identity_check(self):
        with tempfile.TemporaryDirectory() as root, patch.multiple(s, ARTIFACTS=Path(root).resolve(), STORED=4096), \
                patch.object(s.fcntl, 'fcntl') as punch:
            folder = s.ARTIFACTS/'os-export-abort'
            folder.mkdir(mode=0o700)
            path = folder/s.SLOT
            with path.open('x+b') as scratch:
                fd = scratch.fileno()
                fresh = os.fstat(fd)
                os.fchmod(fd, 0o600)
                os.ftruncate(fd, s.STORED)
                s.abort_cache(folder, fd, fresh)
                punch.assert_called_once_with(fd, 99, s.struct.pack('<IIqq', 0, 0, 0, 4096))
                path.rename(folder/'old')
                path.write_bytes(bytes(4096))
                with self.assertRaises(ValueError):
                    s.abort_cache(folder, fd, fresh)
                self.assertEqual(punch.call_count, 1)

    def test_export_stops_before_reserve(self):
        self.assertGreaterEqual(s.HEADROOM, 1792*s.MIB)
        usage = SimpleNamespace(free=s.archive.RESERVE+512*s.MIB+1)
        with patch.object(s.shutil, 'disk_usage', return_value=usage), patch('builtins.print'):
            s.check_space(Path('.'), 0)
            usage.free -= 1
            with self.assertRaisesRegex(ValueError, 'reserve'):
                s.check_space(Path('.'), 25)

    def test_existing_raw_not_a_destination(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d).resolve()
            output = tmp/s.RAW.name
            output.write_bytes(b'present')
            with (patch.multiple(s, ARTIFACTS=tmp, RAW=output), patch.object(s.archive, 'CACHE', tmp),
                  patch.object(s, 'fill', side_effect=AssertionError), self.assertRaises(ValueError)):
                s.acquire({})
            self.assertEqual(output.read_bytes(), b'present')
