"""Lossless, bounded QEMU CPU logs for the diskless interval console controls."""
import contextlib
import os
import select
import stat
import zlib

from r0 import require

MAX_FILE = 12 << 20
MAX_STREAM = 256 << 20
CHUNK = 128 << 10
PACKED = 'cpu.log.zlib'


@contextlib.contextmanager
def sink(d, *, packed):
    """QEMU always opens cpu.log. For the per-character trace, consume a private FIFO, not a growing raw file."""
    path = d/'cpu.log'
    if not packed:
        with path.open('xb') as writer, path.open('rb') as reader, contextlib.closing(select.kqueue()) as queue:
            queue.control([select.kevent(writer.fileno(), filter=select.KQ_FILTER_VNODE,
                                         flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR, fflags=select.KQ_NOTE_WRITE)], 0)

            def read_file():
                require(os.fstat(writer.fileno()).st_size < MAX_FILE, 'CPU log exceeded budget')
                return reader.read(MAX_FILE) if queue.control(None, 1, 3) else b''

            yield read_file
        return

    require(d.resolve(strict=True) == d and d.is_dir() and d.stat().st_uid == os.getuid() != 0 and
            d.stat().st_mode & 0o777 == 0o700, 'private working directory required')
    os.mkfifo(path, 0o600)
    with contextlib.ExitStack() as cleanup:
        cleanup.callback(path.unlink)
        fd = os.open(path, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW)
        cleanup.callback(os.close, fd)
        st = os.fstat(fd)
        require(os.path.samestat(st, path.lstat()) and stat.S_ISFIFO(st.st_mode) and st.st_nlink == 1 and
                st.st_uid == os.getuid() and st.st_mode & 0o777 == 0o600, 'unexpected trace pipe')
        target = cleanup.enter_context((d/PACKED).open('xb'))
        encoder = zlib.compressobj(6)
        total = 0

        def read_pipe(timeout=3):
            nonlocal total
            if not select.select([fd], [], [], timeout)[0]:
                return b''
            chunk = os.read(fd, CHUNK)
            total += len(chunk)
            require(chunk and total < MAX_STREAM, 'oversize or closed trace stream')
            target.write(encoder.compress(chunk))
            require(target.tell() < MAX_FILE, 'compressed CPU log exceeded budget')
            return chunk

        try:
            yield read_pipe
        finally:
            # The owner waits for the one guest to exit before closing the sink.
            while read_pipe(0):
                pass
            target.write(encoder.flush())
            require(target.tell() < MAX_FILE, 'compressed CPU log exceeded budget')


def unpack(chunks):
    """Bound both compressed and expanded size. A second stream or a truncated final checksum is not accepted."""
    decoder = zlib.decompressobj()
    size = encoded = 0
    for chunk in chunks:
        encoded += len(chunk)
        require(encoded < MAX_FILE and not decoder.eof, 'oversize or trailing compressed bytes')
        while chunk:
            try:
                raw = decoder.decompress(chunk, CHUNK)
            except zlib.error as exc:
                raise ValueError('invalid trace compression') from exc
            size += len(raw)
            require(size < MAX_STREAM and not decoder.unused_data, 'expanded log too large or appended stream')
            yield raw
            chunk = decoder.unconsumed_tail
    require(size and decoder.eof, 'incomplete compressed trace')


def blocks(path):
    """Yield original records, keeping any intervening non-CPU event text with its preceding row."""
    with path.open('rb') as f:
        tail = b''
        for raw in unpack(iter(lambda: f.read(CHUNK), b'')):
            parts = (tail+raw).split(b' PC=')
            tail = parts.pop()
            yield from parts
            require(len(tail) < 1 << 20, 'oversize CPU block')
        yield tail
