"""Read back only the fixed QEMU GOP window. Never synthesize a screenshot from serial text."""
import os
import re
import struct
import zlib

import apfs
import virt_darwin_trace as trace
from r0 import require, sha

W, H, CW, CH = 800, 600, 8, 16
BASE, FB, RAM = 0x40000000, 0x7c7a0000, 1 << 30
SIZE = W*H*4
FONT = '48e6340485eaeb2c2a283927f374a511d5e016de69e6ef87377f35fab7370500'
VIDEO = f'DARWINBOOT: video base=0x{FB:X} display=1 row=3200 width=800 height=600 depth=32'
BACKEND = 'memory-backend-file,id=guestmem,size=1024M,mem-path=anon.ram,share=on'


def capture_args(cmd):
    require(cmd[cmd.index('-machine')+1] == 'virt,accel=tcg,gic-version=3' and cmd[cmd.index('-m')+1] == '1024'
            and cmd[cmd.index('-monitor')+1] == cmd[cmd.index('-nic')+1] == cmd[cmd.index('-display')+1] == 'none'
            and cmd.count('ramfb') == 1 and '-object' not in cmd and cmd.count('-drive') == 3,
            'only the diskless headless console permits frame readback')
    args = cmd.copy()
    args[args.index('-machine')+1] += ',memory-backend=guestmem'
    return [*args, '-object', BACKEND]


def capture(tmp, cmd, requests, exchange):
    """A new private sparse file backs QEMU RAM. Unlink it on first prompt; no file survives exit."""
    path = tmp/'anon.ram'
    with path.open('xb') as f:
        os.fchmod(f.fileno(), 0o600)
        f.truncate(RAM)
    try:
        with path.open('rb') as mem:
            def at_prompt():
                for index, line in enumerate((*requests, None)):
                    if not index:
                        info = os.fstat(mem.fileno())
                        require(os.path.samestat(info, path.lstat()) and info.st_nlink == 1 and info.st_size == RAM,
                                'unexpected backing file')
                        path.unlink()
                    # No process introspection or arbitrary offset. Capture before returning the next line to PL011.
                    frame = os.pread(mem.fileno(), SIZE, FB-BASE)
                    require(len(frame) == SIZE, 'short framebuffer read')
                    with (tmp/f'frame-{index:02}.zlib').open('xb') as dest:
                        dest.write(zlib.compress(frame, 1))
                    if line is not None:
                        yield line

            exchange(tmp, cmd, at_prompt())
    finally:
        path.unlink(missing_ok=True)


def font(work):
    path = work/'tree/.cache/xnu-work/osfmk/console/iso_font.c'
    require(sha(path) == FONT, 'unreviewed console font')
    table = path.read_text().partition('iso_font[256 * 16] = {')[2].partition('};')[0]
    raw = bytes.fromhex(''.join(re.findall('0x([0-9a-fA-F]{2})', table)))
    require(len(raw) == 256*CH, 'font geometry')
    return raw


def check_text(pixels, lines, glyphs):
    """Compare complete 8x16 cells, including the trailing blanks and inverted cursor at the last prompt."""
    require(len(pixels) == W*H and 0 < len(lines) <= H//CH and lines[-1] == trace.PROMPT,
            'incomplete visible console')
    for row, line in enumerate(lines, H//CH-len(lines)):
        require(len(line) < W//CW and all(32 <= ord(c) < 127 for c in line), 'unexpected wrapping or control byte')
        for col, char in enumerate(line.ljust(W//CW)):
            at = (row*CH)*W+col*CW
            mask = 255 if row == H//CH-1 and col == len(trace.PROMPT) else 0
            for y in range(CH):
                bits = glyphs[ord(char)*CH+y] ^ mask
                if pixels[at:at+CW] != SCANLINES[bits]:
                    raise ValueError(f'frame differs from XNU console at row {row}, col {col}, scanline {y}')
                at += W


SCANLINES = tuple(bytes(255 if bits & 1 << x else 0 for x in range(CW)) for bits in range(256))


def unpack(data):
    z = zlib.decompressobj()
    raw = z.decompress(data, SIZE+1)
    require(z.eof and not z.unused_data and len(raw) == SIZE, 'invalid frame stream')
    pixels = raw[::4]
    require(raw[1::4] == raw[2::4] == pixels and set(pixels) == {0, 255}, 'non-monochrome GOP')
    return raw, pixels


def png(pixels):
    def chunk(tag, content):
        return (struct.pack('>I', len(content))+tag+content+struct.pack('>I', zlib.crc32(tag+content)))

    body = b''.join(b'\0'+pixels[row:row+W] for row in range(0, W*H, W))
    return (b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR', struct.pack('>IIBBBBB', W, H, 8, 0, 0, 0, 0))+
            chunk(b'IDAT', zlib.compress(body, 9))+chunk(b'IEND', b''))


def verify(tmp, work, commands):
    log = (tmp/'serial.log').read_bytes().decode('ascii', 'strict').replace('\r', '')
    require(log.count(VIDEO+'\n') == 1 and log.count(trace.BANNER) == 1 and not (tmp/'anon.ram').exists(),
            'unexpected loader geometry, boot count or leftover memory')
    transcript = trace.BANNER.lstrip('\n')+log.split(trace.BANNER)[1]
    parts = transcript.split(trace.PROMPT)
    require(len(parts) == len(commands)+2 and not parts[-1] and
            [p.partition('\n')[0] for p in parts[1:-1]] == list(commands), 'unexpected screen commands')
    glyphs = font(work)
    frames = []
    for index in range(len(parts)-1):
        raw, pixels = unpack((tmp/f'frame-{index:02}.zlib').read_bytes())
        lines = (trace.PROMPT.join(parts[:index+1])+trace.PROMPT).splitlines()
        check_text(pixels, lines, glyphs)
        frames.append({'gop_sha256': apfs.hash_bytes(raw), 'matched_rows': len(lines)})
    require(len({f['gop_sha256'] for f in frames}) == len(commands)+1, 'frame repeated')
    return frames, png(pixels)
