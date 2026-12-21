"""Rebuild accepted P2 objects, link a separate 15-second display variant locally."""
import json
import os
import subprocess
import tempfile
from pathlib import Path
import pci_entry as p
from r0 import require

OUT = p.ROOT/'build/p2-visible/DenaliP2Visible.efi'


def main():
    require(os.geteuid() and OUT.resolve() == OUT, 'local non-root build only')
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        require(p.build(work) == json.loads(p.EVIDENCE.read_text()), 'original P2 drift')
        inc = p.check('edk2')/'MdePkg/Include'
        headers = ['-isystem', inc, '-isystem', inc/'AArch64', '-fshort-wchar']
        def run(*cmd):
            subprocess.run(cmd, cwd=work, check=True, timeout=30)
        run(p.CC, *p.host.CFLAGS, *headers, p.ROOT/'tests/pci_visible.c', '-o', 'test')
        run(work/'test')
        images = []
        for i in range(2):
            obj = f'hold{i}.obj'
            run(p.CC, *p.probe.CROSS, *headers, p.ROOT/'probe/pci_visible.c', '-o', obj)
            run(p.CC, *p.probe.CROSS, *headers, '-Defi_main=p2_run', p.SOURCE, '-o', 'body.obj')
            run(p.efi.LLD/'lld-link', *p.probe.LINK[:-3], '/base:0x140000000',
                '/out:visible.efi', obj, 'body.obj', f'denali{i}/identity.obj')
            images.append((work/'visible.efi').read_bytes())
        require(images[0] == images[1], 'variant rebuild drift')
        print(p.probe.inspect(images[0]))
        OUT.parent.mkdir(mode=0o700, exist_ok=True)
        if not OUT.exists():
            with OUT.open('xb') as f:
                os.fchmod(f.fileno(), 0o400)
                f.write(images[0])
        require(OUT.read_bytes() == images[0], 'export mismatch')


if __name__ == '__main__':
    main()
