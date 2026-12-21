"""Link the exact C-entry experiment accepted in TCG; no media writes."""
import os
from pathlib import Path
import re
import sys
import tempfile

import denali_c_entry_tcg as tcg
import denali_entry_live as live
from denali_shadow_stage import CONFIG
import lease
from r0 import require
from sources import ROOT


def load_inputs(image, run):
    require(lease.digest(image) == lease.digest(run/'synthetic/EFI/UniXNU/Payloads/kernel.macho') == tcg.IMAGE and
            lease.digest(image.with_name('kernel.macho.trustcache')) == tcg.entry.span.CACHE, 'unqualified kernel inputs')
    tcg.validate([int(x, 16) for x in re.findall(rb'\[[0-9a-f]+/([0-9a-f]+)/', (run/'trace.log').read_bytes())])
    require(tcg.entry.pixels((run/'frame.ppm').read_bytes(), c_entry=True) ==
            '6afc7c84db3b437e952a8d3b6314e51644a668ae3723f5fa0ca1b1595c07e14c', 'wrong C marker')
    tcg.verify_image(image)
    with image.open('rb') as f:
        f.seek(0x4b92488)
        require(f.read(4) == bytes.fromhex('f5060014'), 'wrong __start')
        f.seek(0x4b9405c)
        first = f.read(2140)
        f.seek(0x4b9a7a0)
        require(f.read(16) == bytes.fromhex('9f3b03d5002018d5df3f03d5c0035fd6'), 'wrong TTBR0 helper')
        f.seek(0x5292400)
        arm = f.read(284)
    return first, arm


def main():
    require(len(sys.argv) == 3 and os.geteuid() != 0, 'non-root: build directory and C-entry TCG capture')
    os.umask(0o077)
    image = Path(sys.argv[1]).resolve()/'denali-c-entry-fileset/kernel.macho'
    first, arm = load_inputs(image, Path(sys.argv[2]).resolve())
    dest = Path(tempfile.mkdtemp(prefix='c-entry-live-', dir=ROOT/'build'))
    print(dest, flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        require(live.build(dest, first, tables=True, mmu=True, c_body=arm) ==
                live.build(Path(tmp).resolve(), first, tables=True, mmu=True, c_body=arm), 'different rebuilt driver')
    config = CONFIG.replace(b'DenaliShadow.efi', b'CEntry.efi').replace(b'inert-shadow.macho', b'centry.macho')
    config = config.replace(b'Denali memory projection - returns without XNU', b'XNU arm_init entry - terminal test')
    config = config.replace(b'Diagnostic only. No EBS or installed system. Confirm once?', b'XNU arm_init entry. Manual power off required. Continue?')
    (dest/'unixnu.toml').write_bytes(config)


if __name__ == '__main__':
    main()
