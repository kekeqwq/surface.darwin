"""Link and stage (locally) the bounded Denali pre-VM follow-up. No media writes."""
import os
from pathlib import Path
import sys
import tempfile

import denali_entry_live as live
import denali_prevm_bounds as bounds
import denali_rebase_live as shared
from denali_shadow_stage import CONFIG
from r0 import require
from sources import ROOT


def main():
    require(len(sys.argv) == 4 and os.geteuid() != 0, 'non-root: build, TCG capture, previous Denali ADT')
    os.umask(0o077)
    image = Path(sys.argv[1]).resolve()/'denali-prevm-bounds-fileset/kernel.macho'
    tree = bounds.field_adt(Path(sys.argv[3]).read_bytes())
    first, blocks = shared.inputs(image, Path(sys.argv[2]).resolve(), platform=True, prevm=True, bounds=True)
    dest = Path(tempfile.mkdtemp(prefix='prevm-bounds-live-', dir=ROOT/'build'))
    print(dest, flush=True)
    flags = dict(tables=True, mmu=True, rebase=blocks, platform=True, prevm=True, bounds=True)
    with tempfile.TemporaryDirectory() as tmp:
        require(live.build(dest, first, **flags) == live.build(Path(tmp).resolve(), first, **flags), 'driver rebuild mismatch')
    config = CONFIG.replace(b'DenaliShadow.efi', b'PreVmBounds.efi').replace(b'inert-shadow.macho', b'bounds.macho')
    config = config.replace(b'Denali memory projection - returns without XNU', b'XNU pre-VM bounds - batch test')
    config = config.replace(b'Diagnostic only. No EBS or installed system. Confirm once?', b'XNU pre-VM bounds. Manual power off required. Continue?')
    (dest/'unixnu.toml').write_bytes(config)
    (dest/'bounds.macho.adt').write_bytes(tree)


if __name__ == '__main__':
    main()
