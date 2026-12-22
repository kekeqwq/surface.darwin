"""Rehearse the start-order SMP screen fileset in the single-vCPU VM fixture."""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

import denali_vm_tcg as vm
from r0 import require, sha
from sources import ROOT

CANDIDATE = ROOT/'build/denali-entry-nyf1hrlv/denali-vm-split-tcg-fileset/kernel.macho'
SHA = '9bdded80063313660c2c7346518178f895046fa40a75af4741a2e309d66a38b8'
MARK = 0xfffffff00bb8b4cc
STOP = 0xfffffff00c298c44
STOP_BYTES = bytes.fromhex('9f3f03d55f2003d5ffffff17')  # DSB SY; WFE; branch
PIXELS = 'da8df351f16da6ebbb59a7d72c208287c61f5cd0401f1ba892451f94ae108084'


def main():
    require(len(sys.argv) == 2 and os.geteuid() != 0 and shutil.disk_usage(ROOT).free > 11 << 30,
            'non-root, workspace, 11 GiB free for isolated capture')
    require(sha(CANDIDATE) == SHA and vm.SPLIT_MARK == MARK and vm.SPLIT_PCS.count(MARK) == 7,
            'different pinned SMP diagnostic or base trace')
    with CANDIDATE.open('rb') as src:
        src.seek(STOP-vm.span.VA)
        require(src.read(len(STOP_BYTES)) == STOP_BYTES, 'expected private TCG stop changed')
    # Only the input identity and relinked terminal PC differ from the stock
    # split regression; no firmware packaging gate consumes this capture.
    vm.SPLIT_IMAGE = SHA
    vm.SPLIT_PCS = vm.SPLIT_PCS[:-1]+(STOP,)
    os.umask(0o077)
    run = Path(tempfile.mkdtemp(prefix='smp-ordered-tcg-', dir=ROOT/'build'))
    print(run, flush=True)
    report = vm.capture(run, Path(sys.argv[1]).resolve(strict=True)/'out', CANDIDATE, split=True)
    require(report['tile_rgb_sha256'] == PIXELS, 'wrong single-CPU VM pixels')
    report.update(smp_runtime=False, field_packaging=False, armcpu_registration_observed=False)
    (run/'verified.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
