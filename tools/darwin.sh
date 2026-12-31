#!/usr/bin/env bash
# Local diskless TCG only. No package fetching, SSH, privileged helper or deployment.
set -euo pipefail
cd "$(dirname "$0")/.."
unset PYTHONPATH PYTHONHOME SDKROOT CPATH CPLUS_INCLUDE_PATH C_INCLUDE_PATH CC
for dir in caq0vh4s8w94pkm8485rvzs3mpxw66x1-dtc-1.8.1 zcvnbiw1ak20940pidrjkjkrj407yvrc-qemu-11.1.2; do
    if [[ -d /nix/store/$dir/bin ]]; then export PATH="/nix/store/$dir/bin:$PATH"; fi
done
if [[ $# -eq 0 ]]; then set -- --console; fi
exec python3 -Bu tools/virt_darwin.py "$@"
