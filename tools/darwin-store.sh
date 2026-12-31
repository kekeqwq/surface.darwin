#!/usr/bin/env bash
# Separate from the diskless console: a fresh synthetic store only, no device or image argument.
set -euo pipefail
cd "$(dirname "$0")/.."
unset PYTHONPATH PYTHONHOME SDKROOT CPATH CPLUS_INCLUDE_PATH C_INCLUDE_PATH CC
for dir in caq0vh4s8w94pkm8485rvzs3mpxw66x1-dtc-1.8.1 zcvnbiw1ak20940pidrjkjkrj407yvrc-qemu-11.1.2; do
    if [[ -d /nix/store/$dir/bin ]]; then export PATH="/nix/store/$dir/bin:$PATH"; fi
done
exec python3 -Bu tools/virt_darwin_store.py "$@"
