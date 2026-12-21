#!/usr/bin/env bash
# Local, offline after fetching the public inputs. No SSH or deployment path.
set -euo pipefail
cd "$(dirname "$0")/.."
tcg=''
headers=false
handoff=false
for option in "$@"; do
    case "$option" in
        --tcg) tcg=--tcg ;;
        --iig-port) headers=true ;;
        --handoff) handoff=true ;;
        *) echo 'usage: bash tools/check.sh [--tcg] [--iig-port] [--handoff]' >&2; exit 2 ;;
    esac
done
export PYTHONDONTWRITEBYTECODE=1
unset PYTHONPATH PYTHONHOME SDKROOT CPATH CPLUS_INCLUDE_PATH C_INCLUDE_PATH CC
# Nix closures on the reference aarch64-darwin builder. No profile changes.
for dir in caq0vh4s8w94pkm8485rvzs3mpxw66x1-dtc-1.8.1 ryhbfbbxv499af7pwbn5r9jav9vhgp5x-lld-21.1.8 \
           82a2kbpds8aawq0q4clzbn6jqlciczp4-ninja-1.13.2 6bm9x3xc6c0ia0yrchxjsa8gkhjii4mx-cmake-4.5.0 \
           zcvnbiw1ak20940pidrjkjkrj407yvrc-qemu-11.1.2; do
    if [[ -d /nix/store/$dir/bin ]]; then export PATH="/nix/store/$dir/bin:$PATH"; fi
done
mkdir -p build
python3 -B tools/audit.py
# Keep make and the full 145-patch trace separate from the regression summary.
if "$headers"; then
    inc=${CLANG_C_INCLUDE:-/nix/store/ni2icvbz8wkxxh3jf13kz0n4vvzns380-clang-21.1.8-dev/include}
    # This comparison deliberately exercises the recorded standalone CLT, not Xcode's different migcom.
    DEVELOPER_DIR=/Library/Developer/CommandLineTools python3 -Bu tools/headers.py --iig-port "$inc" --objects >build/prepare.log 2>&1 || {
        tail -n 24 build/prepare.log >&2; exit 1;
    }
    grep -E '^(local headers:|Restored |candidate:|macOS installhdrs only:|usr/local/libexec/availability.pl |System/Library/Frameworks/|export [^ ]+\.h |ArmCpu:|object |PASS:)' build/prepare.log >build/a2.txt
    diff -u evidence/a2.txt build/a2.txt
    grep '^PASS:' build/prepare.log
else
    python3 -Bu tools/headers.py >build/source.log
    grep '^PASS:' build/source.log
fi
python3 -B tools/host.py 2>&1 | tee build/host.log
python3 -B tools/hid_fixture.py 2>&1 | tee build/cover-host.log
python3 -B tools/adt.py | tee build/adt.log
python3 -Bu tools/denali_single.py | tee build/denali-single-adt.log
python3 -Bu tools/denali_window_object.py | tee build/denali-window-object.log
python3 -Bu tools/denali_shadow_parser.py | tee build/denali-shadow-parser.log
python3 -Bu tools/tcg_shadow.py | tee build/tcg-shadow-preflight.log
python3 -B tools/objects.py
python3 -Bu tools/pci_identity.py | tee build/pci-identity-host.log
python3 -Bu tools/pci_drain.py | tee build/pci-drain-host.log
python3 -Bu tools/pci_entry.py | tee build/pci-entry-build.log
python3 -Bu tools/pci_drain_entry.py | tee build/pci-drain-entry-build.log
python3 -B -m unittest discover -s tests -v
python3 -B tools/probe.py --abi ${tcg:+"$tcg"} | tee build/probe.log
python3 -Bu tools/lease.py ${tcg:+"$tcg"} | tee build/lease.log
if "$handoff"; then
    python3 -Bu tools/handoff.py | tee build/handoff.log
fi
