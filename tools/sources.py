"""Public source inputs only. No branch tips, submodule recursion, or build scripts."""
import argparse
import concurrent.futures
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CACHE = Path(os.environ.get('DENALI_CACHE', '~/.cache/surface.darwin/r0')).expanduser().resolve()
PINS = {
    'sp11': ('sa3eedo12/Snapintosh', '06f7c2e45fedcbaa53360a42a029e57ac2be236e'),
    'core': ('UniXNU/UniXNU', '7b1237932be1c66c85b39ddb702e1473deb1cc3b'),
    'soc': ('IssacL04/UniXNU-sm8750-common', 'feaa135df4763e3c19a155402e6b17b124a12e13'),
    'edk2': ('microsoft/mu_basecore', 'cfb93724a06ff86ff5ba971413368a7809ee42a5'),
    'yoga': ('ccmd16/UniXNU-yoga-slim7x', '4ded231bec36f94cf84aaa1f95eeaf047a9baa9a'),
    'phandle': ('ccmd16/UniXNU', '6f346bb4616a5e04e97f7d8fbc5d6a301fb2e7f4'),
    'ArmCpu': ('UniXNU/ArmCpu', '7620b6517dd101e13467d1bf7eb27602ea6b2d2a'),
    'ArmDTPlatform': ('UniXNU/ArmDTPlatform', 'e8bd8d5de395c6cbc00d762c1bef57dbd15a448d'),
    'DarwinBoot': ('UniXNU/DarwinBoot', '59fcf5d493a579d1a8a81b758a06686ff23f3910'),
    'XnuPrelink': ('UniXNU/XnuPrelink', '34c80648e10bb08c13c44502e165fab37342049f'),
    'RamBlock': ('UniXNU/RamBlock', '00a6e5dd6bb1709e817e13daec7986308cfb6d0f'),
    'VerifiedRoot': ('UniXNU/VerifiedRoot', '974f043d0c71ba2e60331483a41c6c6d35274ee3'),
    'sheng': ('UniXNU/UniXNU-sheng', '639d6a008625ea9c47c5f1f59cc43bbc1641c5fb'),
    'ShengUfs': ('UniXNU/ShengUfs', '8f7ea0f20edef952a62233275c2e1ac659f281e2'),
    'ufs02': ('UniXNU/ShengUfs', '02a67a796f0ce193e48ad7a6de286db0ac256793'),
    'ufs86': ('UniXNU/ShengUfs', '86a85bb87d125f2d3b1c2fd4d8a14a8b3b9b6146'),
    'xnu': ('apple-oss-distributions/xnu', 'ac9718fb1af618d5ce8678d0dc6e8a58f252216f'),
    'trust_headers': ('apple-oss-distributions/xnu', 'aca3beaa3dfbd42498b42c5e5ce20a938e6554e5'),
    'IOStorageFamily': ('apple-oss-distributions/IOStorageFamily', '7edb88fbae296fb7c8ce2f64e115e116e566d51c'),
    'IOHIDFamily': ('apple-oss-distributions/IOHIDFamily', 'e31e90a24c27ad6cbe981650d12a1a4124065b03'),
    'IONetworkingFamily': ('apple-oss-distributions/IONetworkingFamily', 'bb910e2b458939f6b1f53c0fa6907f258b431ea4'),
    'libplatform': ('apple-oss-distributions/libplatform', 'b7ed7cf5cf7dd12b98672435db2225a860f199d8'),
    'libdispatch': ('apple-oss-distributions/libdispatch', '701f4d1a24ae9c6863901bbbb22624b7d1b87321'),
    'AvailabilityVersions': ('apple-oss-distributions/AvailabilityVersions', '149b1777f3e8c2133042d8e188f72e3adf6a7110'),
    'libpthread': ('apple-oss-distributions/libpthread', '1f4f5265b319111142f1bf3a27d4484ef5a98314'),
    'VirtioMmioBlock': ('UniXNU/VirtioMmioBlock', '4e1013eb8c45077b57f8d38d61b389fe899ea1c3'),
    'GopFramebuffer': ('UniXNU/GopFramebuffer', '2bb3503f0d6206a14011abe5104448e82700f19d'),
    'SoftwareAES': ('UniXNU/SoftwareAES', 'e060206f9128b40569edf12b46991828fa4633d3'),
    'sm8550': ('UniXNU/UniXNU-sm8550-common', '2dc650ca76ae38715cd0712e60a44b14fe251745'),
    'Ath12kWifi': ('UniXNU/Ath12kWifi', '61c3fac122ccfdc54c4adc70eae93c545918928c'),
    'QcaBluetooth': ('UniXNU/QcaBluetooth', 'a47409377c4f150fa8a92e5c6199a1c9bb376e2b'),
}
# Opt-in post-A1 checks. Keep the original public inventory independent of later experiments.
OPTIONAL = {'AppleKeyStoreState': ('UniXNU/AppleKeyStoreState', '309cf58559f4671cc8541c9375440801a698c671'),
            'iig-port': ('Nyktis/iig-port', 'ea6d147d668ca15d490da638012243fcd705f30d'),
            'corecrypto-2023': ('ONLYA/corecrypto-2023', '11fba65b12d8830630e248dfa8344caf8b065f26')}
# Nested gitlinks are mounted only in the temporary Mu workspace, not in the A1 checkout.
MU = {
    'brotli': ('google/brotli', 'e230f474b87134e8c6c85b630084c612057f253e'),
    'libfdt': ('devicetree-org/pylibfdt', 'cfff805481bdea27f900c32698171286542b8d3c'),
    'mipisyst': ('MIPI-Alliance/public-mipi-sys-t', '370b5944c046bab043dd8b133727b2135af7747a'),
}
SELECTED = {'mu': MU, 'gui': {'AppleKeyStoreState': OPTIONAL['AppleKeyStoreState']},
            'iig-port': {k: OPTIONAL[k] for k in ('iig-port',)},
            'corecrypto-2023': {k: OPTIONAL[k] for k in ('corecrypto-2023',)}}
ALL_PINS = PINS | OPTIONAL | MU


def git(path, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT='0',
               GIT_NO_REPLACE_OBJECTS='1', LC_ALL='C')
    return subprocess.check_output(['git', '-C', path, '-c', 'core.hooksPath=/dev/null', *args],
                                   env=env, text=True, timeout=240).strip()


def check(name):
    """Require a clean checkout of the exact pinned commit, including optional inputs."""
    path = CACHE / name
    _repository, revision = ALL_PINS[name]
    head = git(path, 'rev-parse', 'HEAD') if (not path.is_symlink() and (path / '.git').is_dir()) else ''
    if (head != revision or
            git(path, 'status', '--porcelain', '--untracked-files=all', '--ignored', '--ignore-submodules=none')):
        raise SystemExit(f'{name}: missing, different revision, or dirty: {path}; use an empty DENALI_CACHE')
    return path


def fetch(name):
    repo, commit = ALL_PINS[name]
    path = CACHE / name
    if not path.exists():
        with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
            work = Path(tmp) / 'src'
            git(tmp, 'init', '--quiet', '--template=', str(work))
            depth = '2' if name == 'phandle' else '1'  # inspect the exact parent delta
            git(work, 'fetch', '-q', '--no-tags', '--depth=' + depth, f'https://github.com/{repo}.git', commit)
            git(work, 'checkout', '--quiet', '--detach', commit)
            work.rename(path)
    check(name)
    print(name, commit, flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    for name in SELECTED:
        group.add_argument('--' + name, dest='group', action='store_const', const=name,
                           help=f'fetch only the {name} inputs')
    args = parser.parse_args()
    CACHE.mkdir(mode=0o700, parents=True, exist_ok=True)
    selected = SELECTED.get(args.group, PINS)
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        list(pool.map(fetch, selected))
