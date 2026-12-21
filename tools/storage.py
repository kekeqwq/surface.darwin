"""Inspect the storage adapter as data. Never run the generated builder or import SP11."""
import ast
import hashlib
import json
import re

from r0 import CACHE, CORE, OS, SP, require, sha

PACKAGE = ('SourceStorage.cpp', 'SourceRootPolicies.cpp', 'SourceRootBinding.cpp', 'GpuPowerBoard.h',
           'ThermalProbe.h', 'ThermalPolicy.h', 'BootLatencyTrace.h')
ABI = ('legacy-display', 'software-aes', 'hid-device', 'net-ether', 'usb-xhci')
UFS = ('NativeUfs.cpp', 'RootCommands.h', 'RootLayout.h')
REFERENCE = CACHE / 'sheng'
ADAPTER = SP / 'scripts/build-sp11-storage-runtime.py'
BUILDER = CORE / 'scripts/build-sheng-source-storage.py'


def unique(text, anchor):
    require(text.count(anchor) == 1, f'{anchor!r} not unique')
    return text.index(anchor)


def between(text, first, last, replacement):
    i, j = unique(text, first), unique(text, last)
    require(i < j, f'reversed anchors: {first} {last}')
    return text[:i] + replacement + text[j:]


def transforms():
    # Only literal arguments from this reviewed version. Never evaluate arbitrary expressions.
    require(sha(ADAPTER) == '80a67dc6bf5bdf6e2e234143fa2140b7295dd3b1eff784f8de674c522f1cc1ec',
            're-review storage adapter')
    tree = ast.parse(ADAPTER.read_text())
    bodies = []
    for call in sorted((n for n in ast.walk(tree) if isinstance(n, ast.Call)), key=lambda n: n.lineno):
        if isinstance(call.func, ast.Name) and call.func.id == 'body':
            bodies.append((call.args[0].id, ast.literal_eval(call.args[1]), ast.literal_eval(call.args[2])))
    require(len(bodies) == 6, 'expected 6 function replacements')
    hashes = {}
    for version in ('ufs02', 'ShengUfs', 'ufs86'):
        data = {k: (CACHE / version / path).read_text() for k, path in zip(('native', 'commands', 'layout'), UFS)}
        data['native'] = '#include "SP11NvmeRootTransport.h"\n' + data['native']
        for name, signature, new in bodies:
            pattern = rf'(?m)^({re.escape(signature)}[^\n]*\n)\{{\n.*?^\}}'
            data[name], count = re.subn(pattern, lambda m, s=new: m[1] + '{\n' + s + '\n}', data[name], flags=re.DOTALL)
            require(count == 1, f'{version}: {signature}')
        data['layout'] = between(data['layout'], '  gRootDiagnostic.stage = "GPT header";',
                                 '  gRootDiagnostic.first = layout->userdataFirst;',
                                 '  bzero (layout, sizeof (*layout));\n'
                                 '  if (!sp11NvmeRootRange (&layout->userdataFirst, &layout->userdataLast, why)) return false;\n')
        hashes.update({f'{version}/{k}': hashlib.sha256(v.encode()).hexdigest() for k, v in zip(UFS, data.values())})
    source = (REFERENCE / 'package/SourceStorage.cpp').read_text()
    source = between(source, '// Starts the log writer', 'static const OSMetaClass *storageParent;', '')
    source = source[:unique(source, '    // The UFS log area exists from here on')] + '}\n'
    counts = {}
    for before, after in [('"SourceStorage: UFS ', '"SourceStorage: SP11 NVMe '), ('startup_probe_start();', ''),
                          ('boot_reset_install_platform();', '')]:
        counts[before] = source.count(before)
        source = source.replace(before, after)
    source, counts['startup_mark'] = re.subn(r'startup_mark\("[^"]*"\);', '', source)
    policy = (REFERENCE / 'package/SourceRootPolicies.cpp').read_text()
    unique(policy, '128ULL * 1024 * 1024')
    policy = policy.replace('128ULL * 1024 * 1024', '150994944ULL')
    # Reproduce the three strict replacements and source-list splice; parse the result, do not exec it.
    builder = BUILDER.read_text()
    old = "    boot_log_defaults = out / 'BootLogDefaults.c'\n    boot_log_defaults.write_text(weak_defaults(device_source('BootLog.c')))\n"
    unique(builder, old)
    snippet, = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                and n.value.startswith('    nvme_dir = device')]
    builder = between(builder.replace(old, ''), '    sources = [base,', '    if args.check_inputs:', snippet)
    for old, new in [('        if source == base:\n', "        if source in (base, adapted / 'NativeUfs.cpp'):\n"),
                     ("    (out / 'root-policies.bin').write_bytes(bundle)",
                      ("    if len(bundle) > 150994944:\n        parser.error('Signed bundle exceeds SP11 handoff limit')\n"
                       "    (out / 'root-policies.bin').write_bytes(bundle)"))]:
        unique(builder, old)
        builder = builder.replace(old, new)
    ast.parse(builder)
    for name, text in [('SourceStorage.cpp', source), ('SourceRootPolicies.cpp', policy), (BUILDER.name, builder)]:
        hashes[name] = hashlib.sha256(text.encode()).hexdigest()
    return {'after_sha256': hashes, 'non_strict_replacements': counts}


def inspect(ctx, add):
    from unixnu import root_policies
    result = transforms()
    for file in (*PACKAGE, 'BootTime.h'):
        add(REFERENCE / 'package' / file, 'SP11_STORAGE_REFERENCE', 'reference/package/' + file, '候选')
    for version in ('ufs02', 'ShengUfs', 'ufs86'):
        for name in UFS:
            add(CACHE / version / name, 'build-sp11-storage-runtime.py:45', 'tree/drivers/ShengUfs/' + name,
                '候选' if version == 'ShengUfs' else '对照')
    kc = ctx.board['kernel']['prelink']['kernelcache_sha256']
    result['abi_kernelcache_sha256'] = {}
    for name in ABI:
        path = REFERENCE / 'scripts' / f'{name}-26C5035r.json'
        fixture = json.loads(path.read_text())
        add(path, 'build-sp11-gui-hid.py', 'reference/scripts/' + path.name, '候选')
        require(fixture['kernelcache_sha256'] == kc and fixture.get('build', '26C5035r') == '26C5035r', name)
        result['abi_kernelcache_sha256'][name] = kc
    # Metadata comparison, not signature validation and never adoption of a reference anchor.
    anchors = set()
    result['policy_windows'] = {}
    for window in ('OS', 'SystemOS', 'App'):
        directory = REFERENCE / 'scripts/policies' / OS / window
        root = ctx.board['root']
        inputs = root_policies.validate(directory, root[window.lower() + '_image_sha256'],
                                        root[window.lower() + '_volume_uuid'], full=False)
        anchors.add(inputs['trusted-key.bin'])
        for name in (*inputs, 'manifest.bin', 'hashes.bin'):
            add(directory / name, 'build-sheng-source-storage.py:117-162', f'SP11_ROOT_POLICIES/{window}/{name}',
                '对照' if name in inputs else '完整策略')
        result['policy_windows'][window] = {'metadata_matches': True, 'full_manifest': (directory / 'manifest.bin').is_file(),
                                             'hashes': (directory / 'hashes.bin').is_file()}
    require(len(anchors) == 1, 'reference anchors do not agree')
    return result
