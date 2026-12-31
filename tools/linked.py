"""Independent checks on source-built arm64e Mach-O executables. No deployment."""
import hashlib
import hmac
import json
import re
import struct
from pathlib import Path

from r0 import require

from probe import run


def layout(data):
    require(len(data) >= 32, 'truncated kernel')
    magic, cpu, subtype, kind, count, size, flags = struct.unpack_from('<7I', data)
    require((magic, cpu, subtype, kind) == (0xfeedfacf, 0x100000c, 0xc0000002, 2) and flags & 1,
            'expected arm64e.kernel MH_EXECUTE with MH_NOUNDEFS')
    pos, end = 32, 32 + size
    require(end <= len(data), 'truncated load commands')
    segments, sections, entries, commands = {}, {}, [], set()
    for _ in range(count):
        require(pos + 8 <= end, 'load command header')
        cmd, length = struct.unpack_from('<II', data, pos)
        require(8 <= length <= end - pos and length % 8 == 0, 'load command length')
        commands.add(cmd)
        if cmd == 0x19:
            require(length >= 72, 'segment header')
            name, va, mem, offset, nbytes, _, prot, nsects = struct.unpack_from('<16s4Q3I', data, pos + 8)
            name = name.rstrip(b'\0')
            require(length == 72 + 80 * nsects and name not in segments and nbytes <= mem
                    and offset + nbytes <= len(data) and va + mem <= 1 << 64, 'segment bounds')
            if mem:
                require(all(va + mem <= other or other + span <= va for other, span, *_ in segments.values()),
                        'overlapping Mach-O segments')
                segments[name] = va, mem, offset, nbytes, prot
            for i in range(nsects):
                section, owner, addr, extent, start = struct.unpack_from('<16s16sQQI', data, pos + 72 + 80 * i)
                section = section.rstrip(b'\0')
                # ld materializes a zero-length placeholder for section$start/end even for chained links.
                if section == b'__thread_starts' and extent == 0:
                    continue
                if section in (b'__fips_hmacs', b'__thread_starts') or (name == b'__TEXT_EXEC' and section == b'__text'):
                    require(section not in sections and name == owner.rstrip(b'\0') and
                            va <= addr and addr - va == start - offset and 0 < extent <= offset + nbytes - start,
                            'kernel section mapping')
                    sections[section] = start, extent
        elif cmd == 5:
            require(length == 288 and struct.unpack_from('<II', data, pos + 8) == (6, 68), 'arm64 thread state')
            entries.append(struct.unpack_from('<Q', data, pos + 272)[0])
        elif cmd in (0x80000034, 0x1e):
            require(length == 16, 'fixup command length')
            offset, extent = struct.unpack_from('<II', data, pos + 8)
            require(0 < extent <= len(data) - offset, 'empty or truncated fixup/split info')
        pos += length
    threaded = b'__thread_starts' in sections
    require(pos == end and len(entries) == 1 and 0x1e in commands and threaded != (0x80000034 in commands),
            'entry/fixup commands')
    if threaded:
        start, extent = sections[b'__thread_starts']
        require(extent == 4096 and start % 4 == 0, 'threaded starts bounds')
        words = struct.unpack_from('<1024I', data, start)
        require(words[0] == 0 and words[1] not in (0, 0xffffffff) and 0xffffffff in words, 'threaded starts')
    base = min(va for va, *_ in segments.values())
    require(base == segments[b'__TEXT'][0] == 0xfffffff007004000 and segments[b'__TEXT'][2] == 0, 'kernel base')
    va, _, offset, nbytes, prot = segments[b'__TEXT_EXEC']
    entry, = entries
    require(prot & 4 and va <= entry < va + nbytes and not entry % 4 and va - base == offset, 'entry mapping')
    code, size = sections[b'__text']
    field, length = sections[b'__fips_hmacs']
    require(length == 32 and (field + length <= code or field >= code + size), 'POST field')
    mac = hmac.digest(b'\0', data[code:code + size], 'sha256')
    require(hmac.compare_digest(mac, data[field:field + 32]), 'POST HMAC mismatch')
    return {'format': 'threaded' if threaded else 'chained', 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest(), 'base': hex(base), 'entry': hex(entry),
            'code_bytes': size, 'code_file_offset': hex(code), 'hmac_file_offset': hex(field), 'hmac_sha256': mac.hex()}


def verify_kernel(path, profile, *, denali_cover=False):
    board = profile in ('collection-abi', 'gui-abi')
    require(board or profile in ('c2', 'denali-entry', 'denali-tables', 'denali-mmu', 'denali-c-entry', 'denali-rebase', 'denali-platform', 'denali-prevm', 'denali-prevm-bounds', 'denali-vm-tcg', 'denali-vm-head-tcg', 'denali-vm-narrow-tcg', 'denali-vm-display-tcg', 'denali-vm-split-tcg', 'virt-ro', 'virt-composite-window', 'virt-root', 'virt-data', 'virt-gop', 'virt-apfs', 'virt-commit',
                                  'virt-app', 'virt-pair', 'virt-guard', 'virt-hid', 'virt-system', 'virt-triad'),
            'unknown kernel profile')
    report = layout(path.read_bytes())
    seal = json.loads(Path(str(path) + '.crypto-hmac.json').read_text())
    require(report['sha256'] == seal['kernel_sha256'] and all(report[k] == seal[k] for k in
            ('code_bytes', 'code_file_offset', 'hmac_file_offset', 'hmac_sha256')) and
            seal['runtime_selftests_executed'] is False, 'sealer report')
    require(not run('xcrun', 'nm', '-uj', path), 'undefined kernel imports')
    symbols = set(run('xcrun', 'nm', '-gUj', path).splitlines())
    terminal = {'_denali_first_cpu_check', '_denali_first_cpu_draw', '_denali_first_cpu_done'}
    virtual = {'_denali_trim_tables', '_denali_virtual_pc'}
    narrow = {'_denali_narrow_tables', '_denali_narrow_verified'}
    require((symbols & narrow) == (narrow if profile in ('denali-vm-narrow-tcg', 'denali-vm-display-tcg', 'denali-vm-split-tcg') else set()), 'narrow VM profile isolation')
    translated = ('denali-mmu', 'denali-c-entry', 'denali-rebase', 'denali-platform', 'denali-prevm', 'denali-prevm-bounds')
    require((symbols & terminal) == (terminal if profile in ('denali-entry', 'denali-tables', *translated) else set()) and
            ('_denali_tables_check' in symbols) == (profile in ('denali-tables', *translated)) and
            (symbols & virtual) == (virtual if profile in translated else set()), 'terminal kernel isolation')
    expected = {'__start', '_corecrypto_kext_start', '_source_pthread_status', '_PE_halt_restart',
                '_native_exit_trace', '_native_owner_root_accepted', '_native_owner_root_mount_device',
                '_sheng_cpu_idle_mach', '_armcpu_spi_attach', '_armcpu_spi_mask',
                '__ZN6ArmCpu10gMetaClassE', '__ZN13ArmDTPlatform10gMetaClassE'}
    if profile in ('gui-abi', 'virt-gop'):
        expected.update(('_native_legacy_display_probe', '_native_legacy_display_late_probe',
                         '_native_gop_presenter_create', '_sheng_software_aes_probe'))
    if profile == 'gui-abi':
        expected.update(('_sp11_sam_hid_device_probe', '_sp11_sam_register_hid_sink', '_native_keystore_probe',
                         '_sheng_ethernet_probe'))
    require(('_denali_hid_event' in symbols) == (profile == 'virt-hid'), 'isolated SAM observation points')
    if profile == 'virt-hid':
        expected.update(('_sp11_sam_hid_device_probe', '_sp11_sam_register_hid_sink', '_denali_hid_event',
                         '_denali_hid_witness', '_denali_hid_delivery', '_sam_parser_init', '_sam_parser_push', '_sam_parser_next',
                         '_sam_command_decode', '_sam_kbd_decode', '_sam_ptp_decode', '_sam_ptr_decode',
                         '_cover_report', '_cover_release', '_sam_kbd_release_all', '_sp11_hid_reports_sent',
                         '__ZN11IOHIDDevice12handleReportEP18IOMemoryDescriptor15IOHIDReportTypej'))
        require(not any(s.startswith(('_native_ufs_', '_sp11_nvme_', '_denali_gop_', '_native_legacy_display_',
                                      '_native_source_storage_', '_denali_window_', '_native_keystore_', '_native_adreno_')) or
                        'SP11SamBus' in s or 'NativeRamBlock' in s or 'sp11NvmeRoot' in s for s in symbols),
                'hardware, display or storage in TCG HID')
    if profile == 'virt-gop':
        expected.update(('_denali_gop_event', '_denali_gop_report', '_native_legacy_gop_mapping_observed',
                         '__ZN18NativeGOPPresenter8transferEP4taskRK10NGPPresentP11NGPTransfer'))
        require(not any(s.startswith(('_native_ufs_', '_native_adreno_', '_native_gpu_trace_', '_native_keystore_',
                                      '_sp11_nvme_', '_sp11_sam_', '_denali_data_', '_denali_root_', '_denali_ro_')) or
                        'NativeRamBlock' in s or 'sp11NvmeRoot' in s for s in symbols), 'board service in TCG GOP')
    if board:
        expected.update(('_sheng_pmgr_run', '_sp11_usb_service_attach', '_sp11_nvme_service_attach',
                         '_sp11_sam_service_attach', '_sp11_usb_setup_coherent_smmu'))
    composite_api = {'_denali_composite_'+s for s in ('open', 'read', 'close')}
    require(({s for s in symbols if s in composite_api}) ==
            (composite_api if profile == 'virt-composite-window' else set()), 'composite window profile identity')
    if profile in ('virt-ro', 'virt-composite-window'):
        expected.update(('_denali_ro_start', '_denali_ro_result'))
        expected.update(composite_api if profile == 'virt-composite-window' else {'_denali_ro_scan'})
        require({s for s in symbols if s.startswith('_denali_ro_')} == {s for s in expected if s.startswith('_denali_ro_')}
                and not any(s.startswith('_sp11_nvme_') or 'sp11NvmeRoot' in s for s in symbols), 'unexpected NVMe API')
    if profile == 'virt-root':
        expected.update(('_denali_root_start', '_denali_root_event', '_denali_tcg_open', '_denali_tcg_read',
                         '_denali_window_read', '_denali_window_open', '_denali_window_close', '_vr_open',
                         '_vr_verify_block', '_native_source_root_policies_load', '_native_source_storage_parent'))
    triad = profile == 'virt-triad'
    require(('_denali_recovery_stop' in symbols) == (profile == 'virt-guard' or triad), 'recovery guard selection')
    require(('_denali_triad_event' in symbols) == triad and
            ('_denali_pair_event' in symbols) == (profile in ('virt-pair', 'virt-guard')), 'ordered publisher selection')
    if triad:
        expected.update(('_denali_triad_stop', '_denali_triad_limit', '_denali_recovery_stop',
                         '__ZN14NativeUfsBlock20configureCachedTableEPKhy'))
        require(not any(s.startswith(('_denali_pair_', '_native_owner_cache_', '_native_owner_boot_manifest',
                                      '_sp11_sam_', '_native_legacy_display_')) for s in symbols), 'other service in triad')
    if profile in ('virt-pair', 'virt-guard') or triad:
        tag = '_denali_triad_' if triad else '_denali_pair_'
        expected.update((tag+'event', tag+'read', '_native_source_storage_start',
                         '_native_source_root_policies_load', '_native_owner_root_checkpoint', '_native_ufs_source_create',
                         '_native_verified_block_root_authorized', '_native_ufs_block_authenticates', '_vr_open_header',
                         '_vr_open', '_vr_verify_block', '_denali_window_open', '_denali_window_read', '_denali_window_close',
                         '_denali_tcg_open', '_denali_tcg_read', '_denali_tcg_close', '__ZN9NativeUfs9startRootEP9IOService',
                         '__ZN14NativeUfsBlock5startEP9IOService'))
        require(not any(s.startswith(('_sp11_nvme_', '_sp11NvmeRoot', '_native_ufs_log_', '_native_ufs_export_',
                                      '_native_owner_data_', '_denali_app_', '_denali_data_', '_denali_commit_',
                                      '_denali_root_', '_denali_ro_', '_denali_apfs_', '_denali_gop_')) for s in symbols),
                'foreign transport in TCG root pair')
    require(('_denali_system_event' in symbols) == (profile == 'virt-system'), 'SystemOS instrument selection')
    if profile == 'virt-system':
        expected.update(('_denali_system_start', '_denali_system_mount', '_denali_system_event', '_denali_system_read',
                         '_denali_system_verify', '_denali_system_stop', '_denali_window_open', '_denali_window_read',
                         '_denali_window_close', '_denali_tcg_open', '_denali_tcg_read', '_native_source_root_policies_load',
                         '_native_verified_block_manifest_sha384', '_native_verified_block_root_authorized',
                         '_native_verified_block_volume_device', '_native_ufs_block_authenticates', '_vr_open_header',
                         '_vr_open', '_vr_verify_block', '__ZN14NativeUfsBlock5startEP9IOService'))
        require(not any(s.startswith(('_sp11_nvme_', '_sp11NvmeRoot', '_denali_app_', '_denali_pair_', '_denali_data_',
                                      '_denali_commit_', '_denali_apfs_', '_denali_root_', '_denali_ro_', '_denali_gop_',
                                      '_native_ufs_store_', '_native_ufs_source_', '_native_ufs_log_', '_native_ufs_export_',
                                      '_native_source_storage_start', '_native_owner_data_', '_native_owner_cache_')) or
                        'NativeRamBlock' in s or '9NativeUfs' in s for s in symbols), 'foreign service in SystemOS test')
    if profile == 'virt-app':
        expected.update(('_denali_app_start', '_denali_app_mount', '_denali_app_event', '_denali_app_read',
                         '_native_source_root_policies_load', '_native_source_storage_parent', '_vr_open_header',
                         '_vr_open', '_vr_verify_block', '_native_verified_block_volume_device',
                         '_native_verified_block_manifest_sha384', '_native_verified_block_root_authorized',
                         '_native_ufs_block_authenticates', '__ZN14NativeUfsBlock20configureCachedTableEPKhy'))
        require(not any(s.startswith(('_sp11_nvme_', '_sp11NvmeRoot', '_denali_commit_', '_denali_apfs_',
                                      '_native_ufs_store_', '_native_ufs_source_', '_native_ufs_log_', '_native_ufs_export_',
                                      '_native_source_storage_start', '_native_owner_data_', '_denali_window_', '_denali_root_',
                                      '_denali_ro_', '_denali_data_')) or 'NativeRamBlock' in s or '9NativeUfs' in s
                        for s in symbols), 'unexpected physical transport, root or store provider in App test')
    if profile in ('virt-apfs', 'virt-commit'):
        expected.update(('_denali_apfs_start', '_denali_apfs_mount', '_denali_apfs_event', '_native_ram_block_volume_seed',
                         '_native_source_storage_parent', '_native_ram_block_ready', '_native_ram_block_writes'))
        guard = {'_native_ufs_store_'+s for s in ('mode', 'gpt_check', 'open', 'read', 'write', 'write_cached', 'sync')}
        require({s for s in symbols if s.startswith('_native_ufs_')} == guard, 'unexpected APFS guard API')
        if profile == 'virt-apfs':
            require(not any(s.startswith(('_sp11_nvme_', '_denali_commit_')) for s in symbols), 'NVMe in volatile APFS')
        else:
            expected.update(('_denali_commit_begin', '_denali_commit_stop', '_sp11_nvme_init', '_sp11_nvme_read',
                             '_sp11_nvme_arm_write_fence', '_sp11_nvme_write', '_sp11_nvme_flush'))
        require(not any(s.startswith(('_native_owner_data_', '_native_source_storage_start', '_denali_root_',
                                      '_denali_ro_', '_denali_data_', '_denali_window_', '_sp11NvmeRoot'))
                        or 'NativeUfs' in s for s in symbols), 'board storage or owner activation in synthetic APFS')
    if profile == 'virt-data':
        expected.update(('_denali_data_start', '_denali_data_event', '_native_source_storage_parent',
                         '__ZN14NativeRamBlock11attachStoreEv', '_native_ufs_store_open', '_native_ufs_store_sync',
                         '_native_ufs_store_write', '_native_ufs_store_write_cached', '_native_ufs_store_read',
                         '_sp11_nvme_init', '_sp11_nvme_arm_write_fence', '_sp11_nvme_write', '_sp11_nvme_flush'))
        require(not any(s.startswith(('_denali_root_', '_denali_window_', '_denali_ro_', '_sp11NvmeRoot',
                        '_native_ufs_source_', '_native_source_storage_start')) or 'NativeUfs' in s for s in symbols),
                'unexpected board or read-only service in synthetic Data profile')
    if profile in ('virt-ro', 'virt-root', 'virt-composite-window'):
        require(not any(s.startswith(('_sp11_nvme_', '_native_ufs_')) or 'sp11NvmeRoot' in s or
                        'NativeRamBlock' in s for s in symbols) and
                ('_denali_window_read' in symbols) == (profile == 'virt-root') and
                ('_denali_ro_scan' in symbols) == (profile == 'virt-ro'), 'mixed storage APIs')
    require(expected <= symbols, f'kernel missing symbols {sorted(expected - symbols)}')
    demangled = set(run('xcrun', 'nm', '-gUjC', path).splitlines())
    require({'OSNumber::withNumber(unsigned long long, unsigned int)', 'IOPMPowerSource::updateStatus()',
             'IOPMPowerSource::gMetaClass'} <= demangled, 'C++ symbol check')
    # Literal strings after the section list may contain non-UTF-8 bytes.
    members, marker, _ = path.with_suffix('.map').read_bytes().partition(b'# Sections:')
    require(marker, 'missing map section list')
    members = members.decode()
    archives = sorted(set(re.findall(r'/([^/\n]+\.a)\(', members)))
    require({'libArmCpu.a', 'libArmDTPlatform.a', 'libpthread_kernel.a', 'libSP11Stage1Stubs.a',
             'libcorecrypto_kernel_noasm-namespaced.a'} <= set(archives), 'linked archive members')
    require(('libDenaliVirtTriad.a' in archives) == triad and
            ('libDenaliVirtSystem.a' in archives) == (profile == 'virt-system') and
            ('libDenaliVirtPair.a' in archives) == (profile in ('virt-pair', 'virt-guard')) and
            ('libDenaliVirtApp.a' in archives) == (profile == 'virt-app') and
            ('libDenaliVirtCommit.a' in archives) == (profile == 'virt-commit') and
            ('libDenaliVirtApfs.a' in archives) == (profile == 'virt-apfs') and
            ('libDenaliVirtRo.a' in archives) == (profile in ('virt-ro', 'virt-composite-window')) and
            ('libDenaliVirtRoot.a' in archives) == (profile == 'virt-root') and
            ('libDenaliVirtData.a' in archives) == (profile == 'virt-data'), 'wrong NVMe probe selection')
    require(('libDenaliVirtHid.a' in archives) == (profile == 'virt-hid') and
            ('libDenaliVirtGop.a' in archives) == (profile == 'virt-gop') and
            ('libNativeLegacyDisplay.late.a' in archives) == (profile == 'gui-abi') and
            (profile != 'gui-abi' or not any(s.startswith('libSP11Usb') for s in archives)), 'GUI archive selection')
    allowed_attaches = set()
    if denali_cover:
        require(profile == 'denali-vm-split-tcg' and 'libDenaliRoot.a' in archives and
                {'_denali_cover_status','_sp11_sam_hid_device_probe','_denali_ramfile_attach',
                 '_denali_recovery_disk','_native_legacy_display_late_probe'} <= symbols,
                'Type Cover requires the Denali Recovery device build')
        allowed_attaches.add('_sp11_sam_service_attach')
    if not board:
        attaches = {s for s in symbols if s.endswith('_service_attach') and s.startswith('_sp11_')}
        require('_sheng_pmgr_run' not in symbols and attaches == allowed_attaches and
                not any('AppleUSBXHCI' in s or 'SP11Nvme' in s for s in symbols), 'C2 device reference')
        require(not any(a.startswith(('libSP11', 'libSheng')) and a != 'libSP11Stage1Stubs.a' for a in archives),
                'C2 board service archive')
    return dict(report, profile=profile, linked_archives=archives, required_symbols=sorted(expected),
                static_if_sites_prepatched=seal['static_if_sites_prepatched'], runtime_selftests_executed=False,
                requires_external_collection=board or profile in ('virt-gop', 'virt-hid'))
