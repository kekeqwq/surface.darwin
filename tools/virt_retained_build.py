"""Rebuild the fixed synthetic read-only receiver. No launch, device paths or board outputs."""
import json
import os
import shutil
import tempfile
from pathlib import Path

import apfs
import virt_handoff_retained as inputs
import virt_handoff_retained_host as host
from r0 import require, sha
from sources import ROOT
from virt_handoff_retained import PROBE, SLOT, STORE, ctrl, hash_bytes, ro, substitute
from virt_preflight_build import CONTROLLER_ARGV, OBJ, OUT, PROFILE

PREFIX = 'darwin-retained-'
PARENT = '1c2d3d4e35cf820df216fe10d2ea2099680af83348da8e3c271cde37ab401b63'
COPIES = {
    'kern_exec.o': '517ee5051d2e72828d6cf32c6ace1578e81ae8d98954a47a8bb513ecd7c49eb0',
    'vfs_syscalls.o': 'ca9c28c821a10930483e74cf2ef14f388e344b045f6f3a8aac442db9cefb1b38',
    'bsd_init.o': ro.store.PINS['bsd_init.o'],
    'start_data_disk.inc': 'bb8a0713ab23ff3b053e2097f5e7ed9783b944be9958c412cc92fc9ed80a42ba',
    'apfs_fixture.h': 'd38f5b6a3bff19073160723627a0cde7fcac638a7b16cfed0bd8045b6123c3c5',
    **{k: pin for k, pin in ro.reader.PINS.items() if k != 'virt_commit.cpp'},
}
CLAIM = '_denali_retained_claim'
WITNESS = '''extern "C" __attribute__((noinline,used)) void denali_retained_claim(
    uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    __asm__ volatile("" : : "r"(a), "r"(b), "r"(c), "r"(d) : "memory");
}
'''
RECEIPT = '''    uint64_t claim[4];
    memcpy(claim, expected, sizeof(claim));
    denali_retained_claim(claim[0], claim[1], claim[2], claim[3]);
'''
rng, ticket = ctrl.rng, ctrl.ticket


def parent():
    require(sha(host.REPORT) == PARENT, 'changed host reference')
    ref = json.loads(host.REPORT.read_bytes())
    require(ref['sources'] == host.sources() and all(sha(ROOT/k) == pin for k, pin in ref['sources'].items())
            and all(sha(PROBE/k) == pin for k, pin in ticket.PROBES.items()), 'changed host or loader source')
    return ref


def controller():
    reader = ro.reader.controller((PROBE/'virt_commit.cpp').read_text())
    src = inputs.reader_controller(reader)
    require(hash_bytes(src.encode()) == parent()['retained_controller_sha256'], 'wrong read-only receiver')
    enter = 'extern "C" unsigned denali_commit_begin('
    check = '    unsigned rc = inspect(expected);'
    src = substitute(src, enter, WITNESS+enter)
    return substitute(src, check, RECEIPT+check)


def loader(original):
    """Keep the PCI reader, seed fill, final memory map, EBS and entry. No TcgWarm, no fallback."""
    base = ticket.efi_source(rng.overlay(original))
    require(hash_bytes(base.encode()) == ticket.DRIVER['DarwinBoot.c'], 'unexpected EFI parent')
    read = (PROBE/'virt_ticket_efi.inc').read_text().split('STATIC EFI_STATUS\nTcgWarm')[0]
    # A separate fixture-only writer to BAR2 uses exactly the reader's identity and command checks.
    prime = read[read.index('STATIC EFI_STATUS'):]
    prime = substitute(substitute(prime, 'TcgReadTicket', 'TcgPrime'), 'Found->Mem.Read', 'Found->Mem.Write')
    blank, = [line for line in ctrl.commit.generated(ro.ROOT)['commit_fixture.h'].splitlines() if 'blank_hash' in line]
    headers = read + prime + blank.replace('uint8_t', 'UINT8')+'\n#include "virt_retained_efi.inc"'
    src = substitute(base, '#include "virt_ticket_efi.inc"', headers)
    src = substitute(src, 'STATIC\nEFI_STATUS\nParseKernelHeader', '#include "virt_retained_fixture.inc"\n\n'
                     'STATIC\nEFI_STATUS\nParseKernelHeader')
    src = substitute(src, '"'+STORE+'"', '"'+SLOT+'"')
    src = substitute(src, '  Root->Close (Root); Root = NULL;\n', '')
    src = substitute(src, '  Status = TcgWarm (', '  Status = TcgFixture (Root, ')
    src = substitute(src, '  CopyMem (Args->CommandLine, CommandLine, sizeof (CommandLine));\n  Status = TcgFillSeed',
                     '  Root->Close (Root); Root = NULL;\n  Status = TcgFillSeed')
    require('TcgWarm' not in src and STORE not in src and src.count('Found->Mem.Write') == 1, 'wrong EFI variant')
    return src


def driver(d):
    shadow = rng.shadow
    original, make, flags, includes = shadow.build_inputs()
    entry = shadow.MODULE/'OUTPUT/Entry.obj'
    genfw = ROOT/'build/GenFw-local'
    require(sha(entry) == rng.ENTRY and sha(genfw) == rng.GENFW, 'changed entry or GenFw')
    source = d/'DarwinBoot.c'
    source.write_text(loader((original/source.name).read_text()))
    macros = ['-DDENALI_TCG_RNG=1', '-DDENALI_TCG_TICKET=1', '-DDENALI_TCG_RETAINED_READER=1']
    raw, final = d/'Retained.dll', d/'Retained.efi'
    _, layout, _ = shadow.link_driver(raw, source, make, flags, includes, macros, [], [entry])
    require('DarwinEnter' in layout and 'denali_boot_window_publish' not in layout, 'wrong entry')
    rng.pe.convert(genfw, raw, final)
    return {p.name: sha(p) for p in (source, raw, final)}


def private(work):
    require(os.geteuid() and work.parent == ROOT/'build' and work.name.startswith(PREFIX), 'private TCG fixture only')
    ctrl.xnu.span.lease.private(work)


def compile_reader(dest):
    source = OUT/PROFILE/'virt_commit.o.argv.json'
    require(sha(source) == CONTROLLER_ARGV, 'different C++ command')
    args = json.loads(source.read_text().replace('/private/tmp/denali-xsn4s0os/out/', str(OUT)+'/')
                      .replace(str(OUT/PROFILE), str(dest)))
    i = args.index('-xc++')+1
    require(args[i:i+3] == [str(PROBE/'virt_commit.cpp'), '-o', str(dest/'virt_commit.o')] and
            args[args.index('-MF')+1] == str(dest/'virt_commit.d') and '-DDENALI_TCG_COMMIT=1' in args,
            'unexpected input or output')
    mod = dest/'virt_commit.cpp'
    mod.write_text(controller())
    args[i] = str(mod)
    args.extend(['-DDENALI_TCG_RETAINED_READER=1', '-iquote', str(PROBE)])
    ro.store.checked_run(args, OBJ/'iokit/DEVELOPMENT', dest/'commit.log', 90)
    symbols = set(ctrl.c2.run('xcrun', 'nm', '-j', dest/'virt_commit.o').splitlines())
    require({CLAIM, '_sp11_nvme_read', '_sp11_nvme_parse_gpt'} <= symbols and
            not symbols.intersection(host.MUTATORS | {ticket.IN, ticket.OUT, ticket.EVENT, '_sp11_nvme_probe_ecam'}),
            'not a read-only controller object')


def manifest(work):
    private(work)
    dest = work/PROFILE
    prior = inputs.references()['cases']['cut']['reader']['efi']
    require((dest/'virt_commit.cpp').read_text() == controller() and
            all(sha(dest/k) == pin for k, pin in COPIES.items()) and
            hash_bytes(apfs.envelope(work/apfs.PROFILE)) == prior['EFI/UniXNU/Payloads/scratch.bin'] and
            apfs.header(work/apfs.PROFILE) == (dest/'apfs_fixture.h').read_text(), 'wrong controller or RAM fixture')
    ro.guest.check_programs(work, store=True, recover=True)
    paths = ['init.macho', 'job.macho', 'firmware/Retained.efi', 'firmware/Retained.dll', 'firmware/DarwinBoot.c',
             'virt-commit-fileset/kernel.macho', 'virt-commit-fileset/verified.json',
             *[PROFILE+'/'+n for n in (*COPIES, 'virt_commit.cpp', 'virt_commit.o', 'mach.development.bcm2837')]]
    require(all((work/p).resolve() == work/p and (work/p).stat().st_nlink == 1 for p in paths), 'linked input')
    return {k: sha(work/k) for k in paths}


def build():
    os.umask(0o077)
    ctrl.old.reserve()
    parent()
    units = ctrl.commit.members(OUT)
    require(tuple(sha(p) for p in units[:2]) == ro.guest.LATE and sha(units[3]) ==
            '3ca614be881438da7f2e0724911dd3fac302e0fa69de45f18932c399289c4a9f' and
            all(sha(OUT/PROFILE/k) == pin for k, pin in ro.store.PINS.items()), 'different parent build')
    work = Path(tempfile.mkdtemp(prefix=PREFIX, dir=ROOT/'build'))
    print('work:', work, flush=True)
    private(work)
    fw, dest = work/'firmware', work/PROFILE
    fw.mkdir()
    with tempfile.TemporaryDirectory(dir=work) as other:
        require(driver(fw) == driver(Path(other)), 'EFI builds differ')
    dest.mkdir()
    (work/'tree').symlink_to(OUT/'tree', target_is_directory=True)
    for name, pin in COPIES.items():
        require(sha(ro.ROOT/PROFILE/name) == pin, 'changed reader input: '+name)
        shutil.copyfile(ro.ROOT/PROFILE/name, dest/name)
    for name in ('init.macho', 'job.macho', 'virt-apfs/seed.bin', 'virt-apfs/md0.hfs', 'virt-apfs/fixture.json'):
        (work/name).parent.mkdir(exist_ok=True)
        shutil.copyfile(ro.ROOT/name, work/name)
    compile_reader(dest)
    members = [*units[:2], dest/'virt_apfs.o', units[3], dest/'virt_commit.o']
    ro.guest.link_variant(OUT, work, PROFILE, 'libDenaliVirtCommit.a', members,
                          replacements=[(OBJ/'bsd/DEVELOPMENT/vfs_syscalls.o', dest/'vfs_syscalls.o')])
    with (work/'retained.json').open('xb') as fp:
        fp.write(ctrl.encoded(manifest(work)))
    print('manifest:', sha(work/'retained.json'))


if __name__ == '__main__':
    build()
