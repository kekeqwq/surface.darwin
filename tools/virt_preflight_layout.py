"""Code, driver return sites and data fields for the single preflight fileset only."""
import json

import apfs
import virt_late_io as late
import virt_preflight_build as build
import virt_preflight_trace as audit
import virt_reset_layout as prior
from r0 import require, sha
from sources import ROOT
from virt_feedback_io import (
    BASE,
    COPY,
    HANDLER,
    MAC,
    NOTIFY,
    QUERY,
    SETUP,
    SYSCALL,
    c2,
    commit,
    old,
    rng,
    store,
    ticket,
)

WORK = ROOT/'build/darwin-preflight-_5p0aghr'
MANIFEST = '205304a3f4d4eeb73b4f52309e24e8ad6afcbf4531cf7284c2a401e8c26aab4a'
FILESET = '3fbbcb36841bbdeee570050b58778c5672ecf9f4c92d9cb38ea2abd6defc455f'
ACTION, INVOKE, HALT = 0x4eeb744, 0x4eeb7b4, 0x4b9804c
CALLBACK, PUBLICATION = 0x515b2ec, 0x52573d4
RELEASE_LR = (0x5259094, 0x52590e0)
IDENTITY = '__ZN12_GLOBAL__N_114ticketIdentityEj'
GATES = {'gate.type': ACTION+0xc, 'gate.ram': ACTION+0x18, 'gate.ready': ACTION+0x30, 'gate.other': ACTION+0x40,
         'gate.deny': ACTION+0x28, 'gate.allow': ACTION+0x4c, 'halt.spin': HALT+0x38}
CODE = {
    '_cycle_action': (ACTION, 112, 'c10685c0588e21199f7cb86955a84a45369c3104ead100fa98abb8d793b184e2'),
    '_cycle_invoke': (INVOKE, 100, '5ee096858f848015795fdf9b7625a4eeccced86fb2b23902ce7dedf7bcf2c321'),
    '_halt_all_cpus': (HALT, 60, 'f33686b971060f3123c4880def1e7e75173abd6007521c6df86e24a6a16c85c3'),
    commit.STOP: (0x5258a9c, 0x6a4, '2668e963e42252fa5bde71cce2817eb945c8d6869d6ca3b9a411b8a2c3849713'),
    ticket.FINISH: (0x52570b8, 0x33c, '9d0339efd953c8e856af8583f99b31fc44cfb121fa6abc09b919703f2697f33c'),
    IDENTITY: (0x5259258, 0x80, '0cef0f1736831ec83c8c1d9c2ef772d921833923a6332fcd6c00585f623e7252'),
}
# The compiler moved final.flush by -4 relative to feedback, final.read by 0,
# and most other local driver callers by +8. Never infer one common slide.
RETURNS = {'gpt.first': (0x5258324, late.READ), 'gpt.last': (0x52583ac, late.READ), 'gpt.scan': (0x5256c94, late.READ),
           'initial.read': (0x5257d4c, late.READ), 'store.read': (0x52585b4, late.READ), 'final.read': (0x5258c9c, late.READ),
           'setup.flush': (0x5258a54, late.FLUSH), 'final.flush': (0x5258e50, late.FLUSH)}
POWER = ('_cycle_observe', '_cycle_hvc', '_cycle_install', '_cycle_invoke', '_cycle_action', '_sp11_power_dispatch',
         '_sp11_power_install_platform', '_sp11_psci_invoke', '_reboot', '_mac_system_check_reboot', '_reboot_kernel',
         '_IOSystemShutdownNotification', '_proc_shutdown', '_sync', '_vfs_unmountall', '_count_busy_buffers',
         '_if_down_all', '_host_reboot', '_halt_all_cpus', '_PEHaltRestart', '_PEHaltRestartInternal', '_IOSetRecoveryBoot')


def inputs():
    p = WORK/'preflight.json'
    require(p.resolve() == p and p.stat().st_nlink == 1 and sha(p) == MANIFEST, 'unrecognized preflight build')
    result = build.qualify(WORK)
    require(result == json.loads(p.read_bytes()) and result['pins']['virt-commit-fileset/kernel.macho'] == FILESET,
            'preflight input drift')
    return result


def code(image, s):
    for k, (off, n, pin) in CODE.items():
        require(s[k] == BASE+off and apfs.hash_bytes(image[off:off+n]) == pin, 'changed code: '+k)
    calls = {HALT+0x34: '_PEHaltRestart', INVOKE+0x3c: ticket.FINISH, INVOKE+0x4c: '_cycle_hvc',
             PUBLICATION-4: ticket.EVENT, 0x4ee7e28: COPY, **{k-4: audit.RELEASE for k in RELEASE_LR},
             **{k: IDENTITY for k in (0x5259014, 0x5259070, 0x52590bc)}}
    for pos, k in calls.items():
        old.branch(image, pos, s[k]-BASE)
    for pos, k in ((0x4c1d0cc, '_dounmount'), (0x4ee8034, NOTIFY), (0x4ee805c, NOTIFY),
                   (ACTION+0x6c, '_sp11_power_dispatch'), (s['_PEHaltRestart']-BASE+8, '_PEHaltRestartInternal')):
        old.branch(image, pos, s[k]-BASE, 5)
    old.branch(image, HALT+0x38, HALT+0x38, 5)
    old.branch(image, 0x5256a44, 0x5256360)
    require(s['_sp11_nvme_parse_gpt'] == BASE+0x5256970 and image[0x5256a34:0x5256a38].hex() == '41008052' and
            s[HANDLER] == BASE+0x4ee7d4c and s['_cycle_observe'] == BASE+0x4ee7e4c and
            s['_unix_syscall']+0x320 == BASE+SYSCALL and image[SYSCALL-4:SYSCALL+4].hex() == '11093fd7fa0300aa',
            'other GPT path, receipt or dispatcher')
    require(image[CALLBACK-4:CALLBACK+44].hex() ==
            '10093fd70200001400008012fd7b44a9f44f43a9f65742a9f85f41a9ff430191ff0f5fd65f2403d5010080524dffff17' and
            image[ACTION+0x24:ACTION+0x30].hex() == '680000b400008012c0035fd6', 'changed PE callback')
    # ldr x8,...; str wzr,[x8,#4]; dsb sy; ldr x8,...; ldr w2,[x8,#4]
    require(image[RELEASE_LR[0]:RELEASE_LR[0]+20].hex() == 'a8b243f91f0500b99f3f03d5a8b243f9020540b9',
            'changed PCI command store, barrier or readback')


def sites():
    manifest = inputs()
    kernel = WORK/'virt-commit/mach.development.bcm2837'
    folder = WORK/'virt-commit-fileset'
    info = json.loads((folder/'verified.json').read_bytes())
    require(info['text_delta'] == 0x4644000 and int(info['entry'], 16) == BASE+0x4b93488 and
            info['sha256'] == FILESET and info['branches'] == 0, 'unexpected entry')
    image = (folder/'kernel.macho').read_bytes()
    names = (*store.SYMBOLS, *POWER, rng.GET, rng.REPORT, rng.EVENT, *old.EXTRA, ticket.IN, ticket.OUT, ticket.EVENT,
             ticket.FINISH, NOTIFY, COPY, HANDLER, QUERY, MAC, audit.RELEASE, IDENTITY)
    s = c2.addresses(kernel, info['text_delta'], names)
    code(image, s)
    del s[IDENTITY]  # identity is proven statically; keep the two event rows adjacent in the CPU projection
    calls = RETURNS | {k: (v, '_native_ufs_store_write') for k, v in SETUP.items()}
    for k, (pc, target) in old.CALLS.items():
        if k == 'write.ret':
            pc = 0x52588f0
        elif k in ('direct.ret', 'bits.ret', 'run.ret', 'commit.a', 'commit.b'):
            pc += 0x200
        calls[k] = (pc, target)
    for name, (pc, target) in calls.items():
        old.branch(image, pc-4, s[target]-BASE)
        require(name not in s, 'duplicate continuation')
        s[name] = BASE+pc
    extra = GATES | {'syscall.ret': SYSCALL, 'copy.ret': 0x4ee7e2c}
    require(not set(s).intersection(extra), 'duplicate gate or syscall site')
    s.update({k: BASE+v for k, v in extra.items()})
    require(len(set(s.values())) == len(s) and not set(s.values()).intersection(manifest['pcs'].values()), 'PC alias')
    original, span = prior.segment(kernel.read_bytes(), 2)
    moved, available = prior.segment(image, 12)
    layout = json.loads((folder/'kernel.json').read_bytes())['statistics']['segment_layout']['__DATA']
    require(layout == {'old': hex(original), 'new': hex(moved), 'size': hex(span)} and span <= available and
            moved-original == 0x4b90000, 'wrong data mapping')
    data = c2.addresses(kernel, 0, tuple(prior.FIELDS))
    fields = {}
    for name, (pos, width) in prior.FIELDS.items():
        off = prior.load_x8(image, ACTION+pos, width)
        require(original <= data[name] <= original+span-width and data[name]+moved-original == BASE+off,
                'wrong loaded field: '+name)
        fields[name] = off
    return s, manifest['pcs'], fields
