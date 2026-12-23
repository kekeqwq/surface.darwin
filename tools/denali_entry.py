"""Build an isolated terminal XNU first-CPU diagnostic from the C2 compile records."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import collection
import denali_c2_layout as layout
import runtime
from r0 import require, sha
from sources import ROOT, check

PROFILE = 'denali-entry'
OLD = '/private/tmp/denali-xsn4s0os/'
PROBE = ROOT/'probe/denali_first_cpu.inc'
START = 'tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT/start.o'


def instrument(src):
    anchor = '\t// Clear the registers that will be used to store the userspace thread pointer and CPU number.'
    require(src.count(anchor) == 1 and src.index('LEXT(start_first_cpu)') < src.index('BA_BOOT_FLAGS', src.index('LEXT(start_first_cpu)')) < src.index(anchor),
            'unexpected first CPU insertion point')
    return src.replace(anchor, PROBE.read_text()+'\n'+anchor)


def table_instrument(src):
    src = instrument(src)
    code = PROBE.read_text()
    prefix, draw = code.split('    // x=96..207')
    draw = draw[draw.index('    add x9, x9, x11'):].replace('#112', '#176').replace('#384', '#512')
    guard = '''    // Save the checked framebuffer and stride across the table builder.
    mov x27, x9
    mov x28, x11
    tst x25, #4095
    b.ne Ldenali_park
    cmp x25, x23
    b.lo Ldenali_park
    add x9, x25, #16, lsl #12
    cmp x9, x20
    b.hi Ldenali_park
'''
    anchor = 'Lbootstrap_tables_ready:\n\t/* Ensure TTEs are visible */\n\tdsb\t\tish\n'
    require(src.count(anchor) == 1 and src.count(code) == 1, 'unexpected bootstrap barrier')
    return src.replace(code, prefix+guard).replace(anchor, anchor+(ROOT/'probe/denali_tables.inc').read_text()+draw)


def mmu_instrument(src):
    src = table_instrument(src)
    start = src.index('    mov x9, x27\n', src.index('_denali_tables_check:'))
    end = src.index('\n\tb\t\tcommon_start', start)
    draw = src[src.index('    add x9, x9, #512', start):end].replace('#176', '#240')
    ret = '\t// Return to arm_init()\n\tret\n'
    require(src.count(ret) == 1 and draw.count('Ldenali_park:') == 1, 'cold return or terminal changed')
    src = src[:start]+(ROOT/'probe/denali_mmu.inc').read_text()+src[end:]
    return src.replace(ret, (ROOT/'probe/denali_virtual.inc').read_text()+draw+'\n')


def c_instrument(src, *, rebase=False):
    src = mmu_instrument(src)
    anchor = '    // Last pool page is unused.'
    require(src.count(anchor) == 1, 'missing display alias anchor')
    prefix = 'denali_rebase_prefix.inc' if rebase else 'denali_headers.inc'
    src = src.replace(anchor, (ROOT/'probe'/prefix).read_text()+anchor)
    anchor = '    add x9, x9, #512'
    require(src.count(anchor) == 1, 'missing virtual draw anchor')
    return src.replace(anchor, '    ret\n'+anchor)


def prevm_instrument(original, *, bounds=False):
    anchor = '\nvoid\narm_init(\n'
    require(original.count(anchor) == 1, 'definition anchor')
    overlay = (ROOT/'probe/denali_prevm.inc').read_text()
    if bounds:
        require(overlay.count('step >= 4') == 1, 'pre-VM display bounds')
        overlay = overlay.replace('step >= 4', 'step >= 7')
    original = original.replace(anchor, '\n'+overlay+anchor)
    diagnostic = (ROOT/'probe/denali_platform.inc').read_text().split('\tconst uintptr_t alias', 1)[0]
    anchors = {
        '\tarm_slide_rebase_and_sign_image();': '\tboot_args *denali_received = args;\n\tarm_slide_rebase_and_sign_image();',
        '\tboot_progress_init();': diagnostic+'\tdenali_prevm_tile(args, 0);\n\tboot_progress_init();',
        '\tboot_cpu_id = ml_get_boot_cpu_number();': '''\tboot_cpu_id = ml_get_boot_cpu_number();
\tif (boot_cpu_id != 0 || ml_get_max_cpu_number() != 0) {
\t\tfor (;;) __asm__ volatile("wfe");
\t}
\tdenali_prevm_tile(args, 1);''',
        '\trtclock_early_init();': '''\trtclock_early_init();
\tif (current_thread() != thread || thread->machine.CpuDatap != &BootCpuData) {
\t\tfor (;;) __asm__ volatile("wfe");
\t}
\tdenali_prevm_clock(args);''',
        '\tarm_vm_init(xmaxmem, args);': '''\tif (gDramBase > args->physBase || args->physBase - gDramBase > gDramSize ||
\t    args->memSize > gDramSize - (args->physBase - gDramBase) ||
\t    args->topOfKernelData != args->physBase + 0x8878000ULL || PAGE_SHIFT_CONST != 12) {
\t\tfor (;;) __asm__ volatile("wfe");
\t}
\tdenali_prevm_tile(args, 3);
\t__asm__ volatile("dsb sy\\n1: wfe\\nb 1b" ::: "memory");
\t__builtin_unreachable();
\tarm_vm_init(xmaxmem, args);''',
    }
    if bounds:
        anchors['\ttimer_call_init();'] = '\ttimer_call_init();\n\tdenali_prevm_tile(args, 3);'
        anchors['\tprocessor_bootstrap();'] = '\tprocessor_bootstrap();\n\tdenali_prevm_tile(args, 4);'
        key = '\tarm_vm_init(xmaxmem, args);'
        original_check = anchors[key]
        require(original_check.count('gDramSize - (args->physBase - gDramBase) ||') == 1, 'DRAM check drift')
        anchors[key] = original_check.replace('gDramSize - (args->physBase - gDramBase) ||', '''gDramSize - (args->physBase - gDramBase)) {
\t\tfor (;;) __asm__ volatile("wfe");
\t}
\tdenali_prevm_tile(args, 5);
\tif (''').replace('denali_prevm_tile(args, 3)', 'denali_prevm_tile(args, 6)')
    for before, after in anchors.items():
        require(original.count(before) == 1, 'pre-VM checkpoint drift')
        original = original.replace(before, after)
    return original


def vm_step(step):
    return f'\n\tif (!denali_vm_mark(args, {step})) {{\n\t\tfor (;;) __asm__ volatile("wfe");\n\t}}\n'


def vm_instrument(original, *, head=False, narrow=False, display=False, split=False):
    if display:
        anchor = '\n__startup_func\nvoid\narm_init(\n'
        require(original.count(anchor) == 1, 'VM display definition anchor')
        status = (ROOT/'probe/denali_status_text.h').read_text() if split else ''
        original = original.replace(anchor, '\n'+status+(ROOT/'probe/denali_vm_display.inc').read_text()+anchor)
        enter = '\tboot_progress_stage("arm_vm_init enter");'
        require(original.count(enter) == 1, 'VM display pre-switch anchor')
        original = original.replace(enter, '''\tif (!denali_vm_mark(args, false)) {
\t\tfor (;;) __asm__ volatile("wfe");
\t}
'''+enter)
    if head:
        # TCG only: the pinned RELEASE loader actually allocates 0xa878000 bytes.
        # Leave the original bootstrap tables in place for this control. Only VM
        # receives the smaller span, without claiming its unallocated tail.
        call = '\tarm_vm_init(xmaxmem, args);'
        require(original.count(call) == 1, 'VM call anchor')
        original = original.replace(call, '''\tif (args->physBase != 0x48004000 || args->memSize != 0x36000000 ||
\t    args->topOfKernelData != args->physBase + 0x8878000 || xmaxmem != 0) {
\t\tfor (;;) __asm__ volatile("wfe");
\t}
\targs->memSize = args->memSizeActual = 0xa878000;
'''+call)
        if narrow:
            original = original.replace('args->physBase != 0x48004000 || args->memSize != 0x36000000 ||',
                '!((args->physBase == 0x48004000 && args->memSize == 0x36000000) ||\n'
                '\t      (args->physBase == 0x880004000ULL && args->memSize == 0x180000000ULL)) ||')
            original = original.replace('= 0xa878000;', '= (args->physBase == 0x48004000) ? 0xa878000 : 0xe878000;')
    before = '\tboot_progress_stage("arm_vm_init returned");'
    require(original.count(before) == 1, 'VM return anchor')
    check = '''\t/* TCG-only terminal observation after the unmodified arm_vm_init. */
\textern vm_offset_t first_avail;
\textern pmap_paddr_t avail_end, cpu_ttep;
\tuint64_t ttbr;
\t__asm__ volatile("mrs %0, TTBR1_EL1" : "=r"(ttbr));
\tif ((ttbr & 0x0000fffffffff000ULL) == cpu_ttep && cpu_ttep != 0 &&
\t    first_avail > args->topOfKernelData && first_avail < avail_end &&
\t    !(first_avail & 4095) && avail_end <= args->physBase + args->memSize) {
\t\t__asm__ volatile("dsb sy\\n1: wfe\\nb 1b" ::: "memory");
\t\t__builtin_unreachable();
\t}
\tfor (;;) __asm__ volatile("wfe");'''
    if display:
        check = check.replace('avail_end <= args->physBase + args->memSize)',
                              'avail_end <= args->physBase + args->memSize && denali_vm_mark(args, true))')
    if split:
        original = '#define DENALI_VM_SPLIT 1\n'+original
        check = vm_step(5)+check.replace('denali_vm_mark(args, true)', 'denali_vm_mark(args, 6)')
        # Keep the calibrated TCG stop and park on any failed check. Only
        # the known Denali PA may continue after a successful step 6.
        park = check[check.index('\t\t__asm__ volatile'):]
        check = check.replace(park, '''		if (args->physBase != 0x880004000ULL) {
			__asm__ volatile("dsb sy\\n1: wfe\\nb 1b" ::: "memory");
			__builtin_unreachable();
		}
	} else {
		for (;;) __asm__ volatile("wfe");
	}''')
        # Step 7 is inside machine_startup. Step 8 marks a secondary entry
        # via PE_state.bootArgs, set before attempting to wake secondaries.
        cpu = 'arm_init_cpu(\n\tcpu_data_t      *cpu_data_ptr,\n\tuint64_t __unused hib_header_phys)\n{'
        require(original.count(cpu) == 1, 'arm_init_cpu anchor')
        original = original.replace(cpu, cpu+'\n\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 8);')
    return original.replace(before, check)


def machine_object(out, entry, relocate, env):  # step 7 falls through into kernel_bootstrap; step 9 marks its entry
    obj = out/START.replace('start.o', 'machine_routines.o')
    rec = obj.with_suffix('.o.json')
    src = out/'tree/.cache/xnu-work/osfmk/arm64/machine_routines.c'
    require(sha(src) == '412d6c3f6e7aa99b4168bb559302feb1c9ad3d2889238d5f2a85f290c03400b5' and
            sha(rec) == 'f5f5bc1dd3b6374e7ce71c453dfea776353f7021bc5afc6ffc35aef998c90aeb', 'machine_routines TU drift')
    source = src.read_text()
    body = 'void\nmachine_startup(__unused boot_args * args)\n{'
    require(source.count(body) == 1, 'machine_startup body anchor')
    source = source.replace(body, 'extern bool denali_vm_mark(const boot_args *, unsigned);\n\n'+body+'\n\tdenali_vm_mark(args, 7);')
    # Step 10: a secondary is being booted (processor_boot call in
    # ml_processor_register). Step 8 (arm_init_cpu entry) proves the wake
    # succeeded; step 10 alone means the attempt happened but the secondary
    # never entered arm_init_cpu.
    wake = '\tprocessor_boot(processor);'
    require(source.count(wake) == 1, 'processor_boot anchor')
    source = source.replace(wake, '\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 10);\n'+wake)
    r = json.loads(relocate(rec.read_text()).strip().rstrip(','))
    argv = r['arguments']
    require(argv[2:5] == [str(src), '-o', 'machine_routines.o'], 'machine_routines compile record')
    target, derived = entry/'machine_routines.o', entry/'machine_routines.c'
    derived.write_text(source)
    cmd = [*argv[:2], str(derived), '-o', str(target), *argv[5:]]
    (entry/'machine_routines.argv.json').write_text(json.dumps(cmd, indent=2))
    with (entry/'machine_routines.log').open('x') as log:
        result = subprocess.run(cmd, cwd=r['directory'], env=env, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (entry/'machine_routines.log').read_text()[-1500:])
    return str(obj), str(target)


def startup_object(out, entry, relocate, env, *, smp_screen=False):
    obj = out/START.replace('start.o', 'startup.o')
    rec = obj.with_suffix('.o.json')
    src = out/'tree/.cache/xnu-work/osfmk/kern/startup.c'
    require(sha(src) == 'c4f226c70e0ae819609e56837298f071c979a22fe8d71986c4c06f8de11bdcc2' and
            sha(rec) == '1a2de5a46c18779967d57d42d74e2e69a3b890c22dad728003568ebc9a171350', 'startup TU drift')
    source = src.read_text()
    body = 'void\nkernel_bootstrap(void)\n{'
    require(source.count(body) == 1, 'kernel_bootstrap anchor')
    source = source.replace(body, '''#include "denali_dispatch_fault.h"
extern bool denali_vm_mark(const boot_args *, unsigned);

/* Startup-thread only. Preserve the caller's interrupt mask; the shared
 * marker still requires the canonical invalid TTBR0 before it will draw. */
__attribute__((noinline)) void
denali_startup_mark(unsigned step)
{
	const boot_args *args = (const boot_args *)PE_state.bootArgs;
	if (args == NULL || args->physBase != 0x880004000ULL) return;
	uint64_t mask, ttbr, restored;
	/* Darwin AArch64 treats ';' as a comment, not an instruction separator. */
	__asm__ volatile("mrs %0, daif\\n\\tmsr daifset, #15\\n\\tisb\\n\\tmrs %1, ttbr0_el1"
	    : "=r"(mask), "=r"(ttbr) :: "memory");
	denali_vm_mark(args, step);
	__asm__ volatile("mrs %0, ttbr0_el1" : "=r"(restored) :: "memory");
	if (restored != ttbr) {
		for (;;) __asm__ volatile("wfe");
	}
	__asm__ volatile("msr daif, %0\\n\\tisb" :: "r"(mask) : "memory");
}

static unsigned denali_dispatch_state;

void
denali_dispatch_arm(void)
{
	const boot_args *args = (const boot_args *)PE_state.bootArgs;
	if (args && args->physBase == 0x880004000ULL) {
		__atomic_store_n(&denali_dispatch_state, DENALI_DISPATCH_ARMED, __ATOMIC_RELAXED);
	}
}

void
denali_dispatch_disarm(void)
{
	__atomic_store_n(&denali_dispatch_state, DENALI_DISPATCH_IDLE, __ATOMIC_RELAXED);
}

void
denali_dispatch_sync(unsigned long long esr, unsigned long long pc)
{
	if (__atomic_load_n(&denali_dispatch_state, __ATOMIC_RELAXED) != DENALI_DISPATCH_ARMED) return;
	const unsigned reason = denali_dispatch_sync_class(esr);
	if (!denali_dispatch_note(&denali_dispatch_state, reason)) return;
	uint64_t par;
	__asm__ volatile("mrs %0, par_el1" : "=r"(par));
	denali_startup_mark(112 + reason - DENALI_DISPATCH_INSN_ABORT);
	if (reason == DENALI_DISPATCH_UNDEFINED) {
		/* EC 0x00: ISS is RES0. Classify the word at ELR; a nested fault
		 * here re-enters with the note already taken and returns early. */
		const uint32_t word = *(volatile const uint32_t *)(uintptr_t)pc;
		denali_startup_mark(118 + denali_dispatch_ec0_word_class(word));
	}
	__asm__ volatile("msr par_el1, %0\\n\\tisb" :: "r"(par) : "memory");
}

'''+body+'\n\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 9);')
    anchors = (
        ('\tkernel_bootstrap_log("load_context - done");\n\tload_context(thread);', 26, False),
        ('static void\nkernel_bootstrap_thread(void)\n{', 27, True),
        ('\tsched_startup();', 28, True),
        ('\tkernel_bootstrap_log("PE_init_iokit");\n\tPE_init_iokit();', 29, False),
        ('\tPE_init_iokit();', 30, True),
        ('\tprintf("%s\\n", version); /* log kernel version */', 31, True),
        ('\tscale_setup();', 32, True),
        ('\tvm_mem_bootstrap();', 33, True),
        ('\tkernel_startup_initialize_upto(STARTUP_SUB_OSLOG);', 34, True),
        ('\tconsole_init();', 35, True),
        ('\tkernel_startup_initialize_upto(STARTUP_SUB_MACH_IPC);', 36, True),
        ('\tmachine_init();', 37, True),
        ('\tscale_setup();', 38, False),
        ('\t    &pe_serverperfmode, sizeof(pe_serverperfmode));', 39, True),
        ('\tbsd_scale_setup(scale);', 40, False),
        ('\tbsd_scale_setup(scale);', 41, True),
        ('\tkernel_startup_initialize_upto(STARTUP_SUB_EARLY_BOOT);', 42, True),
        ('\t(void) spllo();         /* Allow interruptions */', 43, True),
        ('\tinitialize_screen(NULL, kPEAcquireScreen);', 44, True),
        ('\tvm_commpage_text_init();', 45, True),
        ('\tload_static_trust_cache();', 46, True),
        ('\tkernel_startup_initialize_upto(STARTUP_SUB_LOCKDOWN);', 47, True),
        ('\tOSKextRemoveKextBootstrap();', 48, True),
        ('\tmachine_lockdown();', 49, True),
        ('\tPE_lockdown_iokit();', 50, True),
        ('\tvm_set_restrictions(machine_info.max_cpus);', 51, True),
        ('\tbsd_init();', 52, False),
        ('\tbsd_init();', 53, True),
        ('\tmac_policy_initmach();', 60, False),
        ('\tmac_policy_initmach();', 54, True),
        ('\tvnguard_policy_init();', 55, True),
        ('\tdtrace_early_init();', 56, True),
        ('\tsdt_early_init();', 57, True),
        ('\ttrust_cache_runtime_init();', 58, False),
        ('\ttrust_cache_runtime_init();', 59, True),
    )
    for anchor, step, after in anchors:
        require(source.count(anchor) == 1, f'post-VM startup anchor {step}')
        mark = f'\tdenali_startup_mark({step});'
        source = source.replace(anchor, f'{anchor}\n{mark}' if after else f'{mark}\n{anchor}')
    if smp_screen:
        anchor = '\tdenali_startup_mark(50);'
        require(source.count(anchor) == 1, 'boot CPU SMP sample checkpoint')
        source = source.replace(anchor, anchor+'''
	/* Single, non-waiting main-CPU sample. The sampler rejects other CPUs. */
	extern unsigned denali_smp_read_code(unsigned);
	unsigned same = denali_smp_read_code(0x100);
	unsigned cross = denali_smp_read_code(0x10000);
	if (same >= 200 && same <= 215) denali_startup_mark(same);
	if (cross >= 200 && cross <= 215) denali_startup_mark(cross + 100);''')
    r = json.loads(relocate(rec.read_text()).strip().rstrip(','))
    argv = r['arguments']
    require(argv[2:5] == [str(src), '-o', 'startup.o'], 'startup compile record')
    target, derived = entry/'startup.o', entry/'startup.c'
    (entry/'denali_dispatch_fault.h').write_bytes((ROOT/'probe/denali_dispatch_fault.h').read_bytes())
    derived.write_text(source)
    cmd = [*argv[:2], str(derived), '-o', str(target), *argv[5:]]
    (entry/'startup.argv.json').write_text(json.dumps(cmd, indent=2))
    with (entry/'startup.log').open('x') as log:
        result = subprocess.run(cmd, cwd=r['directory'], env=env, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (entry/'startup.log').read_text()[-1500:])
    dis = subprocess.check_output(['/usr/bin/xcrun', 'llvm-objdump', '-d', str(target)], env=env, text=True)
    marker = dis.split('<_denali_startup_mark>:\n', 1)[1].split('\n\n', 1)[0].lower()
    require(marker.count('ttbr0_el1') == 2 and 'daifset' in marker and
            marker.count('\tisb') == 2, 'startup marker DAIF/TTBR0 instructions missing')
    return str(obj), str(target)


def sync_object(out, entry, relocate, env):
    obj = out/START.replace('start.o', 'sleh.o')
    rec = obj.with_suffix('.o.json')
    src = out/'tree/.cache/xnu-work/osfmk/arm64/sleh.c'
    require(sha(src) == 'a523b28f7ddaa0ecd3a2cb5a701af15b1d866afb7317b0ccc83a52f4cdf9c521' and
            sha(rec) == '102761444a8a790a2d659467c72bda9698941e4edd3196f40764883e81f8133e', 'sleh TU drift')
    source = src.read_text()
    anchor = 'sleh_synchronous(arm_context_t *context, uint64_t esr, vm_offset_t far, __unused bool did_initiate_panic_lockdown)\n{'
    require(source.count(anchor) == 1, 'synchronous handler anchor')
    source = source.replace(anchor, anchor+'\n\textern void denali_dispatch_sync(unsigned long long, unsigned long long);')
    state_line = '\tarm_saved_state_t    * state   = &context->ss;'
    require(source.count(state_line) == 1, 'sleh state anchor')
    source = source.replace(state_line, state_line+'\n\tdenali_dispatch_sync(esr, get_saved_state_pc(state));')
    r = json.loads(relocate(rec.read_text()).strip().rstrip(','))
    argv = r['arguments']
    require(argv[2:5] == [str(src), '-o', 'sleh.o'], 'sleh compile record')
    target, derived = entry/'sleh.o', entry/'sleh.c'
    derived.write_text(source)
    with (entry/'sleh.log').open('x') as log:
        result = subprocess.run([*argv[:2], str(derived), '-o', str(target), *argv[5:]],
                                cwd=r['directory'], env=env, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (entry/'sleh.log').read_text()[-1500:])
    return str(obj), str(target)


def kext_loader_object(out, entry, relocate, env):
    obj = out/START.replace('osfmk/DEVELOPMENT/start.o', 'libkern/DEVELOPMENT/OSKext.cpo')
    rec = obj.with_suffix('.cpo.json')
    src = out/'tree/.cache/xnu-work/libkern/c++/OSKext.cpp'
    require(sha(src) == 'f9b7b4c488e5399e7e6cf076855f214faeba81891e1eac9a1f25bd67a0c9a371' and
            sha(rec) == '6bf2e72c199a8fdde9c48b6988c31e9ce9551fc83195063ff16763c15880f36e', 'kext loader TU drift')
    source = src.read_text()
    def instrument(source, anchor, stop, predicate, markers):
        require(source.count(anchor) == 1, 'kext loader function anchor')
        left, right = source.split(anchor)
        end = right.index(stop)
        body = right[:end]
        for match, step, after in markers:
            require(body.count(match) == 1, f'kext loader marker anchor {step}')
            mark = f'\tif (denali_observed) denali_startup_mark({step});'
            body = body.replace(match, match+'\n'+mark if after else ('\n' if match.startswith('\n') else '')+mark+'\n'+match)
        return left+anchor+'\n\tconst bool denali_observed = '+predicate+';'+body+right[end:]
    predicate = 'strcmp(getIdentifierCString(), "com.apple.security.AppleImage4") == 0'
    source = instrument(source, 'OSKext::loadKextWithIdentifier(\n\tOSString          * kextIdentifier,\n\tOSObject         ** kextRef,\n\tBoolean             allowDeferFlag,\n\tBoolean             delayAutounloadFlag,\n\tOSKextExcludeLevel  startOpt,\n\tOSKextExcludeLevel  startMatchingOpt,\n\tOSArray           * personalityNames)\n{',
                        '\nfinish:', 'kextIdentifier && strcmp(kextIdentifier->getCStringNoCopy(), "com.apple.security.AppleImage4") == 0', (
                            ('\tIORecursiveLockLock(sKextLock);', 88, False),
                            ('\tIORecursiveLockLock(sKextLock);', 92, True),
                        ))
    source = instrument(source, 'OSKext::load(\n\tOSKextExcludeLevel   startOpt,\n\tOSKextExcludeLevel   startMatchingOpt,\n\tOSArray            * personalityNames)\n{',
                        '\nfinish:', predicate, (
                            ('\tif (!resolveDependencies()) {', 89, False),
                            ('\tcount = getNumDependencies();', 93, False),
                            ('\tfor (i = 0; i < count; i++) {', 90, False),
                            ('\tresult = loadExecutable();', 94, False),
                            ('\tresult = loadExecutable();', 91, False),
                            ('\tresult = loadExecutable();', 95, True),
                            ('\tpendingPgoHead.next = &pendingPgoHead;', 96, False),
                            ('\tnotifyKextLoadObservers(this, kmod_info);', 100, False),
                            ('\tnotifyKextLoadObservers(this, kmod_info);', 97, False),
                            ('\tnotifyKextLoadObservers(this, kmod_info);', 101, True),
                            ('\tOSKext::saveLoadedKextPanicList();', 98, False),
                            ('\n\nloaded:', 102, False),
                            ('\t\t\tresult = start();', 99, False),
                            ('\t\t\tresult = start();', 103, True),
                        ))
    source = instrument(source, 'OSKext::start(bool startDependenciesFlag)\n{',
                        '\n\t/* A boot collection component', predicate, (
                            ('\tresult = validateKextMapping(/* start? */ true);', 104, False),
                            ('\tstartfunc = kmod_info->start;', 108, False),
                            ('\tcount = getNumDependencies();', 105, False),
                            ('\tflags.starting = 1;', 109, False),
                            ('\tresult = OSRuntimeInitializeCPP(this);', 106, False),
                            ('\tresult = OSRuntimeInitializeCPP(this);', 110, True),
                            ('\t\tresult = startfunc(kmod_info, kmodStartData);', 111, True),
                            ('\tif (result == KERN_SUCCESS) {', 107, True),
                        ))
    # Place declaration after local includes and before the first instrumented definition.
    decl = 'OSReturn\nOSKext::loadKextWithIdentifier(\n\tOSString          * kextIdentifier,\n\tOSObject         ** kextRef,'
    require(source.count(decl) == 1, 'kext loader diagnostic declaration anchor')
    source = source.replace(decl, 'extern "C" void denali_startup_mark(unsigned);\n'
                            'extern "C" void denali_dispatch_arm(void);\n'
                            'extern "C" void denali_dispatch_disarm(void);\n\n'+decl)
    # Braces preserve the original corecrypto-specific if/else association.
    anchor = '\t\tresult = startfunc(kmod_info, kmodStartData);'
    require(source.count(anchor) == 1, 'module dispatch anchor')
    source = source.replace(anchor, '''		{
			if (denali_observed) denali_dispatch_arm();
			result = startfunc(kmod_info, kmodStartData);
			if (denali_observed) denali_dispatch_disarm();
		}''')
    r = json.loads(relocate(rec.read_text()).strip().rstrip(','))
    argv = r['arguments']
    require(argv[2:5] == [str(src), '-o', 'OSKext.cpo'], 'kext loader compile record')
    target, derived = entry/'OSKext.cpo', entry/'OSKext.cpp'
    derived.write_text(source)
    with (entry/'OSKext.log').open('x') as log:
        result = subprocess.run([*argv[:2], str(derived), '-o', str(target), *argv[5:]],
                                cwd=r['directory'], env=env, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (entry/'OSKext.log').read_text()[-1500:])
    return str(obj), str(target)


def policy_bootstrap_object(out, entry, relocate, env):
    obj = out/START.replace('osfmk/DEVELOPMENT/start.o', 'libsa/DEVELOPMENT/bootstrap.cpo')
    rec = obj.with_suffix('.cpo.json')
    src = out/'tree/.cache/xnu-work/libsa/bootstrap.cpp'
    require(sha(src) == '12b0df9a60ce3381989fda1454aec3860763a3f6bf5fb230b1289569f80ba0a7' and
            sha(rec) == '8294d9c325a437e1393b4f0c2e67c876c512760f16c279026d39211ee2d1ad49', 'policy bootstrap TU drift')
    source = src.read_text()
    first = 'void\nKLDBootstrap::loadSecurityExtensions(void)\n{'
    last = '\nfinish:\n\treturn;\n}'
    require(source.count(first) == 1, 'security loader anchor')
    prefix, tail = source.split(first)
    end = tail.index(last)+len(last)
    body, suffix = tail[:end], tail[end:]
    for anchor, step, after in (
        ('\n\textensionsDict = OSKext::copyKexts();', 66, False),
        ('\n\textensionsDict = OSKext::copyKexts();', 67, True),
        ('\n\tkeyIterator = OSCollectionIterator::withCollection(extensionsDict.get());', 68, True),
        ('\n\t\t\tOSKext::loadKextWithIdentifier(bundleID->getCStringNoCopy(),', 69, False),
        ('\n\t\t\t    /* allowDefer */ false);', 70, True),
        ('\nfinish:', 71, True),
    ):
        require(body.count(anchor) == 1, f'security loader marker {step}')
        mark = f'\n\tdenali_startup_mark({step});'
        body = body.replace(anchor, anchor+mark if after else mark+anchor)
    before = '\n\t\t\tOSKext::loadKextWithIdentifier(bundleID->getCStringNoCopy(),'
    after = '\n\t\t\t    /* allowDefer */ false);'
    require(body.count(before) == body.count(after) == 1, 'security extension identity marker anchors')
    body = body.replace(before, '''
			static const char * const observed_ids[] = {
				"com.apple.security.AppleImage4", "com.apple.driver.AppleMobileFileIntegrity",
				"com.apple.AppleSystemPolicy", "com.apple.kext.CoreTrust",
				"com.apple.iokit.EndpointSecurity", "com.apple.security.Image4",
				"com.apple.security.quarantine", "com.apple.security.sandbox",
			};
			unsigned observed_index = 0;
			for (; observed_index < 8; ++observed_index) {
				if (strcmp(bundle_id, observed_ids[observed_index]) == 0) break;
			}
			if (observed_index < 8) denali_startup_mark(72 + observed_index);'''+before)
    body = body.replace(after, after+'\n\t\t\tif (observed_index < 8) denali_startup_mark(80 + observed_index);')
    source = prefix+'extern "C" void denali_startup_mark(unsigned);\n\n'+first+'\n\tdenali_startup_mark(65);'+body+suffix
    anchor = 'bootstrapLoadSecurityExtensions(void)\n{\n\tsBootstrapObject.loadSecurityExtensions();'
    require(source.count(anchor) == 1, 'security callback entry anchor')
    source = source.replace(anchor, anchor.replace('\n\tsBootstrapObject', '\n\tdenali_startup_mark(64);\n\tsBootstrapObject'))
    r = json.loads(relocate(rec.read_text()).strip().rstrip(','))
    argv = r['arguments']
    require(argv[2:5] == [str(src), '-o', 'bootstrap.cpo'], 'policy bootstrap compile record')
    target, derived = entry/'bootstrap.cpo', entry/'bootstrap.cpp'
    derived.write_text(source)
    with (entry/'bootstrap.log').open('x') as log:
        result = subprocess.run([*argv[:2], str(derived), '-o', str(target), *argv[5:]],
                                cwd=r['directory'], env=env, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (entry/'bootstrap.log').read_text()[-1500:])
    # Match libsa's component-filelist recipe; keep KLD code/data lifetimes.
    seg_hack = obj.parents[3]/'SETUP/setsegname/setsegname'
    remapped = target.with_suffix('.remapped')
    subprocess.run([str(seg_hack), '-s', '__TEXT', '-n', '__KLD', '-o', str(remapped), str(target)],
                   env=env, check=True)
    subprocess.run([str(seg_hack), '-i', '__KLD', '-n', '__KLDDATA', '-o', str(target), str(remapped)],
                   env=env, check=True)
    return str(obj), str(target)


def mac_base_object(out, entry, relocate, env):
    obj = out/START.replace('osfmk/DEVELOPMENT/start.o', 'security/DEVELOPMENT/mac_base.o')
    rec = obj.with_suffix('.o.json')
    src = out/'tree/.cache/xnu-work/security/mac_base.c'
    require(sha(src) == 'b50b830ede821960d7e6dbfaea851af6ebdbccbcd097f1f7a161a43f08ced37d' and
            sha(rec) == '74a6535e72715975fb43b76ffce82c54fe60e9e4f6d649f7e5ab7bb00c3ae4e3', 'mac_base TU drift')
    source = src.read_text()
    anchor = '\tif (load_security_extensions_function) {\n\t\tload_security_extensions_function();\n\t}\n\tmac_late = 1;'
    require(source.count(anchor) == 1, 'security extension callback anchor')
    source = source.replace(anchor, '''	extern void denali_startup_mark(unsigned);
	denali_startup_mark(61);
	if (load_security_extensions_function) {
		denali_startup_mark(62);
		load_security_extensions_function();
		denali_startup_mark(63);
	}
	mac_late = 1;''')
    r = json.loads(relocate(rec.read_text()).strip().rstrip(','))
    argv = r['arguments']
    require(argv[2:5] == [str(src), '-o', 'mac_base.o'], 'mac_base compile record')
    target, derived = entry/'mac_base.o', entry/'mac_base.c'
    derived.write_text(source)
    with (entry/'mac_base.log').open('x') as log:
        result = subprocess.run([*argv[:2], str(derived), '-o', str(target), *argv[5:]],
                                cwd=r['directory'], env=env, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (entry/'mac_base.log').read_text()[-1500:])
    return str(obj), str(target)


def bsd_object(out, entry, relocate, env):  # step 11 marks bsd_init entry
    obj = out/'c2/bsd_init.o'
    rec = out/'c2/bsd_init.argv.json'
    src = out/'tree/.cache/xnu-work/bsd/kern/bsd_init.c'
    require(sha(src) == 'd204162174eb22df967aef18177a13d92fdd0fa1b3f9b2bc0acdb142c70cadbe' and
            sha(rec) == '622fa82087b898b351b39d073e9671928a65cfadc285691464fb7e6aebf27358', 'bsd_init TU drift')
    source = src.read_text()
    body = 'void\nbsd_init(void)\n{'
    require(source.count(body) == 1, 'bsd_init body anchor')
    source = source.replace(body, 'extern bool denali_vm_mark(const boot_args *, unsigned);\n\n'+body+'\n\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 11);')
    # Step 13: vfs_mountroot returned 0 (root mounted, authentication pending).
    # Step 12 alone means vfs_mountroot was entered but never succeeded.
    mounted = '\t\t\tboot_progress_stage("vfs_mountroot mounted; authentication pending");'
    require(source.count(mounted) == 1, 'vfs_mountroot success anchor')
    source = source.replace(mounted, mounted+'\n\t\t\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 13);')
    # Step 14: root vnode secured (IOSecureBSDRoot call after the mount loop).
    secured = '\tIOSecureBSDRoot(rootdevice);'
    require(source.count(secured) == 1, 'IOSecureBSDRoot anchor')
    source = source.replace(secured, '\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 14);\n'+secured)
    # Step 15: root vnode set (set_rootvnode after VFS_ROOT).
    rootv = '\tset_rootvnode(init_rootvnode);'
    require(source.count(rootv) == 1, 'set_rootvnode anchor')
    source = source.replace(rootv, rootv+'\n\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 15);')
    # Step 16: init process bootstrap (bsd_utaskbootstrap call).
    utask = '\tbsd_utaskbootstrap();'
    require(source.count(utask) == 1, 'bsd_utaskbootstrap anchor')
    source = source.replace(utask, '\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 16);\n'+utask)
    # Step 17: init process cloned (cloneproc inside bsd_utaskbootstrap).
    clone = '\tthread = cloneproc(TASK_NULL, NULL, kernproc, CLONEPROC_INITPROC);'
    require(source.count(clone) == 1, 'cloneproc anchor')
    source = source.replace(clone, clone+'\n\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 17);')
    # Step 18: init task enabled (ipc_task_enable inside bsd_utaskbootstrap).
    ipct = '\tipc_task_enable(task);'
    require(source.count(ipct) == 1, 'ipc_task_enable anchor')
    source = source.replace(ipct, ipct+'\n\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 18);')
    # Step 19: mountroot_post_hook (bsd_init tail).
    post = '\tif (mountroot_post_hook != NULL) {'
    require(source.count(post) == 1, 'mountroot_post_hook anchor')
    source = source.replace(post, '\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 19);\n'+post)
    # Step 20: bsd_utaskbootstrap tail (init thread woken, return wait cleared).
    tail = '\ttask_clear_return_wait(task, TCRW_CLEAR_ALL_WAIT);'
    require(source.count(tail) == 1, 'task_clear_return_wait anchor')
    source = source.replace(tail, tail+'\n\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 20);')
    argv = json.loads(relocate(rec.read_text()))
    require(argv[2] == str(src) and argv[3] == '-o', 'bsd_init compile record')
    target, derived = entry/'bsd_init.o', entry/'bsd_init.c'
    derived.write_text(source)
    cmd = [*argv[:2], str(derived), '-o', str(target), *argv[5:]]
    (entry/'bsd_init.argv.json').write_text(json.dumps(cmd, indent=2))
    with (entry/'bsd_init.log').open('x') as log:
        result = subprocess.run(cmd, cwd=out/'tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT', env=env, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (entry/'bsd_init.log').read_text()[-1500:])
    return str(obj), str(target)


def vfs_object(out, entry, relocate, env):  # step 12 marks vfs_mountroot entry
    obj = out/'tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/vfs_subr.o'
    rec = out/'tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/vfs_subr.o.json'
    src = out/'tree/.cache/xnu-work/bsd/vfs/vfs_subr.c'
    require(sha(src) == '2277614ecf2fd97b7bf22093dc62cfb8c9784a4f71aa9b40d2ece39b5cc8672d' and
            sha(rec) == 'fccc406cfb8fd995215a72baffacdbef598d0f71380af36199e6886e3bb5eba0', 'vfs_subr TU drift')
    source = src.read_text()
    body = 'int\nvfs_mountroot(void)\n{'
    require(source.count(body) == 1, 'vfs_mountroot body anchor')
    source = source.replace(body, 'extern bool denali_vm_mark(const boot_args *, unsigned);\n\n'+body+'\n\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 12);')
    r = json.loads(relocate(rec.read_text()).strip().rstrip(','))
    argv = r['arguments']
    require(argv[2:5] == [str(src), '-o', 'vfs_subr.o'], 'vfs_subr compile record')
    target, derived = entry/'vfs_subr.o', entry/'vfs_subr.c'
    derived.write_text(source)
    cmd = [*argv[:2], str(derived), '-o', str(target), *argv[5:]]
    (entry/'vfs_subr.argv.json').write_text(json.dumps(cmd, indent=2))
    with (entry/'vfs_subr.log').open('x') as log:
        result = subprocess.run(cmd, cwd=r['directory'], env=env, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (entry/'vfs_subr.log').read_text()[-1500:])
    return str(obj), str(target)


def kern_exec_object(out, entry, relocate, env):  # step 21 marks execve entry (first userland exec)
    obj = out/'tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/kern_exec.o'
    rec = out/'tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/kern_exec.o.json'
    src = out/'tree/.cache/xnu-work/bsd/kern/kern_exec.c'
    require(sha(src) == '4fb6cab801bd0f98a542e561c31514ebc78a1f7347176865a97019f16f43ef65' and
            sha(rec) == '81ad1b5c3a02dc0cbe3db07ee4e375100c2a71d9247fbffa0898340ed62f0ca0', 'kern_exec TU drift')
    source = src.read_text()
    body = 'int\nexecve(proc_t p, struct execve_args *uap, int32_t *retval)\n{'
    require(source.count(body) == 1, 'execve body anchor')
    source = source.replace(body, 'extern bool denali_vm_mark(const boot_args *, unsigned);\n\n'+body+'\n\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 21);')
    # Step 22: execve succeeded (err == 0) — first userland exec completed.
    done = '\terr = __mac_execve(p, &muap, retval);\n\n\treturn err;'
    require(source.count(done) == 1, 'execve success anchor')
    source = source.replace(done, '\terr = __mac_execve(p, &muap, retval);\n\tif (err == 0) denali_vm_mark((boot_args *)PE_state.bootArgs, 22);\n\n\treturn err;')
    r = json.loads(relocate(rec.read_text()).strip().rstrip(','))
    argv = r['arguments']
    require(argv[2:5] == [str(src), '-o', 'kern_exec.o'], 'kern_exec compile record')
    target, derived = entry/'kern_exec.o', entry/'kern_exec.c'
    derived.write_text(source)
    (entry/'kern_exec_internal.h').write_bytes((src.parent/'kern_exec_internal.h').read_bytes())
    cmd = [*argv[:2], str(derived), '-o', str(target), *argv[5:]]
    (entry/'kern_exec.argv.json').write_text(json.dumps(cmd, indent=2))
    with (entry/'kern_exec.log').open('x') as log:
        result = subprocess.run(cmd, cwd=r['directory'], env=env, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (entry/'kern_exec.log').read_text()[-1500:])
    return str(obj), str(target)


def kern_fork_object(out, entry, relocate, env):  # step 23 marks fork entry (first child process)
    obj = out/'tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/kern_fork.o'
    rec = out/'tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/kern_fork.o.json'
    src = out/'tree/.cache/xnu-work/bsd/kern/kern_fork.c'
    require(sha(src) == '145c0b61c2e6e6288d65166a987869a60c1bb8aa4fbf9bd0700eae842f32bfdd' and
            sha(rec) == 'c0ac77d8dabc32deb9ee08488a0f7690864f74b147556e2d32088963c8e85b02', 'kern_fork TU drift')
    source = src.read_text()
    body = 'int\nfork(proc_t parent_proc, __unused struct fork_args *uap, int32_t *retval)\n{'
    require(source.count(body) == 1, 'fork body anchor')
    source = source.replace(body, 'extern bool denali_vm_mark(const boot_args *, unsigned);\n\n'+body+'\n\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 23);')
    # Step 24: fork succeeded (child task enabled via ipc_task_enable).
    fdone = '\t\tipc_task_enable(child_task);'
    require(source.count(fdone) == 1, 'fork child enable anchor')
    source = source.replace(fdone, fdone+'\n\t\tdenali_vm_mark((boot_args *)PE_state.bootArgs, 24);')
    r = json.loads(relocate(rec.read_text()).strip().rstrip(','))
    argv = r['arguments']
    require(argv[2:5] == [str(src), '-o', 'kern_fork.o'], 'kern_fork compile record')
    target, derived = entry/'kern_fork.o', entry/'kern_fork.c'
    derived.write_text(source)
    cmd = [*argv[:2], str(derived), '-o', str(target), *argv[5:]]
    (entry/'kern_fork.argv.json').write_text(json.dumps(cmd, indent=2))
    with (entry/'kern_fork.log').open('x') as log:
        result = subprocess.run(cmd, cwd=r['directory'], env=env, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (entry/'kern_fork.log').read_text()[-1500:])
    return str(obj), str(target)


def vm_object(out, entry, relocate, env):
    obj = out/START.replace('start.o', 'arm_vm_init.o')
    rec = obj.with_suffix('.o.json')
    src = out/'tree/.cache/xnu-work/osfmk/arm64/arm_vm_init.c'
    require(sha(src) == '7f1c23ba5bd634d138b9cc663da23f476340378978098983e9969802f0a0d765' and
            sha(rec) == 'bc5194c37a28baa6d854eed74e9c5567bdda815744bbb5374fd435896a07e086', 'VM translation unit drift')
    source = src.read_text()
    declaration = '\narm_vm_init(uint64_t memory_size, boot_args * args)'
    pos = source.rindex('\nvoid\n', 0, source.index(declaration)+1)
    source = source[:pos]+'\nextern bool denali_vm_mark(const boot_args *, unsigned);\n'+source[pos:]
    for step, line in enumerate(('arm_vm_excluded_init(args);', 'arm_vm_prot_init(args);', 'arm_vm_physmap_init(args);',
                                 'kva_active = TRUE;'), 1):
        line = '\t'+line
        require(source.count(line) == 1, 'VM split checkpoint drift')
        source = source.replace(line, line+vm_step(step))
    r = json.loads(relocate(rec.read_text()).strip().rstrip(','))
    argv = r['arguments']
    require(argv[2:5] == [str(src), '-o', 'arm_vm_init.o'], 'VM compile record')
    target, derived = entry/'arm_vm_init.o', entry/'arm_vm_init.c'
    derived.write_text(source)
    cmd = [*argv[:2], str(derived), '-o', str(target), *argv[5:]]
    (entry/'arm_vm_init.argv.json').write_text(json.dumps(cmd, indent=2))
    subprocess.run(cmd, cwd=r['directory'], env=env, check=True, timeout=40)
    return str(obj), str(target)


def c_object(out, entry, relocate, env, *, rebase=False, platform=False, prevm=False, bounds=False, vm=False, vm_head=False, narrow=False, display=False, split=False, smp_screen=False):
    obj = out/START.replace('start.o', 'arm_init.o')
    record = obj.with_suffix('.o.json')
    src = out/'tree/.cache/xnu-work/osfmk/arm/arm_init.c'
    require(sha(src) == 'b92e6d2f67cc67e1024516654953e8fc152ce607b593535a3e25815f06ddc456' and
            sha(record) == 'e24570c33a974b23e17433dbe9b4eb64652009ee2d312317e21c41058f705dce', 'C entry source drift')
    r = json.loads(relocate(record.read_text()).strip().rstrip(','))
    argv = r['arguments']
    require(argv[2:5] == [str(src), '-o', 'arm_init.o'], 'C compile record')
    anchor = '\tarm_slide_rebase_and_sign_image();'
    original = src.read_text()
    require(original.count(anchor) == 1, 'missing C entry anchor')
    source = entry/'arm_init.c'
    diagnostic = (ROOT/'probe/denali_arm_init.inc').read_text()
    if rebase:
        marker = '\t/* Ten bars via the same device alias, without touching other rows. */'
        require(diagnostic.count(marker) == 1, 'missing C diagnostic checkpoint')
        diagnostic = diagnostic.replace(marker, '''\tarm_slide_rebase_and_sign_image();
\tif (vm_kernel_slide != 0 || segLOWESTKC != args->virtBase ||
\t    segHIGHESTKC != args->virtBase + 0x8804000ULL) {
\t\tfor (;;) __asm__ volatile("wfe");
\t}
\t/* Twelve bars, only after the unmodified collection routine returns. */''').replace('x < 304', 'x < 368')
    if vm:
        source.write_text(('#define DENALI_SMP_SCREEN 1\n' if smp_screen else '')+
                          vm_instrument(original, head=vm_head, narrow=narrow, display=display, split=split))
    elif prevm:
        source.write_text(prevm_instrument(original, bounds=bounds))
    elif platform:
        # Preserve the real call sequence through the pre-VM PE invocation.
        receive = '\tboot_args *denali_received = args;\n'
        mark = '\tboot_progress_init();'
        require(original.count(mark) == 1, 'missing pre-VM platform checkpoint')
        source.write_text(original.replace(anchor, receive+anchor).replace(
            mark, (ROOT/'probe/denali_platform.inc').read_text()+'\n'+mark))
    else:
        source.write_text(original.replace(anchor, diagnostic+'\n'+anchor))
    target = entry/'arm_init.o'
    cmd = [*argv[:2], str(source), '-o', str(target), *argv[5:]]
    (entry/'arm_init.argv.json').write_text(json.dumps(cmd, indent=2))
    subprocess.run(cmd, cwd=r['directory'], env=env, check=True, timeout=40)
    return str(obj), str(target)


def build(out, run, *, tables=False, mmu=False, c_entry=False, rebase=False, platform=False, prevm=False, bounds=False, vm=False, vm_head=False, narrow=False, display=False, split=False, smp_screen=False):
    require(not smp_screen or split, 'SMP screen is an isolated split VM variant')
    display = display or split
    narrow = narrow or display
    vm_head = vm_head or narrow
    vm = vm or vm_head
    prevm = prevm or bounds
    platform = platform or prevm
    rebase = rebase or platform
    c_entry = c_entry or rebase
    mmu = mmu or c_entry
    tables = tables or mmu
    profile = ('denali-vm-split-tcg' if split else 'denali-vm-display-tcg' if display else 'denali-vm-narrow-tcg' if narrow else 'denali-vm-head-tcg' if vm_head else 'denali-vm-tcg' if vm else 'denali-prevm-bounds' if bounds else 'denali-prevm' if prevm else 'denali-platform' if platform else 'denali-rebase' if rebase else 'denali-c-entry' if c_entry else
               'denali-mmu' if mmu else 'denali-tables' if tables else PROFILE)
    entry = run/profile
    entry.mkdir()
    tree = out/'tree'
    (run/'tree').symlink_to(tree, target_is_directory=True)
    src = tree/'.cache/xnu-work/osfmk/arm64/start.s'
    rec = out/(START+'.json')
    link = out/'c2/link.argv.json'
    files = out/'c2/link.filelist'
    require(sha(src) == '159bbb6e00144454f77a3c1ca270690a0d4bb5f30719316fb2566464fba7615c' and
            sha(rec) == '4bb3844a19da07b11c109089573066b9b36b73f1ed141a193c92a40436f67366' and
            sha(link) == '870d5f1e2a426ab3e70a36cefa38781523e1175a6d4ad4c85a0a2f60acd086ad' and
            sha(files) == 'c76f0645e4fb8be7e10c27face17fe95fc952bd48fb89a0c512e50f61f3a39a6', 'build records drift')
    def relocate(s):
        return s.replace(OLD, str(out.parent)+'/')
    record = json.loads(relocate(rec.read_text()).strip().rstrip(','))
    env = dict(runtime.environment(), ZERO_AR_DATE='1')
    argv = record['arguments']
    require(argv[2] == str(src) and argv[3] == '-o', 'unexpected assembler record')
    def assemble(source, target):
        cmd = [*argv[:2], str(source), '-o', str(target), *argv[5:]]
        (target.with_suffix('.argv.json')).write_text(json.dumps(cmd, indent=2))
        subprocess.run(cmd, cwd=record['directory'], env=env, check=True, timeout=40)
    assemble(src, entry/'control.o')
    require(sha(entry/'control.o') == sha(out/START), 'unmodified assembler control differs')
    original = src.read_text()
    if narrow:
        anchor = 'Lbootstrap_tables_ready:\n\t/* Ensure TTEs are visible */'
        require(original.count(anchor) == 1, 'VM bootstrap ready anchor')
        cold = '\t// Return to arm_init()\n\tret\n'
        require(original.count(cold) == 1, 'cold C return anchor')
        (entry/'start.s').write_text(original.replace(anchor, 'Lbootstrap_tables_ready:\n'+
            (ROOT/'probe/denali_vm_narrow.inc').read_text()+
            ((ROOT/'probe/denali_vm_display_table.inc').read_text() if display else '')+'\t/* Ensure TTEs are visible */').replace(
            cold, (ROOT/'probe/denali_vm_translation.inc').read_text()+cold))
        assemble(entry/'start.s', entry/'start.o')
    elif not vm:
        (entry/'start.s').write_text(c_instrument(original, rebase=rebase) if c_entry else
                                     (mmu_instrument if mmu else table_instrument if tables else instrument)(original))
        assemble(entry/'start.s', entry/'start.o')
    members = relocate(files.read_text()).splitlines()
    require(members.count(str(out/START)) == 1 and all(Path(p).is_file() for p in members), 'missing link members')
    if not vm or narrow:
        members[members.index(str(out/START))] = str(entry/'start.o')
    if c_entry or vm:
        old, new = c_object(out, entry, relocate, env, rebase=rebase, platform=platform, prevm=prevm, bounds=bounds, vm=vm, vm_head=vm_head, narrow=narrow, display=display, split=split, smp_screen=smp_screen)
        require(members.count(old) == 1, 'ambiguous arm_init object')
        members[members.index(old)] = new
    if split:
        old, new = vm_object(out, entry, relocate, env)
        require(members.count(old) == 1, 'ambiguous VM link member')
        members[members.index(old)] = new
        old, new = machine_object(out, entry, relocate, env)
        require(members.count(old) == 1, 'ambiguous machine_routines link member')
        members[members.index(old)] = new
        old, new = startup_object(out, entry, relocate, env, smp_screen=smp_screen)
        require(members.count(old) == 1, 'ambiguous startup link member')
        members[members.index(old)] = new
        old, new = mac_base_object(out, entry, relocate, env)
        require(members.count(old) == 1, 'ambiguous mac_base link member')
        members[members.index(old)] = new
        old, new = policy_bootstrap_object(out, entry, relocate, env)
        require(members.count(old) == 1, 'ambiguous policy bootstrap link member')
        members[members.index(old)] = new
        old, new = kext_loader_object(out, entry, relocate, env)
        require(members.count(old) == 1, 'ambiguous kext loader link member')
        members[members.index(old)] = new
        old, new = sync_object(out, entry, relocate, env)
        require(members.count(old) == 1, 'ambiguous synchronous handler link member')
        members[members.index(old)] = new
        old, new = bsd_object(out, entry, relocate, env)
        require(members.count(old) == 1, 'ambiguous bsd_init link member')
        members[members.index(old)] = new
        old, new = vfs_object(out, entry, relocate, env)
        require(members.count(old) == 1, 'ambiguous vfs_subr link member')
        members[members.index(old)] = new
        old, new = kern_exec_object(out, entry, relocate, env)
        require(members.count(old) == 1, 'ambiguous kern_exec link member')
        members[members.index(old)] = new
        old, new = kern_fork_object(out, entry, relocate, env)
        require(members.count(old) == 1, 'ambiguous kern_fork link member')
        members[members.index(old)] = new
    (entry/'link.filelist').write_text('\n'.join(members)+'\n')
    kernel = entry/'mach.development.bcm2837'
    cmd = json.loads(relocate(link.read_text()).replace(str(out/'c2')+'/', str(entry)+'/'))
    require(cmd[cmd.index('-o')+1] == str(kernel) and '-Wl,-map,'+str(entry/'mach.development.map') in cmd,
            'link output isolation')
    if smp_screen:
        from denali_armcpu12_link import ORDERED_OBJECT, ORDERED_OBJECT_SHA, stage_archive, verify_map
        archive = stage_archive(entry, ORDERED_OBJECT, ORDERED_OBJECT_SHA)
        original, = [a for a in cmd if a.startswith('-Wl,-force_load,') and a.endswith('/armcpu/libArmCpu.a')]
        cmd[cmd.index(original)] = '-Wl,-force_load,'+str(archive)
    (entry/'link.argv.json').write_text(json.dumps(cmd, indent=2))
    with (entry/'link.log').open('x') as log:
        result = subprocess.run(cmd, cwd=tree, env=env, timeout=180, stdout=log, stderr=subprocess.STDOUT)
    require(not result.returncode, (entry/'link.log').read_text()[-1500:])
    if smp_screen:
        verify_map((entry/'mach.development.map').read_text(errors='replace'), archive, observer=True, sampler=True)
    seal = tree/'scripts/seal-source-crypto-kernel.py'
    require(sha(seal) == sha(check('core')/'scripts'/seal.name), 'kernel sealer drift')
    subprocess.run([sys.executable, '-B', seal, kernel], cwd=tree, env=env, check=True, timeout=120)
    collection.build(run, profile, *collection.inputs(False))
    report = json.loads((run/(profile+'-fileset')/'verified.json').read_text())
    image = run/(profile+'-fileset')/'kernel.macho'
    if vm:
        print('VM diagnostic linked; still requires independent TCG execution')
        return
    require(image.stat().st_size == 0x8804000, 'wrong boot_args offset for instrumented kernel')
    names = ('_start_first_cpu', '_denali_first_cpu_check', '_denali_first_cpu_draw', '_denali_first_cpu_done')
    if tables:
        names += ('_denali_tables_check',)
    if mmu:
        names += ('_denali_trim_tables', '_denali_virtual_pc')
    if c_entry:
        names += ('_arm_init',)
    pc = layout.c2.addresses(kernel, report['text_delta'], names)
    if tables:
        require(pc[names[1]] < pc[names[4]] < pc[names[2]], 'missing table check')
    require(pc['__start'] == int(report['entry'], 16) and pc['__start'] < pc[names[0]] < pc[names[1]] < pc[names[2]] < pc[names[3]], 'terminal checkpoints')
    print({n: hex(pc[n]) for n in ('__start', *names)})


if __name__ == '__main__':
    smp_screen = sys.argv[2:] == ['--smp-screen-tcg']
    # The screen lane stages a single pinned object in this link instead of
    # materializing an extra standalone fileset. Keep its scratch margin above
    # the 11 GiB regression floor; all other entry builds keep the 12 GiB gate.
    free_floor = (23 << 29) if smp_screen else (12 << 30)
    require(len(sys.argv) >= 2 and (smp_screen or sys.argv[2:] in ([], ['--tables'], ['--mmu'], ['--c-entry'], ['--rebase'], ['--platform'], ['--prevm'], ['--prevm-bounds'], ['--vm-tcg'], ['--vm-head-tcg'], ['--vm-narrow-tcg'], ['--vm-display-tcg'], ['--vm-split-tcg'])) and os.geteuid() != 0 and shutil.disk_usage(ROOT).free > free_floor,
            'non-root, workspace, 11.5 GiB for the isolated SMP screen or 12 GiB for other builds')
    os.umask(0o077)
    dest = Path(tempfile.mkdtemp(prefix='denali-entry-', dir=ROOT/'build'))
    print(dest, flush=True)
    build(Path(sys.argv[1]).resolve()/'out', dest, tables=sys.argv[2:] == ['--tables'], mmu=sys.argv[2:] == ['--mmu'],
          c_entry=sys.argv[2:] == ['--c-entry'], rebase=sys.argv[2:] == ['--rebase'], platform=sys.argv[2:] == ['--platform'],
          prevm=sys.argv[2:] == ['--prevm'], bounds=sys.argv[2:] == ['--prevm-bounds'], vm=sys.argv[2:] == ['--vm-tcg'], vm_head=sys.argv[2:] == ['--vm-head-tcg'], narrow=sys.argv[2:] == ['--vm-narrow-tcg'],
          display=sys.argv[2:] == ['--vm-display-tcg'], split=smp_screen or sys.argv[2:] == ['--vm-split-tcg'],
          smp_screen=smp_screen)
