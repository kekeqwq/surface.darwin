"""Z25: make the per-CPU stack cache non-trapping and self-healing.

Z24 live (evidence/denali-26c91-z24-live.json, IMG_0346) reached S240
"PID 1 THREAD" (init_stage 1, exec_stage 0: bsd_init returned and the PID 1
thread entered bsdinit_task) and then took a kernel PAC failure at
_stack_alloc_try+0x4C (`autda x16, x17`, ESR 0x72000002 ASDA, discriminator
0xCC48 = ptrauth_string_discriminator("stack.next")) while thread_invoke
called stack_alloc_try() for a thread with kernel_stack == 0.  CPU0's
per-CPU stack cache (_percpu_slot_stack_cache) returned head low 32
0xF9599000, which is not a valid stack base (stacks are allocated 0x8000
aligned with two guard pages below, so bases are 0x2000 mod 0x8000; the
current thread SP 0x????F940CDD0 implies the valid base 0x????F940A000), and
the head's stack.next slot (head + kernel_stack_size - 8) held
0x000BA7C000000000, low 32 bits zero -- the same shape as Z23's stored
port->iol_pointer 0x0012C54000000000.

Z25 keeps every Z24 change and recompiles stack.c:
  * stack_get_next() no longer authenticates with autda: it strips the PAC
    (xpacd) and accepts the result only when it is 0 or a plausible stack
    base (canonical kernel range and (base & stack_addr_mask) == ptoa(2));
    otherwise it records the raw slot value and returns 0 (end of list);
  * every list head is validated before it is dereferenced: cache->free and
    stack_free_list in stack_alloc_try(), stack_free_list in
    stack_alloc_internal() and stack_collect(), cache->free,
    stack_free_list and the incoming stack itself in stack_free_stack().
    An implausible head is recorded and its list cleared (free = 0,
    count = 0), so stack_alloc_try() falls back to thread->reserved_stack or
    returns FALSE and thread_invoke enqueues the thread for stack_alloc()
    (thread_stack_queue_invoke -> stack_alloc_internal -> fresh
    kernel_memory_allocate stack);
  * diagnostics globals (defined in stack.c, read by ArmCpu.cpp):
    denali_stack_bad_head (full 64 bits of the rejected head/stack),
    denali_stack_bad_next (raw rejected next slot), denali_stack_events
    (rejections), denali_stack_count (count at the rejection),
    denali_stack_ok (validated stacks handed out), denali_stack_resets
    (lists cleared).  The normal panel row 14 shows STK EVT/CNT/OK/RST; in
    the fault state row 13 shows the same counters when the frame count is
    <= 7 (otherwise CALL2 as before) and row 14 shows STK HDHI/HDLO/NXHI/NXLO
    (full 64 bits of the rejected head and next slot).
No driver, I/O, read-only Samsung policy or boot argument changes.
"""
import mmap
import os
import subprocess
import sys

import denali_26c91_z24_execfail as previous
from denali_26c91_image_services import one
from denali_26c91_native import field
from denali_26c91_yoga_aes import INITIAL, PROFILE, loader, require, rk, members, sha

XNU = field.TREE/'.cache/xnu-work'
OBJ = field.OBJ/'osfmk'/'DEVELOPMENT'
EXTRA = tuple(previous.EXTRA) + (('stack', 'stack.c', OBJ),)

STK_SUMMARY = ' STK  EVT 00000000  CNT 00000000  OK  00000000  RST 00000000'
STK_BAD = ' STK  HDHI 00000000 HDLO 00000000 NXHI 00000000 NXLO 00000000'

HELPERS_ANCHOR = ('struct stack_cache {\n'
                  '\tvm_offset_t     free;\n'
                  '\tunsigned int    count;\n'
                  '};\n'
                  'static struct stack_cache PERCPU_DATA(stack_cache);\n')
HELPERS = HELPERS_ANCHOR + '''
/* Z25: Z24's per-CPU stack cache handed out a corrupted head (low 32 bits
 * zero, not 0x2000 mod stack_addr_mask) whose stack.next slot also failed
 * autda.  Validate stack bases, strip the PAC instead of authenticating and
 * record every rejection so the panel shows whether the corruption recurs. */
uint64_t denali_stack_bad_head;
uint64_t denali_stack_bad_next;
uint32_t denali_stack_events;
uint32_t denali_stack_count;
uint32_t denali_stack_ok;
uint32_t denali_stack_resets;

static inline bool
denali_stack_ok_base(vm_offset_t stack)
{
	return stack >= 0xffffffc000000000ULL && stack < 0xffffffffffffffffULL &&
	    (stack_addr_mask == 0 || (stack & stack_addr_mask) == ptoa(2));
}

static inline void
denali_stack_reject(vm_offset_t stack, uint32_t count)
{
	denali_stack_bad_head = stack;
	denali_stack_count = count;
	denali_stack_events++;
}
'''

OLD_GET_NEXT = '''static inline vm_offset_t
stack_get_next(vm_offset_t stack)
{
\tvm_offset_t *next_ptr = stack_get_next_ptr(stack);

#if __has_feature(ptrauth_calls)
\treturn (vm_offset_t)ptrauth_auth_data(
\t\t(void *)*next_ptr,
\t\tptrauth_key_process_independent_data,
\t\tstack_next_ptr_discriminator(stack));
#else
\treturn *next_ptr;
#endif
}
'''
NEW_GET_NEXT = '''static inline vm_offset_t
stack_get_next(vm_offset_t stack)
{
\tvm_offset_t *next_ptr = stack_get_next_ptr(stack);
\tvm_offset_t raw = *next_ptr;
#if __has_feature(ptrauth_calls)
\t/* 2 = ptrauth_key_process_independent_data (ASDA), as in Z24. */
\tvm_offset_t next = (vm_offset_t)__builtin_ptrauth_strip((void *)raw, 2);
#else
\tvm_offset_t next = raw;
#endif
\tif (next != 0 && !denali_stack_ok_base(next)) {
\t\tdenali_stack_bad_next = raw;
\t\tdenali_stack_events++;
\t\treturn 0;
\t}
\treturn next;
}
'''

OLD_ALLOC_POP = '''\tstack_allocs++;
\tstack = stack_free_list;
\tif (stack != 0) {
\t\tstack_free_list = stack_get_next(stack);
\t\tstack_free_count--;
\t} else {
'''
NEW_ALLOC_POP = '''\tstack_allocs++;
\tstack = stack_free_list;
\tif (stack != 0 && !denali_stack_ok_base(stack)) {
\t\tdenali_stack_reject(stack, stack_free_count);
\t\tstack_free_list = 0;
\t\tstack_free_count = 0;
\t\tdenali_stack_resets++;
\t\tstack = 0;
\t}
\tif (stack != 0) {
\t\tstack_free_list = stack_get_next(stack);
\t\tstack_free_count--;
\t} else {
'''

OLD_FREE_PUSH = '''\ts = splsched();
\tcache = PERCPU_GET(stack_cache);
\tif (cache->count < STACK_CACHE_SIZE) {
\t\tstack_set_next(stack, cache->free);
\t\tcache->free = stack;
\t\tcache->count++;
\t} else {
\t\tstack_lock();
\t\tstack_set_next(stack, stack_free_list);
\t\tstack_free_list = stack;
'''
NEW_FREE_PUSH = '''\ts = splsched();
\tcache = PERCPU_GET(stack_cache);
\tif (!denali_stack_ok_base(stack)) {
\t\tdenali_stack_reject(stack, cache->count);
\t\tsplx(s);
\t\treturn;
\t}
\tif (cache->free != 0 && !denali_stack_ok_base(cache->free)) {
\t\tdenali_stack_reject(cache->free, cache->count);
\t\tcache->free = 0;
\t\tcache->count = 0;
\t\tdenali_stack_resets++;
\t}
\tif (cache->count < STACK_CACHE_SIZE) {
\t\tstack_set_next(stack, cache->free);
\t\tcache->free = stack;
\t\tcache->count++;
\t} else {
\t\tstack_lock();
\t\tif (stack_free_list != 0 && !denali_stack_ok_base(stack_free_list)) {
\t\t\tdenali_stack_reject(stack_free_list, stack_free_count);
\t\t\tstack_free_list = 0;
\t\t\tstack_free_count = 0;
\t\t\tdenali_stack_resets++;
\t\t}
\t\tstack_set_next(stack, stack_free_list);
\t\tstack_free_list = stack;
'''

OLD_TRY_POP = '''\tcache = PERCPU_GET(stack_cache);
\tstack = cache->free;
\tif (stack != 0) {
\t\tcache->free = stack_get_next(stack);
\t\tcache->count--;
\t} else {
\t\tif (stack_free_list != 0) {
\t\t\tstack_lock();
\t\t\tstack = stack_free_list;
\t\t\tif (stack != 0) {
\t\t\t\tstack_free_list = stack_get_next(stack);
\t\t\t\tstack_free_count--;
\t\t\t\tstack_free_delta--;
\t\t\t}
\t\t\tstack_unlock();
\t\t}
\t}
'''
NEW_TRY_POP = '''\tcache = PERCPU_GET(stack_cache);
\tstack = cache->free;
\tif (stack != 0) {
\t\tif (!denali_stack_ok_base(stack)) {
\t\t\tdenali_stack_reject(stack, cache->count);
\t\t\tcache->free = 0;
\t\t\tcache->count = 0;
\t\t\tdenali_stack_resets++;
\t\t\tstack = 0;
\t\t} else {
\t\t\tcache->free = stack_get_next(stack);
\t\t\tcache->count--;
\t\t\tdenali_stack_ok++;
\t\t}
\t}
\tif (stack == 0 && stack_free_list != 0) {
\t\tstack_lock();
\t\tstack = stack_free_list;
\t\tif (stack != 0 && !denali_stack_ok_base(stack)) {
\t\t\tdenali_stack_reject(stack, stack_free_count);
\t\t\tstack_free_list = 0;
\t\t\tstack_free_count = 0;
\t\t\tdenali_stack_resets++;
\t\t\tstack = 0;
\t\t}
\t\tif (stack != 0) {
\t\t\tstack_free_list = stack_get_next(stack);
\t\t\tstack_free_count--;
\t\t\tstack_free_delta--;
\t\t\tdenali_stack_ok++;
\t\t}
\t\tstack_unlock();
\t}
'''

OLD_COLLECT_POP = '''\t\twhile (stack_free_count > target) {
\t\t\tstack = stack_free_list;
\t\t\tstack_free_list = stack_get_next(stack);
\t\t\tstack_free_count--; stack_total--;
'''
NEW_COLLECT_POP = '''\t\twhile (stack_free_count > target) {
\t\t\tstack = stack_free_list;
\t\t\tif (stack == 0 || !denali_stack_ok_base(stack)) {
\t\t\t\tif (stack != 0) {
\t\t\t\t\tdenali_stack_reject(stack, stack_free_count);
\t\t\t\t\tdenali_stack_resets++;
\t\t\t\t}
\t\t\t\tstack_free_list = 0;
\t\t\t\tstack_free_count = 0;
\t\t\t\tbreak;
\t\t\t}
\t\t\tstack_free_list = stack_get_next(stack);
\t\t\tstack_free_count--; stack_total--;
'''

GLOBALS_ANCHOR = 'extern "C" {\n    extern volatile int sheng_software_aes_state;\n'
GLOBALS_HOOK = ('extern "C" {\n'
                '    extern uint64_t denali_stack_bad_head, denali_stack_bad_next;\n'
                '    extern uint32_t denali_stack_events, denali_stack_count, denali_stack_ok, denali_stack_resets;\n'
                '    extern volatile int sheng_software_aes_state;\n')

STATE_ANCHOR = ('    char state[80]=" COPY              MATCH             BLOCK             BLOCKS";\n'
                '    hex(state+10,__atomic_load_n(&transfer_state,__ATOMIC_RELAXED));\n'
                '    hex(state+28,__atomic_load_n(&match_state,__ATOMIC_RELAXED));\n'
                '    hex(state+46,__atomic_load_n(&block_state,__ATOMIC_RELAXED));\n'
                '    hex(state+64,__atomic_load_n(&block_count,__ATOMIC_RELAXED));\n'
                '    render(base+14*width*4*rows,state,false);\n')
STATE_HOOK = ('    char state[80]="' + STK_SUMMARY + '";\n'
              '    hex(state+10,__atomic_load_n(&denali_stack_events,__ATOMIC_RELAXED));\n'
              '    hex(state+24,__atomic_load_n(&denali_stack_count,__ATOMIC_RELAXED));\n'
              '    hex(state+38,__atomic_load_n(&denali_stack_ok,__ATOMIC_RELAXED));\n'
              '    hex(state+52,__atomic_load_n(&denali_stack_resets,__ATOMIC_RELAXED));\n'
              '    render(base+14*width*4*rows,state,false);\n')

R13_ANCHOR = ('    char r13[80]=" CALL2";\n'
              '    for (unsigned i=0;i<7 && i+7<n;i++) hex(r13+6+9*i,calls[i+7]);\n'
              '    render(base+13*width*4*rows,r13,false);\n')
R13_HOOK = ('    char r13[80]="' + STK_SUMMARY + '";\n'
            '    if (n>7) {\n'
            '        memcpy(r13," CALL2",6);\n'
            '        for (unsigned i=0;i<7 && i+7<n;i++) hex(r13+6+9*i,calls[i+7]);\n'
            '    } else {\n'
            '        hex(r13+10,__atomic_load_n(&denali_stack_events,__ATOMIC_RELAXED));\n'
            '        hex(r13+24,__atomic_load_n(&denali_stack_count,__ATOMIC_RELAXED));\n'
            '        hex(r13+38,__atomic_load_n(&denali_stack_ok,__ATOMIC_RELAXED));\n'
            '        hex(r13+52,__atomic_load_n(&denali_stack_resets,__ATOMIC_RELAXED));\n'
            '    }\n'
            '    render(base+13*width*4*rows,r13,false);\n')

R14_ANCHOR = ('    render(base+14*width*4*rows,r14,false);\n'
              '    ssd09::barrier();\n'
              '}\n')
R14_HOOK = ('    render(base+14*width*4*rows,r14,false);\n'
            '    char r14s[80]="' + STK_BAD + '";\n'
            '    const uint64_t bh=__atomic_load_n(&denali_stack_bad_head,__ATOMIC_RELAXED);\n'
            '    const uint64_t bn=__atomic_load_n(&denali_stack_bad_next,__ATOMIC_RELAXED);\n'
            '    hex(r14s+11,unsigned(bh>>32));\n'
            '    hex(r14s+25,unsigned(bh));\n'
            '    hex(r14s+39,unsigned(bn>>32));\n'
            '    hex(r14s+53,unsigned(bn));\n'
            '    render(base+14*width*4*rows,r14s,false);\n'
            '    ssd09::barrier();\n'
            '}\n')


def stack_source():
    src = (XNU/'osfmk/kern/stack.c').read_text()
    src = one(src, HELPERS_ANCHOR, HELPERS)
    src = one(src, OLD_GET_NEXT, NEW_GET_NEXT)
    src = one(src, OLD_ALLOC_POP, NEW_ALLOC_POP)
    src = one(src, OLD_FREE_PUSH, NEW_FREE_PUSH)
    src = one(src, OLD_TRY_POP, NEW_TRY_POP)
    src = one(src, OLD_COLLECT_POP, NEW_COLLECT_POP)
    return src


def sources(end):
    out = previous.sources(end)
    out['stack.c'] = stack_source()
    cpu = one(out['ArmCpu.cpp'], GLOBALS_ANCHOR, GLOBALS_HOOK)
    cpu = one(cpu, STATE_ANCHOR, STATE_HOOK)
    cpu = one(cpu, R13_ANCHOR, R13_HOOK)
    cpu = one(cpu, R14_ANCHOR, R14_HOOK)
    out['ArmCpu.cpp'] = cpu
    return out


def verify(work, *, generate=sources):
    report = previous.verify(work, generate=generate)
    d = work/PROFILE
    stack = (d/'stack.c').read_text()
    cpu = (d/'ArmCpu.cpp').read_text()
    require(stack.count('denali_stack_ok_base(vm_offset_t stack)') == 1 and
            'return stack >= 0xffffffc000000000ULL && stack < 0xffffffffffffffffULL &&\n\t    (stack_addr_mask == 0 || (stack & stack_addr_mask) == ptoa(2));' in stack and
            'vm_offset_t next = (vm_offset_t)__builtin_ptrauth_strip((void *)raw, 2);' in stack and
            'if (next != 0 && !denali_stack_ok_base(next)) {\n\t\tdenali_stack_bad_next = raw;\n\t\tdenali_stack_events++;\n\t\treturn 0;\n\t}' in stack and
            stack.count('ptrauth_auth_data') == 0 and
            stack.count('denali_stack_reject(') == 8 and
            stack.count('denali_stack_resets++;') == 6 and
            stack.count('denali_stack_ok++;') == 2 and
            stack.count('denali_stack_events++;') == 2 and
            'if (!denali_stack_ok_base(stack)) {\n\t\tdenali_stack_reject(stack, cache->count);\n\t\tsplx(s);\n\t\treturn;\n\t}' in stack and
            'if (stack != 0 && !denali_stack_ok_base(stack)) {\n\t\tdenali_stack_reject(stack, stack_free_count);\n\t\tstack_free_list = 0;\n\t\tstack_free_count = 0;\n\t\tdenali_stack_resets++;\n\t\tstack = 0;\n\t}\n\tif (stack != 0) {\n\t\tstack_free_list = stack_get_next(stack);\n\t\tstack_free_count--;\n\t} else {' in stack and
            'if (stack != 0) {\n\t\tif (!denali_stack_ok_base(stack)) {\n\t\t\tdenali_stack_reject(stack, cache->count);' in stack and
            'if (stack == 0 || !denali_stack_ok_base(stack)) {' in stack,
            'missing Z25 non-trapping stack cache')
    require(cpu.count('extern uint64_t denali_stack_bad_head, denali_stack_bad_next;') == 1 and
            'extern uint32_t denali_stack_events, denali_stack_count, denali_stack_ok, denali_stack_resets;' in cpu and
            cpu.count('char state[80]="' + STK_SUMMARY + '";') == 1 and
            'hex(state+10,__atomic_load_n(&denali_stack_events,__ATOMIC_RELAXED));' in cpu and
            'hex(state+24,__atomic_load_n(&denali_stack_count,__ATOMIC_RELAXED));' in cpu and
            'hex(state+38,__atomic_load_n(&denali_stack_ok,__ATOMIC_RELAXED));' in cpu and
            'hex(state+52,__atomic_load_n(&denali_stack_resets,__ATOMIC_RELAXED));' in cpu and
            cpu.count('char r13[80]="' + STK_SUMMARY + '";') == 1 and
            'memcpy(r13," CALL2",6);' in cpu and
            'for (unsigned i=0;i<7 && i+7<n;i++) hex(r13+6+9*i,calls[i+7]);' in cpu and
            'char r14s[80]="' + STK_BAD + '";' in cpu and
            'const uint64_t bh=__atomic_load_n(&denali_stack_bad_head,__ATOMIC_RELAXED);' in cpu and
            'const uint64_t bn=__atomic_load_n(&denali_stack_bad_next,__ATOMIC_RELAXED);' in cpu and
            'hex(r14s+11,unsigned(bh>>32));' in cpu and 'hex(r14s+25,unsigned(bh));' in cpu and
            'hex(r14s+39,unsigned(bn>>32));' in cpu and 'hex(r14s+53,unsigned(bn));' in cpu and
            cpu.count('render(base+14*width*4*rows,r14s,false);') == 1 and
            'char r14[80]=" PAC  PHI           PLO           SLH           SLL";' in cpu,
            'missing Z25 stack cache panel rows')
    inputs = (d/'link.filelist').read_text().splitlines()
    require([p for p in inputs if p.endswith('/stack.o')] == [str(d/'stack.o')] and
            (d/'stack.o').is_file(), 'stack not recompiled')
    syms = set(subprocess.check_output(
        ['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'], text=True, timeout=30).splitlines())
    require({'_denali_stack_bad_head', '_denali_stack_bad_next', '_denali_stack_events',
             '_denali_stack_count', '_denali_stack_ok', '_denali_stack_resets'} <= syms,
            'missing Z25 stack cache symbols')
    kernel = work/(PROFILE + '-fileset')/'kernel.macho'
    with kernel.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        require(buf.find((STK_SUMMARY + '\0').encode()) >= 0 and
                buf.find((STK_BAD + '\0').encode()) >= 0 and
                buf.find(b'EXEC FAIL ERRNO\0') >= 0, 'Z25 panel strings missing from kernel')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only build Z25')
    import denali_26c91_z25_stackcache as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=driver.EXTRA, tag='z25',
                    storage_inputs=members, denali_gop=True, denali_cover=True, denali_aes=True, image4_pair=True)
    loader.package(work, driver.sources, 'Z25')
