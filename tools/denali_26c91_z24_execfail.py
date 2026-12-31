"""Z24: record the __mac_execve errno and make kobject teardown non-trapping.

Z23 (evidence/denali-26c91-z23-live.json) reached load_init_program()'s exec
attempt 1 (/sbin/launchd, INFO 0x10010000) and then took a kernel PAC failure
at _ipc_kobject_disable_locked+0x38 (`autda x16, x17` on
port->ip_object.iol_pointer).  The call chain is
  __mac_execve+0x31C (exit_with_error -> task_terminate_internal(new_task))
  -> task_terminate_internal -> ipc_task_disable -> ipc_kobject_disable
  -> ipc_kobject_disable_locked.
So the exec of /sbin/launchd returned an error (Z18-Z21 had exec_stage
0x20010000, errno 0) and the failure cleanup faulted before
load_init_program_at_path could record the errno.  The faulting task control
port had io_type 0x11 (IKOT_TASK_CONTROL), io_state 2 (IN_SPACE_IMMOVABLE),
io_references 0, io_label_lock 1 and a stored iol_pointer whose low 32 bits
were zero (raw 0x0012C54000000000), which is neither a signed NULL (low 48
bits zero) nor a canonical kernel pointer.

Z24 keeps every Z23 change and adds:
  * kern_exec.c: at exit_with_error, before task_terminate_internal(new_task),
    denali_exec_stage(0x60000000 | (error & 0xffff)) records the exec errno
    (panel label "EXEC FAIL ERRNO", INFO 0x6000xxxx);
  * ipc_kobject.c (recompiled): teardown of kobject ports no longer
    authenticates through PAC traps.  denali_ip_label_soft() reads the raw
    label, strips the PAC (xpacd) instead of autda, and repairs a label
    pointer that does not strip to a canonical kernel address to a freshly
    signed NULL label; denali_kobject_get_raw_soft() strips port->ip_kobject
    and yields IKO_NULL for non-canonical values.  disable_locked and
    disable_internal (inlined into dealloc_port_and_unlock) use these, so the
    Z22 and Z23 fault sites cannot abort the boot in the cleanup path;
  * ArmCpu.cpp: row 14 shows PAC PHI (x0>>32), PLO (x0 low 32), SLH/SLL (the
    PAC-stripped stored label pointer x16>>32 and x16 low 32).
No driver, I/O, read-only Samsung policy or boot argument changes.
"""
import mmap
import os
import subprocess
import sys

import denali_26c91_z23_pacdiag as previous
from denali_26c91_image_services import one
from denali_26c91_native import field
from denali_26c91_yoga_aes import INITIAL, PROFILE, loader, require, rk, members, sha

XNU = field.TREE/'.cache/xnu-work'
OBJ = field.OBJ/'osfmk'/'DEVELOPMENT'
EXTRA = tuple(previous.previous.EXTRA) + (('ipc_kobject', 'ipc_kobject.c', OBJ),)

EXEC_ANCHOR = ('exit_with_error:\n\n\t/* terminate the new task it if exec failed  */\n'
               '\tif (new_task != NULL && task_is_exec_copy(new_task)) {')
EXEC_HOOK = ('exit_with_error:\n'
             '\t{\n'
             '\t\textern void denali_exec_stage(unsigned);\n'
             '\t\tdenali_exec_stage(0x60000000U | ((unsigned)error & 65535U));\n'
             '\t}\n\n'
             '\t/* terminate the new task it if exec failed  */\n'
             '\tif (new_task != NULL && task_is_exec_copy(new_task)) {')

LABEL_ANCHOR = '        if ((info>>28)==4) return "RECOVERY USER CALL";\n'
LABEL_HOOK = LABEL_ANCHOR + '        if ((info>>28)==6) return "EXEC FAIL ERRNO";\n'

ROW_ANCHOR = ('    render(base+13*width*4*rows,r13,false);\n'
              '    ssd09::barrier();\n}')
ROW_HOOK = '''    render(base+13*width*4*rows,r13,false);
    char r14[80]=" PAC  PHI           PLO           SLH           SLL";
    const uint64_t sl=(uint64_t)__builtin_ptrauth_strip((void *)x16,2);
    hex(r14+11,unsigned(x0>>32));
    hex(r14+25,unsigned(x0));
    hex(r14+39,unsigned(sl>>32));
    hex(r14+53,unsigned(sl));
    render(base+14*width*4*rows,r14,false);
    ssd09::barrier();
}'''

SOFT_HELPERS = '''/* Z24: kobject teardown must not take a PAC trap.  The stored label pointer
 * and ip_kobject of a port torn down during PID 1 launch cleanup were seen
 * failing autda (Z22: ip_kobject, Z23: iol_pointer).  Strip the PAC instead of
 * authenticating, follow only canonical kernel pointers, and repair a corrupt
 * label pointer in place to a freshly signed NULL label so later authenticated
 * accesses (ipc_port_destroy) succeed. */
static inline bool
denali_teardown_ptr_ok(uintptr_t p)
{
	return p >= 0xffffffc000000000ULL && p < 0xffffffffffffffffULL;
}

static inline uintptr_t
denali_teardown_strip(const void *p)
{
	return (uintptr_t)__builtin_ptrauth_strip((void *)p, 2);
}

static inline ipc_kobject_t
denali_kobject_get_raw_soft(ipc_port_t port)
{
	uintptr_t kobject = denali_teardown_strip((const void *)*(volatile uintptr_t *)&port->ip_kobject);
	return denali_teardown_ptr_ok(kobject) ? (ipc_kobject_t)kobject : IKO_NULL;
}

static inline ipc_object_label_t
denali_ip_label_soft(ipc_port_t port)
{
	ipc_object_label_t label = port->ip_object;
	uintptr_t stripped = denali_teardown_strip((const void *)label.iol_pointer);

	if (stripped && !denali_teardown_ptr_ok(stripped)) {
		label.iol_pointer = NULL;
		io_label_init(&port->ip_object, label);
	} else {
		label.iol_pointer = (const void *)stripped;
	}
	return label;
}

static inline ipc_kobject_t
ipc_kobject_disable_internal(
	ipc_port_t              port,
	ipc_kobject_label_t     kolabel,
	ipc_kobject_type_t      type)
{
	ipc_kobject_t kobject = denali_kobject_get_raw_soft(port);
	ipc_kobject_label_t alt = (ipc_kobject_label_t)denali_teardown_strip((const void *)kolabel);

	ipc_kobject_set_raw(port, type, IKO_NULL);
	if (kolabel && denali_teardown_ptr_ok((uintptr_t)alt)) {
		alt->ikol_alt_port = IP_NULL;
	}

	return kobject;
}
'''

OLD_INTERNAL = '''static inline ipc_kobject_t
ipc_kobject_disable_internal(
	ipc_port_t              port,
	ipc_kobject_label_t     kolabel,
	ipc_kobject_type_t      type)
{
	ipc_kobject_t kobject = ipc_kobject_get_raw(port, type);

	ipc_kobject_set_raw(port, type, IKO_NULL);
	if (kolabel) {
		kolabel->ikol_alt_port = IP_NULL;
	}

	return kobject;
}
'''

OLD_LOCKED = '''ipc_kobject_t
ipc_kobject_disable_locked(ipc_port_t port, ipc_kobject_type_t type)
{
	ipc_object_label_t label;
	ipc_kobject_t kobject;

	label = ip_label_get(port);
	if (io_state_active(label.io_state)) {
		assert(!ipc_policy(type)->pol_kobject_stable);
	}

	if (label.io_type != type) {
		__ipc_kobject_bad_type_panic(port, type);
	}

	kobject = ipc_kobject_disable_internal(port, label.iol_kobject, type);
	ip_label_put(port, &label);

	return kobject;
}
'''

NEW_LOCKED = '''ipc_kobject_t
ipc_kobject_disable_locked(ipc_port_t port, ipc_kobject_type_t type)
{
	ipc_object_label_t label = denali_ip_label_soft(port);
	ipc_kobject_t kobject;

	if (label.io_type != type) {
		return IKO_NULL;
	}

	kobject = ipc_kobject_disable_internal(port, label.iol_kobject, type);
	port->ip_object.io_label_lock = false;

	return kobject;
}
'''

DEALLOC_LABEL = '\tipc_object_label_t label = ip_label_get(port, type);\n'
DEALLOC_SOFT = '\tipc_object_label_t label = denali_ip_label_soft(port);\n'
DEALLOC_PUT = '\tip_label_put(port, &label);\n\tipc_port_destroy(port);\n'
DEALLOC_PUT_SOFT = '\tport->ip_object.io_label_lock = false;\n\tipc_port_destroy(port);\n'


def kobject_source():
    src = (XNU/'osfmk/kern/ipc_kobject.c').read_text()
    src = one(src, OLD_INTERNAL, SOFT_HELPERS)
    src = one(src, OLD_LOCKED, NEW_LOCKED)
    src = one(src, DEALLOC_LABEL, DEALLOC_SOFT)
    src = one(src, DEALLOC_PUT, DEALLOC_PUT_SOFT)
    return src


def sources(end):
    out = previous.sources(end)
    out['kern_exec.c'] = one(out['kern_exec.c'], EXEC_ANCHOR, EXEC_HOOK)
    out['ipc_kobject.c'] = kobject_source()
    cpu = one(out['ArmCpu.cpp'], LABEL_ANCHOR, LABEL_HOOK)
    out['ArmCpu.cpp'] = one(cpu, ROW_ANCHOR, ROW_HOOK)
    return out


def verify(work, *, generate=sources):
    report = previous.verify(work, generate=generate)
    d = work/PROFILE
    launch = (d/'kern_exec.c').read_text()
    kobject = (d/'ipc_kobject.c').read_text()
    cpu = (d/'ArmCpu.cpp').read_text()
    require(launch.count('denali_exec_stage(0x60000000U | ((unsigned)error & 65535U));') == 1 and
            'exit_with_error:\n\t{\n\t\textern void denali_exec_stage(unsigned);' in launch and
            launch.index('denali_exec_stage(0x60000000U | ((unsigned)error & 65535U));', launch.index('exit_with_error:\n\t{\n')) <
            launch.index('\tif (new_task != NULL && task_is_exec_copy(new_task)) {\n\t\ttask_terminate_internal(new_task);', launch.index('exit_with_error:\n\t{\n')) and
            launch.count('denali_exec_stage(0x10000000U | attempt);') == 1 and
            launch.count('denali_exec_stage(0x20000000U | attempt | ((unsigned)error & 65535U));') == 1,
            'missing Z24 exec errno record')
    require(kobject.count('denali_ip_label_soft(ipc_port_t port)') == 1 and
            kobject.count('denali_kobject_get_raw_soft(ipc_port_t port)') == 1 and
            kobject.count('denali_teardown_strip(const void *p)') == 1 and
            'return (uintptr_t)__builtin_ptrauth_strip((void *)p, 2);' in kobject and
            'return p >= 0xffffffc000000000ULL && p < 0xffffffffffffffffULL;' in kobject and
            'label.iol_pointer = NULL;\n\t\tio_label_init(&port->ip_object, label);' in kobject and
            kobject.count('ip_label_get(port)') == 0 and kobject.count('ip_label_get(port, type)') == 0 and
            kobject.count('ip_label_put(port, &label);') == 0 and
            kobject.count('ipc_kobject_disable_internal(port, label.iol_kobject, type);') == 2 and
            'ipc_kobject_disable_internal(port, label.iol_kobject, type);\n\tport->ip_object.io_label_lock = false;\n\n\treturn kobject;' in kobject and
            'ipc_object_label_t label = denali_ip_label_soft(port);\n\tipc_kobject_t kobject;\n\n\tif (label.io_type != type) {\n\t\treturn IKO_NULL;' in kobject and
            'port->ip_object.io_label_lock = false;\n\tipc_port_destroy(port);' in kobject,
            'missing Z24 non-trapping kobject teardown')
    inputs = (d/'link.filelist').read_text().splitlines()
    require([p for p in inputs if p.endswith('/ipc_kobject.o')] == [str(d/'ipc_kobject.o')] and
            (d/'ipc_kobject.o').is_file(), 'ipc_kobject not recompiled')
    require(cpu.count('if ((info>>28)==6) return "EXEC FAIL ERRNO";') == 1 and
            'char r14[80]=" PAC  PHI           PLO           SLH           SLL";' in cpu and
            '__builtin_ptrauth_strip((void *)x16,2)' in cpu and
            'hex(r14+11,unsigned(x0>>32));' in cpu and 'hex(r14+25,unsigned(x0));' in cpu and
            'hex(r14+39,unsigned(sl>>32));' in cpu and 'hex(r14+53,unsigned(sl));' in cpu and
            'char r6[80]=" PAC  SP            FP            X10           X3";' in cpu,
            'missing Z24 panel rows')
    kernel = work/(PROFILE + '-fileset')/'kernel.macho'
    with kernel.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        require(buf.find(b'EXEC FAIL ERRNO\0') >= 0 and
                buf.find(b' PAC  PHI           PLO           SLH           SLL\0') >= 0 and
                buf.find(b' PAC  PORT          TYPE          IOB           KOBJ\0') >= 0,
                'Z24 panel strings missing from kernel')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only build Z24')
    import denali_26c91_z24_execfail as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=driver.EXTRA, tag='z24',
                    storage_inputs=members, denali_gop=True, denali_cover=True, denali_aes=True, image4_pair=True)
    loader.package(work, driver.sources, 'Z24')
