"""Z19: show the arguments of the pmap illegal-VA panic on panel rows 2-4.

Z18 registered the Yoga-baseline software AES service and advanced into
userspace, then stopped in pmap_enter_options_internal with the format
"%s: attempt to map illegal VA 0x%llx in pmap %p @%s:%d" (CALL 0x04B7BE5C,
FORMAT 0x0022D6F6). The panel does not show the panic arguments.

Z19 adds a display-only hook. The panic format is recognised by bounded
content comparison (its offset in com.apple.kernel can move between builds),
the two variadic arguments (VA, pmap) are read from a copy of the original
va_list, the failed range check is classified, and the frame-pointer chain
is recorded. Rows 2-4 (APFS, LOG, LOG) are replaced by:
  row 2: MAP VA <va> PMAP <pmap> K|U ZERO|LOW|HIGH|OTHER
  row 3: CHAIN <first 8 return-address offsets>
  row 4: CHAIN2 <next 8 return-address offsets>
No driver, I/O, policy or boot behaviour changes.
"""
import mmap
import os
import sys

import denali_26c91_yoga_aes as previous
from denali_26c91_yoga_aes import EXTRA, INITIAL, PROFILE, loader, require, rk, members, sha
from denali_26c91_image_services import one
from sources import ROOT

MAP_FORMAT = b'%s: attempt to map illegal VA 0x%llx in pmap %p @%s:%d'
DEBUG_ANCHOR = '\tdenali_panic_line(panic_caller, (uintptr_t)panic_format_str, matched, status);'
CPU_DRAW_ANCHOR = ('static void draw(unsigned n,unsigned info,unsigned io) {\n'
                   '    const uintptr_t base=__atomic_load_n(&surface,__ATOMIC_ACQUIRE);')
CPU_DRAW_PATCH = ('static void draw(unsigned n,unsigned info,unsigned io) {\n'
                  '    if (__atomic_load_n(&panic_drawn,__ATOMIC_ACQUIRE)) return;\n'
                  '    const uintptr_t base=__atomic_load_n(&surface,__ATOMIC_ACQUIRE);')
CPU_ANCHOR = ('extern "C" void denali_panic_line(uintptr_t,uintptr_t,unsigned,unsigned);\n'
              'extern "C" void denali_panic_line(uintptr_t pc,uintptr_t fmt,unsigned matched,unsigned status) {')

DEBUG_BLOCK = '''	{
		extern void denali_panic_map(uintptr_t, unsigned long long, unsigned long long,
		    const uintptr_t *, unsigned);
		static const char map_tag[] = "%s: attempt to map illegal VA";
		const uintptr_t map_base = 0xfffffff007004000ULL;
		const uintptr_t map_low = 0x0000fff007004000ULL;
		if (!matched && panic_args && (uintptr_t)panic_format_str >= map_base &&
		    (uintptr_t)panic_format_str < map_base + 0x9000000ULL) {
			const char *fs = panic_format_str;
			unsigned k = 0;
			while (map_tag[k] && fs[k] == map_tag[k]) ++k;
			if (!map_tag[k]) {
				va_list copy;
				va_copy(copy, *panic_args);
				(void)va_arg(copy, const char *);
				unsigned long long map_va = va_arg(copy, unsigned long long);
				void *map_pmap = va_arg(copy, void *);
				va_end(copy);
				uintptr_t chain[16];
				unsigned count = 0;
				uintptr_t *fp = (uintptr_t *)__builtin_frame_address(0);
				while (count < 16 && fp && ((uintptr_t)fp & 7U) == 0 &&
				    (uintptr_t)fp >= 0xfffffff000000000ULL) {
					uintptr_t next = fp[0];
					uintptr_t lr = fp[1] & 0x0000ffffffffffffULL;
					if (lr >= map_low && lr < map_low + 0x9000000ULL)
						chain[count++] = lr - map_low;
					if (next <= (uintptr_t)fp) break;
					fp = (uintptr_t *)next;
				}
				denali_panic_map(panic_caller, map_va,
				    (unsigned long long)(uintptr_t)map_pmap, chain, count);
			}
		}
	}'''

CPU_PATCH = '''static inline void hex64(char *p, uint64_t v) {
    hex(p, unsigned(v >> 32));
    hex(p + 8, unsigned(v));
}
extern "C" void denali_panic_map(uintptr_t pc, unsigned long long va, unsigned long long pmap,
                                 const uintptr_t *chain, unsigned count) {
    const uintptr_t base = __atomic_load_n(&surface, __ATOMIC_ACQUIRE);
    if (!base) return;
    (void)pc;
    uint64_t min = 0, max = ~0ULL;
    if (pmap >= 0xfffffff000000000ULL && (pmap & 7ULL) == 0) {
        min = *(const uint64_t *)(uintptr_t)(pmap + 0x10);
        max = *(const uint64_t *)(uintptr_t)(pmap + 0x18);
    }
    const char *cond = va < 0x1000ULL ? "ZERO" : (va < min ? "LOW" : (va >= max ? "HIGH" : "OTHER"));
    const bool kp = (void *)(uintptr_t)pmap == kernel_pmap;
    char line[80];
    for (unsigned i = 0; i < 80; i++) line[i] = ' ';
    memcpy(line + 1, "MAP", 3);
    memcpy(line + 5, "VA", 2);
    hex64(line + 8, (uint64_t)va);
    memcpy(line + 25, "PMAP", 4);
    hex64(line + 30, (uint64_t)pmap);
    line[47] = kp ? 'K' : 'U';
    memcpy(line + 49, cond, 5);
    render(base + 2 * width * 4 * rows, line, true);
    char c1[80], c2[80];
    for (unsigned i = 0; i < 80; i++) { c1[i] = ' '; c2[i] = ' '; }
    memcpy(c1 + 1, "CHAIN", 5);
    memcpy(c2 + 1, "CHAIN2", 6);
    for (unsigned i = 0; i < count && i < 16; i++) {
        hex((i < 8 ? c1 : c2) + (i < 8 ? 7 : 8) + 9 * (i & 7U), unsigned(chain[i]));
    }
    render(base + 3 * width * 4 * rows, c1, true);
    render(base + 4 * width * 4 * rows, c2, true);
    ssd09::barrier();
}
'''


def sources(end):
    out = previous.sources(end)
    out['debug.c'] = one(out['debug.c'], DEBUG_ANCHOR, DEBUG_ANCHOR + '\n' + DEBUG_BLOCK)
    out['ArmCpu.cpp'] = one(out['ArmCpu.cpp'], CPU_ANCHOR, CPU_PATCH + CPU_ANCHOR)
    out['ArmCpu.cpp'] = one(out['ArmCpu.cpp'], CPU_DRAW_ANCHOR, CPU_DRAW_PATCH)
    return out


def verify(work, *, generate=sources):
    report = previous.verify(work, generate=generate)
    d = work/PROFILE
    debug = (d/'debug.c').read_text()
    cpu = (d/'ArmCpu.cpp').read_text()
    require(debug.count('denali_panic_map') == 2 and
            debug.index('static const char map_tag[] = "%s: attempt to map illegal VA";') <
            debug.index('denali_panic_map(panic_caller, map_va,') and
            debug.index('denali_panic_line(panic_caller, (uintptr_t)panic_format_str, matched, status);') <
            debug.index('denali_panic_map(panic_caller, map_va,') and
            cpu.count('denali_panic_map') == 1 and
            cpu.count('if (__atomic_load_n(&panic_drawn,__ATOMIC_ACQUIRE)) return;') == 1 and
            'line[47] = kp ? \'K\' : \'U\';' in cpu and
            'memcpy(c1 + 1, "CHAIN", 5);' in cpu and
            'memcpy(c2 + 1, "CHAIN2", 6);' in cpu, 'missing illegal-VA diagnostics')
    syms = set(previous.subprocess.check_output(
        ['xcrun', 'nm', '-gUj', d/'mach.development.bcm2837'], text=True, timeout=30).splitlines())
    require('_denali_panic_map' in syms, 'missing panic map symbol')
    kernel = work/(PROFILE + '-fileset')/'kernel.macho'
    with kernel.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        require(buf.find(MAP_FORMAT + b'\0') >= 0 and
                buf.find(b'%s: attempt to map illegal VA\0') >= 0, 'panic format moved')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    require(sys.argv[1:] == ['--build'], 'only build Z19')
    import denali_26c91_z19_map as driver
    work = rk.build(INITIAL, generate=driver.sources, extra_units=EXTRA, tag='z19', storage_inputs=members,
                    denali_gop=True, denali_cover=True, denali_aes=True, image4_pair=True)
    loader.package(work, driver.sources, 'Z19')
