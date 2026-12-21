/* Read-only, one vCPU, fixed virt/EDK2/C2 experiment. No paths or runtime options.
 * Use instruction execution callbacks: several of these are in the middle of a TB.
 * Only boot structure fields, hashes and run lengths go to the private QEMU log. */
#include <qemu-plugin.h>
#include <string.h>

struct point { uint64_t pc; const char *name; };
#include "span_points.h"

_Static_assert(QEMU_PLUGIN_VERSION == 7 && G_BYTE_ORDER == G_LITTLE_ENDIAN, "observer ABI");
QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;
#define BOOT 0x50804000ULL
#define TREE 0x50805000ULL
#define TOP  0x50878000ULL
#define FB   0x7c7a0000ULL

enum { SP = 31, PC, FLAGS, SCTLR, FREQ, NREGS };
static struct qemu_plugin_register *handles[NREGS];
static GByteArray *buf;
static GString *line;
static bool failed, started, span, allocation, final_map, sample, closing;
static uint64_t call[5], address, loader, request;
static unsigned int events;

static void fail(const char *reason)
{
    if (!failed) {
        failed = true;
        g_string_printf(line, "@error %s\n", reason);
        qemu_plugin_outs(line->str);
    }
}

static uint64_t reg(unsigned n)
{
    uint64_t value = 0;
    g_byte_array_set_size(buf, 0);
    if (!qemu_plugin_read_register(handles[n], buf) || (buf->len != 4 && buf->len != 8)) {
        fail("register");
        return 0;
    }
    memcpy(&value, buf->data, buf->len);
    return value;
}

static void number(uint64_t v) { g_string_append_printf(line, " %" PRIx64, v); }
static void regs(unsigned n) { for (unsigned i = 0; i < n; i++) number(reg(i)); }
static void emit(void)
{
    if (failed) return;
    g_string_append_c(line, '\n');
    qemu_plugin_outs(line->str);
}

/* Only physical RAM in this virt fixture, never arbitrary I/O. */
static bool ram(uint64_t pa, size_t length)
{
    g_byte_array_set_size(buf, 0);
    if (!length || length > 1048576 || pa < 0x40000000 || pa > 0x80000000-length ||
        qemu_plugin_read_memory_hwaddr(pa, buf, length) != QEMU_PLUGIN_HWADDR_OPERATION_OK || buf->len != length) {
        fail("memory");
        return false;
    }
    return true;
}

static uint64_t get(uint64_t pa, unsigned size)
{
    uint64_t value = 0;
    if (ram(pa, size)) memcpy(&value, buf->data, size);
    return value;
}
static uint64_t u64(uint64_t pa) { return get(pa, 8); }
static uint64_t u32(uint64_t pa) { return get(pa, 4); }
static void translate(uint64_t va)
{
    uint64_t pa = 0;
    if (!qemu_plugin_translate_vaddr(va, &pa)) fail("translation");
    number(pa);
}

static void hash(uint64_t pa, size_t length)
{
    GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
    while (length) {
        size_t n = MIN(length, 1048576);
        if (!ram(pa, n)) break;
        g_checksum_update(sum, buf->data, n);
        pa += n;
        length -= n;
    }
    g_string_append_printf(line, " %s", g_checksum_get_string(sum));
    g_checksum_free(sum);
}

static void tree(uint64_t pa)
{
    /* Compare the seed in memory only. Never emit it or alter guest memory. */
    static unsigned char first[256];
    static bool saved;
    if (!ram(pa, TREE_SIZE)) return;
    unsigned char *seed = buf->data+SEED;
    if (memcmp(seed-36, "random-seed\0", 12) || !memcmp(seed, (unsigned char[256]){0}, 256) ||
        (saved && memcmp(seed, first, 256))) {
        fail("seed");
        return;
    }
    memcpy(first, seed, 256);
    saved = true;
    memset(seed, 0, 256);
    char *value = g_compute_checksum_for_data(G_CHECKSUM_SHA256, buf->data, buf->len);
    g_string_append_printf(line, " %s", value);
    g_free(value);
}

static void pixels(void)
{
    if (!GRAPHICS) return;
    unsigned green = 0;
    for (unsigned y = 552; y < 576; y++) {
        if (!ram(FB+3200*y+680*4, 96)) return;
        for (unsigned x = 0; x < 24; x++) {
            uint32_t word;
            memcpy(&word, buf->data+x*4, 4);
            green += word == 0xff00ff00;
        }
    }
    number(green);
}

static void map_result(void)
{
    uint64_t size = u64(call[0]), stride = u64(call[3]);
    number(reg(0)); number(reg(30)); number(reg(SP)); number(size);
    if (reg(0)) return;
    number(u64(call[2])); number(stride); number(u32(call[4]));
    if (stride != 48 || !size || size % stride || size > 32768 || call[1] < 0x7e000000 || call[1] > 0x80000000-size) {
        fail("map");
        return;
    }
    /* Do not log undefined padding in EFI_MEMORY_DESCRIPTOR. */
    for (uint64_t p = call[1]; p < call[1]+size; p += stride) {
        number(u32(p)); number(u64(p+8)); number(u64(p+16)); number(u64(p+24)); number(u64(p+32));
    }
}

static void vm(void)
{
    number(u64(D_gDramBase)); number(u64(D_gDramSize)); number(u64(D_gPhysBase)); number(u64(D_gPhysSize));
    number(u64(D_gVirtBase)); number(u64(D_real_phys_size)); number(u64(D_first_avail_phys));
    number(u64(D_avail_start)); number(u64(D_avail_end)); number(u32(D_page_shift));
    number(u64(D_mem_size)); number(u64(D_mem_actual)); number(u64(D_max_mem_actual));
    number(u64(D_sane_size)); number(u64(D_max_mem));
    number(u32(D_arm_vm_outside_count)); number(u64(D_arm_vm_outside_base));
    number(u64(D_arm_vm_outside_end)); number(u64(D_arm_vm_outside_va));
    number(u64(D_arm_vm_excluded_size)); number(u64(D_arm_vm_excluded_table_pa));
    translate(u64(D_arm_vm_excluded_table));
    uint64_t count = u32(D_arm_vm_excluded_count);
    number(count);
    if (count != 1 && count != 2) { fail("table"); return; }
    for (unsigned i = 0; i < count; i++) { number(u64(TOP+16*i)); number(u64(TOP+16*i+8)); }
}

static void counters(void)
{
    number(u64(D_first_avail)); number(u32(D_avail_page_count)); number(u32(D_vm_pages_first_pnum));
    number(u32(D_vm_pages_count)); number(u32(D_vm_page_excluded_pages)); number(u32(D_vm_page_pages));
}

/* Translate every page in the post-image physical aperture without loading
 * from the translated page. A present translation must be the identity in PA. */
static void aperture(void)
{
    uint64_t pa = u64(D_ptov_table), va = u64(D_ptov_table+8), len = u64(D_ptov_table+16);
    if (pa != TOP || va < 0xfffffff000000000ULL || va % 4096 || len != 0x7e004000-TOP || va+len < va ||
        u64(D_arm_vm_excluded_table) != va) { fail("aperture"); return; }
    uint64_t start = 0, present = 0;
    for (uint64_t i = 0; i < len; i += 4096) {
        uint64_t actual = 0;
        bool mapped = qemu_plugin_translate_vaddr(va+i, &actual);
        if (mapped && actual != pa+i) { fail("aperture-pa"); return; }
        if (i && mapped != present) {
            number(pa+start); number(i-start); number(present);
            start = i;
        }
        present = mapped;
    }
    number(pa+start); number(len-start); number(present);
}

static uint64_t reclaim_start, reclaim_count, total_reclaimed, last_head, pending, new_head;
static enum { READY, DEFER, CREATE, STORE } reclaim;
static void reclaimed(void)
{
    if (reclaim_count) {
        g_string_assign(line, "@reclaimed"); number(reclaim_start); number(reclaim_count); emit();
        reclaim_count = 0;
    }
}

static void cpu(void)
{
    number(u32(D_armcpu_registered)); number(u32(D_armcpu_gic_ready)); number(u32(D_armcpu_gic_stride));
    number(u32(D_armcpu_smp_requested)); number(u32(D_armcpu_smp_running));
    number(get(D__ZL8gSelfIpi, 1)); number(get(D__ZL7gSpiIpi, 1));
    number(u32(D_armcpu_quiesce_calls)); number(u32(D_armcpu_halt_calls));
    number(u64(D_armcpu_ipi_sent)); number(u64(D_armcpu_ipi_interrupts)); number(u64(D_armcpu_ipi_selftest_sent));
    number(u64(D_armcpu_timer_interrupts));
    for (unsigned i = 0; i < 8; i++) number(u32(D_armcpu_core_timer+i*4));
    for (unsigned i = 0; i < 8; i++) number(u32(D_armcpu_core_sgi+i*4));
}

/* Losslessly run-length encode each page number and decision. Require the error
 * store for a rejected page OR the queue call and return, never both. */
static uint64_t first, page, array, item, excluded, run_start, run_len, run_kind, remaining;
static enum { IDLE, TEST, DECIDED, MARK, QUEUE, QUEUED } phase;
static bool pages_done;
static void run_end(void)
{
    if (!run_len) return;
    g_string_assign(line, "@pages"); number(run_start); number(run_len); number(run_kind);
    emit();
    run_len = 0;
}

static void page_step(uint64_t pc)
{
    if (pc == P_test1 || pc == P_test) {
        uint64_t pn = reg(0);
        if (phase != IDLE || (pc == P_test1) != !page || pn < 0x50878 || pn >= 0x7e004 || (page && pn != page+1)) {
            fail("page-order"); return;
        }
        if (!page) { first = pn; array = u64(D_vm_pages); }
        if (pages_done || u64(D_first_avail) != (pn+1)*4096) { fail("first-avail"); return; }
        page = pn;
        item = reg(21);
        if (item != array+48*(pn-first)) { fail("page-array"); return; }
        phase = TEST;
    } else if (pc == P_tested1 || pc == P_tested) {
        excluded = reg(0);
        if (phase != TEST || excluded > 1 || reg(21) != item) { fail("decision"); return; }
        uint64_t left = u32(D_avail_page_count);
        if (page != first && remaining != left+1-excluded) { fail("available"); return; }
        if (page == first) {
            g_string_assign(line, "@enumerate"); number(first); number(left+1-excluded); emit();
        }
        remaining = left;
        phase = DECIDED;
    } else if (pc == P_mark1 || pc == P_mark) {
        if (phase != DECIDED || !excluded || reg(21) != item || !(reg(8) & 0x800)) { fail("mark"); return; }
        phase = MARK;
    } else if (pc == P_marked1 || pc == P_marked) {
        uint64_t pa = 0;
        if (phase != MARK || !qemu_plugin_translate_vaddr(item+44, &pa) || u32(pa) != (uint32_t)reg(8)) {
            fail("mark-store"); return;
        }
        phase = IDLE;
    } else if (pc == P_queue1 || pc == P_queue) {
        if (phase != DECIDED || excluded || reg(0) != item || (uint32_t)reg(1) != 1 || reg(2) != 8) {
            fail("queue"); return;
        }
        phase = QUEUE;
    } else if (pc == P__vm_page_free_queue_enter_list) {
        if (phase != QUEUE || reg(30) != (page == first ? P_queued1 : P_queued) || reg(0) != item) {
            fail("queue-entry"); return;
        }
        phase = QUEUED;
    } else {
        if (phase != QUEUED || reg(21) != item) { fail("queue-return"); return; }
        phase = IDLE;
    }
    if (phase == IDLE) {
        if (run_len && excluded != run_kind) run_end();
        if (!run_len) { run_start = page; run_kind = excluded; }
        run_len++;
    }
}

/* An interior instruction's PC register may still be the TB start. Use
 * the instruction handle, and independently constrain the register to this TB. */
struct site { const struct point *point; uint64_t start; };
static struct site sites[1024];
static size_t nsites;
static void observe(unsigned int index, void *userdata)
{
    const struct site *site = userdata;
    const struct point *p = site->point;
    uint64_t pc = p->pc;
    if (failed) return;
    uint64_t actual = reg(PC);
    if (index || (actual != pc && actual != site->start)) {
        g_string_printf(line, "@mismatch %s", p->name); number(pc); number(actual); number(site->start); emit();
        fail("pc"); return;
    }
    if (pc == P_driver) started = true;
    if (pc == P_final) closing = true;
    if (pc == P_map_service && !sample && !final_map && !closing) return;
    if (pc == P_page_service && !allocation && !closing && !(started && reg(0) == 2 && reg(1) == 1)) return;
    if (!started) { fail("pre-driver"); return; }
    if ((pc == P_sample || pc == P_sampled) && !span) return;
    if (pc == P__vm_page_free_queue_enter_list) {
        if (!pages_done && page) page_step(pc);
        return;
    }
    if (pc > P__pmap_startup && pc <= P_queued && pc != P_counted) { page_step(pc); return; }
    if (pc == P_counted) {
        if (phase != IDLE || !page || pages_done) { fail("page-count"); return; }
        run_end();
        pages_done = true;
    }
    /* Before lockdown this exact build uses the deferred list, NOT
     * vm_page_create_canonical. Verify the cold path and its list push. */
    if (pc == P_defer) {
        pending = reg(0);
        if (reclaim != READY || reg(30) != P__ml_static_mfree+0x128 || pending < 0x48004 || pending >= first) {
            fail("defer"); return;
        }
        reclaim = DEFER;
        return;
    }
    if (pc == P__vm_page_create) {
        if (reclaim == READY && !reg(1)) return;
        if (reclaim != DEFER || reg(30) != P_created || reg(0) != pending || reg(1) != 1 || reg(2)) {
            fail("create"); return;
        }
        reclaim = CREATE;
        return;
    }
    if (pc == P_created) {
        new_head = reg(0);
        if (reclaim != CREATE || !new_head || new_head == last_head) { fail("node"); return; }
        reclaim = STORE;
        return;
    }
    if (pc == P_stored) {
        uint64_t list, node;
        if (reclaim != STORE || !qemu_plugin_translate_vaddr(reg(8), &list) ||
            !qemu_plugin_translate_vaddr(new_head, &node) || u64(node) != last_head ||
            u64(list+8) != new_head || u32(list) != total_reclaimed+1) { fail("deferred-list"); return; }
        last_head = new_head;
        reclaim = READY;
        if (reclaim_count && pending != reclaim_start+reclaim_count) reclaimed();
        if (!reclaim_count) reclaim_start = pending;
        reclaim_count++;
        total_reclaimed++;
        return;
    }
    if (pc == P__vm_page_free_list && reg(30) != P_released) return;
    if (reclaim != READY) { fail("reclaim-sequence"); return; }
    reclaimed();
    if (++events > 512) { fail("limit"); return; }
    g_string_printf(line, "@%s", p->name);
    number(pc); number(reg(FLAGS));
    switch (pc) {
    case P_driver: {
        uint64_t bs = u64(reg(1)+0x60);
        regs(2); number(bs); number(u64(bs+0x28)); number(u64(bs+0x38)); number(u64(bs+0xe8));
        hash(DRIVER+0x1000, 0x8a54);
        break;
    }
    case P_menu_ready:
        /* UniXNUMenuRun after CreateEvent: the second menu must have no countdown. */
        number(reg(0)); number(reg(21)); number(reg(25)); number(reg(28)); number(reg(30)); number(reg(SP)); break;
    case P_notice:
        regs(3); break;
    case P_dispatch:
        loader = reg(0); request = reg(1);
        number(reg(8)); number(reg(SP)); number(request); number(u32(loader)); number(u64(loader+8));
        number(u64(request) != 0); number(u64(request+8) != 0);
        for (unsigned i = 3; i < 9; i++) number(u64(request+8*i));
        hash(u64(request+16), 2*254); hash(APP+0x1000, 0x11184); break;
    case P_returned:
        number(reg(0)); number(reg(30)); number(reg(SP)); break;
    case P_request:
        if (!loader || !request || reg(0) != loader || reg(1) != request) { fail("request"); return; }
        number(u64(DRIVER+0xc5b8)); number(u64(DRIVER+0xc5c0)); number(u64(DRIVER+0xc5c8));
        number(reg(FREQ)); number(reg(SCTLR)); number(reg(30)); number(reg(SP));
        break;
    case P_parse:
        if (reg(1) != TREE_SIZE || reg(0) < 0x7e000000 || reg(0) > 0x80000000-TREE_SIZE) { fail("adt"); return; }
        number(reg(1)); number(reg(3)); number(reg(4)); tree(reg(0)); break;
    case P_parsed:
        number(reg(0)); number(reg(30)); number(u64(reg(SP)+0x1110)); break;
    case P_refused:
        number(reg(0)); number(reg(30)); number(reg(SP)); break;
    case P_handle: case P_locate: case P_video:
        number(reg(0)); number(reg(30)); break;
    case P_gop: {
        uint64_t mode = u64(reg(0)+24), info = u64(mode+8);
        number(u32(mode)); number(u32(mode+4)); number(u64(mode+16)); number(u64(mode+24)); number(u64(mode+32));
        number(u32(info)); number(u32(info+4)); number(u32(info+8)); number(u32(info+12)); number(u32(info+32));
        break;
    }
    case P_span:
        span = true; number(reg(1)); number(reg(2)); number(reg(30)); number(reg(SP)); break;
    case P_final: case P_sample:
        final_map = pc == P_final; sample = pc == P_sample;
        for (unsigned i = 0; i < 5; i++) { call[i] = reg(i); number(call[i]); }
        number(reg(8)); number(reg(SP)); number(u64(call[0]));
        break;
    case P_map_service:
        regs(5); number(reg(30)); number(reg(SP)); break;
    case P_mapped: case P_sampled:
        map_result(); sample = false; final_map = false; break;
    case P_take:
        allocation = true; address = reg(3); regs(4); number(reg(8)); number(reg(SP)); number(u64(address)); break;
    case P_page_service:
        regs(4); number(reg(30)); number(reg(SP)); break;
    case P_taken:
        allocation = false; number(reg(0)); number(reg(30)); number(reg(SP)); number(u64(address)); break;
    case P_allocated:
        span = false; number(reg(0)); number(reg(30)); number(reg(SP)); number(u64(reg(SP)+0x6e8)); break;
    case P_inputs: case P_outside: case P_describe:
        regs(8); break;
    case P_described:
        number(reg(0)); number(reg(30)); number(u64(reg(SP)+0x200)); break;
    case P_exit:
        regs(2); number(reg(8)); number(reg(SP)); number(u64(call[0])); number(u64(call[2]));
        hash(BOOT, 0x480); tree(TREE); break;
    case P_exit_service:
        regs(2); number(reg(30)); number(reg(SP)); break;
    case P_exited:
        number(reg(0)); number(reg(30)); number(reg(SP)); break;
    case P_flush: case P_flushed:
        regs(2); number(reg(30)); number(reg(SP)); break;
    case P_enter:
        regs(6); number(reg(30)); number(reg(SP)); number(reg(SCTLR)); pixels(); break;
    case P_branch: case P_physical:
        regs(6); number(reg(30)); number(reg(SP)); number(reg(SCTLR));
        if (pc == P_physical) {
            pixels(); hash(BOOT, 0x480); tree(TREE); hash(0x50809000, 451264); hash(0x48004000, 136U << 20);
        }
        break;
    case P__arm_init:
        number(reg(0)); number(reg(SCTLR)); translate(reg(0)); translate(u64(BOOT+0x60));
        hash(BOOT, 0x480); tree(TREE); break;
    case P__PE_init_platform:
        number(reg(0));
        if (!reg(0)) { number(reg(1)); number(u64(D_BootArgs)); translate(reg(1)); hash(D_const_boot_args, 0x480); }
        break;
    case P__arm_vm_init:
        regs(2); number(u64(D_gDramBase)); number(u64(D_gDramSize)); hash(D_const_boot_args, 0x480); break;
    case P__pmap_bootstrap:
        vm(); break;
    case P_available:
        number(u64(D_avail_start)); number(u64(D_first_avail)); number(u64(D_avail_end));
        number(reg(0)); number(reg(8)); number(u32(D_avail_page_count)); break;
    case P__pmap_startup:
        number(u64(D_first_avail)); number(u32(D_avail_page_count)); break;
    case P__pmap_init:
        vm(); aperture(); break;
    case P__arm_vm_outside_range:
        number(reg(0)); number(reg(30)); break;
    case P__ml_static_mfree:
        number(reg(1)); number(u64(D_ml_static_mfree_pages)); break;
    case P_counted: case P__ml_adopt_outside_memory:
        counters(); break;
    case P__IOFindBSDRoot:
        counters(); cpu(); number(u32(D_ml_outside_memory_pages)); number(u32(D_ml_outside_memory_refused));
        number(u64(D_ml_static_mfree_pages)); number(u64(D_ml_static_mfree_dropped_calls));
        number(u64(D_ml_static_mfree_dropped_bytes)); number(u64(D_max_mem)); break;
    case P__vm_page_free_list:
        number(reg(0) == last_head && last_head != 0); number(reg(1)); number(reg(30)); number(total_reclaimed); break;
    case P_released:
        number(u64(D_ml_static_mfree_pages)); break;
    case SET_0: case SET_1:
        regs(3); number(reg(30)); break;
    case SET_2: case SET_3: case SET_4: {
        uint64_t key;
        if (!qemu_plugin_translate_vaddr(reg(2), &key) || (key & 4095) > 4086 ||
            !ram(key, 10) || memcmp(buf->data, "boot-args", 10)) { fail("boot-args-key"); return; }
        number(reg(0)); number(reg(2)); number(reg(3)); break;
    }
    case P_init_set_result:
        number(reg(0)); break;
    default: break;
    }
    emit();
    if (!failed && pc == P__IOFindBSDRoot) qemu_plugin_outs("@end\n");
    if (!failed && pc == P_menu_ready && reg(28) == UINT64_MAX) qemu_plugin_outs("@back\n");
}

static void instrument(struct qemu_plugin_tb *tb, void *unused)
{
    (void)unused;
    size_t n = qemu_plugin_tb_n_insns(tb);
    if (!n) return;
    uint64_t base = qemu_plugin_insn_vaddr(qemu_plugin_tb_get_insn(tb, 0));
    size_t lo = 0, hi = G_N_ELEMENTS(points);
    while (lo < hi) {
        size_t mid = (lo+hi)/2;
        if (points[mid].pc < base) lo = mid+1;
        else hi = mid;
    }
    /* AArch64 has fixed 4-byte instructions. Check the actual PC too. */
    for (; lo < G_N_ELEMENTS(points) && points[lo].pc-base < 4*n; lo++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, (points[lo].pc-base)/4);
        if (qemu_plugin_insn_vaddr(insn) != points[lo].pc) { fail("instruction"); return; }
        size_t i = 0;
        while (i < nsites && (sites[i].point != points+lo || sites[i].start != base)) i++;
        if (i == nsites) {
            if (i == G_N_ELEMENTS(sites)) { fail("sites"); return; }
            sites[nsites++] = (struct site){points+lo, base};
        }
        qemu_plugin_register_vcpu_insn_exec_cb(insn, observe, QEMU_PLUGIN_CB_R_REGS, sites+i);
    }
}

static void init(unsigned int index, void *unused)
{
    (void)unused;
    if (index || buf) { fail("vcpu"); return; }
    buf = g_byte_array_new();
    GArray *list = qemu_plugin_get_registers();
    for (unsigned i = 0; i < list->len; i++) {
        qemu_plugin_reg_descriptor d = g_array_index(list, qemu_plugin_reg_descriptor, i);
        if (i < 34) {
            char name[8];
            if (i < SP) g_snprintf(name, sizeof name, "x%u", i);
            else g_strlcpy(name, i == SP ? "sp" : i == PC ? "pc" : "cpsr", sizeof name);
            if (strcmp(name, d.name)) { fail("register-list"); return; }
            handles[i] = d.handle;
        } else if (!strcmp(d.name, "SCTLR_EL1")) handles[SCTLR] = d.handle;
        else if (!strcmp(d.name, "CNTFRQ_EL0")) handles[FREQ] = d.handle;
    }
    g_array_free(list, TRUE);
    /* QEMU 11.1.2 represents x0 with the opaque handle zero. Its descriptor
     * name and index were checked above; read_register must still succeed. */
    for (unsigned i = 1; i < NREGS; i++) if (!handles[i]) { fail("register-handle"); return; }
    qemu_plugin_outs("@vcpu 0 7\n");
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv)
{
    (void)argv;
    if (argc || strcmp(info->target_name, "aarch64") || !info->system_emulation || info->system.smp_vcpus != 1 ||
        info->system.max_vcpus != 1 || info->version.cur != 7 || info->version.min != 7) return 1;
    line = g_string_new(NULL);
    qemu_plugin_register_vcpu_init_cb(id, init, NULL);
    qemu_plugin_register_vcpu_tb_trans_cb(id, instrument, NULL);
    return 0;
}
