/* One fixed, single-vCPU QEMU preflight guest. Observe instruction execution, not
 * just translation. The cut exits only this QEMU child before its final HVC.
 * No guest memory access, register writes, instruction changes or redirection. */
#include <qemu-plugin.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

_Static_assert(QEMU_PLUGIN_VERSION == 7 && G_BYTE_ORDER == G_LITTLE_ENDIAN, "observer ABI");
QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;
#define BASE 0xfffffff007004000ULL
#define RESET 0x84000009U
#define VALID 0x44574d31U

enum { FINISH, VALID_STORE, VALID_DSB, VALID_COMPARE, CLOSE, CLOSE_DSB, CLOSED,
       EVENT, RETURNED, WRAPPER, HVC, COUNT };
struct point { uint32_t offset, word; const char *name; };
static const struct point points[COUNT] = {
    {0x52570b8, 0xd503245f, "finish"}, {0x5257338, 0xb9000117, "store"},
    {0x525733c, 0xd5033f9f, "valid_dsb"}, {0x5257348, 0x6b17013f, "compare"},
    {0x5257378, 0xb900051f, "close"}, {0x525737c, 0xd5033f9f, "close_dsb"},
    {0x5257388, 0x34000168, "closed"}, {0x52573d0, 0x97ffff38, "publish_call"},
    {0x4eeb7f4, 0x34000080, "returned"}, {0x4eeb728, 0xd503245f, "wrapper"},
    {0x4eeb73c, 0xd4000002, "hvc"},
};
static bool cut;
static unsigned next, queries;
static GByteArray *buffer;
static struct qemu_plugin_register *regs[32];
static uint64_t fp, sp;

static void stop(int code) __attribute__((noreturn));
static void stop(int code)
{
    if (code != 86) {
        char msg[80];
        g_snprintf(msg, sizeof msg, "@handoff-error queries=%u next=%u\n", queries, next);
        qemu_plugin_outs(msg);
    }
    if (fflush(NULL)) _exit(88);
    _exit(code);
}

static uint64_t reg(unsigned i)
{
    uint64_t value;
    g_byte_array_set_size(buffer, 0);
    if (!qemu_plugin_read_register(regs[i], buffer) || buffer->len != sizeof value) stop(87);
    memcpy(&value, buffer->data, sizeof value);
    return value;
}

static void observe(unsigned cpu, void *data)
{
    const struct point *p = data;
    unsigned k = (unsigned)(p - points);
    if (cpu || !buffer) stop(87);
    /* The same wrapper serves three initial PSCI capability queries. */
    if (!next && (k == WRAPPER || k == HVC)) {
        if (queries >= 6 || k != WRAPPER + queries % 2 ||
            reg(0) != (queries < 2 ? 0x84000000U : 0x8400000aU) ||
            reg(1) != (queries < 2 ? 0 : queries < 4 ? RESET-1 : RESET)) stop(87);
        queries++;
        return;
    }
    if (queries != 6 || k != next++) stop(87);
    uint64_t x = 0;
    switch (k) {
    case FINISH:
        fp = reg(29); sp = reg(31); x = reg(0);
        if (x != 1 || reg(30) != BASE + points[RETURNED].offset || !sp || (sp & 15)) stop(87);
        break;
    case VALID_STORE: x = reg(23); if (x != VALID) stop(87); break;
    case VALID_COMPARE: x = reg(9); if (x != VALID || reg(23) != VALID) stop(87); break;
    case CLOSED: x = reg(8); if (x) stop(87); break;
    case EVENT:
        x = reg(0);
        if (x != 3 || reg(1) || reg(2) != 1 || reg(3) != 1) stop(87);
        break;
    case RETURNED:
        x = reg(0);
        if (x != 1 || reg(30) != BASE + p->offset || reg(29) != fp || reg(31) != sp) stop(87);
        break;
    case WRAPPER: case HVC:
        x = reg(0);
        if (x != RESET || reg(1) || reg(30) != BASE + 0x4eeb804 || reg(29) != fp || reg(31) != sp ||
            (k == HVC && (reg(2) || reg(3)))) stop(87);
        break;
    }
    char line[128];
    int n = g_snprintf(line, sizeof line, "@handoff %u %s %08x %08x %08x\n",
                       k, p->name, p->offset, p->word, (unsigned)x);
    if (n <= 0 || (size_t)n >= sizeof line) stop(87);
    qemu_plugin_outs(line);
    if (k == HVC && cut) stop(86);
}

static void instrument(struct qemu_plugin_tb *tb, void *unused)
{
    (void)unused;
    size_t n = qemu_plugin_tb_n_insns(tb);
    if (!n) return;
    uint64_t start = qemu_plugin_insn_vaddr(qemu_plugin_tb_get_insn(tb, 0));
    if (start < BASE + 0x4eea000 || start > BASE + 0x52573d0) return;
    for (unsigned i = 0; i < COUNT; i++) {
        const struct point *p = points+i;
        uint64_t delta = BASE + p->offset - start;
        if (delta >= 4*n) continue;
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, delta/4);
        uint32_t word;
        if ((delta & 3) || qemu_plugin_insn_vaddr(insn) != BASE + p->offset || qemu_plugin_insn_size(insn) != 4 ||
            qemu_plugin_insn_data(insn, &word, 4) != 4 || word != p->word) stop(87);
        qemu_plugin_register_vcpu_insn_exec_cb(insn, observe, QEMU_PLUGIN_CB_R_REGS, (void *)p);
    }
}

static void init(unsigned cpu, void *unused)
{
    (void)unused;
    GArray *list = qemu_plugin_get_registers();
    if (cpu || buffer || !list || list->len < 32) stop(87);
    for (unsigned i = 0; i < 32; i++) {
        qemu_plugin_reg_descriptor d = g_array_index(list, qemu_plugin_reg_descriptor, i);
        char name[8];
        g_snprintf(name, sizeof name, "x%u", i);
        /* In this QEMU ABI the x0 descriptor has a zero opaque handle. */
        if (strcmp(i == 31 ? "sp" : name, d.name) || (i && !d.handle)) stop(87);
        regs[i] = d.handle;
    }
    g_array_free(list, TRUE);
    buffer = g_byte_array_new();
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv)
{
    if (argc != 1 || (strcmp(argv[0], "mode=cut") && strcmp(argv[0], "mode=request")) ||
        strcmp(info->target_name, "aarch64") || !info->system_emulation || info->system.smp_vcpus != 1 ||
        info->system.max_vcpus != 1 || info->version.cur != 7 || info->version.min != 7) return 1;
    cut = !strcmp(argv[0], "mode=cut");
    qemu_plugin_register_vcpu_init_cb(id, init, NULL);
    qemu_plugin_register_vcpu_tb_trans_cb(id, instrument, NULL);
    return 0;
}
