/* Denali P0: UEFI AArch64 application, never leaves boot services. Only the
 * protocol fields used here are named; offsets follow UEFI 2.11 §§4,7,12.
 * No file, variable, block, controller, interrupt, or framebuffer writes. */
#include "map.h"

typedef uint64_t U64;
typedef uint32_t U32;
typedef uint16_t U16;
typedef struct { U64 signature; U32 revision, size, crc, reserved; } Header;
typedef struct { U32 a; U16 b, c; uint8_t d[8]; } Guid;
typedef struct Console Console;
struct Console { void *reset; U64 (*print)(Console *, U16 *); };
typedef struct {
    Header header;
    void *unused0[4];
    U64 (*map)(U64 *, void *, U64 *, U64 *, U32 *);
    void *unused1[23];
    U64 (*stall)(U64);
    void *unused2[8];
    U64 (*locate)(Guid *, void *, void **);
} Boot;
typedef struct {
    Header header;
    void *unused0[5];
    Console *out;
    void *unused1[3];
    Boot *boot;
} System;
typedef struct { U32 version, width, height, format, masks[4], stride; } Info;
typedef struct { U32 count, current; Info *info; U64 size, base, bytes; } Mode;
typedef struct { void *unused[3]; Mode *mode; } Gop;
_Static_assert(offsetof(System, out) == 64 && offsetof(System, boot) == 96, "system ABI");
_Static_assert(offsetof(Boot, map) == 56 && offsetof(Boot, stall) == 248 && offsetof(Boot, locate) == 320, "boot ABI");
_Static_assert(offsetof(Info, stride) == 32 && offsetof(Mode, base) == 24, "graphics ABI");

static Guid graphics = {0x9042a9de, 0x23dc, 0x4a38, {0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a}};
static _Alignas(8) uint8_t descriptors[MAP_BYTES];
/* A real absolute data pointer ensures a relocation directory even with PC-relative code. */
static uint8_t *volatile map_buffer = descriptors;

static void text(Console *out, const char *s) {
    U16 buf[96];
    size_t i = 0;
    while (*s && i < 95) buf[i++] = (U16)*s++;
    buf[i] = 0;
    out->print(out, buf);
}

static void field(Console *out, const char *label, U64 value) {
    char buf[19];
    size_t i = sizeof(buf);
    buf[--i] = 0;
    do {
        buf[--i] = "0123456789abcdef"[value & 15];
        value >>= 4;
    } while (value);
    buf[--i] = 'x';
    buf[--i] = '0';
    text(out, label);
    text(out, buf + i);
}

static int usable(const Mode *m) {
    if (!m || !m->info || m->size < sizeof(Info) || m->current >= m->count) return 0;
    const Info *i = m->info;
    return i->width && i->height && i->width <= i->stride && i->format <= 1 &&
           m->base && m->bytes <= UINT64_MAX - m->base && (U64)i->stride * i->height <= m->bytes / 4;
}

U64 efi_main(void *image, System *st) {
    (void)image;
    const U64 invalid = (UINT64_C(1) << 63) | 2;
    if (!st || st->header.signature != UINT64_C(0x5453595320494249) || st->header.size < sizeof(System) ||
        !st->out || !st->out->print || !st->boot) return invalid;
    Boot *b = st->boot;
    if (b->header.signature != UINT64_C(0x56524553544f4f42) || b->header.size < sizeof(Boot) ||
        !b->map || !b->locate || !b->stall) return invalid;
    Console *out = st->out;
    text(out, "\r\nDENALI-P0 ENTER / no EBS / no disk\r\n");
    U64 el, frequency, midr;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    __asm__ volatile("mrs %0, CNTFRQ_EL0" : "=r"(frequency));
    __asm__ volatile("mrs %0, MIDR_EL1" : "=r"(midr));
    field(out, "EL=", el >> 2);
    field(out, " CNTFRQ=", frequency);
    field(out, " MIDR=", midr);
    text(out, "\r\n");
#ifdef DENALI_CPU_FEATURES
    text(out, "CPU FEATURES (UEFI view)\r\n");
#define REPORT_ID(reg) do { \
        U64 value; \
        __asm__ volatile("mrs %0, " #reg : "=r"(value)); \
        field(out, #reg "=", value); \
        text(out, "\r\n"); \
    } while (0)
    REPORT_ID(ID_AA64PFR0_EL1);
    REPORT_ID(ID_AA64ISAR0_EL1);
    REPORT_ID(ID_AA64MMFR0_EL1);
#undef REPORT_ID
    text(out, "CPU FEATURES END\r\n");
#endif
    void *protocol = NULL;
    U64 status = b->locate(&graphics, NULL, &protocol);
    Mode *m = (!status && protocol) ? ((Gop *)protocol)->mode : NULL;
    if (usable(m)) {
        field(out, "GOP width=", m->info->width);
        field(out, " height=", m->info->height);
        field(out, " stride=", m->info->stride);
        field(out, " format=", m->info->format);
        text(out, "\r\n");
    } else {
        field(out, "GOP unsupported, locate=", status);
        if (m && m->info && m->size >= sizeof(Info)) field(out, " format=", m->info->format);
        text(out, "\r\n");
        m = NULL;
    }
    uint8_t *buffer = map_buffer;
    U64 bytes = sizeof(descriptors), stride = 0, key = 0;
    U32 version = 0;
    status = b->map(&bytes, buffer, &key, &stride, &version);
    struct observation run;
    int valid = !status && m && observe(buffer, bytes, stride, version, DENALI_END, m->base, m->bytes, &run);
    field(out, "MAP status=", status);
    field(out, " bytes=", bytes);
    field(out, " stride=", stride);
    field(out, " version=", version);
    text(out, "\r\n");
    if (valid) {
        field(out, "HIGH single-run base=", run.start);
        field(out, " bytes=", run.size);
        text(out, run.size >= REQUEST ? " (6G observed, NOT owned)\r\n" : " (no 6G run)\r\n");
    } else {
        text(out, "HIGH not evaluated\r\n");
    }
    text(out, "DENALI-P0 RETURN in 10s\r\n");
    b->stall(10000000);
    text(out, "DENALI-P0 DONE\r\n");
    return 0;
}
