#ifndef DENALI_REASON_H
#define DENALI_REASON_H
/* Diagnostic fragment, not a printf replacement. Keep only short words and
 * separators from XNU's existing formatted output. No addresses, digits,
 * long tokens, arbitrary memory reads or second pass over the va_list. */
#define DENALI_REASON_LEN 108u
struct denali_reason {
    unsigned length, run, source, sealed, truncated;
    unsigned char text[DENALI_REASON_LEN];
};

void denali_reason_early(unsigned, unsigned long, const char *, const char *);
void denali_reason_putc(char);
void denali_reason_begin(unsigned long, const char *);
void denali_reason_end(void);
void denali_reason_draw(volatile unsigned *, const struct denali_reason *);

#ifdef DENALI_REASON_IMPL
static inline void
denali_reason_push(struct denali_reason *r, unsigned c)
{
    if (r->sealed) return;
    if (!c || c == '\r' || c == '\n') { r->sealed = 1; return; }
    if (c >= 'a' && c <= 'z') c -= 32;
    unsigned letter = c >= 'A' && c <= 'Z';
    if (letter || (c >= '0' && c <= '9')) {
        if (r->run > 20) return;
        if (++r->run > 20) {
            r->length -= 20;
            c = '?';
        } else if (!letter) c = '?';
    } else {
        r->run = 0;
        if (c != ':' && c != '-' && c != '.' && c != '/' && c != '_') c = ' ';
        if (c == ' ' && (!r->length || r->text[r->length-1] == ' ')) return;
    }
    if (r->length >= DENALI_REASON_LEN) {
        r->sealed = r->truncated = 1;
        return;
    }
    r->text[r->length++] = (unsigned char)c;
}

static inline unsigned
denali_reason_bits(unsigned c, unsigned y)
{
    static const unsigned char glyph[26][7] = {
        {14,17,17,31,17,17,17},{30,17,17,30,17,17,30},{15,16,16,16,16,16,15},
        {30,17,17,17,17,17,30},{31,16,16,30,16,16,31},{31,16,16,30,16,16,16},
        {15,16,16,23,17,17,15},{17,17,17,31,17,17,17},{31,4,4,4,4,4,31},
        {7,2,2,2,2,18,12},{17,18,20,24,20,18,17},{16,16,16,16,16,16,31},
        {17,27,21,21,17,17,17},{17,25,25,21,19,19,17},{14,17,17,17,17,17,14},
        {30,17,17,30,16,16,16},{14,17,17,17,21,18,13},{30,17,17,30,20,18,17},
        {15,16,16,14,1,1,30},{31,4,4,4,4,4,4},{17,17,17,17,17,17,14},
        {17,17,17,17,17,10,4},{17,17,17,21,21,21,10},{17,17,10,4,10,17,17},
        {17,17,10,4,4,4,4},{31,1,2,4,8,16,31}
    };
    static const unsigned char question[7] = {14,17,1,2,4,0,4};
    if (c >= 'A' && c <= 'Z') return glyph[c-'A'][y];
    if (c == '?') return question[y];
    if (c == '/') return 1u << ((y*2)/3);
    if (c == ':') return (y == 2 || y == 5) ? 4 : 0;
    if (c == '.') return y == 6 ? 4 : 0;
    if (c == '-') return y == 3 ? 31 : 0;
    if (c == '_') return y == 6 ? 31 : 0;
    return 0;
}

__attribute__((noinline)) void
denali_reason_draw(volatile unsigned *row, const struct denali_reason *r)
{
    if (!r->sealed || !r->length || r->length > DENALI_REASON_LEN || (r->source != 1 && r->source != 2)) return;
    /* 111 cells in x=128..2791. Never touch the labels or four phase flags. */
    for (unsigned i = 0; i < 111; ++i) {
        unsigned c = i == 0 ? (r->source == 1 ? 'E' : 'L') : i == 1 ? ':' : i == 110 ?
            (r->truncated ? 'T' : '.') : i-2 < r->length ? r->text[i-2] : ' ';
        for (unsigned y = 0; y < 32; ++y) {
            unsigned bits = y >= 2 && y < 30 ? denali_reason_bits(c, (y-2)/4) : 0;
            volatile unsigned *p = row + y*2880+128+i*24;
            for (unsigned x = 0; x < 24; ++x)
                p[x] = x < 20 && (bits & (16u >> (x/4))) ?
                    (i < 2 ? 0xff20e040 : i == 110 ? 0xffd040ff : 0xffffffff) : 0xff000000;
        }
    }
}
#endif
#endif
