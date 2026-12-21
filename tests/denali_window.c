#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../probe/denali_window.h"

#define P UINT64_C(4096)
#define B UINT64_C(0x880004000)
#define N (UINT64_C(240) << 20)
#define H (B+N)
#define E (B+DENALI_WINDOW_BYTES)
#define STRIDE 48u

static void field(unsigned char *row, uint64_t value, unsigned width) {
    for (unsigned int i = 0; i < width; i++) row[i] = (unsigned char)(value >> (8*i));
}

static void row(unsigned char *dst, unsigned type, uint64_t lo, uint64_t hi, uint64_t attr) {
    assert(hi > lo);
    memset(dst, 0, STRIDE);
    field(dst, type, 4);
    field(dst+8, lo, 8);
    field(dst+24, (hi-lo)/P, 8);
    field(dst+32, attr, 8);
}

static void check(const struct denali_window *w, size_t n, uint64_t a, uint64_t blocks) {
    assert(w->excluded[n].base == a && w->excluded[n].bytes == blocks*P);
}

int main(void) {
    unsigned char map[8*STRIDE];
    size_t length = sizeof(map);
    struct denali_window w;
    struct denali_range keep[] = {{H+P, P}, {H+8*P, 6*P}, {H+30*P, P}};
    row(map, 7, B-256*P, B, 8);
    row(map+1*STRIDE, 1, B, H, 8);
    row(map+2*STRIDE, 7, H, H+4*P, 8);
    row(map+3*STRIDE, 2, H+4*P, H+10*P, 8);
    row(map+4*STRIDE, 7, H+10*P, H+16*P, 8);
    row(map+5*STRIDE, 7, H+17*P, H+20*P, UINT64_C(1)<<63);  // RUNTIME without WB: excluded
    row(map+6*STRIDE, 7, H+20*P, E-P, 8);
    row(map+7*STRIDE, 7, E, E+P, 8);
    assert(denali_window_project(map, length, STRIDE, B, N, keep, 3, &w));
    assert(w.count == 5 && w.actual == DENALI_WINDOW_BYTES-17*P);
    check(&w, 0, H+P, 1);
    check(&w, 1, H+4*P, 10);
    check(&w, 2, H+16*P, 4);
    check(&w, 3, H+30*P, 1);
    check(&w, 4, E-P, 1);
    for (size_t i = w.count; i < DENALI_EXCLUSIONS; i++) check(&w, i, 0, 0);

    assert(!denali_window_project(map, length-1, STRIDE, B, N, keep, 3, &w));
    assert(!denali_window_project(map, length, 0, B, N, keep, 3, &w));
    assert(!denali_window_project(map, length, STRIDE, B-P, N, keep, 3, &w));
    assert(!denali_window_project(map, length, STRIDE, B, N-P, keep, 3, &w));
    assert(!denali_window_project(map, length, STRIDE, B, N, NULL, 0, &w));
    assert(!denali_window_project(map, length, STRIDE, B, N, keep, 65, &w));
    const struct denali_range overlaps[] = {{H-P, 2*P}}, unordered[] = {{H+2*P, P}, {H+P, P}};
    assert(!denali_window_project(map, length, STRIDE, B, N, overlaps, 1, &w));
    assert(!denali_window_project(map, length, STRIDE, B, N, unordered, 2, &w));
#ifdef DENALI_FIELD_HEAD
    extern uint64_t denali_head_detail[4];
    extern int denali_publish_stage;
    for (unsigned bit = 0; bit < 5; ++bit) {
        row(map+STRIDE, bit == 2 ? 3 : 1, B+(bit == 0 ? P : 0), H-(bit == 1 ? P : 0), bit == 3 ? 1 : 8);
        if (bit == 4) row(map, 1, B, H, 8);
        assert(!denali_window_project(map, length, STRIDE, B, N, keep, 3, &w));
        assert(denali_publish_stage == 107 && denali_head_detail[0] == (1u << bit));
        assert(denali_head_detail[1] == (bit == 2 ? 3u : 1u));
        assert(denali_head_detail[2] == N/P-(bit < 2) && denali_head_detail[3] == (bit == 3 ? 1u : 8u));
    }
    row(map, 7, B-256*P, B, 8);
    row(map+STRIDE, 1, B, H, 0x100f);
    row(map+2*STRIDE, 7, H, H+4*P, 0x100f);
    assert(denali_window_project(map, length, STRIDE, B, N, keep, 3, &w));
#ifdef DENALI_FIELD_TAIL
    check(&w, 0, H+P, 1);  // explicit keep-out survives comparison
#else
    check(&w, 0, H, 14);  // the WP tail stays excluded
#endif
    const uint64_t rejected_attrs[] = {0x1007, 0x1008, 0x500f, 0x2100f};
    for (size_t i = 0; i < sizeof(rejected_attrs)/sizeof(*rejected_attrs); ++i) {
        row(map+STRIDE, 1, B, H, rejected_attrs[i]);
        assert(!denali_window_project(map, length, STRIDE, B, N, keep, 3, &w));
        assert(denali_publish_stage == 107 && denali_head_detail[0] == 8);
    }
    row(map+STRIDE, 2, B, H, 0x100f);
    assert(!denali_window_project(map, length, STRIDE, B, N, keep, 3, &w));
    row(map+STRIDE, 1, B, H-P, 0x100f);
    assert(!denali_window_project(map, length, STRIDE, B, N, keep, 3, &w));
    assert(denali_publish_stage == 107 && denali_head_detail[0] == 2);
    extern uint64_t denali_tail_detail[5];
    unsigned char tail_map[2*STRIDE];
    row(tail_map, 1, B, H, 0x100f);
    row(tail_map+STRIDE, 7, H, E, 0x100f);
#ifndef DENALI_FIELD_TAIL
    assert(!denali_window_project(tail_map, sizeof tail_map, STRIDE, B, N, keep, 3, &w));
    assert(denali_publish_stage == 112 && denali_tail_detail[1] == (E-H)/P && !denali_tail_detail[4]);
#endif
    assert(!denali_window_project(tail_map+STRIDE, STRIDE, STRIDE, B, N, keep, 3, &w));
    assert(denali_publish_stage == 111);
    row(tail_map+STRIDE, 7, H, E, 8);
    assert(denali_window_project(tail_map, sizeof tail_map, STRIDE, B, N, keep, 3, &w));
    assert(denali_tail_detail[0] == (E-H)/P && denali_tail_detail[4] == (E-H)/P-8);

    /* Aggregate reconstruction from field 04, not the raw firmware map. */
    const uint64_t observed_head = UINT64_C(24584)*P;
    const struct denali_range off_window = {E, P};
    row(tail_map, 1, B, B+observed_head, 0x100f);
    row(tail_map+STRIDE, 7, B+observed_head, E, 0x100f);
#ifdef DENALI_FIELD_TAIL
    const struct denali_range field_keep[] = {{B+observed_head+P, P}};
    assert(denali_window_project(tail_map, sizeof tail_map, STRIDE, B, observed_head, field_keep, 1, &w));
    assert(w.count == 1 && denali_tail_detail[1] == 1548280 && denali_tail_detail[4] == 1548279);
    check(&w, 0, field_keep[0].base, 1);
    const uint64_t odd[] = {0x1007, 0x1008, 0x500f, 0x2100f, UINT64_C(0x800000000000100f)};
    for (size_t i = 0; i < sizeof(odd)/sizeof(*odd); ++i) {
        row(tail_map+STRIDE, 7, B+observed_head, E, odd[i]);
        assert(!denali_window_project(tail_map, sizeof tail_map, STRIDE, B, observed_head, &off_window, 1, &w));
        assert(denali_publish_stage == 112 && denali_tail_detail[2] == 1548280);
    }
    row(tail_map+STRIDE, 6, B+observed_head, E, 0x100f);
    assert(!denali_window_project(tail_map, sizeof tail_map, STRIDE, B, observed_head, &off_window, 1, &w));
    assert(denali_publish_stage == 112 && denali_tail_detail[3] == 1548280);
    unsigned char overlap_map[3*STRIDE];
    memcpy(overlap_map, tail_map, STRIDE);
    row(overlap_map+STRIDE, 7, B+observed_head, E-P, 0x100f);
    row(overlap_map+2*STRIDE, 7, E-2*P, E, 0x100f);
    assert(!denali_window_project(overlap_map, sizeof overlap_map, STRIDE, B, observed_head, &off_window, 1, &w));
    assert(denali_publish_stage == 113);
#else
    assert(!denali_window_project(tail_map, sizeof tail_map, STRIDE, B, observed_head, &off_window, 1, &w));
    assert(denali_publish_stage == 112 && w.actual == observed_head && w.count == 1);
    check(&w, 0, B+observed_head, 1548280);
    assert(denali_tail_detail[0] == 0 && denali_tail_detail[1] == 1548280 && denali_tail_detail[2] == 0 &&
           denali_tail_detail[3] == 0 && denali_tail_detail[4] == 0);
#endif
    row(map+STRIDE, 1, B, H, 8);
    row(map+2*STRIDE, 7, H, H+4*P, 8);
#else
    row(map+STRIDE, 1, B, H, 0x100f);
    assert(!denali_window_project(map, length, STRIDE, B, N, keep, 3, &w));
    row(map+STRIDE, 1, B, H, 8);
#endif
    map[STRIDE] = 2;  // EfiLoaderData
    assert(denali_window_project(map, length, STRIDE, B, N, keep, 3, &w));
    field(map+STRIDE+32, UINT64_C(0x8000000000000008), 8);  // RUNTIME|WB head
    assert(denali_window_project(map, length, STRIDE, B, N, keep, 3, &w));
    field(map+STRIDE+32, 8, 8);
    map[STRIDE] = 3;
    assert(!denali_window_project(map, length, STRIDE, B, N, keep, 3, &w));
    map[STRIDE] = 1;
    map[STRIDE+32] = 1;
    assert(!denali_window_project(map, length, STRIDE, B, N, keep, 3, &w));
    map[STRIDE+32] = 8;
    field(map+4*STRIDE+8, H+9*P, 8);
    assert(!denali_window_project(map, length, STRIDE, B, N, keep, 3, &w));
    field(map+4*STRIDE+8, H+10*P, 8);
    field(map+7*STRIDE+24, UINT64_MAX, 8);
    assert(!denali_window_project(map, length, STRIDE, B, N, keep, 3, &w));
    field(map+7*STRIDE+24, 1, 8);
    field(map+7*STRIDE+16, 0x1000, 8);
    assert(!denali_window_project(map, length, STRIDE, B, N, keep, 3, &w));

    unsigned char fragmented[150*STRIDE];
    row(fragmented, 1, B, H, 8);
    for (size_t i = 1; i < 150; i++) row(fragmented+i*STRIDE, i % 2 ? 7 : 2, H+i*P, H+(i+1)*P, 8);
    assert(!denali_window_project(fragmented, sizeof(fragmented), STRIDE, B, N, keep, 3, &w));
    puts("PASS: strict Denali map exclusions, keep-outs, invalid intervals and slot exhaustion");
    return 0;
}
