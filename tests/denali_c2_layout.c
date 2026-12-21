/* Host only: pinned DarwinBoot parser and placement code. No EFI callbacks. */
#include "denali_parser_host.h"
#include <inttypes.h>

#define C2_SIZE (136u << 20)
#define TC_SIZE 451264u
static unsigned char image[C2_SIZE], trust[TC_SIZE], tree[ADT_LIMIT];

static int parse_tree(UINTN size, UINTN *tc) {
    UINTN off = 0, rd = MAX_UINTN, addon = MAX_UINTN, policy = MAX_UINTN, ex = MAX_UINTN;
    UINTN count = 0, inputs = MAX_UINTN;
    UINT64 window = 0;
    BOOLEAN packed = FALSE;
    *tc = MAX_UINTN;
    return AdtNode(tree, size, &off, 0, 3, &rd, tc, &addon, &policy, &window, &packed, &ex, &count, &inputs) &&
        off == size && window == (UINT64_C(6)<<30) && count == 64 && ex < size && TABLE_LEN <= size-ex &&
        IsZeroBuffer(tree+ex, TABLE_LEN) && *tc < size && 16 <= size-*tc && IsZeroBuffer(tree+*tc, 16) &&
        rd == MAX_UINTN && addon == MAX_UINTN && policy == MAX_UINTN && inputs == MAX_UINTN && !packed;
}

int main(int argc, char **argv) {
    assert(argc == 4);
    assert(bytes(argv[1], image, sizeof(image)) == C2_SIZE);
    assert(bytes(argv[2], trust, sizeof(trust)) == TC_SIZE);
    UINTN n = bytes(argv[3], tree, sizeof(tree)), tc;
    KERNEL k;
    LAYOUT l;
    assert(ParseKernel(image, C2_SIZE, &k) == EFI_SUCCESS);
    assert(k.Base == BASE_VA && k.End-k.Base == C2_SIZE && k.Count == 10);
    assert(ValidTrustCaches(trust, TC_SIZE));
    assert(parse_tree(n, &tc));
    const UINT64 base = UINT64_C(0x880004000);
    PlaceImage(base, &k, n, 0, TC_SIZE, 0, 0, &l);
    const UINT64 head = ALIGN_VALUE(l.Used + DARWIN_WINDOW_RESERVE(UINT64_C(6)<<30), EFI_PAGE_SIZE);
    printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
           (uint64_t)(base+(k.Entry-k.Base)), (uint64_t)l.Args, (uint64_t)l.Tree,
           (uint64_t)l.TrustCache, (uint64_t)l.Used, (uint64_t)head, (uint64_t)tc);
    assert(EFI_ERROR(ParseKernel(image, C2_SIZE-1, &k)));
    assert(!ValidTrustCaches(trust, TC_SIZE-1));
    trust[0] = 0xff;
    assert(!ValidTrustCaches(trust, TC_SIZE));
    tree[tc+15] = 1;
    assert(!parse_tree(n, &tc));
    assert(!parse_tree(n-1, &tc));
    return 0;
}
