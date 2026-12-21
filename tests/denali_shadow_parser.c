#include "denali_parser_host.h"

static int layout(const unsigned char *data, size_t size, UINT64 expected, UINTN *table) {
    UINTN off = 0, ramdisk = MAX_UINTN, trust = MAX_UINTN, addon = MAX_UINTN, policy = MAX_UINTN,
          ex = MAX_UINTN, count = 0, inputs = MAX_UINTN;
    UINT64 window = 0;
    BOOLEAN packed = FALSE;
    if (!AdtNode(data, size, &off, 0, 3, &ramdisk, &trust, &addon, &policy, &window, &packed, &ex, &count, &inputs)) return 0;
    *table = ex;
    return off == size && count == 64 && window == expected && ex < size && TABLE_LEN <= size-ex &&
           ramdisk == MAX_UINTN && trust == MAX_UINTN && addon == MAX_UINTN && policy == MAX_UINTN && inputs == MAX_UINTN && !packed;
}

int main(int argc, char **argv) {
    assert(argc == 4 || argc == 5);
    unsigned char macho[CKC], denali[ADT_LIMIT], tcg[ADT_LIMIT];
    const size_t klen = bytes(argv[1], macho, sizeof(macho));
    const size_t denali_len = bytes(argv[2], denali, sizeof(denali));
    const size_t tcg_len = bytes(argv[3], tcg, sizeof(tcg));
    KERNEL kernel;
    assert(ParseKernel(macho, klen, &kernel) == EFI_SUCCESS);
    assert(kernel.Base == BASE_VA && kernel.Entry == BASE_VA+512 && kernel.End == BASE_VA+4096 &&
           kernel.Count == 1 && kernel.Segments[0].FileSize == CKC && U32(macho+512) == 0);
    assert(EFI_ERROR(ParseKernel(macho, klen-1, &kernel)));
    macho[4] ^= 1;
    assert(ParseKernel(macho, klen, &kernel) == EFI_UNSUPPORTED);
    if (argc == 5) {
        const size_t mlen = bytes(argv[4], macho, sizeof(macho));
        assert(ParseKernel(macho, mlen, &kernel) == EFI_SUCCESS);
        assert(kernel.Base == BASE_VA && kernel.Entry == BASE_VA+512 && kernel.End == BASE_VA+4096 &&
               kernel.Count == 1 && kernel.Segments[0].FileSize == CKC && U32(macho+512) == 0xd5384249);
        assert(EFI_ERROR(ParseKernel(macho, mlen-1, &kernel)));
    }
    UINTN table = MAX_UINTN;
    assert(layout(denali, denali_len, UINT64_C(6)<<30, &table));
    assert(!layout(denali, denali_len, UINT64_C(256)<<20, &table));
    denali[table+TABLE_LEN-1] = 1;
    assert(!layout(denali, denali_len, UINT64_C(6)<<30, &table));
    assert(layout(tcg, tcg_len, UINT64_C(256)<<20, &table));
    assert(!layout(tcg, tcg_len-1, UINT64_C(256)<<20, &table));
    assert(!layout(tcg, tcg_len, UINT64_C(6)<<30, &table));
    tcg[table] = 1;
    assert(!layout(tcg, tcg_len, UINT64_C(256)<<20, &table));
    puts("PASS: original DarwinBoot parses inert Mach-O plus both independent ADTs; all negative controls rejected");
    return 0;
}
