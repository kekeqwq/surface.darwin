#include <assert.h>
#include "../probe/denali_head_attrs.h"

static unsigned mode, reads, locates;
static EFI_MEMORY_ATTRIBUTE_PROTOCOL protocol;

static EFI_STATUS EFIAPI get(EFI_MEMORY_ATTRIBUTE_PROTOCOL *self, EFI_PHYSICAL_ADDRESS page, UINT64 bytes, UINT64 *attrs) {
    assert(self == &protocol && bytes == EFI_PAGE_SIZE && reads < 2);
    assert(page == (reads++ ? 0x3000u : 0x1000u));
    if (mode == 3) return EFI_NO_MAPPING;
    if (mode != 4) *attrs = mode == 5 ? EFI_MEMORY_WP : reads == 1 ? EFI_MEMORY_RO : EFI_MEMORY_XP;
    return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI locate(EFI_GUID *id, VOID *key, VOID **out) {
    const EFI_GUID expected = EFI_MEMORY_ATTRIBUTE_PROTOCOL_GUID;
    assert(id->Data1 == expected.Data1 && !key && out && !*out);
    ++locates;
    if (mode == 1) return EFI_NOT_FOUND;
    if (mode != 2) *out = &protocol;
    return EFI_SUCCESS;
}

int main(void) {
    EFI_BOOT_SERVICES bs = {.LocateProtocol = locate};
    protocol.GetMemoryAttributes = get;
    assert(denali_head_query(&bs, 0x1001, 0x3000).locate == EFI_INVALID_PARAMETER);
    assert(denali_head_query(&bs, MAX_UINT64 & ~(UINT64)4095, 0x3000).locate == EFI_INVALID_PARAMETER);
    assert(!locates);
    for (mode = 0; mode < 7; ++mode) {
        reads = locates = 0;
        if (mode == 6) protocol.GetMemoryAttributes = NULL;
        struct denali_head_attrs r = denali_head_query(&bs, 0x1000, 0x3000);
        assert(locates == 1);
        if (mode == 1 || mode == 2 || mode == 6) {
            assert(!reads && r.locate == (mode == 1 ? EFI_NOT_FOUND : EFI_PROTOCOL_ERROR));
            assert(r.status[0] == EFI_NOT_READY && r.status[1] == EFI_NOT_READY);
        } else {
            EFI_STATUS expected = mode == 0 ? EFI_SUCCESS : mode == 3 ? EFI_NO_MAPPING : EFI_COMPROMISED_DATA;
            assert(reads == 2 && r.locate == EFI_SUCCESS && r.status[0] == expected && r.status[1] == expected);
            assert(r.attrs[0] == (mode == 0 ? EFI_MEMORY_RO : 0));
            assert(r.attrs[1] == (mode == 0 ? EFI_MEMORY_XP : 0));
        }
    }
}
