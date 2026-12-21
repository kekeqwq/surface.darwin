/* Return-only observation of the exact allocated head, before its release. */
#ifndef DENALI_HEAD_ATTRS_H
#define DENALI_HEAD_ATTRS_H
#include <Uefi.h>
#include <Protocol/MemoryAttribute.h>

struct denali_head_attrs {
    EFI_STATUS locate;
    EFI_STATUS status[2];
    UINT64 attrs[2];
};

static struct denali_head_attrs denali_head_query(EFI_BOOT_SERVICES *bs, EFI_PHYSICAL_ADDRESS base, UINT64 bytes) {
    struct denali_head_attrs out = {EFI_INVALID_PARAMETER, {EFI_NOT_READY, EFI_NOT_READY}, {0, 0}};
    if (!bs || !bs->LocateProtocol || !base || bytes < 2 * EFI_PAGE_SIZE ||
        ((base | bytes) & (EFI_PAGE_SIZE - 1)) || bytes > MAX_UINT64 - base) return out;
    EFI_GUID id = EFI_MEMORY_ATTRIBUTE_PROTOCOL_GUID;
    VOID *p = NULL;
    out.locate = bs->LocateProtocol(&id, NULL, &p);
    if (out.locate != EFI_SUCCESS) return out;
    EFI_MEMORY_ATTRIBUTE_PROTOCOL *proto = p;
    if (!proto || !proto->GetMemoryAttributes) { out.locate = EFI_PROTOCOL_ERROR; return out; }
    for (UINTN i = 0; i < 2; ++i) {
        UINT64 a = MAX_UINT64;
        EFI_PHYSICAL_ADDRESS page = i ? base + bytes - EFI_PAGE_SIZE : base;
        out.status[i] = proto->GetMemoryAttributes(proto, page, EFI_PAGE_SIZE, &a);
        if (out.status[i] != EFI_SUCCESS) continue;
        if (a & ~(EFI_MEMORY_RP | EFI_MEMORY_RO | EFI_MEMORY_XP)) out.status[i] = EFI_COMPROMISED_DATA;
        else out.attrs[i] = a;
    }
    return out;
}
#endif
