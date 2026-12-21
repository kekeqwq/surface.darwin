/* Syntax-only cross-check: no Mu code is linked into P0. */
#include <Uefi.h>
#include <Protocol/GraphicsOutput.h>
#include "entry.c"

#define SAME(type, member, official, field) \
    _Static_assert(offsetof(type, member) == offsetof(official, field) && \
                   sizeof(((type *)0)->member) == sizeof(((official *)0)->field), #field)

SAME(System, boot, EFI_SYSTEM_TABLE, BootServices);
SAME(System, out, EFI_SYSTEM_TABLE, ConOut);
SAME(Console, print, EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL, OutputString);
SAME(Boot, map, EFI_BOOT_SERVICES, GetMemoryMap);
SAME(Boot, stall, EFI_BOOT_SERVICES, Stall);
SAME(Boot, locate, EFI_BOOT_SERVICES, LocateProtocol);
SAME(Gop, mode, EFI_GRAPHICS_OUTPUT_PROTOCOL, Mode);
SAME(Mode, size, EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE, SizeOfInfo);
SAME(Mode, base, EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE, FrameBufferBase);
SAME(Mode, bytes, EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE, FrameBufferSize);
SAME(Info, format, EFI_GRAPHICS_OUTPUT_MODE_INFORMATION, PixelFormat);
SAME(Info, stride, EFI_GRAPHICS_OUTPUT_MODE_INFORMATION, PixelsPerScanLine);
_Static_assert(sizeof(EFI_MEMORY_DESCRIPTOR) == 40 && offsetof(EFI_MEMORY_DESCRIPTOR, PhysicalStart) == 8 &&
               offsetof(EFI_MEMORY_DESCRIPTOR, NumberOfPages) == 24 && offsetof(EFI_MEMORY_DESCRIPTOR, Attribute) == 32,
               "descriptor prefix");
_Static_assert(EfiConventionalMemory == 7 && EFI_MEMORY_WB == 8 && EFI_MEMORY_DESCRIPTOR_VERSION == 1, "memory");
_Static_assert(EFI_SYSTEM_TABLE_SIGNATURE == UINT64_C(0x5453595320494249), "system signature");
_Static_assert(EFI_BOOT_SERVICES_SIGNATURE == UINT64_C(0x56524553544f4f42), "boot signature");
