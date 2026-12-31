// Darwin ARM64 static LC_UNIXTHREAD entry. No libc, dyld or privileged instructions.
.text
.p2align 2
.globl _start
_start:
    mov x29, xzr
    bl _run
    brk #1

// Two-register BSD returns (including fork and pipe); -errno on carry.
.globl _bsd
_bsd:
    mov x16, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6
    svc #0x80
    cneg x0, x0, cs
    ret

// Read-only observation point for QEMU's CPU log. No host hypercall.
.globl _receipt
.p2align 4
_receipt:
    ret
