// GNU Assembler (MinGW-w64) transparent tail-jump thunks for all 69 System32\wtsapi32.dll exports.
// Reuses wtsapi32_exports.inc directly via the C preprocessor.

.intel_syntax noprefix
.text

.extern EnsureRealWtsLoaded

.macro DEFINE_WTS_PROXY fname
    .extern g_real_\fname
    .globl Proxy_\fname
Proxy_\fname:
    mov rax, qword ptr [rip + g_real_\fname]
    test rax, rax
    jz 1f
    jmp rax
1:
    push rcx
    push rdx
    push r8
    push r9
    sub rsp, 40
    call EnsureRealWtsLoaded
    add rsp, 40
    pop r9
    pop r8
    pop rdx
    pop rcx
    mov rax, qword ptr [rip + g_real_\fname]
    test rax, rax
    jz 2f
    jmp rax
2:
    xor eax, eax
    ret
.endm

#define X(name) DEFINE_WTS_PROXY name
#include "wtsapi32_exports.inc"
#undef X
