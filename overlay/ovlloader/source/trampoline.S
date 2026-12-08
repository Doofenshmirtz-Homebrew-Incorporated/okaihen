// SPDX-License-Identifier: ISC
// AArch64 NRO entrypoint trampoline for Switch 2 nx-ovlloader kaiHEN plugin.
//
// Unlike standalone nx-ovlloader (which owns the whole process stack and
// branches directly back to loadNro), the kaiHEN plugin runs overlays on a
// dedicated loader thread while IPC and SM-proxy threads stay alive.
//
// Signature:
//   int32_t ovlCallEntrypoint(u64 entries_ptr, u64 handle, u64 entrypoint);
//
// Saves callee-saved registers and SP into g_ovl_saved_sp so that even if the
// .ovl crt0 returns via saved_lr with a modified SP, control returns cleanly
// to the C++ loader loop with the .ovl's exit code in w0.

.section .bss
.align 4
g_ovl_saved_sp:
    .quad 0

.section .text.ovlCallEntrypoint, "ax", %progbits
.global ovlCallEntrypoint
.type   ovlCallEntrypoint, %function
.align 2

.cfi_startproc
ovlCallEntrypoint:
    // Save callee-saved registers x19-x30 (96 bytes, 16-byte aligned).
    stp  x29, x30, [sp, #-96]!
    mov  x29, sp
    stp  x19, x20, [sp, #16]
    stp  x21, x22, [sp, #32]
    stp  x23, x24, [sp, #48]
    stp  x25, x26, [sp, #64]
    stp  x27, x28, [sp, #80]

    // Record SP so we can recover cleanly if the NRO's exit() unwinds weirdly.
    adrp x8, g_ovl_saved_sp
    mov  x9, sp
    str  x9, [x8, #:lo12:g_ovl_saved_sp]

    // Jump to NRO entrypoint: x0 = ConfigEntry*, x1 = -1 (main_thread_handle).
    blr  x2

    // Restore SP and callee-saved registers; preserve w0 (NRO exit result).
    adrp x8, g_ovl_saved_sp
    ldr  x9, [x8, #:lo12:g_ovl_saved_sp]
    mov  sp, x9

    ldp  x27, x28, [sp, #80]
    ldp  x25, x26, [sp, #64]
    ldp  x23, x24, [sp, #48]
    ldp  x21, x22, [sp, #32]
    ldp  x19, x20, [sp, #16]
    ldp  x29, x30, [sp], #96
    ret
.cfi_endproc

// Strong override of libounce_core's weak __libnx_exception_entry that skips
// the svcGetInfo(InfoType_IsDebug=8) gate (which can fail under mig policy and
// silently abort before __libnx_exception_handler runs).
.section .text.__libnx_exception_entry, "ax", %progbits
.global __libnx_exception_entry
.type   __libnx_exception_entry, %function
.align 2
__libnx_exception_entry:
    cbz  x1, .Lexc_abort
    adrp x2, __nx_exceptiondump
    add  x2, x2, #:lo12:__nx_exceptiondump
    mov  x5, x2
    str  w0, [x2], #4
    str  wzr, [x2], #4
    str  wzr, [x2], #4
    str  wzr, [x2], #4

    // Copy x0..x8 from kernel exception context; redirect ctx->x0 = &__nx_exceptiondump
    ldp  x3, x4, [x1]
    str  x5, [x1], #16
    stp  x3, x4, [x2], #16
    ldp  x3, x4, [x1], #16
    stp  x3, x4, [x2], #16
    ldp  x3, x4, [x1], #16
    stp  x3, x4, [x2], #16
    ldp  x3, x4, [x1], #16
    stp  x3, x4, [x2], #16
    ldr  x3, [x1], #8
    str  x3, [x2], #8

    // Save x9..x29 directly from live registers
    str  x9, [x2], #8
    stp  x10, x11, [x2], #16
    stp  x12, x13, [x2], #16
    stp  x14, x15, [x2], #16
    stp  x16, x17, [x2], #16
    stp  x18, x19, [x2], #16
    stp  x20, x21, [x2], #16
    stp  x22, x23, [x2], #16
    stp  x24, x25, [x2], #16
    stp  x26, x27, [x2], #16
    str  x28, [x2], #8
    str  x29, [x2], #8

    // lr
    ldr  x3, [x1], #8
    str  x3, [x2], #8

    // sp -> redirect to top of __nx_exception_stack
    adrp x4, __nx_exception_stack
    add  x4, x4, #:lo12:__nx_exception_stack
    adrp x5, __nx_exception_stack_size
    ldr  x5, [x5, #:lo12:__nx_exception_stack_size]
    add  x4, x4, x5
    ldr  x3, [x1]
    str  x4, [x1], #8
    str  x3, [x2], #8

    // pc -> redirect to __libnx_exception_returnentry
    adrp x4, __libnx_exception_returnentry
    add  x4, x4, #:lo12:__libnx_exception_returnentry
    ldr  x3, [x1]
    str  x4, [x1], #8
    str  x3, [x2], #8
    str  xzr, [x2], #8

    // Save FP/SIMD q0..q31
    stp  q0,  q1,  [x2], #32
    stp  q2,  q3,  [x2], #32
    stp  q4,  q5,  [x2], #32
    stp  q6,  q7,  [x2], #32
    stp  q8,  q9,  [x2], #32
    stp  q10, q11, [x2], #32
    stp  q12, q13, [x2], #32
    stp  q14, q15, [x2], #32
    stp  q16, q17, [x2], #32
    stp  q18, q19, [x2], #32
    stp  q20, q21, [x2], #32
    stp  q22, q23, [x2], #32
    stp  q24, q25, [x2], #32
    stp  q26, q27, [x2], #32
    stp  q28, q29, [x2], #32
    stp  q30, q31, [x2], #32

    // pstate, afsr0, afsr1, esr, far
    ldr  w3, [x1], #4
    str  w3, [x2], #4
    ldr  w3, [x1], #4
    str  w3, [x2], #4
    ldr  w3, [x1], #4
    str  w3, [x2], #4
    ldr  w3, [x1], #4
    str  w3, [x2], #4
    ldr  x3, [x1], #8
    str  x3, [x2], #8

    mov  w0, wzr
    b    .Lexc_ret

.Lexc_abort:
    mov  w0, #0xf801
.Lexc_ret:
    bl   svcReturnFromException
    b    .
