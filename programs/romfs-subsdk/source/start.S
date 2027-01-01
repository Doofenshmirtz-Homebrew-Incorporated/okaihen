// SPDX-License-Identifier: MIT
// Freestanding AArch64 SVC/HIPC shim subsdk entry & private stack pool.
// Works on both Switch 1 and Switch 2 native Loader launches (zero symbol hooks).

.section .text.mod0, "ax"
.global _start
.hidden _start
_start:
    b       _start_end
    .word   _mod0_header - _start

// Switch 2's nn::ro::detail::FindModuleHeader reads the first word as the
// module header format and accepts only 0, 0xEA000000 or 0x14000002 (b +8)
// as the format without a version record.
_start_end:
.if _start_end - _start != 8
.error "_start_end must follow the MOD0 offset"
.endif
    ret

.section .rodata.mod0, "a"
.align 2
_mod0_header:
    .ascii  "MOD0"
    .word   _DYNAMIC - _mod0_header
    .word   __bss_start - _mod0_header
    .word   __bss_end - _mod0_header
    .word   0
    .word   0
    .word   subsdk_module_object - _mod0_header

.section .bss
.align 4
subsdk_module_object:
    .space  0x400

.text
.align 2

// --- Raw SVC wrappers used internally by the shim ---

.global rawSvcConnectToNamedPort
rawSvcConnectToNamedPort:
    str     x0, [sp, #-16]!
    svc     #0x1f
    ldr     x2, [sp], #16
    str     w1, [x2]
    ret

.global rawSvcSendSyncRequest
rawSvcSendSyncRequest:
    svc     #0x21
    ret

.global rawSvcSendSyncRequestWithUserBuffer
rawSvcSendSyncRequestWithUserBuffer:
    svc     #0x22
    ret

.global rawSvcCloseHandle
rawSvcCloseHandle:
    svc     #0x16
    ret

.global rawSvcCreateTransferMemory
rawSvcCreateTransferMemory:
    str     x0, [sp, #-16]!
    svc     #0x15
    ldr     x2, [sp], #16
    str     w1, [x2]
    ret

.global rawSvcClearEvent
rawSvcClearEvent:
    svc     #0x12
    ret

.global rawSvcResetSignal
rawSvcResetSignal:
    svc     #0x17
    ret

.global rawSvcWaitSynchronization
rawSvcWaitSynchronization:
    str     x0, [sp, #-16]!
    svc     #0x18
    ldr     x2, [sp], #16
    str     w1, [x2]
    ret

.global rawSvcSleepThread
rawSvcSleepThread:
    svc     #0x0b
    ret

.global rawSvcQueryMemory
rawSvcQueryMemory:
    str     x1, [sp, #-16]!
    svc     #0x06
    ldr     x2, [sp], #16
    str     w1, [x2]
    ret

.global rawSvcGetInfo
rawSvcGetInfo:
    str     x0, [sp, #-16]!
    svc     #0x29
    ldr     x2, [sp], #16
    str     x1, [x2]
    ret

.global rawGetTls
rawGetTls:
    mrs     x0, tpidrro_el0
    ret

// --- Private 16 x 64 KiB handler stack pool ---
.section .bss
.align 12
subsdk_svc_stacks:
    .space  16 * 0x10000
.align 4
subsdk_svc_stack_locks:
    .space  16 * 4

.text
.align 2
.global nup_subsdk_svc_entry
.extern subsdkSvcDispatch
.extern g_subsdk_fast_ok
.extern g_subsdk_hash_cnt
.extern g_subsdk_has_vhandles

// Entered from patched sdk SVC thunks: w16 = svc_num, x0..x7 = args
nup_subsdk_svc_entry:
    // Fast-path untracked SendSyncRequest (0x21 / 0x22), CloseHandle (0x16),
    // ClearEvent (0x12), ResetSignal (0x17), and WaitSynchronization (0x18):
    // skips the 336-byte GPR+NEON save, 64 KiB stack pool CAS, and locks.
    stp     x9,  x10, [sp, #-32]!
    stp     x11, x12, [sp, #16]
    mrs     x9,  nzcv

    cmp     w16, #0x12
    b.eq    .Lsubsdk_fast_12
    cmp     w16, #0x17
    b.eq    .Lsubsdk_fast_17
    cmp     w16, #0x18
    b.eq    .Lsubsdk_fast_18

    adrp    x11, g_subsdk_fast_ok
    add     x11, x11, :lo12:g_subsdk_fast_ok
    ldar    w12, [x11]
    cbz     w12, .Lsubsdk_slow

    cmp     w16, #0x21
    b.eq    .Lsubsdk_fast_21
    cmp     w16, #0x22
    b.eq    .Lsubsdk_fast_22
    cmp     w16, #0x16
    b.eq    .Lsubsdk_fast_16
    b       .Lsubsdk_slow

.Lsubsdk_fast_12:
    lsr     w10, w0, #16
    mov     w11, #0x4E55
    cmp     w10, w11
    b.eq    .Lsubsdk_slow
    msr     nzcv, x9
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #32
    svc     #0x12
    ret

.Lsubsdk_fast_17:
    lsr     w10, w0, #16
    mov     w11, #0x4E55
    cmp     w10, w11
    b.eq    .Lsubsdk_slow
    msr     nzcv, x9
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #32
    svc     #0x17
    ret

.Lsubsdk_fast_18:
    adrp    x11, g_subsdk_has_vhandles
    add     x11, x11, :lo12:g_subsdk_has_vhandles
    ldar    w12, [x11]
    cbnz    w12, .Lsubsdk_slow
    msr     nzcv, x9
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #32
    svc     #0x18
    ret

.Lsubsdk_fast_21:
    lsr     w10, w0, #16
    mov     w11, #0x4E55
    cmp     w10, w11
    b.eq    .Lsubsdk_slow
    eor     w10, w0, w0, lsr #15
    and     w10, w10, #0xFF
    adrp    x11, g_subsdk_hash_cnt
    add     x11, x11, :lo12:g_subsdk_hash_cnt
    add     x11, x11, x10, lsl #1
    ldarh   w12, [x11]
    cbnz    w12, .Lsubsdk_slow
    msr     nzcv, x9
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #32
    svc     #0x21
    ret

.Lsubsdk_fast_22:
    lsr     w10, w2, #16
    mov     w11, #0x4E55
    cmp     w10, w11
    b.eq    .Lsubsdk_slow
    eor     w10, w2, w2, lsr #15
    and     w10, w10, #0xFF
    adrp    x11, g_subsdk_hash_cnt
    add     x11, x11, :lo12:g_subsdk_hash_cnt
    add     x11, x11, x10, lsl #1
    ldarh   w12, [x11]
    cbnz    w12, .Lsubsdk_slow
    msr     nzcv, x9
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #32
    svc     #0x22
    ret

.Lsubsdk_fast_16:
    lsr     w10, w0, #16
    mov     w11, #0x4E55
    cmp     w10, w11
    b.eq    .Lsubsdk_slow
    eor     w10, w0, w0, lsr #15
    and     w10, w10, #0xFF
    adrp    x11, g_subsdk_hash_cnt
    add     x11, x11, :lo12:g_subsdk_hash_cnt
    add     x11, x11, x10, lsl #1
    ldarh   w12, [x11]
    cbnz    w12, .Lsubsdk_slow
    msr     nzcv, x9
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #32
    svc     #0x16
    ret

.Lsubsdk_slow:
    msr     nzcv, x9
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #32

    // Fixed 336-byte frame; regs[0..7] = x0..x7 in ascending order at [sp, #0..#63]
    sub     sp, sp, #336
    stp     x0,  x1,  [sp, #0]
    stp     x2,  x3,  [sp, #16]
    stp     x4,  x5,  [sp, #32]
    stp     x6,  x7,  [sp, #48]
    stp     x8,  x9,  [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]    // [sp, #128] = saved w16 (svc_num)
    stp     x18, x19, [sp, #144]    // save caller callee-saved x19
    stp     x20, x21, [sp, #160]    // save caller callee-saved x20, x21
    stp     x29, x30, [sp, #176]
    stp     q0,  q1,  [sp, #192]
    stp     q2,  q3,  [sp, #224]
    stp     q4,  q5,  [sp, #256]
    stp     q6,  q7,  [sp, #288]

    mov     x19, sp                 // x19 = frame base (&regs[0])

    // Acquire a private 64 KiB stack slot (protects 4 KiB game threads)
0:
    adrp    x9, subsdk_svc_stack_locks
    add     x9, x9, :lo12:subsdk_svc_stack_locks
    mov     w10, #0
1:
    add     x11, x9, x10, lsl #2
2:
    ldaxr   w12, [x11]
    cbnz    w12, 3f
    mov     w12, #1
    stlxr   w13, w12, [x11]
    cbnz    w13, 2b
    b       4f
3:
    add     w10, w10, #1
    and     w10, w10, #15
    cbnz    w10, 1b
    // All 16 slots busy: sleep 50 us so a lower-priority holder on this core can run (spinning
    // here would starve it, see spin_lock). x0 is saved in the frame; the kernel may clear the
    // scratch registers, so start over from 0b.
    mov     x0, #50000
    svc     #0x0b
    b       0b
4:
    adrp    x12, subsdk_svc_stacks
    add     x12, x12, :lo12:subsdk_svc_stacks
    add     w13, w10, #1
    add     x12, x12, x13, lsl #16
    mov     sp, x12

    mov     x20, x10
    mov     x0, x19                 // &regs[0] (x0..x7 at [x19, #0..#56])
    ldr     w1, [x19, #128]         // svc_num (saved x16)
    bl      subsdkSvcDispatch
    mov     w21, w0

    // Release stack slot
    adrp    x9, subsdk_svc_stack_locks
    add     x9, x9, :lo12:subsdk_svc_stack_locks
    add     x11, x9, x20, lsl #2
    stlr    wzr, [x11]

    // Restore caller stack pointer
    mov     sp, x19

    cbnz    w21, 5f

    // Pass-through to real kernel SVC stub
    ldp     q6,  q7,  [sp, #288]
    ldp     q4,  q5,  [sp, #256]
    ldp     q2,  q3,  [sp, #224]
    ldp     q0,  q1,  [sp, #192]
    ldp     x29, x30, [sp, #176]
    ldp     x20, x21, [sp, #160]
    ldp     x18, x19, [sp, #144]
    ldr     w16,      [sp, #128]
    ldp     x14, x15, [sp, #112]
    ldp     x12, x13, [sp, #96]
    ldp     x10, x11, [sp, #80]
    ldp     x8,  x9,  [sp, #64]
    ldp     x6,  x7,  [sp, #48]
    ldp     x4,  x5,  [sp, #32]
    ldp     x2,  x3,  [sp, #16]
    ldp     x0,  x1,  [sp, #0]
    add     sp,  sp,  #336
    adrp    x17, subsdk_svc_stubs
    add     x17, x17, :lo12:subsdk_svc_stubs
    and     w16, w16, #0x7f
    add     x17, x17, x16, lsl #3
    br      x17

5:
    ldp     q6,  q7,  [sp, #288]
    ldp     q4,  q5,  [sp, #256]
    ldp     q2,  q3,  [sp, #224]
    ldp     q0,  q1,  [sp, #192]
    ldp     x29, x30, [sp, #176]
    ldp     x20, x21, [sp, #160]
    ldp     x18, x19, [sp, #144]
    ldp     x16, x17, [sp, #128]
    ldp     x14, x15, [sp, #112]
    ldp     x12, x13, [sp, #96]
    ldp     x10, x11, [sp, #80]
    ldp     x8,  x9,  [sp, #64]
    ldp     x6,  x7,  [sp, #48]
    ldp     x4,  x5,  [sp, #32]
    ldp     x2,  x3,  [sp, #16]
    ldp     x0,  x1,  [sp, #0]
    add     sp,  sp,  #336
    ret

// Pass-through table: entry n (8 bytes, at subsdk_svc_stubs + n*8) is `svc #n; ret`.
// Except 0x60-0x6d, the kernel debug SVCs: those entries are `mov w0, #0x4201; ret` and never
// trap into the kernel. 0x4201 = KernelError NotImplemented (MAKERESULT(1, 33)). Unlike the
// in-process loader's table, these entries are reachable: native_boot.c points every svc in
// the game's sdk (except 0x36) at the handler above, and an id the dispatcher doesn't handle
// lands here as (id & 0x7f), so a game's svc 0x60-0x6d or 0xE0-0xED would otherwise run a
// debug SVC. Retail games don't use those ids.
.align 3
subsdk_svc_stubs:
.set _n, 0
.rept 128
.if (_n >= 0x60) && (_n <= 0x6d)
    mov     w0, #0x4201
.else
    svc     #_n
.endif
    ret
.set _n, _n + 1
.endr
