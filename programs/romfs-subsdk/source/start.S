// SPDX-License-Identifier: MIT
.section .text.mod0, "ax"
.global _start
_start:
    b       _start_end
    .word   _mod0_header - _start

_mod0_header:
    .ascii  "MOD0"
    .word   _DYNAMIC - _mod0_header
    .word   __bss_start - _mod0_header
    .word   __bss_end - _mod0_header
    .word   0
    .word   0
    .word   0

_start_end:
    ret

.text
.align 2

// Result rawSvcConnectToNamedPort(u32* out_handle, const char* name)
.global rawSvcConnectToNamedPort
rawSvcConnectToNamedPort:
    str     x0, [sp, #-16]!
    svc     #0x1f
    ldr     x2, [sp], #16
    str     w1, [x2]
    ret

// Result rawSvcSendSyncRequest(u32 handle)
.global rawSvcSendSyncRequest
rawSvcSendSyncRequest:
    svc     #0x21
    ret

// Result rawSvcCloseHandle(u32 handle)
.global rawSvcCloseHandle
rawSvcCloseHandle:
    svc     #0x16
    ret

// Result rawSvcSleepThread(s64 ns)
.global rawSvcSleepThread
rawSvcSleepThread:
    svc     #0x0b
    ret

// Result rawSvcQueryMemory(void* meminfo, u32* pageinfo, u64 addr)
.global rawSvcQueryMemory
rawSvcQueryMemory:
    str     x1, [sp, #-16]!
    svc     #0x06
    ldr     x2, [sp], #16
    str     w1, [x2]
    ret

// Result rawSvcGetInfo(u64* out, u32 id0, u32 handle, u64 id1)
.global rawSvcGetInfo
rawSvcGetInfo:
    str     x0, [sp, #-16]!
    svc     #0x29
    ldr     x2, [sp], #16
    str     x1, [x2]
    ret
