// SPDX-License-Identifier: GPL-2.0-only
// Exact Switch 2 nvkernel private SVC 0x80 / 0x81 / 0x82 wrappers,
// verified from ns2research nvkernel/{KERNEL-BOUNDARIES,DRIVER-BOUNDARIES}.md
// and nvkernel-backing.md:
//   0x80 (0x318, 8B):  x0=va, x1=size, w2=mask, w3=value -> w0=Result
//   0x81 (0x320, 32B): w1=proc, x2=va, x3=size -> w0=Result, x1=pa, x2=va_base, x3=len
//   0x82 (0x340, 8B):  w0=proc, x1=va, x2=size -> w0=Result
#pragma once

#include <switch.h>

struct PhysExtent {
    u64 phys_base;
    u64 virt_base;
    u64 size;
};

extern "C" {

Result svcNvSetMemoryAttr80(u64 va, u64 size, u32 mask, u32 value);
Result svcNvQueryPhysicalExtent81(PhysExtent* out, Handle proc, u64 va, u64 size);
Result svcNvReleasePhysicalExtent82(Handle proc, u64 va, u64 size);

} // extern "C"

asm(
    ".section .text.svcNvSetMemoryAttr80, \"ax\", %progbits\n"
    ".global svcNvSetMemoryAttr80\n"
    ".type svcNvSetMemoryAttr80, %function\n"
    "svcNvSetMemoryAttr80:\n"
    "    svc #0x80\n"
    "    ret\n"
    ".size svcNvSetMemoryAttr80, .-svcNvSetMemoryAttr80\n"

    ".section .text.svcNvQueryPhysicalExtent81, \"ax\", %progbits\n"
    ".global svcNvQueryPhysicalExtent81\n"
    ".type svcNvQueryPhysicalExtent81, %function\n"
    "svcNvQueryPhysicalExtent81:\n"
    "    str x0, [sp, #-16]!\n"
    "    svc #0x81\n"
    "    ldr x8, [sp], #16\n"
    "    stp x1, x2, [x8]\n"
    "    str x3, [x8, #16]\n"
    "    ret\n"
    ".size svcNvQueryPhysicalExtent81, .-svcNvQueryPhysicalExtent81\n"

    ".section .text.svcNvReleasePhysicalExtent82, \"ax\", %progbits\n"
    ".global svcNvReleasePhysicalExtent82\n"
    ".type svcNvReleasePhysicalExtent82, %function\n"
    "svcNvReleasePhysicalExtent82:\n"
    "    svc #0x82\n"
    "    ret\n"
    ".size svcNvReleasePhysicalExtent82, .-svcNvReleasePhysicalExtent82\n"
    ".previous\n"
);
