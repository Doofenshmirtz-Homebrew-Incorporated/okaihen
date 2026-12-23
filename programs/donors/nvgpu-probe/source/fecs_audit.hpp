// SPDX-License-Identifier: GPL-2.0-only
// Offline-prepared, gated FECS DMEM audit under nvservices KAC.
// Modes (the donor launcher must pass an explicit 4th KHNV1 argument):
//   0 = disabled (default; no FECS register access)
//   1 = read-only preflight + DMEM access diagnostic
//   2 = mode 1 + direct DMEMD scratch write/restore (host PL0 is blocked on GA10F)
//   3 = mode 2 + method 0x2f write/readback (blocked by the same host DMEM limit)
//   4 = safe method-queue smoke test (method 0x15 -> mailbox0 ping)
//   5 = controlled method 0x2e nonzero-arg error-path test with host-int mask/clear
//   6 = method 0x2f arbitrary-DMEM-write oracle: writes D[0xd84] via wrapped index
//       and reads it back through method 0x8b -> mailbox2
//   7 = controlled return-address hijack test: writes main-loop return slot D[0x27d0]
//       to 0x26d9 (mailbox2=D[0xd84], ret -> D[0x27d4]=0x7ebf); one-way, reboot after run
//   8 = host-driven DMATRF external data-load test: reads 4 bytes from known GPU
//       carveout PA 0x082000000 (port0) into D[0xd84], observed via method 0x8b
//   9 = DMATRF external load with FECS MEM_TARGET (0x80000002/3/4) and SEC field
//       matrix, plus MEMIF/XFER_STATUS diagnostics; same external read target
//  10 = method 0x67 external read through helper 0x509 xdld (MAILBOX4=addr low,
//       METHOD_DATA[31:30]=target, result in MAILBOX1, status in MAILBOX0)
// The scratch word D[0x15f8] is zero-padding after FECS dataSize 0x1570:
// no immediate DMEM reference lies in [0x1570,0x1600), the only indexed
// tables in this area (0x1548/0x154c/0x1550, count = gr_fecs_fs num_gpcs <= 3)
// end before 0x156c, and it is 0x1208 bytes below the boot stack top 0x2800.
#pragma once

#include <switch.h>

namespace nvgpu_audit {

using AppendFn = void (*)(const char*);

void probeFecsDmem(u64 va_bar0, u32 mode, AppendFn append);
void probeFecsMethodQueue(u64 va_bar0, AppendFn append);
void probeFecsMethodErrorPath(u64 va_bar0, AppendFn append);
void probeFecsMethodDmemWrite(u64 va_bar0, AppendFn append);
void probeFecsMethodReturnHijack(u64 va_bar0, AppendFn append);
void probeFecsExternalLoad(u64 va_bar0, AppendFn append);
void probeFecsExternalTarget(u64 va_bar0, AppendFn append);
void probeFecsExternalReadMethod(u64 va_bar0, AppendFn append);

} // namespace nvgpu_audit
