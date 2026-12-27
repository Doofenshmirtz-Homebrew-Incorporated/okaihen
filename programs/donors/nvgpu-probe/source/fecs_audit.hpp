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
//  11 = mode 10 reader with CURRENT_CTX/warm-up + control anchor + custom
//       donor-pinned 40-bit PA/expected sentinel from KHNV1 args
//  12 = controlled physical xdst write at the fixed carveout tail 0x833f0000
//       (v4-v8 lineage; v8 config)
//  13 = mode 12 with the custom donor-pinned 40-bit PA from KHNV1 args as the
//       store target (v9: stock store tail + CPU-verifiable donor page; D11
//       proved FECS reads there return 0xffffffff, so the donor-side re-read
//       of the pinned page is the authoritative check)
//  14 = Window #2 store probe at the fixed ARB-region tail 0xd7ff0000: reads
//       work there, so the marker/restore cycle is verified in-FECS (no
//       donor needed).  Writes into live ctxsw state; full restore cycle.
//  15 = v10 unbind test: host-write NEW_CTX=0, push method 0x10000 (the
//       ctxsw commit method, dispatch 0x328e->0x354b->0x4075), re-read
//       CURRENT_CTX; if it cleared, run the carveout store; if not, stop
//       cleanly (no store attempted)
// The scratch word D[0x15f8] is zero-padding after FECS dataSize 0x1570:
// no immediate DMEM reference lies in [0x1570,0x1600), the only indexed
// tables in this area (0x1548/0x154c/0x1550, count = gr_fecs_fs num_gpcs <= 3)
// end before 0x156c, and it is 0x1208 bytes below the boot stack top 0x2800.
#pragma once

#include <switch.h>

namespace nvgpu_audit {

using AppendFn = void (*)(const char*);

void probeFecsDmem(u64 va_bar0, u32 mode, u64 custom_pa, u32 custom_expected,
                   AppendFn append);
// Mode 31: GSP mailbox check, then one-word IMEM and DMEM port reads (gsp_mem_audit.cpp).
void probeGspMem(u64 va_bar0, AppendFn append);
// Mode 32: GSP scheduler counter and queue registers, reads only (gsp_mem_audit.cpp).
void probeGspScheduler(u64 va_bar0, AppendFn append);
// Mode 33: dump of the EMEM scheduler queues through EMEM port 3 (gsp_mem_audit.cpp).
void probeGspQueueMemory(u64 va_bar0, AppendFn append);
void probeFecsMethodQueue(u64 va_bar0, AppendFn append);
void probeFecsMethodErrorPath(u64 va_bar0, AppendFn append);
void probeFecsMethodDmemWrite(u64 va_bar0, AppendFn append);
void probeFecsMethodReturnHijack(u64 va_bar0, AppendFn append);
void probeFecsExternalLoad(u64 va_bar0, AppendFn append);
void probeFecsExternalTarget(u64 va_bar0, u32 mode, AppendFn append);
void probeFecsExternalReadMethod(u64 va_bar0, u32 mode, u64 custom_pa,
                                 u32 custom_expected, AppendFn append);
// load_mode 0 = D12-D15 store test; 29 = MEM_TARGET=0 load-hijack control
// (carveout only); 30 = control, then a WPR1 dump through the proven variant.
void probeFecsExternalWriteMethod(u64 va_bar0, u64 custom_pa, u32 custom_expected,
                                  bool try_unbind, AppendFn append, u32 load_mode = 0u);
} // namespace nvgpu_audit

// Raw binary publish through the chunked erpt path (mode 20 full dump):
// distinct ErrorCode per chunk bypasses erpt dedup; the launcher's collect-all
// fetch reassembles the run-tagged reports oldest->newest.  File-scope symbol,
// like nvgpuAuditPublishSnapshot/Chunked (defined in main.cpp).
void nvgpuAuditPublishRaw(const void* payload, size_t payload_size, u32 chunk);
