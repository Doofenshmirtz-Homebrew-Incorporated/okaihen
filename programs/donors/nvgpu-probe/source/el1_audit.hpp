// SPDX-License-Identifier: GPL-2.0-only
// Safe, self-isolated EL1 kernel-boundary audit helpers for nvgpu-probe
// (nvservices 0400000000000019 KAC donor):
//   - Isolated DevAS (SVC 0x56/0x57-invalid/0x59/0x5a/0x5c) on own BSS page.
//   - Switch 2 SVC 0x80 (SetMemoryAttribute mask 0x20) round-trip.
//   - Switch 2 SVC 0x84/0x85 (3-arg Handle/VA/size) handle-type probe.
//   - Proven always-mapped GPU BAR0 NV_PMC + nvkernel MMU/LTC status reads.
#pragma once

#include <switch.h>

namespace nvgpu_audit {

using AppendFn = void (*)(const char*);

void probeDevAsIsolated(AppendFn append);
void probeSwitch2Svcs80_84_85(u64 free_va_64k, AppendFn append);
void probeGpuBar0Proven(u64 va_bar0, AppendFn append);

// Physical pinning (nvkernel-probe sequence): SVC 0x80 attr 0x20 ->
// SVC 0x81 QueryPhysicalExtent (VA->PA) -> SVC 0x82 release -> SVC 0x80 clear.
struct NvPhysExtent {
    u64 phys_base;
    u64 virt_base;
    u64 size;
};

} // namespace nvgpu_audit

extern "C" {
Result svcNvSetMemoryAttr80(u64 va, u64 size, u32 mask, u32 value);
Result svcNvQueryPhysicalExtent81(nvgpu_audit::NvPhysExtent* out, Handle proc,
                                  u64 va, u64 size);
Result svcNvReleasePhysicalExtent82(Handle proc, u64 va, u64 size);
}
