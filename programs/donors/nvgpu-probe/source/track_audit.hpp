// SPDX-License-Identifier: GPL-2.0-only
// Read-only/isolated Switch 2 EL1 boundary probes split out of el1_audit.cpp:
//   - SVC 0x84/0x85 remote-memory mapping candidates (Remote/Alia/ASLR regions).
//   - SVC 0x59/0x5a option/geometry sweep on an isolated, unattached DAS.
#pragma once

#include <switch.h>

namespace nvgpu_audit {

using AppendFn = void (*)(const char*);

void probeRemoteRegionSvcs(AppendFn append);
void probeSmmuOptionAudit(AppendFn append);

} // namespace nvgpu_audit
