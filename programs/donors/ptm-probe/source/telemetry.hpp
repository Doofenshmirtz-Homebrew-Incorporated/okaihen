// SPDX-License-Identifier: GPL-2.0-only
// Read-only live hardware telemetry probes for ptm-probe (0400000000000010).
#pragma once

#include <switch.h>

namespace ptm_telemetry {

using AppendFn = void (*)(const char*);

void probeSetCal(AppendFn append);
void probeSocthermRo(u64 va, u64 size, u32 perm, AppendFn append);
void probeI2cSensors(AppendFn append);
void probePsmSnapshot(AppendFn append);

} // namespace ptm_telemetry
