// SPDX-License-Identifier: GPL-2.0-only
// Switch 2 nvkernel nvservices-compatible SVC 0x84/0x85 + RemoteRegion audit.
#pragma once

namespace nvkernel_audit {

using AppendFn = void (*)(const char*);
using FlushFn = void (*)();

void probeRemoteMemoryAudit(AppendFn append, FlushFn flush);

} // namespace nvkernel_audit
