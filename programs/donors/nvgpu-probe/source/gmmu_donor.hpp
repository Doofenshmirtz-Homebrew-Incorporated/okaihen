// SPDX-License-Identifier: GPL-2.0-only
// Donor-side GMMU chain (mode 21): same selectors as launcher v1i, owner
// process = the nvservices-KAC donor.  Isolates the owner-identity variable
// behind the as-gpu 0x3000f gate.  See gmmu_donor.cpp.
#pragma once

namespace nvgpu_audit {

void probeGmmuDonorChain(void (*append)(const char*));

} // namespace nvgpu_audit
