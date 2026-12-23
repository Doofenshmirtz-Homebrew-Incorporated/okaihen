// SPDX-License-Identifier: GPL-2.0-only
#pragma once

typedef void (*BusProbeLineFn)(const char* fmt, ...) __attribute__((format(printf, 1, 2)));

// Strictly read-only Tegra GPCDMA (PA 0x02610000..0x02640000) channel register
// snapshot + isolated (zero-device) SVC 0x56 DevAS check under Bus KAC.
void probeBusGpcdmaReadOnly(BusProbeLineFn add_line);
