// SPDX-License-Identifier: GPL-2.0-only
// Read-only Bus SAC reachability and Switch 2 Device Tree (dt TIPC) walker.
#pragma once

typedef void (*BusProbeLogFn)(const char* fmt, ...) __attribute__((format(printf, 1, 2)));

/// Logs SAC service open reachability (bpmpmr:i, clkrst, dt, psc:m, set:sys,
/// fatal:u) and walks the live Switch 2 device tree over dt TIPC (read-only).
void probeBusSacAndDt(BusProbeLogFn log);
