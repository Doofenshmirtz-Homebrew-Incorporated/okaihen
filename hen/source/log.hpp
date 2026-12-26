// SPDX-License-Identifier: GPL-2.0-only
//
// HEN diagnostics log. kaiHEN has no startup arguments, so the sink is
// selected by [log] sd in /kaihen/config/kaihen.ini:
//
//   [log]
//   sd = 1       events: startup, plugins, failures, crashes
//   debug = 1    those and every control request
//
// New lines are queued in a fixed-size buffer, and a thread of the log's own
// appends them to hen-log.txt every two seconds, so earlier lines stay on the
// card. A log over 1 MiB is started afresh. The log is off by default, and
// nothing is formatted or kept then.
#pragma once

#include <switch.h>

namespace hen {

enum class LogLevel {
    Off,
    Events,
    Debug,
};

/// Starts the selected sink. Safe to call more than once; later calls only
/// update the selection.
void logConfigure(Handle filesystem_root, LogLevel level);

/// Appends one line (the format is a printf format without the newline).
void logWrite(const char* format, ...) __attribute__((format(printf, 1, 2)));

/// The same for LogLevel::Debug only: what happens too often for a normal log.
void logDebug(const char* format, ...) __attribute__((format(printf, 1, 2)));

} // namespace hen
