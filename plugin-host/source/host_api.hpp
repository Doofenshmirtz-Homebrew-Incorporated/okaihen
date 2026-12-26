// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <switch.h>
#include <kaihen/plugin_nro.h>
#include "ipc_mux.hpp"

namespace plugin_host {

/// Initializes the shared KaihenHostApi v1 table backed by plugin-host's
/// lazily-expanded heap, borrowed SM/FS handles, SD card FS, lazy BSD sockets,
/// IpcMux, and per-plugin thread tracker.
Result hostApiInitialize(IpcMux* mux);
void hostApiExit();

/// Returns the immutable v1 KaihenHostApi table passed to loaded .nro plugins.
const KaihenHostApi* hostApiTable();

/// Returns the host's mounted SD card FsFileSystem (strictly SDMC, never NAND).
FsFileSystem* hostApiSdCard();

/// Waits for and closes any host-tracked threads spawned by @p plugin_name
/// before ldrRoUnloadNro unmaps its code.
void hostApiJoinPluginThreads(const char* plugin_name);

/// Appends one line to /kaihen/logs/plugin-host.log while [log] sd or debug
/// is on. Plugins' own messages (KaihenHostApi::log) go the same way.
void hostApiLog(const char* tag, const char* message);

/// The same for a failure that the user should find: logged in any case.
void hostApiLogProblem(const char* tag, const char* message);

/// Ensures the process heap has grown enough to satisfy @p min_free_bytes
/// (up to the host's configured maximum heap cap).
Result hostApiEnsureHeapFree(size_t min_free_bytes);

} // namespace plugin_host
