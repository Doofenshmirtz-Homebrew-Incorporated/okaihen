// SPDX-License-Identifier: GPL-2.0-only
// RO's private ro:dmnt endpoint (../../common/ro_dmnt.h): reads and writes
// of the FS process's code memory for kaiHEN, adoption of the bootstrap's
// FS process handle, and RO's diagnostics.
#pragma once

#include <switch/types.h>
#include "../../common/ro_dmnt.h"
#include "../../libkaihen/include/kaihen/protocol.h"

struct RoFsPatchSession {};

/// Answers one request on an ro:dmnt session. The reply is left in @p message.
void roFsMemoryDispatch(void* message, RoFsPatchSession* owner);
Result roFsMemoryClose(RoFsPatchSession* owner);

/// The ldr:ro FS command handlers, which use the adopted FS process handle.
/// @{
Result roFsStatus(KaihenFsStatus* out);
Result roFsQuery(const RoProcessMemoryRequest& request, RoProcessQueryResult* out);
Result roFsRead(const RoProcessMemoryRequest& request, void* output, u64 capacity);
Result roFsPatch(const RoProcessMemoryRequest& request, const void* expected, u64 expected_size,
                 const void* replacement, u64 replacement_size, RoProcessPatchResult* out);
/// Patches executable text of the calling process; see KaihenRoCommand_PatchCode.
Result roPatchClientCode(Handle process, u64 address, u64 size, const void* expected,
                         u64 expected_size, const void* replacement, u64 replacement_size);
/// @}
