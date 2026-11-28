// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <switch/types.h>
#include "../libkaihen/include/kaihen/patch_protocol.h"

// Private ro:dmnt commands, which kaiHEN uses to read and patch the FS
// process through RO's process-memory mapping capability. The caller copies
// the FS process handle in the request; RO checks that it is FS and that the
// range is FS code memory.
constexpr u32 RoProcessQueryCommand = 0x524f0010; ///< Reply: RoProcessQueryResult. size must be 0.
constexpr u32 RoProcessReadCommand = OuncehenRoProcessReadCodeCommand;  ///< Out buffer: the bytes read, at most 4 MiB.
constexpr u32 RoProcessWriteCommand = 0x524f0017; ///< In buffer: the bytes to write, at most 256.
constexpr u32 RoProcessPatchCommand = 0x524f0018; ///< Two in buffers: expected, then replacement.
constexpr u32 RoProcessPatchCodeCommand = OuncehenRoProcessPatchCodeCommand;
constexpr u32 RoProcessUnpatchCodeCommand = OuncehenRoProcessUnpatchCodeCommand;
/// Copies the bootstrap's FS process handle so RO can serve the ldr:ro FS
/// commands without a per-request handle. One copy handle, no payload.
constexpr u32 RoProcessAdoptCommand = 0x524f0022;
/// Copy an initialized FS root to RO so it can open SD patch files itself.
constexpr u32 RoAdoptPatchFilesystemCommand = 0x524f0023;

/// The input of RoProcessReadCommand and RoProcessWriteCommand.
using RoProcessMemoryRequest = OuncehenCodePatchRange;
using RoProcessCodePatchRequest = OuncehenCodePatchRequest;

/// The reply of RoProcessQueryCommand.
struct RoProcessQueryResult {
    u64 process_id;
    u64 program_id;
    u64 base_address;
    u64 size;
    u32 memory_type;
    u32 memory_attr;
    u32 permission;
    u32 ipc_refcount;
    u32 device_refcount;
    u32 page_info;
    u32 reserved;
};
static_assert(sizeof(RoProcessQueryResult) == 64);

/// The largest patch RoProcessPatchCommand accepts.
constexpr u64 RoProcessPatchMaximum = 64;

/// The reply of RoProcessPatchCommand.
struct RoProcessPatchResult {
    u64 process_id;
    u64 address;
    u64 size;
    u32 permission_before;
    u32 reserved;
    u8 original[64]; ///< The bytes that were in memory before the patch.
    u32 last_error;  ///< The kernel result when access failed.
    u32 reserved2;
};
static_assert(sizeof(RoProcessPatchResult) == 104);
