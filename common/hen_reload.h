// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <switch.h>

// What a running HEN tells the HEN that replaces it. The two can be
// different versions, so these layouts only grow with HenReloadVersion.

constexpr u32 HenReloadVersion = 1;

enum HenLayeredFsCarryState : u32 {
    /// FS is as it was at boot.
    HenLayeredFsCarryState_None,
    /// FS's heap still has the region that LayeredFS added, as plain heap.
    HenLayeredFsCarryState_Reusable,
    /// Parts of the old LayeredFS are still in FS. Mods need a restart.
    HenLayeredFsCarryState_Unusable,
};

struct HenLayeredFsCarry {
    u32 state; ///< HenLayeredFsCarryState
    u32 reserved;
    u64 region_base;
    u64 region_size;
    /// The SD filesystem object in FS that LayeredFS pinned, or zero.
    u64 sd_interface;
};
static_assert(sizeof(HenLayeredFsCarry) == 32);

/// The first message: the new HEN then waits for the old one to exit.
struct HenReloadBegin {
    u32 version; ///< HenReloadVersion
    u32 reserved;
    u64 old_process;
};
static_assert(sizeof(HenReloadBegin) == 16);

/// The last message, when the old HEN has left FS and PM.
struct HenReloadFinish {
    HenLayeredFsCarry layeredfs;
    u32 reload_count; ///< Reloads since the console started, this one included.
    Result result;    ///< The old HEN's first failure after the handover.
};
static_assert(sizeof(HenReloadFinish) == 40);
