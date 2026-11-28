/* SPDX-License-Identifier: ISC
 * Copyright 2026 kaiHEN contributors
 *
 * The kaiHEN commands that Switch 2 homebrew can use, and their data.
 * kaihen.h has the client functions. This file needs only the libnx
 * types, so the RO and HEN servers and their host tests can include it.
 */
#pragma once

#include <switch/types.h>

/// The version of HEN's protocol, in HenStatus::protocol_version.
#define HEN_PROTOCOL_VERSION 7

#define HEN_PLUGIN_NAME_SIZE 64
#define HEN_MAX_PLUGINS 16

/// Private request on the plugin's control session to create a client session.
#define HEN_PLUGIN_CONTROL_CREATE_SESSION 0

typedef struct {
    char name[HEN_PLUGIN_NAME_SIZE];
} HenPluginName;

/// RO's private commands on the ldr:ro session. hbloader passes this session
/// to each NRO as the "ldr:ro" service override. It is initialized for the
/// NRO's process. Each command sends the caller's PID.
typedef enum {
    /// Returns a new HEN homebrew session by COPY. The caller owns it.
    KaihenRoCommand_GetHomebrewSession = 65004,
    /// Maps code for libounce's Jit API: input destination, source and size.
    KaihenRoCommand_MapJitCode = 65010,
    /// Unmaps code that KaihenRoCommand_MapJitCode mapped: input
    /// destination, source and size.
    KaihenRoCommand_UnmapJitCode = 65011,
    /// Unmaps all JIT code of the session. hbloader sends it when an NRO
    /// returns. The reply value is the number of mappings unmapped.
    KaihenRoCommand_ReleaseJitCode = 65012,
    /// Keeps a writable alias in RO of an already mapped executable JIT
    /// range. Input: destination and size. The reply value is RO's alias.
    KaihenRoCommand_MapJitAlias = 65013,
    /// Copies one input buffer into the retained alias and cleans its data
    /// cache. Input: destination, offset, size; one send buffer of size bytes.
    KaihenRoCommand_PublishJitAlias = 65014,
    /// Publishes several ranges in one request. Input: destination and range
    /// count; send buffers contain KaihenJitRange[] and concatenated bytes.
    KaihenRoCommand_PublishJitRanges = 65015,
    /// Queries one mapping of the FS process RO adopted at startup: input
    /// the FS process ID and an address, reply RoProcessQueryResult.
    KaihenRoCommand_FsQuery = 65016,
    /// Reads FS process memory: input RoProcessMemoryRequest, one receive
    /// buffer of the bytes read.
    KaihenRoCommand_FsRead = 65017,
    /// Patches FS code memory: input RoProcessMemoryRequest, send buffers
    /// with the expected and replacement bytes, reply RoProcessPatchResult.
    KaihenRoCommand_FsPatch = 65018,
    /// Reports whether RO holds the adopted FS process: reply KaihenFsStatus.
    KaihenRoCommand_FsStatus = 65019,
    /// Unloads all NROs of the session: the program and the shared libraries
    /// that the loader or the program loaded for it. hbloader sends it when
    /// a program returns. The reply value is the number of NROs unloaded.
    KaihenRoCommand_ReleaseNros = 65020,
} KaihenRoCommand;

/// The reply of KaihenRoCommand_FsStatus. process_id and program_id are
/// zero until the bootstrap has copied the FS process handle to RO.
typedef struct {
    u64 process_id;       ///< The adopted FS process, or 0.
    u64 program_id;      ///< The program ID read from that handle.
    u32 adopted;          ///< 1 when RO holds the FS process handle.
    u32 program_verified; ///< 1 when program_id is the FS program ID.
} KaihenFsStatus;

/// A byte range within a JIT mapping. Payload bytes follow range order.
typedef struct {
    u64 offset;
    u64 size;
} KaihenJitRange;

/// RO's local view of a persistent JIT alias, returned by MapJitAlias.
typedef struct {
    u64 address;
    u32 memory_type;
    u32 permission;
    u32 attribute;
    u32 reserved;
} KaihenJitAliasInfo;

#ifdef __cplusplus
static_assert(sizeof(KaihenJitAliasInfo) == 24, "JIT alias info layout");
#else
_Static_assert(sizeof(KaihenJitAliasInfo) == 24, "JIT alias info layout");
#endif

/// HEN's commands on a homebrew session.
typedef enum {
    /// Returns HenStatus.
    HenHomebrewCommand_GetStatus = 0,
    /// Returns a new clone of HEN's FS proxy root session by COPY.
    HenHomebrewCommand_GetFilesystemRoot = 16,
    /// Returns a new clone of HEN's set:sys session by COPY.
    HenHomebrewCommand_GetSettingsSession = 17,
    /// Returns a COPY of the calling program's process handle.
    HenHomebrewCommand_GetProcessHandle = 18,
    /// Returns a new session on HEN's SM proxy by COPY. The caller owns it.
    HenHomebrewCommand_GetServiceManager = 19,
    /// Returns the number of plugins that opted into IPC publication.
    HenHomebrewCommand_GetPluginCount = 20,
    /// Takes a u32 index and returns HenPluginName.
    HenHomebrewCommand_GetPluginName = 21,
    /// Takes HenPluginName and returns a new plugin session by COPY.
    HenHomebrewCommand_OpenPlugin = 22,
    /// Returns a new clone of HEN's fsp-ldr root by COPY. The loader passes
    /// it to Switch 2 programs as their fsp-ldr override. Every clone shares
    /// the root's object: a client must not send SetCurrentProcess on it.
    HenHomebrewCommand_GetLoaderRoot = 23,
    /// Takes HenNotification and posts it to the home menu's overlay queue.
    HenHomebrewCommand_SendNotification = 24,
    /// Returns the notification setting as one byte (0 or 1).
    HenHomebrewCommand_GetNotificationSetting = 25,
    /// Takes the notification setting as one byte and persists it.
    HenHomebrewCommand_SetNotificationSetting = 26,
    /// Opens adraw:a and asks for its applet sessions. Returns
    /// HenAdrawProbeResult. Read-only capability probe.
    HenHomebrewCommand_ProbeAdraw = 27,
    /// Takes HenNextPackage. Overrides the next armed CodeFS swap with a
    /// one-shot @Sdcard:/... package path (auto-clears after one swap so
    /// hbmenu can never be locked out).
    HenHomebrewCommand_SetNextPackage = 28,
    /// Clears any pending one-shot next-package override so the next armed
    /// launch boots the default hbmenu package.
    HenHomebrewCommand_ClearNextPackage = 29,
    /// Auto-arms the next game launch without requiring the R button to be
    /// held (used by plugins such as the GameChat C-button HBMenu trigger).
    HenHomebrewCommand_ArmNextLaunch = 30,
} HenHomebrewCommand;

#define HEN_NEXT_PACKAGE_PATH_SIZE 128

/// One-shot override package request for HenHomebrewCommand_SetNextPackage.
typedef struct {
    u8 auto_arm;                              ///< Non-zero to auto-arm without holding R.
    u8 reserved[3];
    char path[HEN_NEXT_PACKAGE_PATH_SIZE];    ///< NUL-terminated "@Sdcard:/..." path.
} HenNextPackage;

#ifdef __cplusplus
static_assert(sizeof(HenNextPackage) == 132, "HenNextPackage layout");
#else
_Static_assert(sizeof(HenNextPackage) == 132, "HenNextPackage layout");
#endif

typedef struct {
    u32 open_result;
    u32 root1;
    u32 root2;
} HenAdrawProbeResult;

/// Verified OVLN operation numbers that render a home-menu toast. The text is
/// a fixed localized system message; the body supplies numeric arguments.
/// Others are not enumerated until their message text is recovered.
typedef enum {
    /// "Play-time limit" notice; body is a u32 count of minutes.
    HenNotificationOperation_PlayTimeNotice = 19000,
    /// "Play time extended!"; no body.
    HenNotificationOperation_PlayTimeExtended = 18001,
    /// "Ready to play!"; no body. Used as the launch/welcome toast.
    HenNotificationOperation_ReadyToPlay = 5002,
} HenNotificationOperation;

/// A notification for the home menu's overlay queue (nn::psc OVLN).
///
/// The queue renders fixed system notifications chosen by @ref operation.
/// The firmware does not expose an operation that carries arbitrary text:
/// the operation selects a localized message and @ref body supplies its
/// numeric or identity arguments. @ref body_size must not exceed 120.
typedef struct {
    u32 operation; ///< OVLN operation number.
    u32 body_size; ///< Used bytes in body.
    u8 body[120];  ///< Operation-specific arguments.
} HenNotification;

#ifdef __cplusplus
static_assert(sizeof(HenNotification) == 128, "HenNotification layout");
#else
_Static_assert(sizeof(HenNotification) == 128, "HenNotification layout");
#endif

/// The reply of HenHomebrewCommand_GetStatus.
typedef struct {
    u64 process_id;               ///< HEN's process ID.
    u32 protocol_version;         ///< HEN_PROTOCOL_VERSION.
    Result initialization_result; ///< The result of HEN's startup.
} HenStatus;

#ifdef __cplusplus
static_assert(sizeof(HenStatus) == 16, "HenStatus layout");
#else
_Static_assert(sizeof(HenStatus) == 16, "HenStatus layout");
#endif
