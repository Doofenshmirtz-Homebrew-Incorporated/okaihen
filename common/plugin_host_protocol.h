/* SPDX-License-Identifier: GPL-2.0-only
 * Private control-session commands served by plugin-host.nso for HEN.
 * Sent on plugin-host's control session alongside standard
 * HEN_PLUGIN_CONTROL_CREATE_SESSION (0) and HEN_PLUGIN_CONTROL_REQUEST_EXIT (1).
 */
#pragma once

#include <kaihen/protocol.h>

#define HEN_PLUGIN_HOST_NAME "plugin-host"
#define PLUGIN_HOST_MAX_MODULES 16u

typedef enum {
    /// Out: u32 count of currently loaded .nro modules with IPC services.
    PluginHostCmd_GetModuleCount    = 10,
    /// In: u32 index -> Out: HenPluginName
    PluginHostCmd_GetModuleName     = 11,
    /// In: HenPluginName -> loads /kaihen/plugins/<name>.nro (or <name>/<name>.nro)
    PluginHostCmd_LoadModule        = 12,
    /// In: HenPluginName -> unloads the running .nro module
    PluginHostCmd_UnloadModule      = 13,
    /// In: HenPluginName -> unloads (if running) and reloads from SD
    PluginHostCmd_ReloadModule      = 14,
    /// In: HenPluginName -> Out: 1 copied client Handle to the module's IPC service
    PluginHostCmd_OpenModuleSession = 15,
    /// In: HenPluginName -> Out: u32 state (HenPluginState_Stopped / HenPluginState_Running)
    PluginHostCmd_GetModuleState    = 16,
} PluginHostControlCmd;
