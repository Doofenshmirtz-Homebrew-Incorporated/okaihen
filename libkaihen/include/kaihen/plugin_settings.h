/* SPDX-License-Identifier: ISC
 * Copyright 2026 kaiHEN contributors
 *
 * Optional settings API for kaiHEN plugin services.
 *
 * A plugin that publishes a service with pluginRuntimeInitializeWithService()
 * can expose a small table of settings. hbmenu and other homebrew enumerate
 * the plugins through HEN, open their service, and query this table. The
 * plugin remains the owner of the values and persists them itself.
 *
 * All messages fit kaiHEN's 64-byte PluginService message size. The command
 * numbers are reserved so they cannot collide with a plugin's own commands.
 */
#pragma once

#include <switch.h>

#define KAIHEN_PLUGIN_SETTINGS_VERSION 1
#define KAIHEN_PLUGIN_SETTINGS_MAGIC 0x4B505354u /* "KPST" on little endian */

#define KAIHEN_PLUGIN_SETTINGS_NAME_SIZE 56
#define KAIHEN_PLUGIN_SETTINGS_KEY_SIZE 24
#define KAIHEN_PLUGIN_SETTINGS_LABEL_SIZE 32

/// Reserved commands on a plugin's client session.
typedef enum {
    /// Returns KaihenPluginSettingsInfo.
    KaihenPluginSettingsCommand_GetInfo = 0x4B530001,
    /// Takes a u32 index and returns KaihenPluginSetting.
    KaihenPluginSettingsCommand_GetSetting = 0x4B530002,
    /// Takes KaihenPluginSettingRequest and applies the value.
    KaihenPluginSettingsCommand_SetSetting = 0x4B530003,
} KaihenPluginSettingsCommand;

typedef struct {
    u32 magic;  ///< KAIHEN_PLUGIN_SETTINGS_MAGIC
    u16 version; ///< KAIHEN_PLUGIN_SETTINGS_VERSION
    u16 count;   ///< Number of settings, at most 255.
    char name[KAIHEN_PLUGIN_SETTINGS_NAME_SIZE];
} KaihenPluginSettingsInfo;

typedef enum {
    KaihenPluginSetting_Bool = 0, ///< 0 or 1.
    KaihenPluginSetting_Int = 1,  ///< min..max in steps of step.
} KaihenPluginSettingType;

typedef struct {
    char key[KAIHEN_PLUGIN_SETTINGS_KEY_SIZE];     ///< Stable identifier, NUL-terminated.
    char label[KAIHEN_PLUGIN_SETTINGS_LABEL_SIZE]; ///< Shown by the settings UI.
    u8 type;                                       ///< KaihenPluginSettingType.
    u8 value;
    u8 min;
    u8 max;
    u8 step;
    u8 reserved[3];
} KaihenPluginSetting;

typedef struct {
    char key[KAIHEN_PLUGIN_SETTINGS_KEY_SIZE];
    u8 value;
    u8 reserved[39];
} KaihenPluginSettingRequest;

#ifdef __cplusplus
static_assert(sizeof(KaihenPluginSettingsInfo) == 64, "plugin settings info size");
static_assert(sizeof(KaihenPluginSetting) == 64, "plugin setting size");
static_assert(sizeof(KaihenPluginSettingRequest) == 64, "plugin setting request size");
#else
_Static_assert(sizeof(KaihenPluginSettingsInfo) == 64, "plugin settings info size");
_Static_assert(sizeof(KaihenPluginSetting) == 64, "plugin setting size");
_Static_assert(sizeof(KaihenPluginSettingRequest) == 64, "plugin setting request size");
#endif

/// Client helpers. These are usable from hbmenu and other homebrew NROs.
#ifdef __cplusplus
extern "C" {
#endif

NX_INLINE Result kaihenPluginSettingsGetInfo(Service* service,
                                             KaihenPluginSettingsInfo* out) {
    return serviceDispatchOut(service, KaihenPluginSettingsCommand_GetInfo, *out);
}

NX_INLINE Result kaihenPluginSettingsGetSetting(Service* service, u32 index,
                                                KaihenPluginSetting* out) {
    return serviceDispatchInOut(service, KaihenPluginSettingsCommand_GetSetting,
                                index, *out);
}

NX_INLINE Result kaihenPluginSettingsSetSetting(Service* service,
                                                const KaihenPluginSettingRequest* request) {
    return serviceDispatchIn(service, KaihenPluginSettingsCommand_SetSetting,
                             *request);
}

/// A plugin-owned settings table. The plugin sets `apply` when a change must
/// be applied immediately. The helper writes the new value into the table
/// before calling it, so `apply` can persist the whole table; if `apply`
/// fails, the helper restores the old value. `apply` may be NULL.
typedef Result (*KaihenPluginSettingsApply)(void* context,
                                            const KaihenPluginSetting* setting);

typedef struct {
    const char* name;             ///< Plugin name shown by the settings UI.
    KaihenPluginSetting* settings;
    u32 count;
    KaihenPluginSettingsApply apply;
    void* context;
} KaihenPluginSettingsTable;

/**
 * @brief Handles one reserved settings command in a PluginServiceHandler.
 * @return 0 when the command was handled, otherwise the plugin's normal error.
 * @note Call this before the plugin's own command switch. It writes at most
 *       KAIHEN_PLUGIN_MESSAGE_SIZE bytes.
 */
Result kaihenPluginSettingsHandle(const KaihenPluginSettingsTable* table,
                                  u32 command_id, const void* input,
                                  size_t input_size, void* output,
                                  size_t* output_size);

#ifdef __cplusplus
}
#endif
