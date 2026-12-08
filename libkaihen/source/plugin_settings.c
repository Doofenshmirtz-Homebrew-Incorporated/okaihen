// SPDX-License-Identifier: ISC
// The optional settings table for kaiHEN plugin services
// (include/kaihen/plugin_settings.h).
#include <string.h>
#include <switch.h>

#include "../include/kaihen/plugin.h"
#include "../include/kaihen/plugin_settings.h"

static u8 clampSettingValue(const KaihenPluginSetting* setting, u8 value) {
    if (setting->type == KaihenPluginSetting_Bool)
        return value ? 1 : 0;
    if (setting->step > 1) {
        const u8 offset = value > setting->min ? (u8)(value - setting->min) : 0;
        value = (u8)(setting->min + (offset / setting->step) * setting->step);
    }
    if (value < setting->min)
        return setting->min;
    if (value > setting->max)
        return setting->max;
    return value;
}

Result kaihenPluginSettingsHandle(const KaihenPluginSettingsTable* table,
                                  u32 command_id, const void* input,
                                  size_t input_size, void* output,
                                  size_t* output_size) {
    if (!table || !output || !output_size)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);

    *output_size = 0;
    memset(output, 0, KAIHEN_PLUGIN_MESSAGE_SIZE);

    if (command_id == KaihenPluginSettingsCommand_GetInfo) {
        if (table->count > 255)
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        KaihenPluginSettingsInfo* info = (KaihenPluginSettingsInfo*)output;
        info->magic = KAIHEN_PLUGIN_SETTINGS_MAGIC;
        info->version = KAIHEN_PLUGIN_SETTINGS_VERSION;
        info->count = (u16)table->count;
        if (table->name) {
            strncpy(info->name, table->name, sizeof(info->name) - 1);
            info->name[sizeof(info->name) - 1] = '\0';
        }
        *output_size = sizeof(*info);
        return 0;
    }

    if (command_id == KaihenPluginSettingsCommand_GetSetting) {
        if (!table->settings || input_size < sizeof(u32))
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        u32 index;
        memcpy(&index, input, sizeof(index));
        if (index >= table->count)
            return MAKERESULT(Module_Libnx, LibnxError_NotFound);
        memcpy(output, &table->settings[index], sizeof(KaihenPluginSetting));
        *output_size = sizeof(KaihenPluginSetting);
        return 0;
    }

    if (command_id == KaihenPluginSettingsCommand_SetSetting) {
        if (!table->settings || input_size < sizeof(KaihenPluginSettingRequest))
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        KaihenPluginSettingRequest request;
        memcpy(&request, input, sizeof(request));
        request.key[sizeof(request.key) - 1] = '\0';

        for (u32 i = 0; i < table->count; i++) {
            KaihenPluginSetting* setting = &table->settings[i];
            if (strncmp(setting->key, request.key, sizeof(request.key)) != 0)
                continue;
            // The table holds the new value while apply runs, so an apply that
            // persists the table saves it; a failed apply restores the old one.
            const u8 previous = setting->value;
            setting->value = clampSettingValue(setting, request.value);
            if (table->apply) {
                const Result rc = table->apply(table->context, setting);
                if (R_FAILED(rc)) {
                    setting->value = previous;
                    return rc;
                }
            }
            return 0;
        }
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    return MAKERESULT(Module_Libnx, LibnxError_BadInput);
}
