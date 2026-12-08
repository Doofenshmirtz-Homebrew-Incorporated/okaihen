/* SPDX-License-Identifier: ISC
 * Host-side tests for kaihenPluginSettingsHandle's SetSetting: apply sees the
 * new value in the table (so it can persist the table), and a failed apply
 * restores the old value.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <kaihen/plugin.h>
#include <kaihen/plugin_settings.h>

static KaihenPluginSetting g_settings[] = {
    { "enabled", "Enabled", KaihenPluginSetting_Bool, 1, 0, 1, 1, {0, 0, 0} },
    { "scale",   "Scale",   KaihenPluginSetting_Int, 100, 50, 200, 10, {0, 0, 0} },
};
static u8 g_seen_in_table = 0xFF;
static Result g_apply_result = 0;

static Result apply(void* context, const KaihenPluginSetting* setting) {
    (void)context;
    for (size_t i = 0; i < sizeof(g_settings) / sizeof(g_settings[0]); i++) {
        if (strcmp(g_settings[i].key, setting->key) == 0)
            g_seen_in_table = g_settings[i].value;
    }
    return g_apply_result;
}

static Result set(const char* key, u8 value) {
    KaihenPluginSettingsTable table = {
        .name = "test", .settings = g_settings, .count = 2, .apply = apply,
    };
    KaihenPluginSettingRequest request;
    memset(&request, 0, sizeof(request));
    strncpy(request.key, key, sizeof(request.key) - 1);
    request.value = value;
    u8 output[KAIHEN_PLUGIN_MESSAGE_SIZE];
    size_t output_size = 0;
    return kaihenPluginSettingsHandle(&table, KaihenPluginSettingsCommand_SetSetting,
                                      &request, sizeof(request), output, &output_size);
}

int main(void) {
    assert(set("enabled", 0) == 0);
    assert(g_seen_in_table == 0);
    assert(g_settings[0].value == 0);

    assert(set("scale", 137) == 0);
    assert(g_seen_in_table == 130);
    assert(g_settings[1].value == 130);

    g_apply_result = MAKERESULT(Module_Libnx, LibnxError_IoError);
    assert(set("enabled", 1) == g_apply_result);
    assert(g_seen_in_table == 1);
    assert(g_settings[0].value == 0);

    puts("plugin_settings: OK");
    return 0;
}
