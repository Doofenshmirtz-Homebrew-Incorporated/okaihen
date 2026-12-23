/* SPDX-License-Identifier: ISC
 * Minimal smoke-test .nro plugin hosted by plugin-host.nso.
 * Demonstrates KAIHEN_DEFINE_NRO_PLUGIN, Ping IPC (cmd 0 -> "ECHO" + count + arg),
 * live hbmenu Settings -> Plugins toggle, and clean unload/hot-reload.
 */
#include <string.h>
#include <kaihen/plugin_nro.h>
#include <kaihen/plugin_settings.h>

typedef struct {
    const KaihenHostApi* host;
    u32 ping_count;
} EchoState;

static EchoState g_echo = {0};

static KaihenPluginSetting g_settings[] = {
    {
        .key   = "enabled",
        .label = "Enable echo IPC",
        .type  = KaihenPluginSetting_Bool,
        .value = 1,
        .min   = 0,
        .max   = 1,
        .step  = 1,
    },
};

static Result echo_apply_setting(void* ctx, const KaihenPluginSetting* setting) {
    EchoState* st = (EchoState*)ctx;
    if (st && st->host && st->host->settings_write && setting) {
        u8 v = setting->value ? 1u : 0u;
        return st->host->settings_write("echo", &v, 1);
    }
    return 0;
}

static const KaihenPluginSettingsTable g_settings_table = {
    .name     = "Echo (.nro)",
    .settings = g_settings,
    .count    = 1,
    .apply    = echo_apply_setting,
    .context  = &g_echo,
};

static Result echo_init(const KaihenHostApi* host, void** out_ctx) {
    memset(&g_echo, 0, sizeof(g_echo));
    g_echo.host = host;
    g_settings[0].value = 1;
    if (host->settings_read) {
        u8 v = 1;
        size_t rd = 0;
        if (R_SUCCEEDED(host->settings_read("echo", &v, 1, &rd)) && rd == 1)
            g_settings[0].value = v ? 1u : 0u;
    }
    if (host->log)
        host->log("echo", "initialized");
    *out_ctx = &g_echo;
    return 0;
}

static void echo_shutdown(void* ctx) {
    EchoState* st = (EchoState*)ctx;
    if (st && st->host && st->host->log)
        st->host->log("echo", "shutdown");
}

static Result echo_handle_cmd(u32 cmd_id, const void* input, size_t input_size,
                              void* output, size_t* output_size,
                              PluginServiceBuffers* buffers, void* ctx) {
    (void)buffers;
    EchoState* st = (EchoState*)ctx;
    if (cmd_id == KaihenPluginSettingsCommand_GetInfo ||
        cmd_id == KaihenPluginSettingsCommand_GetSetting ||
        cmd_id == KaihenPluginSettingsCommand_SetSetting) {
        return kaihenPluginSettingsHandle(&g_settings_table, cmd_id, input,
                                          input_size, output, output_size);
    }

    if (cmd_id == 0) { /* Ping */
        if (!g_settings[0].value)
            return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
        st->ping_count++;
        u32 arg = 0;
        if (input && input_size >= sizeof(u32))
            memcpy(&arg, input, sizeof(u32));
        struct {
            u32 magic;
            u32 count;
            u32 echoed;
        } reply = {0x4F484345u /* "ECHO" */, st->ping_count, arg};
        memcpy(output, &reply, sizeof(reply));
        *output_size = sizeof(reply);
        return 0;
    }
    return KAIHEN_RESULT_UNKNOWN_COMMAND;
}

KAIHEN_DEFINE_NRO_PLUGIN("echo", echo_init, echo_shutdown, echo_handle_cmd, NULL)
