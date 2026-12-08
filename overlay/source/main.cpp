// SPDX-License-Identifier: GPL-2.0-only
// Resident kaiHEN built-in global overlay daemon (/kaihen/bin/overlay/main).
// Published as plugin service "kaihen-overlay":
//   - Always active when kaiHEN starts (Switch 2 VI2 1280x720 RGBA8888 overlay)
//   - PlayStation-style toast notification queue (boot, app launch, custom API)
//   - App / module registration & live HUD status badges
//   - Embedded Ultrahand-Overlay + Switch 1 .ovl compat loader (L+D-Down+R3 / D-Right+ZR)
#include "hw_monitor.hpp"
#include "ovl_host.hpp"
#include "toast_manager.hpp"
#include "toast_renderer.hpp"
#include "vi2_surface.hpp"
#include "ovlloader_ipc.h"

#include <kaihen/overlay.h>
#include <kaihen/plugin.h>
#include <kaihen/plugin_settings.h>
#include <switch.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
u32 __nx_applet_type = AppletType_None;
size_t __nx_heap_size = 0xC00000; // 12 MiB (7 MiB VI2 FB + 5 MiB Ultrahand/.ovl headroom)
extern char* fake_heap_start;
extern char* fake_heap_end;

void __libnx_initheap(void) {
    void* addr = nullptr;
    size_t size = __nx_heap_size;
    Result rc = svcSetHeapSize(&addr, size);
    if (R_FAILED(rc) && size > 0xB00000) {
        size = 0xB00000;
        rc = svcSetHeapSize(&addr, size);
    }
    if (R_FAILED(rc) && size > 0xA00000) {
        size = 0xA00000;
        rc = svcSetHeapSize(&addr, size);
    }
    if (R_FAILED(rc) && size > 0x900000) {
        size = 0x900000;
        rc = svcSetHeapSize(&addr, size);
    }
    if (R_FAILED(rc))
        diagAbortWithResult(MAKERESULT(Module_Libnx, LibnxError_HeapAllocFailed));
    fake_heap_start = static_cast<char*>(addr);
    fake_heap_end   = static_cast<char*>(addr) + size;
}

void __appInit(void) {}
void __appExit(void) {}
}

namespace {

constexpr const char* kLogPath = "/kaihen/logs/kaihen-overlay.log";
/// The settings table's values, one "key=value" line each
/// (/kaihen/config/<plugin_name>.cfg, as in plugin_nro.h).
constexpr const char* kConfigDir  = "/kaihen/config";
constexpr const char* kConfigPath = "/kaihen/config/" KAIHEN_OVERLAY_PLUGIN_NAME ".cfg";
constexpr size_t kConfigMaxSize = 512;

enum SettingIndex {
    Set_Enabled       = 0,
    Set_HwMonitor     = 1,
    Set_Notifications = 2,
    Set_OvlLoader     = 3,
    Set_Logging       = 4,
    Set_HhTransform   = 5,
    Set_GlobalToasts  = 6,
    Set_Count         = 7,
};

struct OverlayContext {
    Mutex lock{};
    FsFileSystem sd{};
    bool sd_ok     = false;
    bool hid_ok    = false;
    bool hidsys_ok = false;
    Event home_event{};
    bool home_event_ok = false;

    kaihen::overlay::Vi2Surface   surface{};
    kaihen::overlay::HwMonitor    hw_mon{};
    kaihen::overlay::HwTelemetry  hw_tel{};
    kaihen::overlay::ToastManager toasts{};
    bool                          hook_active = false;
    u64                           last_hook_tick = 0;

    // Toast panel for the in-game hook (OvlLoaderCmd_GetToastFrame), guarded
    // by lock. toast_frame_w == 0 means no toasts.
    u32                           toast_frame_seq = 0;
    u16                           toast_frame_w = 0;
    u16                           toast_frame_h = 0;

    KaihenPluginSetting settings[Set_Count] = {
        { "enabled",       "Enable Global Overlay",   KaihenPluginSetting_Bool, 1, 0, 1, 1, {0, 0, 0} },
        { "hw_monitor",    "Hardware Monitor",        KaihenPluginSetting_Bool, 0, 0, 1, 1, {0, 0, 0} },
        { "notifications", "Notifications (may crash)", KaihenPluginSetting_Bool, 0, 0, 1, 1, {0, 0, 0} },
        { "ovlloader",     "Ultrahand (may crash)",   KaihenPluginSetting_Bool, 0, 0, 1, 1, {0, 0, 0} },
        { "logging",       "Write Overlay Log",       KaihenPluginSetting_Bool, 0, 0, 1, 1, {0, 0, 0} },
        // Temporary, to find on hardware which vi2:m2 525 transform undoes
        // the handheld mirror: 0 mirrors the frame in software instead.
        { "hh_transform",  "Handheld Transform (test)", KaihenPluginSetting_Int, 0, 0, 3, 1, {0, 0, 0} },
        // Shows toasts over unhooked games by taking the screens for a few
        // seconds: see the toast burst in the main loop.
        { "global_toasts", "Global Toasts (may crash)", KaihenPluginSetting_Bool, 0, 0, 1, 1, {0, 0, 0} },
    };
    KaihenPluginSettingsTable settings_table{};
};

char g_fs_path[FS_MAX_PATH];
uint16_t g_toast_frame[OVLLOADER_TOAST_MAX_PIXELS];       // guarded by ctx.lock
uint32_t g_toast_render_tmp[OVLLOADER_TOAST_MAX_PIXELS];  // main loop only
kaihen::overlay::AppRegistration g_list_apps_tmp[kaihen::overlay::kMaxRegisteredApps];
u64    g_blocked_aruids[32];
size_t g_blocked_aruid_count = 0;

Result hidsysSetAruidInput(bool permit, u64 aruid) {
    const struct {
        u8  permit;
        u8  pad[7];
        u64 aruid;
    } in = { static_cast<u8>(permit ? 1 : 0), {0, 0, 0, 0, 0, 0, 0}, aruid };
    return serviceDispatchIn(hidsysGetServiceSession(), 503, in);
}

void setBackgroundInputBlocked(bool hidsys_ok, bool block) {
    if (!hidsys_ok)
        return;
    if (!block) {
        for (size_t i = 0; i < g_blocked_aruid_count; ++i) {
            if (g_blocked_aruids[i] != 0)
                (void)hidsysSetAruidInput(true, g_blocked_aruids[i]);
        }
        g_blocked_aruid_count = 0;
        if (R_SUCCEEDED(pmdmntInitialize())) {
            u64 pid = 0;
            if (R_SUCCEEDED(pmdmntGetApplicationProcessId(&pid)) && pid != 0)
                (void)hidsysSetAruidInput(true, pid);
            pid = 0;
            if (R_SUCCEEDED(pmdmntGetProcessId(&pid, 0x0400000000001000ULL)) && pid != 0)
                (void)hidsysSetAruidInput(true, pid);
            pmdmntExit();
        }
        (void)hidsysSetAruidInput(true, 0);
        return;
    }

    g_blocked_aruid_count = 0;
    auto blockPid = [](u64 pid) {
        if (pid == 0)
            return;
        for (size_t i = 0; i < g_blocked_aruid_count; ++i) {
            if (g_blocked_aruids[i] == pid)
                return;
        }
        if (g_blocked_aruid_count < (sizeof(g_blocked_aruids) / sizeof(g_blocked_aruids[0])))
            g_blocked_aruids[g_blocked_aruid_count++] = pid;
        (void)hidsysSetAruidInput(false, pid);
    };

    if (R_SUCCEEDED(pmdmntInitialize())) {
        u64 app_pid = 0;
        if (R_SUCCEEDED(pmdmntGetApplicationProcessId(&app_pid)) && app_pid != 0)
            blockPid(app_pid);

        // Switch 2 native system/library applets (0400000000001000..1025 + 1042)
        for (u64 tid = 0x0400000000001000ULL; tid <= 0x0400000000001025ULL; ++tid) {
            u64 pid = 0;
            if (R_SUCCEEDED(pmdmntGetProcessId(&pid, tid)) && pid != 0)
                blockPid(pid);
        }
        {
            u64 pid = 0;
            if (R_SUCCEEDED(pmdmntGetProcessId(&pid, 0x0400000000001042ULL)) && pid != 0)
                blockPid(pid);
        }
        // Switch 1 compat applets (0100000000001000..1020)
        for (u64 tid = 0x0100000000001000ULL; tid <= 0x0100000000001020ULL; ++tid) {
            u64 pid = 0;
            if (R_SUCCEEDED(pmdmntGetProcessId(&pid, tid)) && pid != 0)
                blockPid(pid);
        }
        pmdmntExit();
    }
    // Keep ARUID 0 (overlay) enabled for HID input.
    (void)hidsysSetAruidInput(true, 0);
}

bool initOverlayHid() {
    if (R_FAILED(hidInitialize()))
        return false;
    constexpr u32 kNativeNpadRevision = 5;
    const u32 styles = HidNpadStyleSet_NpadStandard | HidNpadStyleTag_NpadSystemExt;
    const HidNpadIdType ids[] = {
        HidNpadIdType_No1, HidNpadIdType_No2, HidNpadIdType_No3,
        HidNpadIdType_No4, HidNpadIdType_No5, HidNpadIdType_No6,
        HidNpadIdType_No7, HidNpadIdType_No8, HidNpadIdType_Handheld,
    };
    if (R_FAILED(hidActivateNpadWithRevision(kNativeNpadRevision)) ||
        R_FAILED(hidSetSupportedNpadStyleSet(styles)) ||
        R_FAILED(hidSetSupportedNpadIdType(ids, sizeof(ids) / sizeof(ids[0])))) {
        hidExit();
        return false;
    }
    return true;
}

uint64_t nowMs() {
    return armTicksToNs(armGetSystemTick()) / 1000000ULL;
}

void logLine(OverlayContext* ctx, const char* line) {
    if (!ctx || !ctx->sd_ok || !line || ctx->settings[Set_Logging].value == 0)
        return;
    std::memset(g_fs_path, 0, sizeof(g_fs_path));
    std::strncpy(g_fs_path, "/kaihen/logs", sizeof(g_fs_path) - 1);
    (void)fsFsCreateDirectory(&ctx->sd, g_fs_path);

    std::memset(g_fs_path, 0, sizeof(g_fs_path));
    std::strncpy(g_fs_path, kLogPath, sizeof(g_fs_path) - 1);
    FsFile f{};
    Result rc = fsFsOpenFile(&ctx->sd, g_fs_path, FsOpenMode_Write | FsOpenMode_Append, &f);
    if (R_FAILED(rc)) {
        (void)fsFsCreateFile(&ctx->sd, g_fs_path, 0, 0);
        rc = fsFsOpenFile(&ctx->sd, g_fs_path, FsOpenMode_Write | FsOpenMode_Append, &f);
    }
    if (R_FAILED(rc))
        return;
    s64 sz = 0;
    (void)fsFileGetSize(&f, &sz);
    const size_t len = std::strlen(line);
    (void)fsFileWrite(&f, sz, line, len, FsWriteOption_Flush);
    fsFileClose(&f);
}

/// Temporary probe (Documentation/Research: OVLN system notifications): can
/// this plugin open PSC's ovln:snd and create a sender for the Overlay
/// applet's source "overlay"? Sends nothing: it reads the queue count and
/// closes. The result goes to /kaihen/logs/ovln-probe.log every boot.
void probeOvlnSender(OverlayContext* ctx) {
    char text[256];
    Handle h = INVALID_HANDLE;
    const Result rc_sm = smGetServiceOriginal(&h, smEncodeName("ovln:snd"));
    Result rc_open = 0, rc_count = 0;
    u32 count = 0;
    if (R_SUCCEEDED(rc_sm)) {
        Service root{};
        serviceCreate(&root, h);
        const struct {
            char source[16];
            u32  capacity;
            u32  padding;
        } in = { "overlay", 1, 0 };
        static_assert(sizeof(in) == 24, "ovln:snd command 0 takes 24 bytes");
        Service sender{};
        rc_open = serviceDispatchIn(&root, 0, in,
            .out_num_objects = 1,
            .out_objects = &sender,
        );
        if (R_SUCCEEDED(rc_open)) {
            rc_count = serviceDispatchOut(&sender, 1, count);
            serviceClose(&sender);
        }
        serviceClose(&root);
    }
    const int n = std::snprintf(text, sizeof(text),
        "ovln:snd sm=0x%08x\nsender(source=overlay, capacity=1)=0x%08x\n"
        "queue count rc=0x%08x count=%u\n",
        rc_sm, rc_open, rc_count, count);
    if (!ctx->sd_ok || n <= 0)
        return;
    (void)fsFsCreateDirectory(&ctx->sd, "/kaihen/logs");
    static const char kProbePath[] = "/kaihen/logs/ovln-probe.log";
    (void)fsFsDeleteFile(&ctx->sd, kProbePath);
    (void)fsFsCreateFile(&ctx->sd, kProbePath, n, 0);
    FsFile f{};
    if (R_SUCCEEDED(fsFsOpenFile(&ctx->sd, kProbePath, FsOpenMode_Write, &f))) {
        (void)fsFileWrite(&f, 0, text, static_cast<size_t>(n), FsWriteOption_Flush);
        fsFileClose(&f);
    }
}

void pollHid(bool hid_ok, u64* out_btns, s32* out_lx, s32* out_ly, s32* out_rx, s32* out_ry) {
    u64 btns = 0;
    s32 lx = 0, ly = 0, rx = 0, ry = 0;
    if (hid_ok) {
        constexpr HidNpadIdType ids[] = {
            HidNpadIdType_No1, HidNpadIdType_No2, HidNpadIdType_No3,
            HidNpadIdType_No4, HidNpadIdType_No5, HidNpadIdType_No6,
            HidNpadIdType_No7, HidNpadIdType_No8, HidNpadIdType_Handheld,
        };
        for (HidNpadIdType id : ids) {
            HidNpadSystemExtState st{};
            if (hidGetNpadStatesSystemExt(id, &st, 1) == 1 &&
                (st.attributes & HidNpadAttribute_IsConnected)) {
                btns |= st.buttons;
                if (st.analog_stick_l.x || st.analog_stick_l.y) { lx = st.analog_stick_l.x; ly = st.analog_stick_l.y; }
                if (st.analog_stick_r.x || st.analog_stick_r.y) { rx = st.analog_stick_r.x; ry = st.analog_stick_r.y; }
                continue;
            }
            if (id == HidNpadIdType_Handheld) {
                HidNpadHandheldState hh{};
                if (hidGetNpadStatesHandheld(id, &hh, 1) == 1 &&
                    (hh.attributes & HidNpadAttribute_IsConnected)) {
                    btns |= hh.buttons;
                    if (hh.analog_stick_l.x || hh.analog_stick_l.y) { lx = hh.analog_stick_l.x; ly = hh.analog_stick_l.y; }
                    if (hh.analog_stick_r.x || hh.analog_stick_r.y) { rx = hh.analog_stick_r.x; ry = hh.analog_stick_r.y; }
                }
            } else {
                HidNpadFullKeyState fk{};
                if (hidGetNpadStatesFullKey(id, &fk, 1) == 1 &&
                    (fk.attributes & HidNpadAttribute_IsConnected)) {
                    btns |= fk.buttons;
                    if (fk.analog_stick_l.x || fk.analog_stick_l.y) { lx = fk.analog_stick_l.x; ly = fk.analog_stick_l.y; }
                    if (fk.analog_stick_r.x || fk.analog_stick_r.y) { rx = fk.analog_stick_r.x; ry = fk.analog_stick_r.y; }
                } else {
                    HidNpadJoyDualState jd{};
                    if (hidGetNpadStatesJoyDual(id, &jd, 1) == 1 &&
                        (jd.attributes & HidNpadAttribute_IsConnected)) {
                        btns |= jd.buttons;
                        if (jd.analog_stick_l.x || jd.analog_stick_l.y) { lx = jd.analog_stick_l.x; ly = jd.analog_stick_l.y; }
                        if (jd.analog_stick_r.x || jd.analog_stick_r.y) { rx = jd.analog_stick_r.x; ry = jd.analog_stick_r.y; }
                    }
                }
            }
        }
    }
    if (out_btns) *out_btns = btns;
    if (out_lx)   *out_lx   = lx;
    if (out_ly)   *out_ly   = ly;
    if (out_rx)   *out_rx   = rx;
    if (out_ry)   *out_ry   = ry;
}

/// Applies the saved values over the compiled defaults. A missing file, an
/// unknown key or a value that does not parse keeps the default.
void loadSettings(OverlayContext* ctx) {
    if (!ctx->sd_ok)
        return;
    static char path[FS_MAX_PATH];
    std::memset(path, 0, sizeof(path));
    std::strncpy(path, kConfigPath, sizeof(path) - 1);
    FsFile f{};
    if (R_FAILED(fsFsOpenFile(&ctx->sd, path, FsOpenMode_Read, &f)))
        return;
    static char text[kConfigMaxSize + 1];
    u64 count = 0;
    const Result rc = fsFileRead(&f, 0, text, kConfigMaxSize, FsReadOption_None, &count);
    fsFileClose(&f);
    if (R_FAILED(rc))
        return;
    text[count] = '\0';

    for (char* line = text; line && *line;) {
        char* next = std::strchr(line, '\n');
        if (next)
            *next++ = '\0';
        char* eq = std::strchr(line, '=');
        if (eq) {
            *eq = '\0';
            char* end = nullptr;
            const unsigned long value = std::strtoul(eq + 1, &end, 10);
            const bool parsed = end != eq + 1 && (*end == '\0' || *end == '\r');
            for (KaihenPluginSetting& setting : ctx->settings) {
                if (!parsed || std::strcmp(setting.key, line) != 0)
                    continue;
                if (value >= setting.min && value <= setting.max)
                    setting.value = static_cast<u8>(value);
                break;
            }
        }
        line = next;
    }
}

/// Writes every value of the table. The caller holds ctx->lock.
Result saveSettings(OverlayContext* ctx) {
    if (!ctx->sd_ok)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    static char text[kConfigMaxSize];
    size_t length = 0;
    for (const KaihenPluginSetting& setting : ctx->settings) {
        const int n = std::snprintf(text + length, sizeof(text) - length, "%s=%u\n",
                                    setting.key, static_cast<unsigned>(setting.value));
        if (n < 0 || static_cast<size_t>(n) >= sizeof(text) - length)
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        length += static_cast<size_t>(n);
    }

    static char path[FS_MAX_PATH];
    std::memset(path, 0, sizeof(path));
    std::strncpy(path, kConfigDir, sizeof(path) - 1);
    (void)fsFsCreateDirectory(&ctx->sd, path);
    std::memset(path, 0, sizeof(path));
    std::strncpy(path, kConfigPath, sizeof(path) - 1);

    FsFile f{};
    Result rc = fsFsOpenFile(&ctx->sd, path, FsOpenMode_Write, &f);
    if (R_FAILED(rc)) {
        (void)fsFsCreateFile(&ctx->sd, path, 0, 0);
        rc = fsFsOpenFile(&ctx->sd, path, FsOpenMode_Write, &f);
    }
    if (R_FAILED(rc))
        return rc;
    rc = fsFileSetSize(&f, static_cast<s64>(length));
    if (R_SUCCEEDED(rc))
        rc = fsFileWrite(&f, 0, text, length, FsWriteOption_Flush);
    fsFileClose(&f);
    return rc;
}

/// kaihenPluginSettingsHandle has already stored the new value, and restores
/// the old one if this fails.
Result onSettingChanged(void* context, const KaihenPluginSetting* setting) {
    auto* ctx = static_cast<OverlayContext*>(context);
    if (!ctx || !setting) return 0;
    mutexLock(&ctx->lock);
    const Result rc = saveSettings(ctx);
    if (R_SUCCEEDED(rc) && std::strcmp(setting->key, "notifications") == 0)
        ctx->toasts.setNotificationsEnabled(setting->value != 0);
    mutexUnlock(&ctx->lock);
    return rc;
}

Result handleCommand(u32 command_id, const void* input, size_t input_size,
                     void* output, size_t* output_size,
                     PluginServiceBuffers* buffers, void* user) {
    auto* ctx = static_cast<OverlayContext*>(user);
    if (!ctx)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);

    // 1. Standard kaiHEN Plugin Settings (hbmenu live toggles).
    if (command_id == KaihenPluginSettingsCommand_GetInfo ||
        command_id == KaihenPluginSettingsCommand_GetSetting ||
        command_id == KaihenPluginSettingsCommand_SetSetting) {
        return kaihenPluginSettingsHandle(&ctx->settings_table, command_id,
                                          input, input_size, output, output_size);
    }

    // 2. OvlLoader commands (30..33).
    if (command_id >= KaihenOverlayCmd_OvlGetState &&
        command_id <= KaihenOverlayCmd_OvlSetVisible) {
        return kaihen::overlay::ovlHostHandleCommand(command_id, input, input_size,
                                                     output, output_size, buffers);
    }

    switch (command_id) {
    case KaihenOverlayCmd_OvlGetToastFrame: {
        u32 last_seq = 0;
        if (input && input_size >= sizeof(last_seq))
            std::memcpy(&last_seq, input, sizeof(last_seq));
        OvlFrameReply rep{};
        rep.format = OvlFbFormat_RGBA4444;
        mutexLock(&ctx->lock);
        rep.frame_seq = ctx->toast_frame_seq;
        rep.width     = ctx->toast_frame_w;
        rep.height    = ctx->toast_frame_h;
        rep.byte_size = static_cast<u32>(rep.width) * rep.height * 2u;
        if (rep.width != 0 && rep.frame_seq != last_seq && buffers && buffers->recv_buf &&
            buffers->recv_buf_size >= rep.byte_size) {
            std::memcpy(buffers->recv_buf, g_toast_frame, rep.byte_size);
            rep.copied = 1;
        }
        mutexUnlock(&ctx->lock);
        std::memcpy(output, &rep, sizeof(rep));
        *output_size = sizeof(rep);
        return 0;
    }
    case KaihenOverlayCmd_GetStatus: {
        KaihenOverlayStatus st{};
        st.api_version = KAIHEN_OVERLAY_API_VERSION;
        mutexLock(&ctx->lock);
        st.vi2_ready             = ctx->surface.isReady() ? 1 : 0;
        st.route_active          = ctx->surface.isRouteEnabled() ? 1 : 0;
        st.notifications_enabled = ctx->toasts.notificationsEnabled() ? 1 : 0;
        st.active_toast_count    = static_cast<u32>(ctx->toasts.activeToastCount());
        st.registered_app_count  = static_cast<u32>(ctx->toasts.registeredAppCount());
        mutexUnlock(&ctx->lock);
        st.ovl_active = kaihen::overlay::ovlHostIsVisible() ? 1 : 0;
        kaihen::overlay::ovlHostGetCurrentName(st.current_ovl, sizeof(st.current_ovl));
        std::memcpy(output, &st, sizeof(st));
        *output_size = sizeof(st);
        return 0;
    }
    case KaihenOverlayCmd_PushNotification: {
        if (!buffers || !buffers->send_buf || buffers->send_buf_size < sizeof(KaihenOverlayToast))
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        KaihenOverlayToast wire{};
        std::memcpy(&wire, buffers->send_buf, sizeof(wire));

        kaihen::overlay::ToastRequest req{};
        req.style       = static_cast<kaihen::overlay::ToastStyle>(wire.style);
        req.duration_ms = wire.duration_ms;
        req.accent_rgba = wire.accent_rgba;
        std::memcpy(req.title, wire.title, sizeof(req.title));
        req.title[sizeof(req.title) - 1] = '\0';
        std::memcpy(req.body, wire.body, sizeof(req.body));
        req.body[sizeof(req.body) - 1] = '\0';
        std::memcpy(req.source, wire.source_app, sizeof(req.source));
        req.source[sizeof(req.source) - 1] = '\0';

        mutexLock(&ctx->lock);
        const u32 id = ctx->toasts.pushToast(req, nowMs());
        mutexUnlock(&ctx->lock);

        std::memcpy(output, &id, sizeof(id));
        *output_size = sizeof(id);
        return 0;
    }
    case KaihenOverlayCmd_DismissNotification: {
        u32 toast_id = 0;
        if (input && input_size >= sizeof(toast_id))
            std::memcpy(&toast_id, input, sizeof(toast_id));
        mutexLock(&ctx->lock);
        ctx->toasts.dismissToast(toast_id);
        mutexUnlock(&ctx->lock);
        *output_size = 0;
        return 0;
    }
    case KaihenOverlayCmd_SetNotificationsEnabled: {
        if (!input || input_size < sizeof(u8))
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        const bool en = static_cast<const u8*>(input)[0] != 0;
        mutexLock(&ctx->lock);
        ctx->settings[Set_Notifications].value = en ? 1 : 0;
        ctx->toasts.setNotificationsEnabled(en);
        (void)saveSettings(ctx);
        mutexUnlock(&ctx->lock);
        *output_size = 0;
        return 0;
    }
    case KaihenOverlayCmd_RegisterApp: {
        if (!buffers || !buffers->send_buf || buffers->send_buf_size < sizeof(KaihenOverlayAppDesc))
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        KaihenOverlayAppDesc desc{};
        std::memcpy(&desc, buffers->send_buf, sizeof(desc));
        desc.id[sizeof(desc.id) - 1] = '\0';
        desc.display_name[sizeof(desc.display_name) - 1] = '\0';
        desc.badge_text[sizeof(desc.badge_text) - 1] = '\0';
        desc.ovl_path[sizeof(desc.ovl_path) - 1] = '\0';

        mutexLock(&ctx->lock);
        const u32 handle = ctx->toasts.registerApp(desc.id, desc.display_name,
                                                   desc.badge_text, desc.ovl_path,
                                                   desc.accent_rgba, desc.flags, nowMs());
        mutexUnlock(&ctx->lock);

        std::memcpy(output, &handle, sizeof(handle));
        *output_size = sizeof(handle);
        return handle ? 0 : MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }
    case KaihenOverlayCmd_UnregisterApp: {
        if (!input || input_size < sizeof(u32))
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        u32 handle = 0;
        std::memcpy(&handle, input, sizeof(handle));
        mutexLock(&ctx->lock);
        const bool ok = ctx->toasts.unregisterApp(handle);
        mutexUnlock(&ctx->lock);
        *output_size = 0;
        return ok ? 0 : MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }
    case KaihenOverlayCmd_UpdateAppStatus: {
        if (!buffers || !buffers->send_buf || buffers->send_buf_size < sizeof(KaihenOverlayAppStatusUpdate))
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        KaihenOverlayAppStatusUpdate upd{};
        std::memcpy(&upd, buffers->send_buf, sizeof(upd));
        upd.badge_text[sizeof(upd.badge_text) - 1] = '\0';

        mutexLock(&ctx->lock);
        const bool ok = ctx->toasts.updateAppStatus(upd.app_handle, upd.badge_text,
                                                    upd.accent_rgba, upd.visible != 0);
        mutexUnlock(&ctx->lock);
        *output_size = 0;
        return ok ? 0 : MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }
    case KaihenOverlayCmd_ListApps: {
        u32 start_index = 0;
        if (input && input_size >= sizeof(start_index))
            std::memcpy(&start_index, input, sizeof(start_index));
        u32 count = 0;
        if (buffers && buffers->recv_buf && buffers->recv_buf_size >= sizeof(KaihenOverlayAppInfo)) {
            const size_t max_apps = buffers->recv_buf_size / sizeof(KaihenOverlayAppInfo);
            const size_t cap = max_apps < kaihen::overlay::kMaxRegisteredApps
                                   ? max_apps
                                   : kaihen::overlay::kMaxRegisteredApps;
            mutexLock(&ctx->lock);
            const size_t n = ctx->toasts.listApps(start_index, g_list_apps_tmp, cap);
            auto* out_arr = static_cast<KaihenOverlayAppInfo*>(buffers->recv_buf);
            for (size_t i = 0; i < n; ++i) {
                KaihenOverlayAppInfo info{};
                info.app_handle    = g_list_apps_tmp[i].handle;
                info.accent_rgba   = g_list_apps_tmp[i].accent_rgba;
                info.flags         = g_list_apps_tmp[i].flags;
                info.badge_visible = g_list_apps_tmp[i].badge_visible ? 1 : 0;
                std::memcpy(info.id, g_list_apps_tmp[i].id, sizeof(info.id));
                std::memcpy(info.display_name, g_list_apps_tmp[i].display_name, sizeof(info.display_name));
                std::memcpy(info.badge_text, g_list_apps_tmp[i].badge_text, sizeof(info.badge_text));
                std::memcpy(info.ovl_path, g_list_apps_tmp[i].ovl_path, sizeof(info.ovl_path));
                out_arr[i] = info;
            }
            mutexUnlock(&ctx->lock);
            count = static_cast<u32>(n);
        }
        std::memcpy(output, &count, sizeof(count));
        *output_size = sizeof(count);
        return 0;
    }
    case KaihenOverlayCmd_SetHookActive: {
        if (!input || input_size < sizeof(u8))
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        const bool active = static_cast<const u8*>(input)[0] != 0;
        mutexLock(&ctx->lock);
        ctx->hook_active = active;
        ctx->last_hook_tick = active ? armGetSystemTick() : 0;
        mutexUnlock(&ctx->lock);
        *output_size = 0;
        return 0;
    }
    default:
        return KAIHEN_RESULT_UNKNOWN_COMMAND;
    }
}

} // namespace

int main(void) {
    Handle ready_event = INVALID_HANDLE;
    Handle control_session = INVALID_HANDLE;
    Result rc = pluginRuntimeInitializeWithService(&ready_event, &control_session);
    if (R_FAILED(rc))
        return static_cast<int>(rc);

    static OverlayContext ctx{};
    mutexInit(&ctx.lock);

    ctx.settings_table.name     = "kaiHEN Overlay";
    ctx.settings_table.settings = ctx.settings;
    ctx.settings_table.count    = Set_Count;
    ctx.settings_table.apply    = onSettingChanged;
    ctx.settings_table.context  = &ctx;

    if (R_SUCCEEDED(setsysInitialize())) {
        SetSysFirmwareVersion fw{};
        if (R_SUCCEEDED(setsysGetFirmwareVersion(&fw)))
            hosversionSet(MAKEHOSVERSION(fw.major, fw.minor, fw.micro));
        setsysExit();
    }

    if (R_SUCCEEDED(fsInitialize())) {
        if (R_SUCCEEDED(fsOpenSdCardFileSystem(&ctx.sd)))
            ctx.sd_ok = true;
    }
    // __appInit above is empty, so libnx never mounted sdmc:. Ultrahand and
    // the .ovl overlays reach the SD card only through stdio paths
    // ("sdmc:/config/ultrahand/...", stat, mkdir, fopen); without the device
    // they could not create their folders or save their configs.
    const bool sdmc_mounted = ctx.sd_ok && R_SUCCEEDED(fsdevMountSdmc());
    loadSettings(&ctx);
    probeOvlnSender(&ctx);
    ctx.toasts.setNotificationsEnabled(ctx.settings[Set_Notifications].value != 0);
    ctx.hid_ok = initOverlayHid();
    const bool omm_ok = R_SUCCEEDED(ommInitialize());
    if (R_SUCCEEDED(hidsysInitialize())) {
        ctx.hidsys_ok = true;
        (void)hidsysActivateHomeButton();
        if (R_SUCCEEDED(hidsysAcquireHomeButtonEventHandle(&ctx.home_event, true)))
            ctx.home_event_ok = true;
    }

    auto logger_cb = [](void* user, const char* line) {
        logLine(static_cast<OverlayContext*>(user), line);
    };
    kaihen::overlay::ovlHostSetLogger(logger_cb, &ctx);

    PluginService server{};
    rc = pluginServiceStartEx(&server, control_session, handleCommand, &ctx);
    if (R_FAILED(rc)) {
        if (ctx.hid_ok) hidExit();
        if (sdmc_mounted) fsdevUnmountAll();
        if (ctx.sd_ok) { fsFsClose(&ctx.sd); fsExit(); }
        pluginRuntimeExit();
        return static_cast<int>(rc);
    }

    Handle exit_event = INVALID_HANDLE;
    (void)pluginServiceAcceptExit(&server, &exit_event);

    // Signal ready promptly so bootstrap never stalls; VI2 init starts immediately.
    svcSignalEvent(ready_event);

    auto pushBootToast = [&](uint32_t duration_ms) {
        kaihen::overlay::ToastRequest boot_toast{};
        boot_toast.style       = kaihen::overlay::ToastStyle::AppLaunch;
        boot_toast.duration_ms = duration_ms;
        std::strncpy(boot_toast.title, "kaiHEN Injected", sizeof(boot_toast.title) - 1);
        std::strncpy(boot_toast.body, "Overlay & OvlLoader active", sizeof(boot_toast.body) - 1);
        std::strncpy(boot_toast.source, "kaihen", sizeof(boot_toast.source) - 1);
        mutexLock(&ctx.lock);
        ctx.toasts.pushToast(boot_toast, nowMs());
        mutexUnlock(&ctx.lock);
    };

    bool boot_toast_sent = false;
    uint64_t next_vi_retry_ms   = 0;
    uint64_t next_hw_sample_ms  = 0;
    uint64_t next_s0_refresh_ms = 0;
    if (R_SUCCEEDED(ctx.surface.initialize(logger_cb, &ctx))) {
        pushBootToast(4000);
        boot_toast_sent = true;
    } else {
        next_vi_retry_ms = nowMs() + 500;
    }

    bool prev_combo = false;
    bool was_displaying = false;
    bool prev_ovl_visible = false;
    bool prev_has_notifs  = false;
    bool hud_dirty        = true;
    bool prev_home_down   = false;
    // Toast burst state: whether the game (not the Home Menu) is in front,
    // guessed from HOME presses, and when the current burst started.
    bool     game_in_front     = false;
    uint64_t burst_started_ms  = 0;
    bool     burst_spent       = false;
    u64  last_app_pid     = 0;
    uint64_t next_hid_retry_ms      = 0;
    uint64_t next_mode_poll_ms      = 0;
    bool     handheld               = false;
    u32      toast_panel_sig        = 0;
    bool     mirrored               = false;
    uint64_t app_launch_grace_until = 0;
    kaihen::overlay::ActiveToast     toasts_snap[kaihen::overlay::kMaxToasts]{};
    kaihen::overlay::AppRegistration badges_snap[kaihen::overlay::kMaxRegisteredApps]{};

    while (true) {
        const uint64_t t_ms  = nowMs();
        const bool enabled   = ctx.settings[Set_Enabled].value != 0;
        const bool want_hud  = enabled && (ctx.settings[Set_HwMonitor].value != 0);
        const bool allow_ovl = enabled && (ctx.settings[Set_OvlLoader].value != 0);

        if (!ctx.hid_ok && t_ms >= next_hid_retry_ms) {
            ctx.hid_ok = initOverlayHid();
            next_hid_retry_ms = t_ms + 500;
        }

        if (enabled && !ctx.surface.isReady() && t_ms >= next_vi_retry_ms) {
            if (R_SUCCEEDED(ctx.surface.initialize(logger_cb, &ctx))) {
                if (!boot_toast_sent) {
                    pushBootToast(4000);
                    boot_toast_sent = true;
                }
                hud_dirty = true;
            } else {
                next_vi_retry_ms = t_ms + 500;
            }
        }

        // HOME closes the Ultrahand menu, which turns our vi2:m2 route off and
        // gives every screen back to adraw, so the system's own HOME handling
        // shows the Home Menu. Re-routing screen0 to a guessed Home Menu
        // client instead showed black and left the menu over it.
        bool home_edge = false;
        if (ctx.hidsys_ok) {
            if (ctx.home_event_ok)
                (void)eventWait(&ctx.home_event, 0);
            HidHomeButtonState hb{};
            if (hidGetHomeButtonStates(&hb, 1) == 1) {
                const bool down = (hb.buttons != 0);
                home_edge = down && !prev_home_down;
                prev_home_down = down;
            }
        }
        if (home_edge && kaihen::overlay::ovlHostIsVisible())
            kaihen::overlay::ovlHostPollGlobalInput(0, 0, 0, 0, 0, true);
        // HOME from a game shows the Home Menu; HOME there returns to the game.
        if (home_edge && ctx.surface.hasActiveApp())
            game_in_front = !game_in_front;

        if (ctx.surface.isReady() && t_ms >= next_s0_refresh_ms) {
            const bool route_home = (t_ms < app_launch_grace_until);
            ctx.surface.refreshScreen0(route_home);
            next_s0_refresh_ms = t_ms + 250;
            const u64 cur_app = ctx.surface.activeAppPid();
            if (cur_app != last_app_pid) {
                const u64 prev_app = last_app_pid;
                last_app_pid = cur_app;
                game_in_front = (cur_app != 0); // a game starts in front
                if (prev_app == 0 && cur_app != 0) {
                    // New app launching: let am/adraw own the 1.2s splash->first-frame
                    // handoff so screen0 never flashes black before the app presents.
                    app_launch_grace_until = t_ms + 1200;
                } else {
                    app_launch_grace_until = 0;
                    ctx.surface.refreshScreen0(false);
                }
            }
        }

        // Handheld output shows the overlay's endpoints mirrored, because our
        // vi2:m2 session replaces the transform AM gives adraw. Send a
        // transform with command 525 when one is set, else mirror the frame.
        if (omm_ok && t_ms >= next_mode_poll_ms) {
            OmmOperationMode mode = OmmOperationMode_Console;
            if (R_SUCCEEDED(ommGetOperationMode(&mode)))
                handheld = (mode == OmmOperationMode_Handheld);
            next_mode_poll_ms = t_ms + 500;
        }
        {
            const u32 hh_transform = ctx.settings[Set_HhTransform].value;
            const u32 transform = handheld ? hh_transform : 0;
            const bool mirror = handheld && hh_transform == 0;
            ctx.surface.setEndpointTransform(transform);
            if (mirror != mirrored) {
                mirrored = mirror;
                ctx.surface.setMirrorX(mirror);
                hud_dirty = true;
            }
        }

        if (want_hud) {
            if (!ctx.hw_mon.isInitialized())
                ctx.hw_mon.initialize();
            if (t_ms >= next_hw_sample_ms) {
                ctx.hw_mon.sample(ctx.hw_tel);
                next_hw_sample_ms = t_ms + 500;
                hud_dirty = true;
            }
        } else if (ctx.hw_mon.isInitialized()) {
            ctx.hw_mon.shutdown();
            hud_dirty = true;
        }

        u64 hook_tick = 0;
        bool hook_flag = false;
        mutexLock(&ctx.lock);
        ctx.toasts.tick(t_ms);
        const size_t n_toasts = ctx.toasts.copyActiveToasts(toasts_snap, kaihen::overlay::kMaxToasts);
        const size_t n_badges = ctx.toasts.copyVisibleBadges(badges_snap, kaihen::overlay::kMaxRegisteredApps);
        hook_flag = ctx.hook_active;
        hook_tick = ctx.last_hook_tick;
        mutexUnlock(&ctx.lock);

        // 2.5s holdout prevents loading-screen frame stalls in hooked games from
        // flickering vi2:m2 ON/OFF and flashing black.
        const bool in_game_hook =
            hook_flag && (hook_tick != 0) &&
            (armTicksToNs(armGetSystemTick() - hook_tick) < 2500000000ULL);
        if (allow_ovl && ctx.surface.isReady() && !in_game_hook) {
            u64 btns = 0;
            s32 lx = 0, ly = 0, rx = 0, ry = 0;
            pollHid(ctx.hid_ok, &btns, &lx, &ly, &rx, &ry);
            constexpr u64 kComboTesla = HidNpadButton_L | HidNpadButton_Down | HidNpadButton_StickR;
            constexpr u64 kComboQuick = HidNpadButton_Right | HidNpadButton_ZR;
            const bool combo_now = ((btns & kComboTesla) == kComboTesla) ||
                                   ((btns & kComboQuick) == kComboQuick);
            const bool toggle_edge = combo_now && !prev_combo;
            prev_combo = combo_now;
            kaihen::overlay::ovlHostPollGlobalInput(btns, lx, ly, rx, ry, toggle_edge);
        } else {
            prev_combo = false;
        }

        // A hooked game draws toasts itself from this panel; VI2 stays off there.
        {
            u32 sig = static_cast<u32>(in_game_hook ? n_toasts : 0);
            for (size_t i = 0; in_game_hook && i < n_toasts; ++i)
                sig = sig * 31u + toasts_snap[i].id;
            if (sig != toast_panel_sig) {
                toast_panel_sig = sig;
                uint32_t w = 0, h = 0;
                const bool drawn = in_game_hook && n_toasts > 0 &&
                    kaihen::overlay::renderToastPanel(g_toast_render_tmp, OVLLOADER_TOAST_MAX_W,
                                                      OVLLOADER_TOAST_MAX_H, toasts_snap, n_toasts,
                                                      &w, &h);
                mutexLock(&ctx.lock);
                if (drawn) {
                    for (size_t i = 0; i < static_cast<size_t>(w) * h; ++i) {
                        const uint32_t p = g_toast_render_tmp[i];
                        g_toast_frame[i] = static_cast<uint16_t>(
                            (((p >>  4) & 0xFu))       |   // r
                            (((p >> 12) & 0xFu) << 4)  |   // g
                            (((p >> 20) & 0xFu) << 8)  |   // b
                            (0xFu << 12));                 // opaque
                    }
                }
                ctx.toast_frame_w = drawn ? static_cast<u16>(w) : 0;
                ctx.toast_frame_h = drawn ? static_cast<u16>(h) : 0;
                ++ctx.toast_frame_seq;
                mutexUnlock(&ctx.lock);
            }
        }

        // Keybind only toggles Ultrahand (ovl_visible). Hardware Monitor and
        // notifications stay visible anytime on Home Menu and unhooked games.
        const bool in_launch_grace = (t_ms < app_launch_grace_until);
        const bool ovl_visible  = allow_ovl && !in_game_hook && kaihen::overlay::ovlHostIsVisible();
        const bool hud_visible  = want_hud && !in_game_hook &&
                                  (!ctx.surface.hasActiveApp() || ctx.hidsys_ok);
        const bool has_notifs   = (n_toasts > 0) || (n_badges > 0);
        // Showing anything enables our vi2:m2 session, which overrides adraw's
        // routing of every screen and capture endpoint (System Settings and
        // other applets lose screen0). So the route is on only while the
        // Ultrahand menu is open; the HW monitor and toasts draw inside it.
        //
        // Global Toasts (opt-in) make one exception: while a game without the
        // libinject hook is in front, the route goes on for at most
        // kToastBurstMs so a toast shows over it; screen0 then belongs to the
        // game, the one client known to be right. Screenshots taken meanwhile
        // are blank and an applet opened over the game (keyboard, profile
        // picker) can be hidden. HOME ends the burst at once. Toasts over the
        // Home Menu or applets are not shown.
        constexpr uint64_t kToastBurstMs = 4000;
        if (n_toasts == 0)
            burst_spent = false;
        const bool burst_allowed = ctx.settings[Set_GlobalToasts].value != 0 && n_toasts > 0 &&
                                   !burst_spent && game_in_front && ctx.surface.hasActiveApp() &&
                                   !home_edge;
        if (burst_allowed && burst_started_ms == 0)
            burst_started_ms = t_ms;
        if (!burst_allowed)
            burst_started_ms = 0;
        else if (t_ms - burst_started_ms >= kToastBurstMs) {
            burst_spent      = true; // until these toasts are gone
            burst_started_ms = 0;
        }
        const bool toast_burst = burst_allowed && !burst_spent;
        const bool need_display = enabled && ctx.surface.isReady() && !in_game_hook && !in_launch_grace &&
                                  (ovl_visible || toast_burst);

        const bool ovl_changed = (ovl_visible != prev_ovl_visible);
        if (ovl_changed) {
            setBackgroundInputBlocked(ctx.hidsys_ok, ovl_visible);
            prev_ovl_visible = ovl_visible;
        }

        if (ctx.surface.isReady()) {
            if (need_display) {
                const bool need_redraw = !was_displaying || ovl_visible || has_notifs ||
                                         ovl_changed ||
                                         (has_notifs != prev_has_notifs) ||
                                         hud_dirty;
                if (need_redraw) {
                    uint32_t stride_px = 0;
                    uint32_t* fb = ctx.surface.beginFrame(&stride_px);
                    if (fb) {
                        std::memset(fb, 0, kaihen::overlay::Vi2Surface::kSingleBufBytes);
                        if (ovl_visible) {
                            (void)kaihen::overlay::ovlHostBlitToRgba8888(
                                fb, kaihen::overlay::Vi2Surface::kWidth,
                                kaihen::overlay::Vi2Surface::kHeight, stride_px);
                        }
                        int hud_bottom_y = 0;
                        if (hud_visible) {
                            hud_bottom_y = kaihen::overlay::renderHwMonitor(
                                fb, kaihen::overlay::Vi2Surface::kWidth,
                                kaihen::overlay::Vi2Surface::kHeight, stride_px,
                                ctx.hw_tel);
                        }
                        if (has_notifs) {
                            kaihen::overlay::renderToastsAndBadges(
                                fb, kaihen::overlay::Vi2Surface::kWidth,
                                kaihen::overlay::Vi2Surface::kHeight, stride_px,
                                toasts_snap, n_toasts, badges_snap, n_badges,
                                ovl_visible, hud_bottom_y);
                        }
                        (void)ctx.surface.presentFrame();
                    }
                    hud_dirty = false;
                }
                if (!ctx.surface.isRouteEnabled())
                    ctx.surface.setRouteEnabled(true);
                was_displaying   = true;
                prev_ovl_visible = ovl_visible;
                prev_has_notifs  = has_notifs;
            } else if (was_displaying) {
                // Present one clean transparent frame before disabling the route.
                uint32_t stride_px = 0;
                uint32_t* fb = ctx.surface.beginFrame(&stride_px);
                if (fb) {
                    std::memset(fb, 0, kaihen::overlay::Vi2Surface::kSingleBufBytes);
                    (void)ctx.surface.presentFrame();
                }
                ctx.surface.setRouteEnabled(false);
                was_displaying   = false;
                prev_ovl_visible = false;
                prev_has_notifs  = false;
            }
        }

        // Always poll HID + HOME at 30 Hz when enabled so Ultrahand combo is never missed.
        const s64 sleep_ns = enabled ? 33000000LL : 100000000LL;
        if (exit_event != INVALID_HANDLE) {
            if (svcWaitSynchronizationSingle(exit_event, sleep_ns) != KERNELRESULT(TimedOut))
                break;
        } else {
            svcSleepThread(sleep_ns);
        }
    }

    if (prev_ovl_visible)
        setBackgroundInputBlocked(ctx.hidsys_ok, false);
    ctx.hw_mon.shutdown();
    ctx.surface.shutdown();
    pluginServiceStop(&server);
    kaihen::overlay::ovlHostShutdown();
    if (ctx.home_event_ok) eventClose(&ctx.home_event);
    if (omm_ok) ommExit();
    if (ctx.hidsys_ok) hidsysExit();
    if (ctx.hid_ok) hidExit();
    if (sdmc_mounted) fsdevUnmountAll();
    if (ctx.sd_ok) {
        fsFsClose(&ctx.sd);
        fsExit();
    }
    pluginRuntimeExit();
    return 0;
}
