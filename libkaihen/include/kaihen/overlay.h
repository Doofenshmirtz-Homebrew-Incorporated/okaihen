/* SPDX-License-Identifier: ISC
 * Copyright 2026 kaiHEN contributors
 *
 * Public client API and IPC protocol for kaiHEN's built-in VI2 global overlay,
 * PlayStation-style toast notifications, app registry, and ovlloader runtime.
 *
 * The overlay runs automatically as a resident kaiHEN system plugin named
 * "kaihen-overlay". Any homebrew NRO, plugin, or in-game module can connect
 * via kaihenOverlayOpen() to post custom toast notifications, register itself
 * (with optional live HUD badge or .ovl entry), or drive ovlloader.
 */
#pragma once

#include <string.h>
#include <switch.h>
#ifdef __SWITCH__
#include "../kaihen.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define KAIHEN_OVERLAY_PLUGIN_NAME "kaihen-overlay"
#define KAIHEN_OVERLAY_API_VERSION 1u

#define KAIHEN_OVERLAY_MAX_APPS    16u
#define KAIHEN_OVERLAY_MAX_TOASTS  8u

/* Standard Tesla / libtesla virtual framebuffer dimensions for ovlloader. */
#define KAIHEN_OVL_FB_MAX_W        448u
#define KAIHEN_OVL_FB_MAX_H        720u
#define KAIHEN_OVL_FB_MAX_PIXELS   (KAIHEN_OVL_FB_MAX_W * KAIHEN_OVL_FB_MAX_H)
#define KAIHEN_OVL_FB_MAX_BYTES    (KAIHEN_OVL_FB_MAX_PIXELS * 2u)

typedef enum {
    KaihenOverlayToastStyle_Info        = 0,
    KaihenOverlayToastStyle_Success     = 1,
    KaihenOverlayToastStyle_Warning     = 2,
    KaihenOverlayToastStyle_Error       = 3,
    KaihenOverlayToastStyle_AppLaunch   = 4,
    KaihenOverlayToastStyle_Achievement = 5,
} KaihenOverlayToastStyle;

typedef enum {
    KaihenOverlayAppFlag_None             = 0,
    KaihenOverlayAppFlag_ShowBadge        = BIT(0),
    KaihenOverlayAppFlag_HasOvl           = BIT(1),
    KaihenOverlayAppFlag_NotifyOnRegister = BIT(2),
} KaihenOverlayAppFlags;

typedef enum {
    KaihenOvlFbFormat_RGBA4444 = 0,
    KaihenOvlFbFormat_RGBA8888 = 1,
} KaihenOvlFbFormat;

typedef enum {
    /* Status & global control */
    KaihenOverlayCmd_GetStatus               = 1,
    KaihenOverlayCmd_PushNotification        = 2,
    KaihenOverlayCmd_DismissNotification     = 3,
    KaihenOverlayCmd_SetNotificationsEnabled = 4,

    /* App / module registration */
    KaihenOverlayCmd_RegisterApp             = 10,
    KaihenOverlayCmd_UnregisterApp           = 11,
    KaihenOverlayCmd_UpdateAppStatus         = 12,
    KaihenOverlayCmd_ListApps                = 13,

    /* OvlLoader commands (wire-compatible with OvlLoaderCmd 30..33) */
    KaihenOverlayCmd_OvlGetState             = 30,
    KaihenOverlayCmd_OvlGetFramebuffer       = 31,
    KaihenOverlayCmd_OvlLaunch               = 32,
    KaihenOverlayCmd_OvlSetVisible           = 33,
    KaihenOverlayCmd_SetHookActive           = 34,
    KaihenOverlayCmd_OvlGetToastFrame        = 35,
} KaihenOverlayCmd;

typedef struct {
    u32 api_version;
    u8  vi2_ready;
    u8  route_active;
    u8  notifications_enabled;
    u8  ovl_active;
    u32 active_toast_count;
    u32 registered_app_count;
    char current_ovl[32];
} KaihenOverlayStatus;

typedef struct {
    u32 style;          ///< KaihenOverlayToastStyle
    u32 duration_ms;    ///< 0 = default (3500 ms), clamped to [1000, 15000]
    u32 accent_rgba;    ///< 0 = style default accent (0xAABBGGRR or 0xRRGGBBAA; RGBA8888 LE)
    u32 reserved;
    char title[48];     ///< Primary headline (NUL-terminated)
    char body[96];      ///< Secondary message (NUL-terminated, optional)
    char source_app[32];///< Optional app/plugin tag (NUL-terminated)
} KaihenOverlayToast;

typedef struct {
    char id[32];           ///< Unique app/plugin identifier (e.g. "ftpd", "mangohud")
    char display_name[48]; ///< Human-readable name shown in overlay / toasts
    char badge_text[64];   ///< Initial HUD status text (when ShowBadge is set)
    char ovl_path[128];    ///< Optional .ovl path on SD (when HasOvl is set)
    u32  accent_rgba;      ///< Accent color (0 = default cyan)
    u32  flags;            ///< KaihenOverlayAppFlags bitmask
} KaihenOverlayAppDesc;

typedef struct {
    u32  app_handle;
    u32  accent_rgba;
    u8   visible;
    u8   reserved[3];
    char badge_text[64];
} KaihenOverlayAppStatusUpdate;

typedef struct {
    u32  app_handle;
    u32  accent_rgba;
    u32  flags;
    u8   badge_visible;
    u8   reserved[3];
    char id[32];
    char display_name[48];
    char badge_text[64];
    char ovl_path[128];
} KaihenOverlayAppInfo;

typedef struct {
    u64 buttons;
    s32 lstick_x;
    s32 lstick_y;
    s32 rstick_x;
    s32 rstick_y;
    u16 swapchain_w;
    u16 swapchain_h;
    u8  toggle_requested;
    u8  reserved[3];
} KaihenOvlInputState;

typedef struct {
    u32 frame_seq;
    u16 fb_width;
    u16 fb_height;
    s16 layer_x;
    s16 layer_y;
    u8  active;
    u8  fb_format;
    u8  ovl_loaded;
    u8  reserved;
    char current_ovl[32];
} KaihenOvlDisplayState;

typedef struct {
    u32 frame_seq;
    u32 byte_size;
    u16 width;
    u16 height;
    u8  format;
    u8  copied;
    u8  reserved[2];
} KaihenOvlFrameReply;

/* --- Inline client helpers --- */
#ifdef __SWITCH__

NX_INLINE Result kaihenOverlayOpen(Service* hen, Service* out_overlay) {
    HenPluginName name;
    memset(&name, 0, sizeof(name));
    memcpy(name.name, KAIHEN_OVERLAY_PLUGIN_NAME, sizeof(KAIHEN_OVERLAY_PLUGIN_NAME));
    return henOpenPlugin(hen, &name, out_overlay);
}

NX_INLINE void kaihenOverlayClose(Service* overlay) {
    serviceClose(overlay);
}

NX_INLINE Result kaihenOverlayGetStatus(Service* overlay, KaihenOverlayStatus* out) {
    return serviceDispatchOut(overlay, KaihenOverlayCmd_GetStatus, *out);
}

NX_INLINE Result kaihenOverlayPushToast(Service* overlay,
                                        const KaihenOverlayToast* toast,
                                        u32* out_toast_id) {
    u32 id = 0;
    Result rc = serviceDispatchOut(overlay, KaihenOverlayCmd_PushNotification, id,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = { { toast, sizeof(*toast) } },
    );
    if (R_SUCCEEDED(rc) && out_toast_id)
        *out_toast_id = id;
    return rc;
}

NX_INLINE Result kaihenOverlayNotify(Service* overlay,
                                     const char* title,
                                     const char* body,
                                     KaihenOverlayToastStyle style,
                                     u32 duration_ms,
                                     u32* out_toast_id) {
    KaihenOverlayToast toast;
    memset(&toast, 0, sizeof(toast));
    toast.style = (u32)style;
    toast.duration_ms = duration_ms;
    if (title) {
        size_t n = strlen(title);
        if (n >= sizeof(toast.title)) n = sizeof(toast.title) - 1;
        memcpy(toast.title, title, n);
    }
    if (body) {
        size_t n = strlen(body);
        if (n >= sizeof(toast.body)) n = sizeof(toast.body) - 1;
        memcpy(toast.body, body, n);
    }
    return kaihenOverlayPushToast(overlay, &toast, out_toast_id);
}

NX_INLINE Result kaihenOverlayDismissToast(Service* overlay, u32 toast_id) {
    return serviceDispatchIn(overlay, KaihenOverlayCmd_DismissNotification, toast_id);
}

NX_INLINE Result kaihenOverlaySetNotificationsEnabled(Service* overlay, bool enabled) {
    u8 val = enabled ? 1 : 0;
    return serviceDispatchIn(overlay, KaihenOverlayCmd_SetNotificationsEnabled, val);
}

NX_INLINE Result kaihenOverlayRegisterApp(Service* overlay,
                                          const KaihenOverlayAppDesc* desc,
                                          u32* out_handle) {
    u32 handle = 0;
    Result rc = serviceDispatchOut(overlay, KaihenOverlayCmd_RegisterApp, handle,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = { { desc, sizeof(*desc) } },
    );
    if (R_SUCCEEDED(rc) && out_handle)
        *out_handle = handle;
    return rc;
}

NX_INLINE Result kaihenOverlayUnregisterApp(Service* overlay, u32 app_handle) {
    return serviceDispatchIn(overlay, KaihenOverlayCmd_UnregisterApp, app_handle);
}

NX_INLINE Result kaihenOverlayUpdateAppStatus(Service* overlay,
                                              u32 app_handle,
                                              const char* badge_text,
                                              u32 accent_rgba,
                                              bool visible) {
    KaihenOverlayAppStatusUpdate upd;
    memset(&upd, 0, sizeof(upd));
    upd.app_handle = app_handle;
    upd.accent_rgba = accent_rgba;
    upd.visible = visible ? 1 : 0;
    if (badge_text) {
        size_t n = strlen(badge_text);
        if (n >= sizeof(upd.badge_text)) n = sizeof(upd.badge_text) - 1;
        memcpy(upd.badge_text, badge_text, n);
    }
    return serviceDispatch(overlay, KaihenOverlayCmd_UpdateAppStatus,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = { { &upd, sizeof(upd) } },
    );
}

NX_INLINE Result kaihenOverlayListApps(Service* overlay,
                                       u32 start_index,
                                       KaihenOverlayAppInfo* out_apps,
                                       u32 max_apps,
                                       u32* out_count) {
    u32 count = 0;
    Result rc = serviceDispatchInOut(overlay, KaihenOverlayCmd_ListApps, start_index, count,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
        .buffers = { { out_apps, (size_t)max_apps * sizeof(*out_apps) } },
    );
    if (R_SUCCEEDED(rc) && out_count)
        *out_count = count;
    return rc;
}

NX_INLINE Result kaihenOverlayLaunchOvl(Service* overlay,
                                        const char* path,
                                        Result* out_launch_rc) {
    char buf[120];
    memset(buf, 0, sizeof(buf));
    if (path) {
        size_t n = strlen(path);
        if (n >= sizeof(buf)) n = sizeof(buf) - 1;
        memcpy(buf, path, n);
    }
    u32 lrc = 0;
    Result rc = serviceDispatchInOut(overlay, KaihenOverlayCmd_OvlLaunch, buf, lrc);
    if (R_SUCCEEDED(rc) && out_launch_rc)
        *out_launch_rc = (Result)lrc;
    return rc;
}

NX_INLINE Result kaihenOverlaySetOvlVisible(Service* overlay, u32 mode, u32* out_active) {
    u32 active = 0;
    Result rc = serviceDispatchInOut(overlay, KaihenOverlayCmd_OvlSetVisible, mode, active);
    if (R_SUCCEEDED(rc) && out_active)
        *out_active = active;
    return rc;
}

#endif /* __SWITCH__ */

#ifdef __cplusplus
}
#endif
