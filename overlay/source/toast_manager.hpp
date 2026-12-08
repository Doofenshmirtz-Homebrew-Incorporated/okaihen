// SPDX-License-Identifier: GPL-2.0-only
// Portable PlayStation-style toast queue and registered-app table.
// Zero Switch-only dependencies so it compiles and tests directly on the host.
#pragma once

#include <cstddef>
#include <cstdint>

namespace kaihen::overlay {

constexpr size_t   kMaxToasts          = 8;
constexpr size_t   kMaxVisibleToasts   = 4;
constexpr size_t   kMaxRegisteredApps  = 16;
constexpr uint32_t kDefaultToastMs     = 3500;
constexpr uint32_t kMinToastMs         = 1000;
constexpr uint32_t kMaxToastMs         = 15000;
constexpr uint32_t kToastFadeInMs      = 220;
constexpr uint32_t kToastFadeOutMs     = 300;

enum class ToastStyle : uint32_t {
    Info        = 0,
    Success     = 1,
    Warning     = 2,
    Error       = 3,
    AppLaunch   = 4,
    Achievement = 5,
};

struct ToastRequest {
    ToastStyle style       = ToastStyle::Info;
    uint32_t   duration_ms = 0;
    uint32_t   accent_rgba = 0;
    char       title[48]   = {};
    char       body[96]    = {};
    char       source[32]  = {};
};

struct ActiveToast {
    uint32_t   id          = 0;
    ToastStyle style       = ToastStyle::Info;
    uint32_t   accent_rgba = 0;
    uint64_t   start_ms    = 0;
    uint32_t   duration_ms = kDefaultToastMs;
    float      slide_t     = 1.0f; // 0 = offscreen right, 1 = fully visible
    float      alpha       = 1.0f; // 0..1
    char       title[48]   = {};
    char       body[96]    = {};
    char       source[32]  = {};
};

struct AppRegistration {
    uint32_t handle        = 0;
    uint32_t accent_rgba   = 0;
    uint32_t flags         = 0;
    bool     badge_visible = false;
    char     id[32]        = {};
    char     display_name[48] = {};
    char     badge_text[64]   = {};
    char     ovl_path[128]    = {};
};

class ToastManager {
public:
    void setNotificationsEnabled(bool enabled) { m_notifications_enabled = enabled; }
    bool notificationsEnabled() const { return m_notifications_enabled; }

    /// Pushes a toast onto the queue (returns toast ID, or 0 if suppressed).
    uint32_t pushToast(const ToastRequest& req, uint64_t now_ms);

    /// Dismisses one toast by ID, or clears all when toast_id == 0.
    void dismissToast(uint32_t toast_id);

    /// Advances animations and expires finished toasts.
    void tick(uint64_t now_ms);

    size_t activeToastCount() const { return m_toast_count; }
    size_t copyActiveToasts(ActiveToast* out, size_t max_count) const;

    /// Registers or updates an app by its unique string id. Returns handle > 0, or 0 if full/invalid.
    uint32_t registerApp(const char* id, const char* display_name,
                         const char* badge_text, const char* ovl_path,
                         uint32_t accent_rgba, uint32_t flags,
                         uint64_t now_ms);

    bool unregisterApp(uint32_t handle);
    bool updateAppStatus(uint32_t handle, const char* badge_text,
                         uint32_t accent_rgba, bool visible);

    size_t registeredAppCount() const { return m_app_count; }
    size_t listApps(size_t start_index, AppRegistration* out, size_t max_count) const;
    size_t copyVisibleBadges(AppRegistration* out, size_t max_count) const;

    bool hasVisibleContent() const;

    static uint32_t defaultAccentForStyle(ToastStyle style);

private:
    static void copyBounded(char* dst, size_t dst_sz, const char* src);

    bool            m_notifications_enabled = true;
    uint32_t        m_next_toast_id         = 1;
    uint32_t        m_next_app_handle       = 1;
    ActiveToast     m_toasts[kMaxToasts]{};
    size_t          m_toast_count           = 0;
    AppRegistration m_apps[kMaxRegisteredApps]{};
    size_t          m_app_count             = 0;
};

} // namespace kaihen::overlay
