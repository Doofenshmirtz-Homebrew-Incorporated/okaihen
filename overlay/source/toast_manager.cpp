// SPDX-License-Identifier: GPL-2.0-only
#include "toast_manager.hpp"

#include <cstring>

namespace kaihen::overlay {

void ToastManager::copyBounded(char* dst, size_t dst_sz, const char* src) {
    if (!dst || dst_sz == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    const size_t n = std::strlen(src);
    const size_t c = (n < dst_sz - 1) ? n : (dst_sz - 1);
    if (c > 0) std::memcpy(dst, src, c);
    dst[c] = '\0';
}

uint32_t ToastManager::defaultAccentForStyle(ToastStyle style) {
    // Little-endian RGBA8888 (0xAABBGGRR).
    switch (style) {
    case ToastStyle::Success:     return 0xFF62C94Au; // green
    case ToastStyle::Warning:     return 0xFF3BB5F5u; // amber
    case ToastStyle::Error:       return 0xFF5555EFu; // red
    case ToastStyle::AppLaunch:   return 0xFFF5A623u; // PlayStation blue
    case ToastStyle::Achievement: return 0xFF37C7F7u; // trophy gold
    case ToastStyle::Info:
    default:                      return 0xFFE5A830u; // kaiHEN cyan-blue
    }
}

uint32_t ToastManager::pushToast(const ToastRequest& req, uint64_t now_ms) {
    if (!m_notifications_enabled)
        return 0;
    if (req.title[0] == '\0' && req.body[0] == '\0')
        return 0;

    // If full, drop the oldest toast.
    if (m_toast_count >= kMaxToasts) {
        for (size_t i = 1; i < m_toast_count; ++i)
            m_toasts[i - 1] = m_toasts[i];
        --m_toast_count;
    }

    uint32_t dur = req.duration_ms ? req.duration_ms : kDefaultToastMs;
    if (dur < kMinToastMs) dur = kMinToastMs;
    if (dur > kMaxToastMs) dur = kMaxToastMs;

    ActiveToast& t = m_toasts[m_toast_count++];
    t = ActiveToast{};
    t.id          = m_next_toast_id++;
    if (m_next_toast_id == 0) m_next_toast_id = 1;
    t.style       = req.style;
    t.accent_rgba = req.accent_rgba ? req.accent_rgba : defaultAccentForStyle(req.style);
    t.start_ms    = now_ms;
    t.duration_ms = dur;
    t.slide_t     = 0.0f;
    t.alpha       = 0.0f;
    copyBounded(t.title, sizeof(t.title), req.title);
    copyBounded(t.body, sizeof(t.body), req.body);
    copyBounded(t.source, sizeof(t.source), req.source);
    return t.id;
}

void ToastManager::dismissToast(uint32_t toast_id) {
    if (toast_id == 0) {
        m_toast_count = 0;
        return;
    }
    for (size_t i = 0; i < m_toast_count; ++i) {
        if (m_toasts[i].id == toast_id) {
            for (size_t j = i + 1; j < m_toast_count; ++j)
                m_toasts[j - 1] = m_toasts[j];
            --m_toast_count;
            return;
        }
    }
}

void ToastManager::tick(uint64_t now_ms) {
    size_t write_idx = 0;
    for (size_t i = 0; i < m_toast_count; ++i) {
        ActiveToast& t = m_toasts[i];
        const uint64_t elapsed = (now_ms >= t.start_ms) ? (now_ms - t.start_ms) : 0;
        if (elapsed >= t.duration_ms)
            continue;

        // Smooth ease-out slide-in, ease-in fade-out.
        float alpha = 1.0f;
        float slide = 1.0f;
        if (elapsed < kToastFadeInMs) {
            const float u = static_cast<float>(elapsed) / static_cast<float>(kToastFadeInMs);
            const float inv = 1.0f - u;
            slide = 1.0f - inv * inv * inv; // cubic ease-out
            alpha = u;
        } else if (t.duration_ms - elapsed < kToastFadeOutMs) {
            const float rem = static_cast<float>(t.duration_ms - elapsed);
            const float u = rem / static_cast<float>(kToastFadeOutMs);
            slide = u;
            alpha = u;
        }
        t.slide_t = slide;
        t.alpha   = alpha;

        if (write_idx != i)
            m_toasts[write_idx] = t;
        ++write_idx;
    }
    m_toast_count = write_idx;
}

size_t ToastManager::copyActiveToasts(ActiveToast* out, size_t max_count) const {
    if (!out || max_count == 0) return 0;
    const size_t n = (m_toast_count < max_count) ? m_toast_count : max_count;
    for (size_t i = 0; i < n; ++i)
        out[i] = m_toasts[i];
    return n;
}

uint32_t ToastManager::registerApp(const char* id, const char* display_name,
                                   const char* badge_text, const char* ovl_path,
                                   uint32_t accent_rgba, uint32_t flags,
                                   uint64_t now_ms) {
    if (!id || id[0] == '\0')
        return 0;

    // Update existing registration if same id is already registered.
    AppRegistration* slot = nullptr;
    bool is_new = false;
    for (size_t i = 0; i < m_app_count; ++i) {
        if (std::strcmp(m_apps[i].id, id) == 0) {
            slot = &m_apps[i];
            break;
        }
    }
    if (!slot) {
        if (m_app_count >= kMaxRegisteredApps)
            return 0;
        slot = &m_apps[m_app_count++];
        *slot = AppRegistration{};
        slot->handle = m_next_app_handle++;
        if (m_next_app_handle == 0) m_next_app_handle = 1;
        is_new = true;
    }

    copyBounded(slot->id, sizeof(slot->id), id);
    copyBounded(slot->display_name, sizeof(slot->display_name),
                (display_name && display_name[0]) ? display_name : id);
    copyBounded(slot->badge_text, sizeof(slot->badge_text), badge_text);
    copyBounded(slot->ovl_path, sizeof(slot->ovl_path), ovl_path);
    slot->accent_rgba   = accent_rgba ? accent_rgba : defaultAccentForStyle(ToastStyle::Info);
    slot->flags         = flags;
    slot->badge_visible = ((flags & 1u) != 0) && (slot->badge_text[0] != '\0');

    // Bit 2 = KaihenOverlayAppFlag_NotifyOnRegister
    if (is_new && (flags & 4u) != 0) {
        ToastRequest req{};
        req.style       = ToastStyle::Info;
        req.accent_rgba = slot->accent_rgba;
        req.duration_ms = 2800;
        copyBounded(req.title, sizeof(req.title), slot->display_name);
        copyBounded(req.body, sizeof(req.body), "Registered with kaiHEN overlay");
        copyBounded(req.source, sizeof(req.source), slot->id);
        (void)pushToast(req, now_ms);
    }

    return slot->handle;
}

bool ToastManager::unregisterApp(uint32_t handle) {
    if (handle == 0) return false;
    for (size_t i = 0; i < m_app_count; ++i) {
        if (m_apps[i].handle == handle) {
            for (size_t j = i + 1; j < m_app_count; ++j)
                m_apps[j - 1] = m_apps[j];
            --m_app_count;
            return true;
        }
    }
    return false;
}

bool ToastManager::updateAppStatus(uint32_t handle, const char* badge_text,
                                   uint32_t accent_rgba, bool visible) {
    if (handle == 0) return false;
    for (size_t i = 0; i < m_app_count; ++i) {
        if (m_apps[i].handle == handle) {
            if (badge_text)
                copyBounded(m_apps[i].badge_text, sizeof(m_apps[i].badge_text), badge_text);
            if (accent_rgba != 0)
                m_apps[i].accent_rgba = accent_rgba;
            m_apps[i].badge_visible = visible && (m_apps[i].badge_text[0] != '\0');
            return true;
        }
    }
    return false;
}

size_t ToastManager::listApps(size_t start_index, AppRegistration* out, size_t max_count) const {
    if (!out || max_count == 0 || start_index >= m_app_count)
        return 0;
    const size_t avail = m_app_count - start_index;
    const size_t n = (avail < max_count) ? avail : max_count;
    for (size_t i = 0; i < n; ++i)
        out[i] = m_apps[start_index + i];
    return n;
}

size_t ToastManager::copyVisibleBadges(AppRegistration* out, size_t max_count) const {
    if (!out || max_count == 0) return 0;
    size_t n = 0;
    for (size_t i = 0; i < m_app_count && n < max_count; ++i) {
        if (m_apps[i].badge_visible && m_apps[i].badge_text[0] != '\0')
            out[n++] = m_apps[i];
    }
    return n;
}

bool ToastManager::hasVisibleContent() const {
    if (m_toast_count > 0)
        return true;
    for (size_t i = 0; i < m_app_count; ++i) {
        if (m_apps[i].badge_visible && m_apps[i].badge_text[0] != '\0')
            return true;
    }
    return false;
}

} // namespace kaihen::overlay
