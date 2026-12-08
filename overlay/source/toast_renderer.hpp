// SPDX-License-Identifier: GPL-2.0-only
// Renders PlayStation-style toast notifications and registered-app status badges
// onto a 1280x720 pitch-linear RGBA8888 surface using anti-aliased NotoSans.
#pragma once

#include "toast_manager.hpp"
#include <cstddef>
#include <cstdint>

namespace kaihen::overlay {

void renderToastsAndBadges(uint32_t* fb, uint32_t width, uint32_t height,
                           uint32_t stride_px,
                           const ActiveToast* toasts, size_t toast_count,
                           const AppRegistration* badges, size_t badge_count,
                           bool align_right = false,
                           int top_offset_y = 0);

/// Renders the visible toasts as one opaque stacked panel into @p buf
/// (stride = the returned width) for the in-game hook, which copies it into
/// the game's frame. Returns false when there is nothing to show or it does
/// not fit in @p max_w x @p max_h.
bool renderToastPanel(uint32_t* buf, uint32_t max_w, uint32_t max_h,
                      const ActiveToast* toasts, size_t toast_count,
                      uint32_t* out_w, uint32_t* out_h);

} // namespace kaihen::overlay
