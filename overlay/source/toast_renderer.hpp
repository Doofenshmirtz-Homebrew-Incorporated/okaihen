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

} // namespace kaihen::overlay
