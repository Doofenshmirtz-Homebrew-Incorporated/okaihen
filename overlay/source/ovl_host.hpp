// SPDX-License-Identifier: GPL-2.0-only
// Embedded Ultrahand-Overlay + Switch 1 .ovl compat loader host inside kaihen-overlay.
#pragma once

#include <kaihen/plugin.h>
#include <switch.h>
#include <cstddef>
#include <cstdint>

namespace kaihen::overlay {

using OvlLogFn = void (*)(void* user, const char* line);

void   ovlHostSetLogger(OvlLogFn fn, void* user);
Result ovlHostHandleCommand(u32 command_id, const void* input, size_t input_size,
                            void* output, size_t* output_size,
                            PluginServiceBuffers* buffers);

bool ovlHostIsVisible();
void ovlHostGetCurrentName(char* out, size_t out_size);
void ovlHostPollGlobalInput(u64 buttons, s32 lx, s32 ly, s32 rx, s32 ry, bool toggle_pressed);
bool ovlHostBlitToRgba8888(uint32_t* dst, uint32_t dst_w, uint32_t dst_h, uint32_t dst_stride_px);
void ovlHostShutdown();

} // namespace kaihen::overlay
