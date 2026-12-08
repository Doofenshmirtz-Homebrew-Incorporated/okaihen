// SPDX-License-Identifier: MIT
// Thread-safe virtual framebuffer & input bridge state for nx-ovlloader.
#pragma once

#include "ovlloader_ipc.h"
#include <cstddef>
#include <cstdint>

namespace ovlloader {

/// Shared display + input state between the virtual vi/nvmap server (written by
/// the loaded .ovl) and the kaiHEN PluginService worker (polled by libinject).
class VirtualFramebuffer {
public:
    void init();

    /// Called by virtual IHOSBinderDriver::QUEUE_BUFFER or native Switch 2 .ovl.
    /// Copies pixels into the internal backing buffer and bumps frame_seq.
    void submitFrame(const void* pixels, uint16_t width, uint16_t height,
                     OvlFbFormat format, uint32_t stride_bytes);

    /// Deswizzles a Tegra 16Bx2 block-linear RGBA4444 framebuffer (as written
    /// by libtesla's Renderer) directly into m_pixels and bumps frame_seq.
    void submitSwizzledRgba4444(const uint16_t* swizzled, uint16_t width, uint16_t height);

    /// Updates layer visibility and position (from virtual ISystemDisplayService
    /// or explicit libinject SetVisible command).
    void setVisible(bool visible);
    void setLayerPos(int16_t x, int16_t y);
    void setLayerSize(uint16_t w, uint16_t h);
    bool isVisible() const;

    /// Records the currently running .ovl basename (or empty when idle).
    void setCurrentOverlay(const char* path_or_name, bool loaded);

    /// Called by libinject on OvlLoaderCmd_GetState.
    void updateInput(const OvlInputState& in);
    void getDisplayState(OvlDisplayState* out) const;
    void getInput(OvlInputState* out) const;

    /// Called by libinject on OvlLoaderCmd_GetFramebuffer.
    /// Copies pixels into dst if frame_seq != last_seq and dst_size is sufficient.
    void copyFramebuffer(uint32_t last_seq, void* dst, size_t dst_size,
                         OvlFrameReply* out_reply) const;

private:
    mutable uint64_t m_lock_storage[4] = {}; // Holds libounce Mutex (or host stub)
    uint16_t         m_pixels[OVLLOADER_FB_MAX_PIXELS] = {};
    uint32_t         m_frame_seq  = 0;
    uint16_t         m_fb_w       = OVLLOADER_FB_MAX_W;
    uint16_t         m_fb_h       = OVLLOADER_FB_MAX_H;
    int16_t          m_layer_x    = 0;
    int16_t          m_layer_y    = 0;
    uint8_t          m_format     = OvlFbFormat_RGBA4444;
    bool             m_visible    = false;
    bool             m_ovl_loaded = false;
    char             m_current_ovl[32] = {};
    OvlInputState    m_input{};
};

} // namespace ovlloader
