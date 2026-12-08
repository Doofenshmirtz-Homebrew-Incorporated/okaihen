// SPDX-License-Identifier: MIT
#include "ovl_fb.hpp"

#include <cstring>

#if defined(__SWITCH__)
#include <switch.h>
#else
// Host unit-test stub (single-threaded tests)
struct Mutex { int dummy; };
static inline void mutexInit(Mutex* m) { m->dummy = 0; }
static inline void mutexLock(Mutex* m) { (void)m; }
static inline void mutexUnlock(Mutex* m) { (void)m; }
#endif

namespace ovlloader {

namespace {

static_assert(sizeof(Mutex) <= sizeof(uint64_t) * 4, "Mutex storage too small");

inline Mutex* asMutex(uint64_t* storage) {
    return reinterpret_cast<Mutex*>(storage);
}

struct ScopedLock {
    Mutex* m;
    explicit ScopedLock(uint64_t* storage) : m(asMutex(storage)) { mutexLock(m); }
    ~ScopedLock() { mutexUnlock(m); }
};

inline uint16_t rgba8888To4444(uint32_t px) {
    const uint16_t r = static_cast<uint16_t>((px >> 4)  & 0xFu);
    const uint16_t g = static_cast<uint16_t>((px >> 12) & 0xFu);
    const uint16_t b = static_cast<uint16_t>((px >> 20) & 0xFu);
    const uint16_t a = static_cast<uint16_t>((px >> 28) & 0xFu);
    return static_cast<uint16_t>(r | (g << 4) | (b << 8) | (a << 12));
}

} // namespace

void VirtualFramebuffer::init() {
    mutexInit(asMutex(m_lock_storage));
    std::memset(m_pixels, 0, sizeof(m_pixels));
    m_frame_seq  = 0;
    m_fb_w       = OVLLOADER_FB_MAX_W;
    m_fb_h       = OVLLOADER_FB_MAX_H;
    m_layer_x    = 0;
    m_layer_y    = 0;
    m_format     = OvlFbFormat_RGBA4444;
    m_visible    = false;
    m_ovl_loaded = false;
    std::memset(m_current_ovl, 0, sizeof(m_current_ovl));
    m_input = {};
}

void VirtualFramebuffer::submitSwizzledRgba4444(const uint16_t* swizzled,
                                                uint16_t width, uint16_t height) {
    if (!swizzled || width == 0 || height == 0)
        return;

    const uint16_t w = width  > OVLLOADER_FB_MAX_W ? OVLLOADER_FB_MAX_W : width;
    const uint16_t h = height > OVLLOADER_FB_MAX_H ? OVLLOADER_FB_MAX_H : height;
    const uint32_t owv = ((static_cast<uint32_t>(width) / 2u) >> 4u) << 3u;

    ScopedLock guard(m_lock_storage);
    for (uint32_t y = 0; y < h; ++y) {
        uint16_t* dst = &m_pixels[y * w];
        const uint32_t y_hi = ((((y & 127u) >> 4u) + ((y >> 7u) * owv)) << 9u) +
                              ((y & 8u) << 5u) + ((y & 6u) << 4u) + ((y & 1u) << 3u);
        uint32_t x = 0;
        for (; x + 8u <= w; x += 8u) {
            const uint32_t off = y_hi + (((x >> 5u) << 3u) << 9u) +
                                 ((x & 16u) << 3u) + ((x & 8u) << 1u);
            std::memcpy(dst + x, swizzled + off, 8u * sizeof(uint16_t));
        }
        for (; x < w; ++x) {
            const uint32_t off = y_hi + (((x >> 5u) << 3u) << 9u) +
                                 ((x & 16u) << 3u) + ((x & 8u) << 1u) + (x & 7u);
            dst[x] = swizzled[off];
        }
    }
    m_fb_w   = w;
    m_fb_h   = h;
    m_format = OvlFbFormat_RGBA4444;
    ++m_frame_seq;
}

void VirtualFramebuffer::submitFrame(const void* pixels, uint16_t width, uint16_t height,
                                     OvlFbFormat format, uint32_t stride_bytes) {
    if (!pixels || width == 0 || height == 0)
        return;

    const uint16_t w = width  > OVLLOADER_FB_MAX_W ? OVLLOADER_FB_MAX_W : width;
    const uint16_t h = height > OVLLOADER_FB_MAX_H ? OVLLOADER_FB_MAX_H : height;
    const uint32_t bpp = (format == OvlFbFormat_RGBA8888) ? 4u : 2u;
    const uint32_t row_bytes = (stride_bytes >= static_cast<uint32_t>(w) * bpp)
                                   ? stride_bytes
                                   : static_cast<uint32_t>(w) * bpp;

    ScopedLock guard(m_lock_storage);
    const auto* src = static_cast<const uint8_t*>(pixels);

    // Always store normalized RGBA4444 internally so IPC transfer stays <= 630 KiB.
    if (format == OvlFbFormat_RGBA4444) {
        for (uint16_t y = 0; y < h; ++y) {
            std::memcpy(m_pixels + static_cast<size_t>(y) * w,
                        src + static_cast<size_t>(y) * row_bytes,
                        static_cast<size_t>(w) * 2u);
        }
    } else {
        for (uint16_t y = 0; y < h; ++y) {
            const auto* row = reinterpret_cast<const uint32_t*>(
                src + static_cast<size_t>(y) * row_bytes);
            uint16_t* dst = m_pixels + static_cast<size_t>(y) * w;
            for (uint16_t x = 0; x < w; ++x)
                dst[x] = rgba8888To4444(row[x]);
        }
    }

    m_fb_w   = w;
    m_fb_h   = h;
    m_format = OvlFbFormat_RGBA4444;
    ++m_frame_seq;
}

void VirtualFramebuffer::setVisible(bool visible) {
    ScopedLock guard(m_lock_storage);
    m_visible = visible;
}

void VirtualFramebuffer::setLayerPos(int16_t x, int16_t y) {
    ScopedLock guard(m_lock_storage);
    m_layer_x = x;
    m_layer_y = y;
}

void VirtualFramebuffer::setLayerSize(uint16_t w, uint16_t h) {
    ScopedLock guard(m_lock_storage);
    if (w > 0 && w <= OVLLOADER_FB_MAX_W) m_fb_w = w;
    if (h > 0 && h <= OVLLOADER_FB_MAX_H) m_fb_h = h;
}

bool VirtualFramebuffer::isVisible() const {
    ScopedLock guard(m_lock_storage);
    return m_visible;
}

void VirtualFramebuffer::setCurrentOverlay(const char* path_or_name, bool loaded) {
    ScopedLock guard(m_lock_storage);
    m_ovl_loaded = loaded;
    std::memset(m_current_ovl, 0, sizeof(m_current_ovl));
    if (path_or_name && path_or_name[0]) {
        const char* base = std::strrchr(path_or_name, '/');
        base = base ? (base + 1) : path_or_name;
        const size_t n = std::strlen(base);
        const size_t copy = n < sizeof(m_current_ovl) - 1 ? n : sizeof(m_current_ovl) - 1;
        std::memcpy(m_current_ovl, base, copy);
    }
}

void VirtualFramebuffer::updateInput(const OvlInputState& in) {
    ScopedLock guard(m_lock_storage);
    m_input = in;
    if (in.toggle_requested)
        m_visible = !m_visible;
}

void VirtualFramebuffer::getDisplayState(OvlDisplayState* out) const {
    if (!out) return;
    ScopedLock guard(m_lock_storage);
    std::memset(out, 0, sizeof(*out));
    out->frame_seq  = m_frame_seq;
    out->fb_width   = m_fb_w;
    out->fb_height  = m_fb_h;
    out->layer_x    = m_layer_x;
    out->layer_y    = m_layer_y;
    out->active     = m_visible ? 1u : 0u;
    out->fb_format  = m_format;
    out->ovl_loaded = m_ovl_loaded ? 1u : 0u;
    std::memcpy(out->current_ovl, m_current_ovl, sizeof(out->current_ovl));
}

void VirtualFramebuffer::getInput(OvlInputState* out) const {
    if (!out) return;
    ScopedLock guard(m_lock_storage);
    *out = m_input;
}

void VirtualFramebuffer::copyFramebuffer(uint32_t last_seq, void* dst, size_t dst_size,
                                         OvlFrameReply* out_reply) const {
    if (!out_reply) return;
    ScopedLock guard(m_lock_storage);
    std::memset(out_reply, 0, sizeof(*out_reply));
    out_reply->frame_seq = m_frame_seq;
    out_reply->width     = m_fb_w;
    out_reply->height    = m_fb_h;
    out_reply->format    = m_format;

    const size_t bytes = static_cast<size_t>(m_fb_w) * static_cast<size_t>(m_fb_h) * 2u;
    out_reply->byte_size = static_cast<uint32_t>(bytes);

    if (dst && dst_size >= bytes && bytes > 0 && m_frame_seq != 0 && m_frame_seq != last_seq) {
        std::memcpy(dst, m_pixels, bytes);
        out_reply->copied = 1u;
    }
}

} // namespace ovlloader
