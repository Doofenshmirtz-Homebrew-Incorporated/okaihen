// SPDX-License-Identifier: GPL-2.0-only
#include "toast_renderer.hpp"
#include "overlay_font.hpp"

#include <cstring>

namespace kaihen::overlay {

namespace {

inline uint32_t packRgba(uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    return static_cast<uint32_t>(r) |
           (static_cast<uint32_t>(g) << 8) |
           (static_cast<uint32_t>(b) << 16) |
           (static_cast<uint32_t>(a) << 24);
}

inline void unpackRgba(uint32_t rgba, uint8_t* r, uint8_t* g, uint8_t* b, uint8_t* a) {
    *r = static_cast<uint8_t>( rgba        & 0xFFu);
    *g = static_cast<uint8_t>((rgba >>  8) & 0xFFu);
    *b = static_cast<uint8_t>((rgba >> 16) & 0xFFu);
    *a = static_cast<uint8_t>((rgba >> 24) & 0xFFu);
}

inline uint8_t scaleAlpha(uint8_t a, float mult) {
    int v = static_cast<int>(static_cast<float>(a) * mult + 0.5f);
    if (v < 0) v = 0;
    if (v > 255) v = 255;
    return static_cast<uint8_t>(v);
}

void blendPixel(uint32_t* fb, uint32_t stride_px, int max_w, int max_h,
                int x, int y, uint8_t sr, uint8_t sg, uint8_t sb, uint8_t sa) {
    if (x < 0 || y < 0 || x >= max_w || y >= max_h || sa == 0)
        return;
    uint32_t& dst = fb[static_cast<size_t>(y) * stride_px + static_cast<size_t>(x)];
    if (sa == 255) {
        dst = packRgba(sr, sg, sb, 255);
        return;
    }
    const uint32_t d   = dst;
    const uint32_t dr  =  d        & 0xFFu;
    const uint32_t dg  = (d >>  8) & 0xFFu;
    const uint32_t db  = (d >> 16) & 0xFFu;
    const uint32_t da  = (d >> 24) & 0xFFu;
    const uint32_t inv = 255u - sa;
    const uint8_t or_  = static_cast<uint8_t>((sr * sa + dr * inv) / 255u);
    const uint8_t og_  = static_cast<uint8_t>((sg * sa + dg * inv) / 255u);
    const uint8_t ob_  = static_cast<uint8_t>((sb * sa + db * inv) / 255u);
    const uint8_t oa_  = static_cast<uint8_t>(sa + (da * inv) / 255u);
    dst = packRgba(or_, og_, ob_, oa_);
}

void fillRoundedRect(uint32_t* fb, uint32_t stride_px, int max_w, int max_h,
                     int x, int y, int w, int h, int radius,
                     uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    if (w <= 0 || h <= 0 || a == 0) return;
    if (radius * 2 > w) radius = w / 2;
    if (radius * 2 > h) radius = h / 2;
    const int r2 = radius * radius;
    for (int py = 0; py < h; ++py) {
        const int dy_top = (py < radius) ? (radius - 1 - py) : 0;
        const int dy_bot = (py >= h - radius) ? (py - (h - radius)) : 0;
        const int dy = dy_top > dy_bot ? dy_top : dy_bot;
        for (int px = 0; px < w; ++px) {
            const int dx_l = (px < radius) ? (radius - 1 - px) : 0;
            const int dx_r = (px >= w - radius) ? (px - (w - radius)) : 0;
            const int dx = dx_l > dx_r ? dx_l : dx_r;
            if (dx > 0 && dy > 0 && (dx * dx + dy * dy) > r2)
                continue;
            blendPixel(fb, stride_px, max_w, max_h, x + px, y + py, r, g, b, a);
        }
    }
}

int measureText(const char* s, bool small_font) {
    if (!s) return 0;
    const mangohud::AaGlyph* glyphs = small_font ? mangohud::kFont18Glyphs : mangohud::kFont24Glyphs;
    int w = 0;
    for (; *s; ++s) {
        unsigned char c = static_cast<unsigned char>(*s);
        if (c < 32 || c > 126) c = ' ';
        w += glyphs[c - 32].advance;
    }
    return w;
}

void drawTextClipped(uint32_t* fb, uint32_t stride_px, int max_w, int max_h,
                     int x, int y, int max_px_w, const char* s,
                     uint8_t r, uint8_t g, uint8_t b, uint8_t alpha_scale,
                     bool small_font) {
    if (!s || alpha_scale == 0) return;
    const mangohud::AaGlyph* glyphs = small_font ? mangohud::kFont18Glyphs : mangohud::kFont24Glyphs;
    const uint8_t* atlas            = small_font ? mangohud::kFont18Alpha  : mangohud::kFont24Alpha;
    int pen_x = x;
    const int limit_x = x + max_px_w;
    for (; *s; ++s) {
        unsigned char c = static_cast<unsigned char>(*s);
        if (c < 32 || c > 126) c = ' ';
        const mangohud::AaGlyph& gl = glyphs[c - 32];
        if (pen_x + gl.advance > limit_x)
            break;
        if (gl.w > 0 && gl.h > 0) {
            const uint8_t* src = atlas + gl.offset;
            for (int gy = 0; gy < gl.h; ++gy) {
                for (int gx = 0; gx < gl.w; ++gx) {
                    const uint8_t ga = src[gy * gl.w + gx];
                    if (!ga) continue;
                    const uint8_t fa = static_cast<uint8_t>((static_cast<uint32_t>(ga) * alpha_scale) / 255u);
                    if (fa)
                        blendPixel(fb, stride_px, max_w, max_h,
                                   pen_x + gl.xoff + gx, y + gl.yoff + gy, r, g, b, fa);
                }
            }
        }
        pen_x += gl.advance;
    }
}

void fillRoundedGlassRect(uint32_t* fb, uint32_t stride_px, int max_w, int max_h,
                          int x, int y, int w, int h, int radius,
                          uint8_t top_r, uint8_t top_g, uint8_t top_b,
                          uint8_t bot_r, uint8_t bot_g, uint8_t bot_b,
                          uint8_t base_a, uint8_t edge_a) {
    if (w <= 0 || h <= 0 || base_a == 0) return;
    if (radius * 2 > w) radius = w / 2;
    if (radius * 2 > h) radius = h / 2;
    const int r2 = radius * radius;
    const int inner_r = radius > 1 ? (radius - 1) : 0;
    const int inner_r2 = inner_r * inner_r;
    const int denom = (h > 1) ? (h - 1) : 1;

    for (int py = 0; py < h; ++py) {
        const int dy_top = (py < radius) ? (radius - 1 - py) : 0;
        const int dy_bot = (py >= h - radius) ? (py - (h - radius)) : 0;
        const int dy = dy_top > dy_bot ? dy_top : dy_bot;

        const uint8_t r = static_cast<uint8_t>(top_r + ((static_cast<int>(bot_r) - top_r) * py) / denom);
        const uint8_t g = static_cast<uint8_t>(top_g + ((static_cast<int>(bot_g) - top_g) * py) / denom);
        const uint8_t b = static_cast<uint8_t>(top_b + ((static_cast<int>(bot_b) - top_b) * py) / denom);

        for (int px = 0; px < w; ++px) {
            const int dx_l = (px < radius) ? (radius - 1 - px) : 0;
            const int dx_r = (px >= w - radius) ? (px - (w - radius)) : 0;
            const int dx = dx_l > dx_r ? dx_l : dx_r;
            const int d2 = dx * dx + dy * dy;
            if (dx > 0 && dy > 0 && d2 > r2)
                continue;

            blendPixel(fb, stride_px, max_w, max_h, x + px, y + py, r, g, b, base_a);

            // Very faint 1 px lighter rim (stronger on top edge for glassy specular).
            if (edge_a > 0) {
                const bool on_straight_edge = (py == 0 || py == h - 1 || px == 0 || px == w - 1);
                const bool on_corner_edge   = (dx > 0 && dy > 0 && d2 >= inner_r2);
                if (on_straight_edge || on_corner_edge) {
                    const uint8_t ea = (py == 0 || dy_top > 0) ? edge_a : static_cast<uint8_t>(edge_a / 2);
                    if (ea > 0)
                        blendPixel(fb, stride_px, max_w, max_h, x + px, y + py, 255, 255, 255, ea);
                }
            }
        }
    }
}

void drawTextSpan(uint32_t* fb, uint32_t stride_px, int max_w, int max_h,
                  int x, int y, const char* s, size_t len,
                  uint8_t r, uint8_t g, uint8_t b, uint8_t alpha_scale,
                  bool small_font, bool faux_bold = false) {
    if (!s || len == 0 || alpha_scale == 0) return;
    const mangohud::AaGlyph* glyphs = small_font ? mangohud::kFont18Glyphs : mangohud::kFont24Glyphs;
    const uint8_t* atlas            = small_font ? mangohud::kFont18Alpha  : mangohud::kFont24Alpha;
    int pen_x = x;
    const uint8_t bold_a = static_cast<uint8_t>((static_cast<uint32_t>(alpha_scale) * 96u) / 255u);
    for (size_t i = 0; i < len && s[i]; ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 32 || c > 126) c = ' ';
        const mangohud::AaGlyph& gl = glyphs[c - 32];
        if (gl.w > 0 && gl.h > 0) {
            const uint8_t* src = atlas + gl.offset;
            for (int gy = 0; gy < gl.h; ++gy) {
                for (int gx = 0; gx < gl.w; ++gx) {
                    const uint8_t ga = src[gy * gl.w + gx];
                    if (!ga) continue;
                    const uint8_t fa = static_cast<uint8_t>((static_cast<uint32_t>(ga) * alpha_scale) / 255u);
                    if (fa)
                        blendPixel(fb, stride_px, max_w, max_h,
                                   pen_x + gl.xoff + gx, y + gl.yoff + gy, r, g, b, fa);
                    if (faux_bold) {
                        const uint8_t ba = static_cast<uint8_t>((static_cast<uint32_t>(ga) * bold_a) / 255u);
                        if (ba)
                            blendPixel(fb, stride_px, max_w, max_h,
                                       pen_x + gl.xoff + gx + 1, y + gl.yoff + gy, r, g, b, ba);
                    }
                }
            }
        }
        pen_x += gl.advance;
    }
}

struct WrappedLine {
    const char* ptr;
    size_t      len;
};

constexpr size_t kMaxWrapLines = 4;

size_t wrapText(const char* text, int max_px_w, bool small_font,
                WrappedLine out[kMaxWrapLines]) {
    if (!text || text[0] == '\0' || max_px_w <= 0)
        return 0;
    const mangohud::AaGlyph* glyphs = small_font ? mangohud::kFont18Glyphs : mangohud::kFont24Glyphs;
    size_t count = 0;
    const char* p = text;

    while (*p && count < kMaxWrapLines) {
        while (*p == ' ') ++p;
        if (!*p) break;

        const char* line_start = p;
        const char* last_space = nullptr;
        int cur_w = 0;

        while (*p && *p != '\n') {
            unsigned char c = static_cast<unsigned char>(*p);
            if (c < 32 || c > 126) c = ' ';
            const int adv = glyphs[c - 32].advance;
            if (cur_w + adv > max_px_w && p > line_start) {
                if (last_space && last_space > line_start)
                    p = last_space;
                break;
            }
            if (*p == ' ')
                last_space = p;
            cur_w += adv;
            ++p;
        }

        size_t len = static_cast<size_t>(p - line_start);
        while (len > 0 && line_start[len - 1] == ' ')
            --len;
        if (len > 0)
            out[count++] = { line_start, len };

        if (*p == '\n') ++p;
    }
    return count;
}

void drawToastCard(uint32_t* fb, uint32_t width, uint32_t height, uint32_t stride_px,
                   int card_x, int card_y, int card_w, int card_h,
                   const ActiveToast& t,
                   const WrappedLine* body_lines, size_t body_line_count) {
    const int mw = static_cast<int>(width);
    const int mh = static_cast<int>(height);

    const float alpha     = t.alpha;
    const uint8_t glass_a = scaleAlpha(172, alpha); // ~67% frosted steel blue-grey
    const uint8_t edge_a  = scaleAlpha(38, alpha);  // faint 1px glassy rim
    const uint8_t txt_a   = scaleAlpha(255, alpha);
    const uint8_t body_a  = scaleAlpha(226, alpha);
    constexpr int kRadius = 12;
    constexpr int kPadX   = 18;
    constexpr int kPadY   = 14;
    constexpr int kTitleH = 22;
    constexpr int kBodyLh = 21;

    // Gentle soft shadow for PS5 lift
    fillRoundedRect(fb, stride_px, mw, mh, card_x - 1, card_y + 4, card_w + 2, card_h + 1, kRadius + 1,
                    6, 10, 18, scaleAlpha(38, alpha));
    fillRoundedRect(fb, stride_px, mw, mh, card_x, card_y + 2, card_w, card_h, kRadius,
                    6, 10, 18, scaleAlpha(58, alpha));

    // Translucent steel blue-grey frosted glass container (no hard border)
    fillRoundedGlassRect(fb, stride_px, mw, mh, card_x, card_y, card_w, card_h, kRadius,
                         66, 79, 98,   // top steel blue-grey
                         44, 54, 70,   // bottom deeper slate blue-grey
                         glass_a, edge_a);

    const int text_x = card_x + kPadX;
    int cur_y = card_y + kPadY;

    // Title in crisp white faux-bold (compact 18px)
    if (t.title[0] != '\0') {
        const size_t tlen = std::strlen(t.title);
        drawTextSpan(fb, stride_px, mw, mh, text_x, cur_y, t.title, tlen,
                     255, 255, 255, txt_a, true, true);
        cur_y += kTitleH;
    }

    // Body in regular white, left-aligned, naturally wrapped (plain text, no highlight)
    for (size_t i = 0; i < body_line_count; ++i) {
        drawTextSpan(fb, stride_px, mw, mh, text_x, cur_y,
                     body_lines[i].ptr, body_lines[i].len,
                     232, 238, 246, body_a, true, false);
        cur_y += kBodyLh;
    }
}

// Toast card geometry, shared by both renderers.
constexpr int kToastMinW    = 220;
constexpr int kToastMaxW    = 360;
constexpr int kToastPadX    = 18;
constexpr int kToastPadY    = 14;
constexpr int kToastTitleH  = 22;
constexpr int kToastBodyLh  = 21;
constexpr int kToastGapY    = 8;

struct ToastLayout {
    int         w = 0;
    int         h = 0;
    WrappedLine lines[kMaxWrapLines]{};
    size_t      n_lines = 0;
};

ToastLayout layoutToast(const ActiveToast& t) {
    ToastLayout l;
    const bool has_title = (t.title[0] != '\0');
    const bool has_body  = (t.body[0] != '\0');
    const int tw_title = has_title ? measureText(t.title, true) : 0;
    const int tw_body  = has_body ? measureText(t.body, true) : 0;
    const int max_tw   = (tw_title > tw_body) ? tw_title : tw_body;

    l.w = max_tw + kToastPadX * 2 + 6;
    if (l.w < kToastMinW) l.w = kToastMinW;
    if (l.w > kToastMaxW) l.w = kToastMaxW;
    l.n_lines = has_body ? wrapText(t.body, l.w - kToastPadX * 2, true, l.lines) : 0;

    int content_h = 0;
    if (has_title) content_h += kToastTitleH;
    content_h += static_cast<int>(l.n_lines) * kToastBodyLh;
    l.h = kToastPadY * 2 + content_h;
    return l;
}

} // namespace

bool renderToastPanel(uint32_t* buf, uint32_t max_w, uint32_t max_h,
                      const ActiveToast* toasts, size_t toast_count,
                      uint32_t* out_w, uint32_t* out_h) {
    *out_w = 0;
    *out_h = 0;
    if (!buf || !toasts || toast_count == 0)
        return false;
    const size_t limit = (toast_count < kMaxVisibleToasts) ? toast_count : kMaxVisibleToasts;
    ToastLayout layouts[kMaxVisibleToasts];
    size_t visible = 0;
    int panel_w = 0;
    int panel_h = 0;
    for (size_t i = 0; i < limit; ++i) {
        layouts[i] = layoutToast(toasts[i]);
        const int needed = panel_h + (i > 0 ? kToastGapY : 0) + layouts[i].h;
        if (static_cast<uint32_t>(needed) > max_h)
            break; // the rest do not fit
        panel_h = needed;
        if (layouts[i].w > panel_w) panel_w = layouts[i].w;
        visible = i + 1;
    }
    if (panel_w <= 0 || panel_h <= 0 || static_cast<uint32_t>(panel_w) > max_w)
        return false;

    // The game hook copies the panel without blending, so it is opaque: the
    // gaps and corners take the cards' own dark slate.
    const uint32_t backing = packRgba(30, 37, 48, 255);
    for (size_t i = 0; i < static_cast<size_t>(panel_w) * static_cast<size_t>(panel_h); ++i)
        buf[i] = backing;

    int cur_y = 0;
    for (size_t i = 0; i < visible; ++i) {
        ActiveToast t = toasts[i];
        t.alpha   = 1.0f; // no fade or slide in a copied panel
        t.slide_t = 1.0f;
        drawToastCard(buf, static_cast<uint32_t>(panel_w), static_cast<uint32_t>(panel_h),
                      static_cast<uint32_t>(panel_w), 0, cur_y, panel_w, layouts[i].h, t,
                      layouts[i].lines, layouts[i].n_lines);
        cur_y += layouts[i].h + kToastGapY;
    }
    *out_w = static_cast<uint32_t>(panel_w);
    *out_h = static_cast<uint32_t>(panel_h);
    return true;
}

void renderToastsAndBadges(uint32_t* fb, uint32_t width, uint32_t height,
                           uint32_t stride_px,
                           const ActiveToast* toasts, size_t toast_count,
                           const AppRegistration* badges, size_t badge_count,
                           bool align_right,
                           int top_offset_y) {
    if (!fb || width == 0 || height == 0)
        return;

    // 1. Compact PS5 frosted-glass system toasts at top-left (shifts to top-right
    //    below Hardware Monitor while Ultrahand drawer is open).
    constexpr int kMarginX   = 20;
    constexpr int kMarginTop = 18;

    int cur_y = (align_right && top_offset_y > 0) ? (top_offset_y + 10) : kMarginTop;
    const size_t visible_toasts = (toast_count < kMaxVisibleToasts) ? toast_count : kMaxVisibleToasts;
    for (size_t i = 0; i < visible_toasts; ++i) {
        const ActiveToast& t = toasts[i];
        const ToastLayout l = layoutToast(t);
        const int card_w = l.w;
        const int card_h = l.h;

        const int slide_dist = card_w + kMarginX + 12;
        const int off_x = static_cast<int>((1.0f - t.slide_t) * static_cast<float>(slide_dist));
        const int card_x = align_right
                               ? (static_cast<int>(width) - card_w - kMarginX + off_x)
                               : (kMarginX - off_x);

        drawToastCard(fb, width, height, stride_px, card_x, cur_y,
                      card_w, card_h, t, l.lines, l.n_lines);
        cur_y += card_h + kToastGapY;
    }

    // 2. Compact registered-app status pills at bottom-right.
    if (badges && badge_count > 0) {
        const int mw = static_cast<int>(width);
        const int mh = static_cast<int>(height);
        constexpr int kPillH   = 30;
        constexpr int kPillGap = 6;
        int cur_y = mh - 20 - kPillH;
        for (size_t i = 0; i < badge_count && cur_y >= 120; ++i) {
            const AppRegistration& b = badges[i];
            if (!b.badge_visible || b.badge_text[0] == '\0')
                continue;
            const int tw = measureText(b.badge_text, true);
            const int pw = tw + 30;
            const int px = mw - pw - 20;

            uint8_t ar, ag, ab, aa;
            unpackRgba(b.accent_rgba, &ar, &ag, &ab, &aa);

            fillRoundedRect(fb, stride_px, mw, mh, px, cur_y, pw, kPillH, 8,
                            14, 18, 24, 215);
            fillRoundedRect(fb, stride_px, mw, mh, px + 8, cur_y + 10, 6, 10, 3,
                            ar, ag, ab, 255);
            drawTextClipped(fb, stride_px, mw, mh, px + 20, cur_y + 5, pw - 26,
                            b.badge_text, 242, 246, 252, 255, true);
            cur_y -= (kPillH + kPillGap);
        }
    }
}

} // namespace kaihen::overlay
