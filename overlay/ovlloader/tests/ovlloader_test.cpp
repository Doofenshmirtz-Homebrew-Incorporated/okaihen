// SPDX-License-Identifier: MIT
// Host unit tests for Switch 2 nx-ovlloader VirtualFramebuffer and Tegra 16Bx2 deswizzler.
#include "ovl_fb.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

namespace ovlloader {
void deswizzleBlockLinear(const uint8_t* src, uint8_t* dst,
                          uint32_t width, uint32_t height,
                          uint32_t bpp, uint32_t block_height_log2);
}

namespace {

// Reference Tegra 16Bx2 swizzler (matches libtesla / libnx framebufferCreate).
size_t tegraSwizzleOffset(uint32_t x, uint32_t y, uint32_t width, uint32_t bpp, uint32_t bh_log2) {
    const uint32_t stride_bytes = ((width * bpp) + 63u) & ~63u;
    const uint32_t gobs_in_x    = stride_bytes / 64u;
    const uint32_t block_h_gobs = 1u << bh_log2;
    const uint32_t block_h_rows = block_h_gobs * 8u;
    const uint32_t block_bytes  = block_h_gobs * 512u;

    const uint32_t block_y    = y / block_h_rows;
    const uint32_t y_in_block = y % block_h_rows;
    const uint32_t gob_y      = y_in_block / 8u;
    const uint32_t y_in_gob   = y_in_block % 8u;

    const uint32_t x_bytes  = x * bpp;
    const uint32_t gob_x    = x_bytes / 64u;
    const uint32_t x_in_gob = x_bytes % 64u;

    const uint32_t intra =
        ((x_in_gob & 0x20u) << 3) |
        ((y_in_gob & 0x06u) << 5) |
        ((x_in_gob & 0x10u) << 1) |
        ((y_in_gob & 0x01u) << 4) |
        (x_in_gob & 0x0Fu);

    return static_cast<size_t>(block_y) * gobs_in_x * block_bytes +
           static_cast<size_t>(gob_x) * block_bytes +
           static_cast<size_t>(gob_y) * 512u +
           static_cast<size_t>(intra);
}

void testVirtualFramebuffer() {
    ovlloader::VirtualFramebuffer fb;
    fb.init();

    OvlDisplayState st{};
    fb.getDisplayState(&st);
    assert(st.active == 0);
    assert(st.frame_seq == 0);
    assert(st.ovl_loaded == 0);

    // Toggle via input
    OvlInputState in{};
    in.buttons = 0x1234;
    in.toggle_requested = 1;
    fb.updateInput(in);
    fb.getDisplayState(&st);
    assert(st.active == 1);

    fb.setCurrentOverlay("sdmc:/switch/.overlays/ovlmenu.ovl", true);
    fb.getDisplayState(&st);
    assert(st.ovl_loaded == 1);
    assert(std::strcmp(st.current_ovl, "ovlmenu.ovl") == 0);

    // Submit a 4x2 RGBA4444 frame
    const uint16_t src4444[8] = {
        0xF00F, 0xF0F0, 0xFF00, 0xFFFF,
        0x8123, 0x4567, 0x89AB, 0xCDEF
    };
    fb.submitFrame(src4444, 4, 2, OvlFbFormat_RGBA4444, 8);

    uint16_t dst4444[8] = {};
    OvlFrameReply rep{};
    fb.copyFramebuffer(0, dst4444, sizeof(dst4444), &rep);
    assert(rep.copied == 1);
    assert(rep.frame_seq == 1);
    assert(rep.width == 4 && rep.height == 2);
    assert(rep.byte_size == 16);
    assert(std::memcmp(dst4444, src4444, sizeof(src4444)) == 0);

    // Same last_seq must skip copy
    OvlFrameReply rep2{};
    fb.copyFramebuffer(rep.frame_seq, dst4444, sizeof(dst4444), &rep2);
    assert(rep2.copied == 0);
    assert(rep2.frame_seq == 1);

    // Submit RGBA8888 and verify conversion to RGBA4444
    const uint32_t src8888[2] = { 0xFF804020u, 0x80F0A010u };
    fb.submitFrame(src8888, 2, 1, OvlFbFormat_RGBA8888, 8);
    fb.copyFramebuffer(1, dst4444, sizeof(dst4444), &rep);
    assert(rep.copied == 1);
    assert(rep.frame_seq == 2);
    assert(dst4444[0] == 0xF842u);
    assert(dst4444[1] == 0x8FA1u);
}

void testDeswizzle4444() {
    // Full Tesla 448x720 RGBA4444 block_height_log2 = 4 round-trip test
    constexpr uint32_t W = 448, H = 720, BPP = 2, BH = 4;
    const uint32_t stride_bytes = ((W * BPP) + 63u) & ~63u;
    const uint32_t block_rows   = (1u << BH) * 8u;
    const uint32_t aligned_h    = ((H + block_rows - 1u) / block_rows) * block_rows;
    std::vector<uint8_t> swizzled(static_cast<size_t>(stride_bytes) * aligned_h, 0);
    std::vector<uint16_t> expected(W * H);

    for (uint32_t y = 0; y < H; ++y) {
        for (uint32_t x = 0; x < W; ++x) {
            const uint16_t px = static_cast<uint16_t>(((x * 13u + y * 7u) & 0xFFFFu));
            expected[y * W + x] = px;
            const size_t off = tegraSwizzleOffset(x, y, W, BPP, BH);
            assert(off + 2 <= swizzled.size());
            std::memcpy(swizzled.data() + off, &px, 2);
        }
    }

    std::vector<uint16_t> linear(W * H, 0);
    ovlloader::deswizzleBlockLinear(swizzled.data(),
                                    reinterpret_cast<uint8_t*>(linear.data()),
                                    W, H, BPP, BH);
    assert(std::memcmp(linear.data(), expected.data(), expected.size() * 2) == 0);
}

void testDeswizzle8888() {
    constexpr uint32_t W = 64, H = 32, BPP = 4, BH = 2;
    const uint32_t stride_bytes = ((W * BPP) + 63u) & ~63u;
    const uint32_t block_rows   = (1u << BH) * 8u;
    const uint32_t aligned_h    = ((H + block_rows - 1u) / block_rows) * block_rows;
    std::vector<uint8_t> swizzled(static_cast<size_t>(stride_bytes) * aligned_h, 0);
    std::vector<uint32_t> expected(W * H);

    for (uint32_t y = 0; y < H; ++y) {
        for (uint32_t x = 0; x < W; ++x) {
            const uint32_t px = 0xFF000000u | (y << 16) | (x << 8) | ((x ^ y) & 0xFFu);
            expected[y * W + x] = px;
            const size_t off = tegraSwizzleOffset(x, y, W, BPP, BH);
            assert(off + 4 <= swizzled.size());
            std::memcpy(swizzled.data() + off, &px, 4);
        }
    }

    std::vector<uint32_t> linear(W * H, 0);
    ovlloader::deswizzleBlockLinear(swizzled.data(),
                                    reinterpret_cast<uint8_t*>(linear.data()),
                                    W, H, BPP, BH);
    assert(std::memcmp(linear.data(), expected.data(), expected.size() * 4) == 0);
}

} // namespace

int main() {
    testVirtualFramebuffer();
    testDeswizzle4444();
    testDeswizzle8888();
    std::printf("ovlloader_test: ALL PASSED\n");
    return 0;
}
