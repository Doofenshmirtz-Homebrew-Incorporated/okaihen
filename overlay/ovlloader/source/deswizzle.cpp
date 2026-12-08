// SPDX-License-Identifier: MIT
// Tegra 16Bx2 block-linear deswizzler for Switch / Switch 2 framebuffers.
// Kept standalone (no <switch.h>) so host unit tests can link it directly.
#include <cstdint>
#include <cstring>

namespace ovlloader {

/// Computes the byte offset of pixel (x, y) in a Tegra 16Bx2 block-linear surface
/// matching libnx's framebufferCreate / libtesla's getPixelOffset layout:
///   GOB = 64 bytes wide x 8 rows tall (512 bytes)
///   Block = 1 GOB wide x (1 << block_height_log2) GOBs tall
void deswizzleBlockLinear(const uint8_t* src, uint8_t* dst,
                          uint32_t width, uint32_t height,
                          uint32_t bpp, uint32_t block_height_log2) {
    if (!src || !dst || width == 0 || height == 0 || (bpp != 2u && bpp != 4u))
        return;

    const uint32_t stride_bytes = ((width * bpp) + 63u) & ~63u;
    const uint32_t gobs_in_x    = stride_bytes / 64u;
    const uint32_t block_h_gobs = 1u << (block_height_log2 & 7u);
    const uint32_t block_h_rows = block_h_gobs * 8u;
    const uint32_t block_bytes  = block_h_gobs * 512u;

    for (uint32_t y = 0; y < height; ++y) {
        const uint32_t block_y      = y / block_h_rows;
        const uint32_t y_in_block   = y % block_h_rows;
        const uint32_t gob_y        = y_in_block / 8u;
        const uint32_t y_in_gob     = y_in_block % 8u;
        const uint32_t block_row_off = block_y * gobs_in_x * block_bytes;

        uint8_t* dst_row = dst + static_cast<size_t>(y) * width * bpp;

        for (uint32_t x = 0; x < width; ++x) {
            const uint32_t x_bytes  = x * bpp;
            const uint32_t gob_x    = x_bytes / 64u;
            const uint32_t x_in_gob = x_bytes % 64u;

            // Standard Tegra X1/T239 16Bx2 intra-GOB byte offset:
            //   bit 8 = x_in_gob[5]
            //   bit 7..6 = y_in_gob[2..1]
            //   bit 5 = x_in_gob[4]
            //   bit 4 = y_in_gob[0]
            //   bit 3..0 = x_in_gob[3..0]
            const uint32_t intra_gob =
                ((x_in_gob & 0x20u) << 3) |
                ((y_in_gob & 0x06u) << 5) |
                ((x_in_gob & 0x10u) << 1) |
                ((y_in_gob & 0x01u) << 4) |
                (x_in_gob & 0x0Fu);

            const size_t src_off =
                static_cast<size_t>(block_row_off) +
                static_cast<size_t>(gob_x) * block_bytes +
                static_cast<size_t>(gob_y) * 512u +
                static_cast<size_t>(intra_gob);

            if (bpp == 2u) {
                std::memcpy(dst_row + x_bytes, src + src_off, 2u);
            } else {
                std::memcpy(dst_row + x_bytes, src + src_off, 4u);
            }
        }
    }
}

} // namespace ovlloader
