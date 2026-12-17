// SPDX-License-Identifier: GPL-2.0-only
// ZBIC is Zstandard with Nintendo's frame magic ("ZBIC") and binary
// interpolative coding of its entropy tables. Switch 2 NSOs mark ZBIC
// segments with flag bit 7. This decoder streams one frame at a time in a
// caller-supplied workspace and never allocates.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// The workspace holds a decoder for frames whose window is at most 2 MiB,
// the window every Switch 2 NSO segment observed so far uses (window
// descriptor 0x58). codefs_zbic_test checks the size against zstd's estimate.
#define LAYEREDFS_ZBIC_WINDOW_LOG_MAX 21
#define LAYEREDFS_ZBIC_WORKSPACE_SIZE 0x278000
// Enough bytes for any frame header (ZSTD_FRAMEHEADERSIZE_MAX).
#define LAYEREDFS_ZBIC_FRAME_HEADER_MAX 18

// True when frame begins a ZBIC frame that the workspace can decode and that
// declares content_size bytes, or no content size.
bool layeredfsZbicFrameFits(const void* frame, size_t size,
                            uint64_t content_size);

// Prepares a decoder in workspace for a new frame. Returns NULL when the
// workspace is too small or misaligned.
void* layeredfsZbicStart(void* workspace, size_t workspace_size);

// Decodes input[*input_position, input_size) into
// output[*output_position, output_size), advancing both positions. Returns 1
// when the frame is complete, 0 when it needs more input or output space,
// and -1 for corrupt data.
int layeredfsZbicDecode(void* decoder, const void* input, size_t input_size,
                        size_t* input_position, void* output,
                        size_t output_size, size_t* output_position);

#ifdef __cplusplus
}
#endif
