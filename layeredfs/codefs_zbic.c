// SPDX-License-Identifier: GPL-2.0-only
// Decode-only build of the ZBIC-enabled Zstandard that nup-loader ships
// (programs/nup-loader/source/zbic). The size options below drop the faster
// decoding variants, not any part of the format.
#include "codefs_zbic.h"

#define ZSTD_STATIC_LINKING_ONLY
#define ZSTD_ZBIC_SUPPORT 1
#define ZSTD_DISABLE_ASM 1
#define ZSTD_NO_INLINE 1
#define HUF_FORCE_DECOMPRESS_X1 1
#define ZSTD_FORCE_DECOMPRESS_SEQUENCES_SHORT 1
#define ZSTD_NO_TRACE 1
#define ZSTDLIB_VISIBLE static
#define ZSTDLIB_HIDDEN static

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#pragma GCC diagnostic ignored "-Wunused-but-set-variable"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wimplicit-fallthrough"
#include "../programs/nup-loader/source/zbic/zstd.h"
#include "../programs/nup-loader/source/zbic/zstd.inc"
#pragma GCC diagnostic pop

#if !__STDC_HOSTED__
// The resident links no libc. Zstandard copies with these; a static decoder
// never allocates, so malloc and free are unreachable.
__attribute__((visibility("hidden"))) void* memcpy(void* output,
                                                   const void* input,
                                                   size_t size) {
    unsigned char* destination = (unsigned char*)output;
    const unsigned char* source = (const unsigned char*)input;
    for (size_t index = 0; index < size; index++)
        destination[index] = source[index];
    return output;
}

__attribute__((visibility("hidden"))) void* memmove(void* output,
                                                    const void* input,
                                                    size_t size) {
    unsigned char* destination = (unsigned char*)output;
    const unsigned char* source = (const unsigned char*)input;
    if (destination < source) {
        for (size_t index = 0; index < size; index++)
            destination[index] = source[index];
    } else {
        for (size_t index = size; index; index--)
            destination[index - 1] = source[index - 1];
    }
    return output;
}

__attribute__((visibility("hidden"))) void* memset(void* output, int value,
                                                   size_t size) {
    unsigned char* bytes = (unsigned char*)output;
    for (size_t index = 0; index < size; index++)
        bytes[index] = (unsigned char)value;
    return output;
}

__attribute__((visibility("hidden"))) void* malloc(size_t size) {
    (void)size;
    return NULL;
}

__attribute__((visibility("hidden"))) void* calloc(size_t count, size_t size) {
    (void)count;
    (void)size;
    return NULL;
}

__attribute__((visibility("hidden"))) void free(void* pointer) {
    (void)pointer;
}
#endif

#ifdef LAYEREDFS_ZBIC_TEST
// Host tests only: ZBIC fixtures and the workspace zstd needs.
size_t layeredfsZbicTestCompress(void* output, size_t capacity,
                                 const void* input, size_t size) {
    const size_t result = ZSTD_compress(output, capacity, input, size, 3);
    return ZSTD_isError(result) ? 0 : result;
}

size_t layeredfsZbicTestWorkspaceNeeded(void) {
    return ZSTD_estimateDStreamSize((size_t)1
                                    << LAYEREDFS_ZBIC_WINDOW_LOG_MAX);
}
#endif

bool layeredfsZbicFrameFits(const void* frame, size_t size,
                            uint64_t content_size) {
    ZSTD_FrameHeader header;
    if (!frame || ZSTD_getFrameHeader(&header, frame, size) != 0)
        return false;
    if (header.frameType != ZSTD_frame || header.dictID ||
        header.windowSize > ((uint64_t)1 << LAYEREDFS_ZBIC_WINDOW_LOG_MAX))
        return false;
    return header.frameContentSize == ZSTD_CONTENTSIZE_UNKNOWN ||
           header.frameContentSize == content_size;
}

void* layeredfsZbicStart(void* workspace, size_t workspace_size) {
    ZSTD_DStream* stream = ZSTD_initStaticDStream(workspace, workspace_size);
    if (!stream ||
        ZSTD_isError(ZSTD_DCtx_setParameter(
            stream, ZSTD_d_windowLogMax, LAYEREDFS_ZBIC_WINDOW_LOG_MAX)))
        return NULL;
    return stream;
}

int layeredfsZbicDecode(void* decoder, const void* input, size_t input_size,
                        size_t* input_position, void* output,
                        size_t output_size, size_t* output_position) {
    ZSTD_inBuffer in = {input, input_size, *input_position};
    ZSTD_outBuffer out = {output, output_size, *output_position};
    const size_t result =
        ZSTD_decompressStream((ZSTD_DStream*)decoder, &out, &in);
    *input_position = in.pos;
    *output_position = out.pos;
    if (ZSTD_isError(result)) return -1;
    return result == 0 ? 1 : 0;
}
