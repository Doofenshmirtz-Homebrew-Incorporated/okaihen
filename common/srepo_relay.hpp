// SPDX-License-Identifier: GPL-2.0-only
// Host-testable framing codec for kaiHEN's RAM-only srepo:u shared-memory
// donor relay (KHNK1 text chunks + KHNC2 control block). Zero NAND writes.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "nvkernel_dump_protocol.h"

namespace ounce::srepo {

struct ChunkHeader {
    uint32_t tag = 0;
    size_t   index = 0;
    size_t   total = 0;
    size_t   payload_len = 0;
    size_t   header_bytes = 0;
};

/// Formats one KHNK1 text chunk header + payload into @p slot_buf (of size @p slot_sz).
/// Returns total bytes written (excluding trailing NUL), or 0 if it does not fit.
inline size_t encodeTextChunk(uint32_t tag, size_t index, size_t total,
                              const char* payload, size_t payload_len,
                              char* slot_buf, size_t slot_sz) {
    if (!slot_buf || slot_sz <= NVKERNEL_RELAY_CHUNK_META_MAX + 1u ||
        (!payload && payload_len > 0))
        return 0;
    const int hlen = std::snprintf(slot_buf, NVKERNEL_RELAY_CHUNK_META_MAX,
                                   "KHNK1:%04x:%zu/%zu:%zu\n",
                                   tag & 0xffffu, index, total, payload_len);
    if (hlen <= 0 || static_cast<size_t>(hlen) >= NVKERNEL_RELAY_CHUNK_META_MAX)
        return 0;
    const size_t h = static_cast<size_t>(hlen);
    if (h + payload_len >= slot_sz)
        return 0;
    if (payload_len > 0)
        std::memcpy(slot_buf + h, payload, payload_len);
    slot_buf[h + payload_len] = '\0';
    return h + payload_len;
}

/// Parses a KHNK1 chunk header from @p slot_buf (length @p slot_sz) and validates
/// that payload_len fits inside the remaining buffer.
inline bool decodeTextChunk(const char* slot_buf, size_t slot_sz, ChunkHeader* out) {
    if (!slot_buf || !out || slot_sz < 12u || std::memcmp(slot_buf, "KHNK1:", 6) != 0)
        return false;
    const void* nl = std::memchr(slot_buf, '\n', slot_sz);
    if (!nl)
        return false;
    const size_t hlen = static_cast<size_t>(static_cast<const char*>(nl) - slot_buf) + 1u;
    if (hlen >= NVKERNEL_RELAY_CHUNK_META_MAX)
        return false;
    char hdr[NVKERNEL_RELAY_CHUNK_META_MAX] = {};
    std::memcpy(hdr, slot_buf, hlen - 1u);
    unsigned tag = 0;
    size_t idx = 0, tot = 0, plen = 0;
    if (std::sscanf(hdr, "KHNK1:%4x:%zu/%zu:%zu", &tag, &idx, &tot, &plen) != 4)
        return false;
    if (tot == 0 || idx >= tot || hlen + plen > slot_sz)
        return false;
    out->tag = tag;
    out->index = idx;
    out->total = tot;
    out->payload_len = plen;
    out->header_bytes = hlen;
    return true;
}

/// Initializes a KHNC2 control block for a RAM-only donor run.
inline void initControlBlock(NvKernelRelayControl* ctrl, uint32_t tag,
                             NvKernelRelayPhase phase = NvKernelRelayPhase_Init) {
    if (!ctrl) return;
    std::memset(ctrl, 0, sizeof(*ctrl));
    std::memcpy(ctrl->magic, NVKERNEL_RELAY_CTL_MAGIC, NVKERNEL_RELAY_CTL_MAGIC_LEN);
    ctrl->tag = tag & 0xffffu;
    ctrl->phase = static_cast<uint32_t>(phase);
}

} // namespace ounce::srepo
