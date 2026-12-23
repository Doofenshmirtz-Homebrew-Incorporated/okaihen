// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <cstring>

namespace plugin_host {

constexpr uint32_t NroMagic = 0x304F524Eu; // "NRO0"
constexpr size_t NroHeaderSize = 0x80;
constexpr size_t NroPageSize = 0x1000;
constexpr size_t NroMaxImageSize = 8u * 1024u * 1024u;
constexpr size_t NroMaxBssSize = 8u * 1024u * 1024u;

struct NroHeaderInfo {
    uint32_t image_size;
    uint32_t bss_size;
    uint32_t text_offset;
    uint32_t text_size;
    uint32_t ro_offset;
    uint32_t ro_size;
    uint32_t data_offset;
    uint32_t data_size;
};

inline uint32_t readLe32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline size_t alignPage(size_t value) {
    return (value + (NroPageSize - 1)) & ~(NroPageSize - 1);
}

/// Validates an NRO0 header against the file size on disk.
/// Does not require NRR registration (kaiHEN RO accepts homebrew NROs directly).
inline bool parseNroHeader(const uint8_t* bytes, size_t file_size, NroHeaderInfo* out) {
    if (!bytes || !out || file_size < NroHeaderSize)
        return false;
    const uint32_t magic = readLe32(bytes + 0x10);
    if (magic != NroMagic)
        return false;

    NroHeaderInfo info = {};
    info.image_size  = readLe32(bytes + 0x18);
    info.text_offset = readLe32(bytes + 0x20);
    info.text_size   = readLe32(bytes + 0x24);
    info.ro_offset   = readLe32(bytes + 0x28);
    info.ro_size     = readLe32(bytes + 0x2C);
    info.data_offset = readLe32(bytes + 0x30);
    info.data_size   = readLe32(bytes + 0x34);
    info.bss_size    = readLe32(bytes + 0x38);

    if (info.image_size < NroHeaderSize || info.image_size > file_size ||
        info.image_size > NroMaxImageSize || (info.image_size & (NroPageSize - 1)) != 0)
        return false;
    if (info.bss_size > NroMaxBssSize || (info.bss_size & (NroPageSize - 1)) != 0)
        return false;
    if (info.text_offset != 0 || info.text_size == 0 ||
        (info.text_size & (NroPageSize - 1)) != 0)
        return false;
    if (info.ro_offset != info.text_offset + info.text_size ||
        (info.ro_size & (NroPageSize - 1)) != 0)
        return false;
    if (info.data_offset != info.ro_offset + info.ro_size ||
        (info.data_size & (NroPageSize - 1)) != 0)
        return false;
    if (info.data_offset + info.data_size != info.image_size)
        return false;

    *out = info;
    return true;
}

} // namespace plugin_host
