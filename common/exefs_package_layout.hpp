// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// The PFS0 header of the ExeFS packages that writeExeFsPackage
// (policy_package.cpp) writes: main, main.npdm and, for some, a marker file.
// Only the libnx types, so that host tests build it.
extern "C" {
#include <switch/types.h>
}
#include <cstring>

namespace ounce {

/// Longest marker file name, with its NUL.
constexpr u32 PackageMarkerNameLimit = 32;

struct ExeFsPackageLayout {
    u8 header[16 + 3 * 24 + sizeof("main") + sizeof("main.npdm") + PackageMarkerNameLimit];
    u32 header_size;
    /// Where main.npdm starts, from the end of the header; main starts at 0.
    u64 policy_offset;
    /// The whole package. The marker, if any, is its end.
    u64 size;
};

/// Lays out a package. marker_name may be null: the package then has no marker
/// file. Returns false for a marker name that is too long.
inline bool layoutExeFsPackage(u64 main_size, u64 policy_size, const char* marker_name,
                               u64 marker_size, ExeFsPackageLayout* out) {
    constexpr char Names[] = "main\0main.npdm"; // The literal's own NUL ends it.
    constexpr u32 MarkerNameOffset = sizeof(Names);
    const size_t marker_length = marker_name ? std::strlen(marker_name) + 1 : 0;
    if (marker_length > PackageMarkerNameLimit) return false;
    if (!marker_name) marker_size = 0;

    *out = {};
    const u32 count = marker_name ? 3 : 2;
    const u32 names_size = MarkerNameOffset + static_cast<u32>(marker_length);
    out->policy_offset = (main_size + 0x1f) & ~u64(0x1f);
    std::memcpy(out->header, "PFS0", 4);
    std::memcpy(out->header + 4, &count, sizeof(count));
    std::memcpy(out->header + 8, &names_size, sizeof(names_size));

    const auto entry = [out](u32 index, u64 offset, u64 size, u32 name_offset) {
        u8* at = out->header + 16 + index * 24;
        std::memcpy(at, &offset, sizeof(offset));
        std::memcpy(at + 8, &size, sizeof(size));
        std::memcpy(at + 16, &name_offset, sizeof(name_offset));
    };
    const u64 marker_offset = out->policy_offset + policy_size;
    entry(0, 0, main_size, 0);
    entry(1, out->policy_offset, policy_size, sizeof("main"));
    u8* names = out->header + 16 + count * 24;
    std::memcpy(names, Names, sizeof(Names));
    if (marker_name) {
        entry(2, marker_offset, marker_size, MarkerNameOffset);
        std::memcpy(names + MarkerNameOffset, marker_name, marker_length);
    }
    out->header_size = 16 + count * 24 + names_size;
    out->size = out->header_size + marker_offset + marker_size;
    return true;
}

} // namespace ounce
