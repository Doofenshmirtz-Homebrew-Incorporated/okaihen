// SPDX-License-Identifier: GPL-2.0-only
// The header of writeExeFsPackage's packages, with and without a marker file.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>

#include "../../common/exefs_package_layout.hpp"

namespace {

template <typename T>
T at(const ounce::ExeFsPackageLayout& layout, size_t offset) {
    T value;
    assert(offset + sizeof(value) <= layout.header_size);
    std::memcpy(&value, layout.header + offset, sizeof(value));
    return value;
}

/// Checks one entry as FS reads it: its place in the package, size and name.
void checkEntry(const ounce::ExeFsPackageLayout& layout, u32 index, const char* name,
                u64 offset, u64 size) {
    const u32 count = at<u32>(layout, 4);
    const size_t names = 16 + count * 24;
    assert(index < count && names + at<u32>(layout, 8) == layout.header_size);
    const size_t entry = 16 + index * 24;
    assert(at<u64>(layout, entry) == offset && at<u64>(layout, entry + 8) == size);
    const size_t name_at = names + at<u32>(layout, entry + 16);
    assert(name_at + std::strlen(name) < layout.header_size);
    assert(!std::strcmp(reinterpret_cast<const char*>(layout.header + name_at), name));
    assert(layout.header_size + offset + size <= layout.size);
}

} // namespace

int main() {
    ounce::ExeFsPackageLayout layout;
    for (const u64 main_size : {u64(0x20), u64(0x2345)}) {
        const u64 policy_offset = (main_size + 0x1f) / 0x20 * 0x20;
        assert(ounce::layoutExeFsPackage(main_size, 0x333, nullptr, 4, &layout));
        assert(!std::memcmp(layout.header, "PFS0\2\0\0\0", 8) && layout.header_size == 79);
        assert(layout.policy_offset == policy_offset);
        checkEntry(layout, 0, "main", 0, main_size);
        checkEntry(layout, 1, "main.npdm", policy_offset, 0x333);
        assert(layout.size == 79 + policy_offset + 0x333);

        assert(ounce::layoutExeFsPackage(main_size, 0x333, "kaihen.donor", 4, &layout));
        assert(at<u32>(layout, 4) == 3);
        checkEntry(layout, 0, "main", 0, main_size);
        checkEntry(layout, 1, "main.npdm", policy_offset, 0x333);
        checkEntry(layout, 2, "kaihen.donor", policy_offset + 0x333, 4);
        assert(layout.size == layout.header_size + policy_offset + 0x333 + 4);
    }
    // 31 characters fit with their NUL, 32 do not.
    assert(ounce::layoutExeFsPackage(1, 1, "0123456789012345678901234567890", 1, &layout));
    assert(!ounce::layoutExeFsPackage(1, 1, "01234567890123456789012345678901", 1, &layout));
    std::puts("exefs package tests passed");
}
