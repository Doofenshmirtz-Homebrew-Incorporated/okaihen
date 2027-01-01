// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#include "overlay_map.hpp"

#include <array>
#include <cassert>
#include <cstring>

namespace {

struct Source {
    const char* bytes;
    std::size_t size;
    unsigned reads;
};

std::uint32_t readSource(void* context, std::uint64_t offset,
                         void* destination, std::uint64_t size) {
    Source& source = *static_cast<Source*>(context);
    source.reads++;
    if (offset > source.size || size > source.size - offset)
        return 0x1234;
    std::memcpy(destination, source.bytes + offset, static_cast<std::size_t>(size));
    return 0;
}

} // namespace

int main() {
    Source original = {"ABCDEFGH", 8, 0};
    Source first = {"xy", 2, 0};
    Source second = {"zz", 2, 0};
    const LayeredFs::Segment segments[] = {
        {2, 2, 0, &first, readSource},
        {10, 2, 0, &second, readSource},
    };
    const LayeredFs::View view = {
        8, 16, segments, 2, &original, readSource,
    };
    assert(LayeredFs::validateView(view));

    std::array<char, 16> output = {};
    std::uint32_t result = 0xffff;
    bool handled = LayeredFs::readOverlay(view, 0, output.data(),
                                          output.size(), &result);
    assert(handled && result == 0);
    const char expected[] = {'A', 'B', 'x', 'y', 'E', 'F', 'G', 'H',
                             0, 0, 'z', 'z', 0, 0, 0, 0};
    assert(std::memcmp(output.data(), expected, sizeof(expected)) == 0);
    assert(original.reads == 2 && first.reads == 1 && second.reads == 1);

    const unsigned previous_original_reads = original.reads;
    handled = LayeredFs::readOverlay(view, 4, output.data(), 2, &result);
    assert(!handled && original.reads == previous_original_reads);

    handled = LayeredFs::readOverlay(view, 15, output.data(), 2, &result);
    assert(!handled);

    Source short_source = {"q", 1, 0};
    const LayeredFs::Segment failing_segment = {2, 2, 0, &short_source, readSource};
    const LayeredFs::View failing_view = {
        8, 8, &failing_segment, 1, &original, readSource,
    };
    assert(LayeredFs::validateView(failing_view));
    handled = LayeredFs::readOverlay(failing_view, 2, output.data(), 2, &result);
    assert(handled && result == 0x1234);

    const LayeredFs::Segment overlapping[] = {
        {2, 3, 0, &first, readSource},
        {4, 2, 0, &second, readSource},
    };
    const LayeredFs::View invalid = {
        8, 8, overlapping, 2, &original, readSource,
    };
    assert(!LayeredFs::validateView(invalid));

    const LayeredFs::Segment alias = {8, 4, 2, nullptr, nullptr};
    const LayeredFs::View aliased_view = {
        8, 12, &alias, 1, &original, readSource,
    };
    assert(LayeredFs::validateView(aliased_view));
    handled = LayeredFs::readOverlay(aliased_view, 8, output.data(), 4,
                                    &result);
    assert(handled && result == 0);
    assert(std::memcmp(output.data(), "CDEF", 4) == 0);

    const LayeredFs::Segment bad_alias = {8, 4, 6, nullptr, nullptr};
    const LayeredFs::View bad_alias_view = {
        8, 12, &bad_alias, 1, &original, readSource,
    };
    assert(!LayeredFs::validateView(bad_alias_view));

    // Every start in views of 0 to 9 segments, with and without gaps, finds
    // the same bytes as a plain walk over the segments.
    for (std::size_t count = 0; count < 10; count++) {
        for (std::size_t gap = 0; gap < 3; gap++) {
            LayeredFs::Segment many[10] = {};
            char want[64] = {};
            std::size_t at = gap;
            for (std::size_t index = 0; index < count; index++) {
                const std::size_t length = 1 + index % 3;
                many[index] = {at, length, index, &original, readSource};
                original = {"ABCDEFGHIJKLMNOP", 16, 0};
                std::memcpy(want + at, original.bytes + index, length);
                at += length + gap;
            }
            const LayeredFs::View view_of_many = {
                0, sizeof(want), many, count, &original, readSource,
            };
            assert(LayeredFs::validateView(view_of_many));
            for (std::size_t start = 0; start < sizeof(want); start++) {
                char got[64] = {};
                const std::size_t length = sizeof(want) - start;
                assert(LayeredFs::readOverlay(view_of_many, start, got, length,
                                              &result));
                assert(!result && !std::memcmp(got, want + start, length));
            }
        }
    }
}
