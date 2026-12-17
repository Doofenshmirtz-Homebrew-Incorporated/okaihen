// SPDX-License-Identifier: GPL-2.0-only
#include "codefs_nso.hpp"

#include <array>
#include <cassert>
#include <cstring>
#include <vector>

extern "C" size_t layeredfsZbicTestCompress(void* output, size_t capacity,
                                            const void* input, size_t size);
extern "C" size_t layeredfsZbicTestWorkspaceNeeded(void);

namespace {

void put32(std::vector<uint8_t>& bytes, size_t offset, uint32_t value) {
    for (size_t index = 0; index < 4; index++)
        bytes[offset + index] = static_cast<uint8_t>(value >> (index * 8));
}

uint32_t get32(const uint8_t* bytes) {
    return static_cast<uint32_t>(bytes[0]) |
           static_cast<uint32_t>(bytes[1]) << 8 |
           static_cast<uint32_t>(bytes[2]) << 16 |
           static_cast<uint32_t>(bytes[3]) << 24;
}

bool readSource(void* context, uint64_t offset, void* output, size_t size) {
    const auto& bytes = *static_cast<std::vector<uint8_t>*>(context);
    if (offset > bytes.size() || size > bytes.size() - offset)
        return false;
    std::memcpy(output, bytes.data() + offset, size);
    return true;
}

std::vector<uint8_t> makeNso() {
    std::vector<uint8_t> bytes(0x130);
    std::memcpy(bytes.data(), "NSO0", 4);
    put32(bytes, 0x0c, 0x39); // LZ4 text and stale hash bits.
    put32(bytes, 0x10, 0x100);
    put32(bytes, 0x14, 0);
    put32(bytes, 0x18, 12);
    put32(bytes, 0x20, 0x110);
    put32(bytes, 0x24, 0x20);
    put32(bytes, 0x28, 3);
    put32(bytes, 0x30, 0x120);
    put32(bytes, 0x34, 0x40);
    put32(bytes, 0x38, 3);
    put32(bytes, 0x3c, 16);
    put32(bytes, 0x60, 7);
    // One LZ4 sequence: four literal bytes and an eight-byte back reference.
    const uint8_t packed[] = {0x44, 'A', 'B', 'C', 'D', 4, 0};
    std::memcpy(bytes.data() + 0x100, packed, sizeof(packed));
    std::memcpy(bytes.data() + 0x110, "ro!", 3);
    std::memcpy(bytes.data() + 0x120, "DAT", 3);
    return bytes;
}

void testCompressedAndPatchedReads() {
    std::vector<uint8_t> bytes = makeNso();
    const uint8_t first_data[] = {'x', 'y'};
    const uint8_t repeat_data[] = {'Z'};
    const uint8_t bss_data[] = {'1', '2', '3', '4'};
    const LayeredFs::NsoPatchRecord bss = {
        nullptr, bss_data, 0x43, sizeof(bss_data), false};
    const LayeredFs::NsoPatchRecord repeat = {
        &bss, repeat_data, 5, 3, true};
    const LayeredFs::NsoPatchRecord first = {
        &repeat, first_data, 4, sizeof(first_data), false};
    const LayeredFs::NsoSource source = {
        &bytes, readSource, bytes.size()};
    LayeredFs::NsoVirtualView view = {};
    assert(LayeredFs::buildNsoVirtualView(&view, source, &first) ==
           LayeredFs::NsoViewStatus::Success);
    assert(get32(view.header + 0x0c) == 0);
    assert(get32(view.header + 0x3c) == 12);
    assert(view.segments[2].virtual_size == 7);

    LayeredFs::NsoLz4Decoder decoder = {};
    LayeredFs::NsoVirtualReader reader = {&decoder};
    std::array<char, 12> text = {};
    size_t actual = 0;
    assert(LayeredFs::readNsoVirtualView(
        view, &reader, view.segments[0].virtual_offset,
        text.data(), text.size(), &actual) ==
        LayeredFs::NsoViewStatus::Success);
    assert(actual == text.size());
    assert(std::memcmp(text.data(), "ABCDxZZZABCD", 12) == 0);

    // A backward seek must restart the LZ4 decoder and produce the same data.
    std::array<char, 4> prefix = {};
    assert(LayeredFs::readNsoVirtualView(
        view, &reader, view.segments[0].virtual_offset,
        prefix.data(), prefix.size(), &actual) ==
        LayeredFs::NsoViewStatus::Success);
    assert(std::memcmp(prefix.data(), "ABCD", 4) == 0);

    std::array<char, 7> data = {};
    assert(LayeredFs::readNsoVirtualView(
        view, &reader, view.segments[2].virtual_offset,
        data.data(), data.size(), &actual) ==
        LayeredFs::NsoViewStatus::Success);
    assert(std::memcmp(data.data(), "DAT1234", 7) == 0);
}

void testInvalidInputs() {
    std::vector<uint8_t> bytes = makeNso();
    LayeredFs::NsoSource source = {&bytes, readSource, bytes.size()};
    LayeredFs::NsoVirtualView view = {};
    const uint8_t data[] = {'X'};
    const LayeredFs::NsoPatchRecord out_of_range = {
        nullptr, data, 0x10000, 1, false};
    assert(LayeredFs::buildNsoVirtualView(&view, source, &out_of_range) ==
           LayeredFs::NsoViewStatus::PatchOutOfRange);

    bytes[0x100 + 5] = 0;
    bytes[0x100 + 6] = 0;
    assert(LayeredFs::buildNsoVirtualView(&view, source, nullptr) ==
           LayeredFs::NsoViewStatus::Success);
    LayeredFs::NsoLz4Decoder decoder = {};
    LayeredFs::NsoVirtualReader reader = {&decoder};
    uint8_t output[12] = {};
    size_t actual = 0;
    assert(LayeredFs::readNsoVirtualView(
        view, &reader, view.segments[0].virtual_offset,
        output, sizeof(output), &actual) ==
        LayeredFs::NsoViewStatus::ReadFailed);
}

// Text larger than the 64 KiB input window and the 4 KiB skip buffer, so
// reads cross input refills and Zstandard blocks.
std::vector<uint8_t> makeZbicText() {
    std::vector<uint8_t> text(0x50000);
    uint32_t state = 0x12345678;
    for (size_t index = 0; index < text.size(); index++) {
        state = state * 1103515245 + 12345;
        // Repeats every 0x3000 bytes with noise, so matches reach back.
        text[index] = static_cast<uint8_t>(
            (index % 0x3000) * 7 + ((state >> 24) & 3));
    }
    return text;
}

std::vector<uint8_t> makeZbicNso(const std::vector<uint8_t>& text) {
    std::vector<uint8_t> packed(text.size() + 0x10000);
    const size_t packed_size = layeredfsZbicTestCompress(
        packed.data(), packed.size(), text.data(), text.size());
    assert(packed_size && std::memcmp(packed.data(), "ZBIC", 4) == 0);
    packed.resize(packed_size);

    std::vector<uint8_t> bytes(0x100 + packed.size() + 0x20);
    std::memcpy(bytes.data(), "NSO0", 4);
    put32(bytes, 0x0c, 0xb9); // ZBIC text and stale hash bits.
    put32(bytes, 0x10, 0x100);
    put32(bytes, 0x14, 0);
    put32(bytes, 0x18, static_cast<uint32_t>(text.size()));
    const uint32_t ro_file = static_cast<uint32_t>(0x100 + packed.size());
    const uint32_t ro_memory = static_cast<uint32_t>(text.size());
    put32(bytes, 0x20, ro_file);
    put32(bytes, 0x24, ro_memory);
    put32(bytes, 0x28, 3);
    put32(bytes, 0x30, ro_file + 0x10);
    put32(bytes, 0x34, ro_memory + 0x1000);
    put32(bytes, 0x38, 3);
    put32(bytes, 0x60, static_cast<uint32_t>(packed.size()));
    std::memcpy(bytes.data() + 0x100, packed.data(), packed.size());
    std::memcpy(bytes.data() + ro_file, "ro!", 3);
    std::memcpy(bytes.data() + ro_file + 0x10, "DAT", 3);
    return bytes;
}

void testZbicWorkspace() {
    assert(layeredfsZbicTestWorkspaceNeeded() <=
           LAYEREDFS_ZBIC_WORKSPACE_SIZE);
}

void testZbicReads() {
    std::vector<uint8_t> text = makeZbicText();
    std::vector<uint8_t> bytes = makeZbicNso(text);
    // One patch in the first input window, one past several refills.
    const uint8_t late_data[] = {0xc0, 0x03, 0x5f, 0xd6};
    const uint8_t early_data[] = {'P', 'A', 'T', 'C', 'H'};
    const LayeredFs::NsoPatchRecord late = {
        nullptr, late_data, 0x3a9a0, sizeof(late_data), false};
    const LayeredFs::NsoPatchRecord early = {
        &late, early_data, 0x10, sizeof(early_data), false};
    std::vector<uint8_t> expected = text;
    std::memcpy(expected.data() + 0x10, early_data, sizeof(early_data));
    std::memcpy(expected.data() + 0x3a9a0, late_data, sizeof(late_data));

    const LayeredFs::NsoSource source = {&bytes, readSource, bytes.size()};
    LayeredFs::NsoVirtualView view = {};
    assert(LayeredFs::buildNsoVirtualView(&view, source, &early) ==
           LayeredFs::NsoViewStatus::Success);
    assert(get32(view.header + 0x0c) == 0);
    assert(get32(view.header + 0x60) == text.size());

    auto* decoder = new LayeredFs::NsoZbicDecoder();
    LayeredFs::NsoVirtualReader reader = {};
    reader.zbic = decoder;
    const uint64_t base = view.segments[0].virtual_offset;

    // Sequential reads in uneven chunks, as Loader streams the file.
    std::vector<uint8_t> output(text.size());
    size_t actual = 0;
    for (size_t cursor = 0; cursor < output.size();) {
        size_t chunk = 0x1234;
        if (chunk > output.size() - cursor) chunk = output.size() - cursor;
        assert(LayeredFs::readNsoVirtualView(
            view, &reader, base + cursor, output.data() + cursor, chunk,
            &actual) == LayeredFs::NsoViewStatus::Success);
        assert(actual == chunk);
        cursor += chunk;
    }
    assert(output == expected);

    // A backward seek restarts the frame; a forward one skips through it.
    uint8_t window[16] = {};
    assert(LayeredFs::readNsoVirtualView(
        view, &reader, base + 0x8, window, sizeof(window), &actual) ==
        LayeredFs::NsoViewStatus::Success);
    assert(std::memcmp(window, expected.data() + 0x8, sizeof(window)) == 0);
    assert(LayeredFs::readNsoVirtualView(
        view, &reader, base + 0x3a998, window, sizeof(window), &actual) ==
        LayeredFs::NsoViewStatus::Success);
    assert(std::memcmp(window, expected.data() + 0x3a998,
                       sizeof(window)) == 0);

    // Uncompressed segments still read through the same view.
    uint8_t data[3] = {};
    assert(LayeredFs::readNsoVirtualView(
        view, &reader, view.segments[2].virtual_offset, data, sizeof(data),
        &actual) == LayeredFs::NsoViewStatus::Success);
    assert(std::memcmp(data, "DAT", 3) == 0);

    // Without a ZBIC decoder the segment cannot be served.
    LayeredFs::NsoLz4Decoder lz4 = {};
    LayeredFs::NsoVirtualReader wrong = {&lz4};
    assert(LayeredFs::readNsoVirtualView(
        view, &wrong, base, window, sizeof(window), &actual) ==
        LayeredFs::NsoViewStatus::ReadFailed);
    delete decoder;
}

void testZbicRejectsUnservableFrames() {
    std::vector<uint8_t> text = makeZbicText();
    std::vector<uint8_t> bytes = makeZbicNso(text);
    const LayeredFs::NsoSource source = {&bytes, readSource, bytes.size()};
    LayeredFs::NsoVirtualView view = {};

    // A declared size that is not the segment's.
    put32(bytes, 0x18, static_cast<uint32_t>(text.size() - 1));
    assert(LayeredFs::buildNsoVirtualView(&view, source, nullptr) ==
           LayeredFs::NsoViewStatus::UnsupportedCompression);
    put32(bytes, 0x18, static_cast<uint32_t>(text.size()));

    // A 4 MiB window (no content size, window descriptor 0x60).
    const uint8_t large_window[] = {'Z', 'B', 'I', 'C', 0x00, 0x60};
    std::memcpy(bytes.data() + 0x100, large_window, sizeof(large_window));
    assert(LayeredFs::buildNsoVirtualView(&view, source, nullptr) ==
           LayeredFs::NsoViewStatus::UnsupportedCompression);

    // Standard Zstandard magic is not ZBIC.
    const uint8_t zstd_magic[] = {0x28, 0xb5, 0x2f, 0xfd};
    std::memcpy(bytes.data() + 0x100, zstd_magic, sizeof(zstd_magic));
    assert(LayeredFs::buildNsoVirtualView(&view, source, nullptr) ==
           LayeredFs::NsoViewStatus::UnsupportedCompression);
}

} // namespace

int main() {
    testCompressedAndPatchedReads();
    testInvalidInputs();
    testZbicWorkspace();
    testZbicReads();
    testZbicRejectsUnservableFrames();
}
