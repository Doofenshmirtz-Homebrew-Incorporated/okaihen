// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Checks of plugin files, without libnx calls, so that they build in host
// tests.
#include <cstddef>
#include <cstring>
#include <switch/types.h>

namespace ounce {

constexpr size_t NsoHeaderSize = 0x100;

/// Whether the file has an NSO header and is long enough for the three
/// segments that the header describes.
inline bool isCompleteNso(const u8 header[NsoHeaderSize], u64 file_size) {
    if (file_size < NsoHeaderSize || std::memcmp(header, "NSO0", 4)) return false;
    for (u32 segment = 0; segment < 3; segment++) {
        u32 offset = 0;
        u32 stored_size = 0;
        std::memcpy(&offset, header + 0x10 + segment * 0x10, sizeof(offset));
        std::memcpy(&stored_size, header + 0x60 + segment * 4, sizeof(stored_size));
        if (u64(offset) + stored_size > file_size) return false;
    }
    return true;
}

/// Reads the next "<name>: running..." line of plugin-status.txt, which the
/// bootstrap writes in the order it started the plugins. Lines of plugins
/// that were not started are skipped. Returns false at the end.
inline bool nextStartedPlugin(const char** cursor, const char* end, char* name, size_t capacity) {
    constexpr char Mark[] = ": running";
    constexpr size_t MarkLength = sizeof(Mark) - 1;
    while (*cursor < end) {
        const char* line = *cursor;
        const char* line_end = line;
        while (line_end < end && *line_end != '\n') line_end++;
        *cursor = line_end < end ? line_end + 1 : end;
        for (const char* mark = line; mark + MarkLength <= line_end; mark++) {
            if (std::memcmp(mark, Mark, MarkLength)) continue;
            const size_t length = static_cast<size_t>(mark - line);
            if (!length || length >= capacity) break;
            std::memcpy(name, line, length);
            name[length] = '\0';
            return true;
        }
    }
    return false;
}

} // namespace ounce
