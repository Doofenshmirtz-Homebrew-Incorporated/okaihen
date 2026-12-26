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

/// Whether two plugin names mean the same file: the SD card's file system
/// ignores case.
inline bool samePluginName(const char* a, const char* b) {
    const auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? char(c - 'A' + 'a') : c; };
    while (*a && lower(*a) == lower(*b)) {
        a++;
        b++;
    }
    return lower(*a) == lower(*b);
}

/// Case-insensitive comparison, matching the SD card's file system. Used to
/// order plugins that share a load_priority.
inline int comparePluginNames(const char* a, const char* b) {
    const auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? char(c - 'A' + 'a') : c; };
    while (*a && lower(*a) == lower(*b)) {
        a++;
        b++;
    }
    return static_cast<unsigned char>(lower(*a)) - static_cast<unsigned char>(lower(*b));
}

//-----------------------------------------------------------------------------
// Plugin folders: /kaihen/plugins/<name>/<name>.nso
//-----------------------------------------------------------------------------

/// Plugin name buffer size including the NUL. Equals HEN_PLUGIN_NAME_SIZE.
constexpr size_t PluginNameSize = 64;

/// Entries the loader skips without opening: hidden files and folders
/// (macOS "._name", ".DS_Store") and the "__MACOSX" folder from macOS zips.
inline bool isHiddenPluginEntry(const char* name) {
    return name[0] == '.' || samePluginName(name, "__MACOSX");
}

/// Length of <name> in "<name>.nso" (extension matched case-insensitively),
/// or 0 if the name does not end in .nso.
inline size_t nsoStemLength(const char* name) {
    const size_t length = std::strlen(name);
    if (length <= 4) return 0;
    const char* suffix = name + length - 4;
    return samePluginName(suffix, ".nso") ? length - 4 : 0;
}

/// Writes "<prefix>/kaihen/plugins/<name>/<name><extension>". Returns false,
/// with out set to an empty string, if the path does not fit.
inline bool pluginFilePath(char* out, size_t capacity, const char* prefix, const char* name,
                           const char* extension) {
    const char* const parts[] = {prefix, "/kaihen/plugins/", name, "/", name, extension};
    size_t length = 0;
    for (const char* part : parts) {
        const size_t size = std::strlen(part);
        if (length + size >= capacity) {
            if (capacity) out[0] = '\0';
            return false;
        }
        std::memcpy(out + length, part, size);
        length += size;
    }
    out[length] = '\0';
    return true;
}

/// Settings from a plugin's optional toolbox.json. Missing keys and keys with
/// the wrong type keep their defaults. A file that is not a single JSON
/// object, or is larger than MaxToolboxSize, uses all defaults.
/// Whether a plugin starts at boot is not one of them: that is the user's
/// flags/manual.flag (plugin_folder.cpp), which a plugin update that replaces
/// toolbox.json can't undo.
struct PluginToolbox {
    /// Marks a static module for sysmodule managers. Parsed, but not used by
    /// kaiHEN.
    bool requires_reboot = false;
    /// Lower values start first. Ties are ordered by name.
    s32 load_priority = 50;
    /// Runs the plugin as the multi-core system program (0400000000000012,
    /// cores 0..7, SVC 0x50/0x51) instead of HEN's single-core program.
    bool multicore = false;
};

constexpr size_t MaxToolboxSize = 1024;

namespace toolbox {

struct Cursor {
    const char* at;
    const char* end;
};

inline void skipSpace(Cursor& cursor) {
    while (cursor.at < cursor.end &&
           (*cursor.at == ' ' || *cursor.at == '\t' || *cursor.at == '\n' || *cursor.at == '\r'))
        cursor.at++;
}

inline bool take(Cursor& cursor, char c) {
    skipSpace(cursor);
    if (cursor.at == cursor.end || *cursor.at != c) return false;
    cursor.at++;
    return true;
}

/// Reads a string and returns its raw text. Escape sequences are not
/// decoded; none of the keys kaiHEN reads contain them.
inline bool readString(Cursor& cursor, const char** out, size_t* length) {
    if (!take(cursor, '"')) return false;
    const char* start = cursor.at;
    while (cursor.at < cursor.end) {
        const char c = *cursor.at;
        if (c == '"') {
            *out = start;
            *length = static_cast<size_t>(cursor.at - start);
            cursor.at++;
            return true;
        }
        if (static_cast<unsigned char>(c) < 0x20) return false;
        if (c == '\\' && cursor.end - cursor.at < 2) return false;
        cursor.at += c == '\\' ? 2 : 1;
    }
    return false;
}

inline bool isWordChar(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        c == '+' || c == '-' || c == '.';
}

/// Reads a bare token: a number, true, false or null.
inline bool readWord(Cursor& cursor, const char** out, size_t* length) {
    skipSpace(cursor);
    const char* start = cursor.at;
    while (cursor.at < cursor.end && isWordChar(*cursor.at)) cursor.at++;
    *out = start;
    *length = static_cast<size_t>(cursor.at - start);
    return *length != 0;
}

/// Skips a nested object or array.
inline bool skipNested(Cursor& cursor) {
    u32 depth = 0;
    while (cursor.at < cursor.end) {
        const char c = *cursor.at;
        if (c == '"') {
            const char* text;
            size_t length;
            if (!readString(cursor, &text, &length)) return false;
            continue;
        }
        cursor.at++;
        if (c == '{' || c == '[') {
            depth++;
        } else if (c == '}' || c == ']') {
            if (--depth == 0) return true;
        }
    }
    return false;
}

inline bool sameText(const char* text, size_t length, const char* expected) {
    return std::strlen(expected) == length && !std::memcmp(text, expected, length);
}

inline bool readBool(const char* word, size_t length, bool* out) {
    if (sameText(word, length, "true")) {
        *out = true;
        return true;
    }
    if (sameText(word, length, "false")) {
        *out = false;
        return true;
    }
    return false;
}

/// Parses an integer, clamped to the s32 range.
inline bool readInteger(const char* word, size_t length, s32* out) {
    const bool negative = length && word[0] == '-';
    size_t index = negative ? 1 : 0;
    if (index == length) return false;
    s64 value = 0;
    for (; index < length; index++) {
        if (word[index] < '0' || word[index] > '9') return false;
        if (value <= 0x7FFFFFFF) value = value * 10 + (word[index] - '0');
    }
    if (value > 0x7FFFFFFF) value = 0x7FFFFFFF;
    *out = static_cast<s32>(negative ? -value : value);
    return true;
}

} // namespace toolbox

/// Parses toolbox.json into *out. On malformed input, returns false and
/// leaves *out at the defaults.
inline bool parsePluginToolbox(const char* text, size_t size, PluginToolbox* out) {
    using namespace toolbox;
    *out = {};
    PluginToolbox read;
    Cursor cursor = {text, text + size};
    // Skip a UTF-8 byte order mark, which some Windows editors add.
    if (size >= 3 && !std::memcmp(text, "\xEF\xBB\xBF", 3)) cursor.at += 3;
    if (!take(cursor, '{')) return false;
    if (!take(cursor, '}')) {
        for (;;) {
            const char* key;
            size_t key_length;
            if (!readString(cursor, &key, &key_length) || !take(cursor, ':')) return false;
            skipSpace(cursor);
            if (cursor.at == cursor.end) return false;
            if (*cursor.at == '"') {
                const char* value;
                size_t length;
                if (!readString(cursor, &value, &length)) return false;
            } else if (*cursor.at == '{' || *cursor.at == '[') {
                if (!skipNested(cursor)) return false;
            } else {
                const char* word;
                size_t length;
                if (!readWord(cursor, &word, &length)) return false;
                if (sameText(key, key_length, "requires_reboot"))
                    readBool(word, length, &read.requires_reboot);
                else if (sameText(key, key_length, "load_priority"))
                    readInteger(word, length, &read.load_priority);
                else if (sameText(key, key_length, "multicore"))
                    readBool(word, length, &read.multicore);
            }
            if (take(cursor, '}')) break;
            if (!take(cursor, ',')) return false;
        }
    }
    skipSpace(cursor);
    if (cursor.at != cursor.end) return false;
    *out = read;
    return true;
}

/// Whether a plugin folder is started, and if not, why.
enum PluginFolderState : u8 {
    PluginFolderState_Start,        ///< Started at boot and by a HEN reload.
    PluginFolderState_Manual,       ///< Folder has flags/manual.flag.
    PluginFolderState_NoExecutable, ///< The folder has no <name>.nso.
    PluginFolderState_BadExecutable, ///< <name>.nso is incomplete or not an NSO.
    PluginFolderState_NameTooLong,  ///< The name has PluginNameSize characters or more.
};

struct PluginFolder {
    /// Truncated to PluginNameSize - 1 characters for NameTooLong.
    char name[PluginNameSize];
    s32 load_priority;
    PluginFolderState state;
    bool multicore;
};

/// Start order: plugins to start first, then by load_priority, then by name.
inline bool startsBefore(const PluginFolder& a, const PluginFolder& b) {
    const bool a_starts = a.state == PluginFolderState_Start;
    const bool b_starts = b.state == PluginFolderState_Start;
    if (a_starts != b_starts) return a_starts;
    if (a.load_priority != b.load_priority) return a.load_priority < b.load_priority;
    return comparePluginNames(a.name, b.name) < 0;
}

/// Inserts into a list kept in start order. When the list is full, the entry
/// that would start last is dropped.
inline void insertPluginFolder(PluginFolder* list, u32* count, u32 capacity,
                               const PluginFolder& folder) {
    u32 at = *count;
    while (at && startsBefore(folder, list[at - 1])) at--;
    if (at >= capacity) return;
    u32 last = *count < capacity ? *count : capacity - 1;
    for (; last > at; last--) list[last] = list[last - 1];
    list[at] = folder;
    if (*count < capacity) (*count)++;
}

/// As many plugins as the bootstrap lists in plugin-status.txt, and the size
/// that it cuts the file off at.
constexpr size_t MaxStatusPlugins = 32;
constexpr size_t MaxStatusSize = 4095;

/// Whether plugin-status.txt lists every plugin that the bootstrap started.
/// At either limit some may be missing.
inline bool isCompletePluginStatus(const char* text, size_t size) {
    size_t lines = 0;
    for (size_t index = 0; index < size; index++) lines += text[index] == '\n';
    return size < MaxStatusSize && lines < MaxStatusPlugins;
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
