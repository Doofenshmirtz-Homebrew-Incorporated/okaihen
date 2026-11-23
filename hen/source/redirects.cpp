// SPDX-License-Identifier: GPL-2.0-only
#include "redirects.hpp"

#include <cstdio>
#include <cstring>

#include "../../common/sd_writer.hpp"

namespace {

constexpr const char* ConfigPath = "/kaihen/redirects.cfg";
constexpr u64 MaxConfigSize = 4096;

/// FS's result for a path that does not exist, as in HenSettings::load.
constexpr u32 PathNotFoundDescription = 0x202;

bool parseTitleHex(const char* text, u64& out) {
    u64 value = 0;
    for (int index = 0; index < 16; index++) {
        const char c = text[index];
        u8 digit;
        if (c >= '0' && c <= '9')
            digit = c - '0';
        else if (c >= 'a' && c <= 'f')
            digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F')
            digit = c - 'A' + 10;
        else
            return false;
        value = (value << 4) | digit;
    }
    if (text[16] != ' ' && text[16] != '\t')
        return false;
    out = value;
    return true;
}

/// An absolute SD path with no whitespace, short enough for the "@Sdcard:"
/// prefix FS's OpenFileSystemWithId receives.
bool validSdPath(const char* path) {
    return path[0] == '/' && !std::strchr(path, ' ') && !std::strchr(path, '\t') &&
           !std::strchr(path, '\r') && std::strlen(path) < FS_MAX_PATH - 10;
}

/// A cfg entry is written from the dump NPDM's application id, while the
/// live OpenCodeFileSystem request names the launched program. The same
/// title can appear there as its base id, its update id (+0x800), or in the
/// native 0x04 program-id namespace. An entry matches when the raw ids are
/// equal, or when clearing the update bit and/or the namespace byte makes
/// them equal; a title's low bits are unique, so this cannot match another
/// title.
bool titleMatches(u64 entry, u64 title) {
    if (entry == title)
        return true;
    constexpr u64 NamespaceMask = 0x00ffffffffffffffull;
    const u64 entry_ids[4] = {entry, entry & ~0x800ull, entry & NamespaceMask,
                              (entry & NamespaceMask) & ~0x800ull};
    const u64 title_ids[4] = {title, title & ~0x800ull, title & NamespaceMask,
                              (title & NamespaceMask) & ~0x800ull};
    for (u64 a : entry_ids)
        for (u64 b : title_ids)
            if (a && a == b)
                return true;
    return false;
}

} // namespace

Result RedirectTable::load(Handle fs_root) {
    if (fs_root == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);

    SdReader reader;
    u64 size = 0;
    Result rc = reader.begin(fs_root, ConfigPath, &size);
    if (R_FAILED(rc)) {
        // A removed config disables redirects. Any other error keeps the
        // previously loaded table, so a transient SD failure cannot change
        // what the next launch runs.
        if (R_DESCRIPTION(rc) == PathNotFoundDescription) {
            count_ = 0;
            return 0;
        }
        return rc;
    }
    if (size > MaxConfigSize) {
        reader.close();
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    char text[MaxConfigSize + 1] = {};
    u64 count = 0;
    rc = reader.read(text, MaxConfigSize, &count);
    reader.close();
    if (R_FAILED(rc))
        return rc;
    text[count] = '\0';

    Entry entries[MaxEntries] = {};
    u32 parsed = 0;
    for (char* line = std::strtok(text, "\n"); line; line = std::strtok(nullptr, "\n")) {
        if (parsed >= MaxEntries)
            break;
        if (!line[0] || line[0] == '#')
            continue;
        u64 title = 0;
        if (!parseTitleHex(line, title))
            continue;
        char* path = line + 16;
        while (*path == ' ' || *path == '\t')
            path++;
        if (char* carriage = std::strchr(path, '\r'))
            *carriage = '\0';
        if (!validSdPath(path))
            continue;
        entries[parsed].title = title;
        std::strncpy(entries[parsed].path, path, sizeof(entries[parsed].path) - 1);
        parsed++;
    }
    for (u32 index = 0; index < parsed; index++)
        entries_[index] = entries[index];
    count_ = parsed;
    return 0;
}

bool RedirectTable::lookup(u64 title, char* path, size_t capacity) const {
    if (!path || capacity < FS_MAX_PATH)
        return false;
    for (u32 index = 0; index < count_; index++) {
        if (!titleMatches(entries_[index].title, title))
            continue;
        std::snprintf(path, capacity, "@Sdcard:%s", entries_[index].path);
        return true;
    }
    return false;
}
