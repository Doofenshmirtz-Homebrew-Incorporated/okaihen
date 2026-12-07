// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstddef>
#include <cstdint>

namespace ounce {

constexpr char PluginBootGuardPath[] = "/kaihen/plugin-boot-guard.txt";

/// Extracts the last non-empty valid plugin name from the boot-guard file.
inline bool parseLastGuardPlugin(const char* text, size_t size, char* out, size_t capacity) {
    if (!text || !out || capacity < 2)
        return false;
    out[0] = '\0';
    bool found = false;
    size_t pos = 0;
    while (pos < size) {
        while (pos < size && (text[pos] == '\r' || text[pos] == '\n' ||
                              text[pos] == ' ' || text[pos] == '\t')) {
            pos++;
        }
        const size_t start = pos;
        while (pos < size && text[pos] != '\r' && text[pos] != '\n')
            pos++;
        size_t end = pos;
        while (end > start && (text[end - 1] == ' ' || text[end - 1] == '\t'))
            end--;
        const size_t len = end - start;
        if (!len || len >= capacity)
            continue;
        bool valid = true;
        for (size_t i = 0; i < len; i++) {
            const char c = text[start + i];
            if (c == '/' || c == '\\' || c == ':' || c == '\0') {
                valid = false;
                break;
            }
        }
        if (valid) {
            for (size_t i = 0; i < len; i++)
                out[i] = text[start + i];
            out[len] = '\0';
            found = true;
        }
    }
    return found;
}

} // namespace ounce

#if defined(__SWITCH__) && !defined(LIBNX_HOST_TEST_TLS)
#include <switch.h>
#include "sd_writer.hpp"

namespace ounce {

inline bool formatPluginGuardPath(char* out, size_t capacity,
                                  const char* prefix, const char* name,
                                  const char* suffix) {
    const size_t a = __builtin_strlen(prefix);
    const size_t b = __builtin_strlen(name);
    const size_t c = __builtin_strlen(suffix);
    if (a + b + c + 1 > capacity)
        return false;
    __builtin_memcpy(out, prefix, a);
    __builtin_memcpy(out + a, name, b);
    __builtin_memcpy(out + a + b, suffix, c + 1);
    return true;
}

/// Records the plugin about to be started so a crash before HEN's grace
/// window expires causes the next boot to quarantine it.
inline void writePluginBootGuard(Handle fs_root, const char* name) {
    if (fs_root == INVALID_HANDLE || !name || !name[0])
        return;
    char line[128];
    const size_t len = __builtin_strlen(name);
    if (len + 1 >= sizeof(line))
        return;
    __builtin_memcpy(line, name, len);
    line[len] = '\n';
    SdWriter writer;
    if (R_SUCCEEDED(writer.begin(fs_root, PluginBootGuardPath, len + 1)) &&
        R_SUCCEEDED(writer.write(line, len + 1))) {
        writer.finish();
    }
}

/// Removes the boot-guard breadcrumb once HEN has stayed healthy past the
/// startup grace window.
inline void clearPluginBootGuard(Handle fs_root) {
    if (fs_root == INVALID_HANDLE)
        return;
    FsFileSystem sd = {};
    if (R_FAILED(openSdCardFileSystem(fs_root, &sd)))
        return;
    if (R_SUCCEEDED(fsFsDeleteFile(&sd, PluginBootGuardPath)))
        fsFsCommit(&sd);
    fsFsClose(&sd);
}

/// If a boot-guard file was left behind by a crashed boot, renames the
/// offending /kaihen/plugins/<name>.nso to .nso.disabled and clears the guard.
/// Returns true when a plugin was quarantined, writing its name to out_name.
inline bool quarantineCrashedPlugin(FsFileSystem* sd, char* out_name, size_t out_capacity) {
    if (!sd || !out_name || out_capacity < 2)
        return false;
    out_name[0] = '\0';

    FsFile file = {};
    if (R_FAILED(fsFsOpenFile(sd, PluginBootGuardPath, FsOpenMode_Read, &file)))
        return false;
    char buf[256] = {};
    u64 bytes_read = 0;
    const Result read_rc = fsFileRead(&file, 0, buf, sizeof(buf) - 1, FsReadOption_None, &bytes_read);
    fsFileClose(&file);

    // Always delete the guard file so a malformed entry cannot loop forever.
    fsFsDeleteFile(sd, PluginBootGuardPath);

    char name[64] = {};
    bool quarantined = false;
    if (R_SUCCEEDED(read_rc) && bytes_read > 0 &&
        parseLastGuardPlugin(buf, static_cast<size_t>(bytes_read), name, sizeof(name))) {
        char src[FS_MAX_PATH];
        char dst[FS_MAX_PATH];
        char pkg[FS_MAX_PATH];
        if (formatPluginGuardPath(src, sizeof(src), "/kaihen/plugins/", name, ".nso") &&
            formatPluginGuardPath(dst, sizeof(dst), "/kaihen/plugins/", name, ".nso.disabled")) {
            fsFsDeleteFile(sd, dst);
            if (R_SUCCEEDED(fsFsRenameFile(sd, src, dst))) {
                quarantined = true;
                if (formatPluginGuardPath(pkg, sizeof(pkg), "/kaihen/plugin-packages/", name, ".nsp"))
                    fsFsDeleteFile(sd, pkg);
                const size_t nlen = __builtin_strlen(name);
                if (nlen < out_capacity)
                    __builtin_memcpy(out_name, name, nlen + 1);
            }
        }
    }
    fsFsCommit(sd);
    return quarantined;
}

} // namespace ounce
#endif
