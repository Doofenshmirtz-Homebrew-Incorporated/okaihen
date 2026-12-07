// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstddef>
#include <cstdint>

namespace ounce {

constexpr char PluginBootGuardPath[] = "/kaihen/plugin-boot-guard.txt";
constexpr size_t PluginGuardHashHexLen = 64;

struct PluginBootGuardEntry {
    char name[64];
    char sha256[PluginGuardHashHexLen + 1];
    bool has_hash;
};

inline bool isValidGuardPluginName(const char* s, size_t len) {
    if (!s || !len)
        return false;
    for (size_t i = 0; i < len; i++) {
        const char c = s[i];
        if (c == '/' || c == '\\' || c == ':' || c == '\0' ||
            c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            return false;
        }
    }
    return true;
}

inline char normalizeHexChar(char c) {
    if (c >= '0' && c <= '9')
        return c;
    if (c >= 'a' && c <= 'f')
        return c;
    if (c >= 'A' && c <= 'F')
        return static_cast<char>(c - 'A' + 'a');
    return '\0';
}

inline bool normalizeSha256Hex(const char* src, size_t len, char out[PluginGuardHashHexLen + 1]) {
    if (!src || !out || len != PluginGuardHashHexLen)
        return false;
    for (size_t i = 0; i < PluginGuardHashHexLen; i++) {
        const char c = normalizeHexChar(src[i]);
        if (!c)
            return false;
        out[i] = c;
    }
    out[PluginGuardHashHexLen] = '\0';
    return true;
}

inline void formatSha256Hex(const uint8_t digest[32], char out[PluginGuardHashHexLen + 1]) {
    static constexpr char Hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        out[i * 2]     = Hex[(digest[i] >> 4) & 0xf];
        out[i * 2 + 1] = Hex[digest[i] & 0xf];
    }
    out[PluginGuardHashHexLen] = '\0';
}

/// Extracts the last non-empty valid `<name>` or `<name> <64-hex-sha256>`
/// entry from the boot-guard file.
inline bool parseLastGuardEntry(const char* text, size_t size, PluginBootGuardEntry* out) {
    if (!text || !out)
        return false;
    *out = {};
    bool found = false;
    size_t pos = 0;
    while (pos < size) {
        while (pos < size && (text[pos] == '\r' || text[pos] == '\n' ||
                              text[pos] == ' ' || text[pos] == '\t')) {
            pos++;
        }
        const size_t line_start = pos;
        while (pos < size && text[pos] != '\r' && text[pos] != '\n')
            pos++;
        size_t line_end = pos;
        while (line_end > line_start &&
               (text[line_end - 1] == ' ' || text[line_end - 1] == '\t')) {
            line_end--;
        }
        if (line_end <= line_start)
            continue;

        size_t name_end = line_start;
        while (name_end < line_end && text[name_end] != ' ' && text[name_end] != '\t')
            name_end++;
        const size_t name_len = name_end - line_start;
        if (!name_len || name_len >= sizeof(out->name) ||
            !isValidGuardPluginName(text + line_start, name_len)) {
            continue;
        }

        size_t hash_start = name_end;
        while (hash_start < line_end && (text[hash_start] == ' ' || text[hash_start] == '\t'))
            hash_start++;

        PluginBootGuardEntry candidate = {};
        for (size_t i = 0; i < name_len; i++)
            candidate.name[i] = text[line_start + i];
        candidate.name[name_len] = '\0';

        if (hash_start < line_end) {
            const size_t hash_len = line_end - hash_start;
            if (!normalizeSha256Hex(text + hash_start, hash_len, candidate.sha256))
                continue;
            candidate.has_hash = true;
        }

        *out = candidate;
        found = true;
    }
    return found;
}

/// Decides whether a guarded plugin should be quarantined given the current
/// on-disk SHA-256 hex digest (or nullptr/empty if unreadable).
/// If the guard recorded a hash and the current file has a different hash,
/// the user updated the plugin between boots so we allow it to load.
inline bool shouldQuarantinePlugin(const PluginBootGuardEntry& entry, const char* current_sha256) {
    if (!entry.has_hash)
        return true;
    if (!current_sha256)
        return false;
    size_t len = 0;
    while (current_sha256[len] && len <= PluginGuardHashHexLen)
        len++;
    char normalized[PluginGuardHashHexLen + 1];
    if (!normalizeSha256Hex(current_sha256, len, normalized))
        return false;
    for (size_t i = 0; i < PluginGuardHashHexLen; i++) {
        if (normalized[i] != entry.sha256[i])
            return false;
    }
    return true;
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

/// Streams `/kaihen/plugins/<name>.nso` from SD in 4 KiB chunks and writes
/// its lowercase SHA-256 hex digest to `out_hex`.
inline bool hashPluginFile(FsFileSystem* sd, const char* name, char out_hex[PluginGuardHashHexLen + 1]) {
    if (!sd || !name || !name[0] || !out_hex)
        return false;
    char path[FS_MAX_PATH];
    if (!formatPluginGuardPath(path, sizeof(path), "/kaihen/plugins/", name, ".nso"))
        return false;
    FsFile file = {};
    if (R_FAILED(fsFsOpenFile(sd, path, FsOpenMode_Read, &file)))
        return false;

    Sha256Context ctx;
    sha256ContextCreate(&ctx);
    u8 chunk[4096];
    s64 offset = 0;
    bool ok = true;
    for (;;) {
        u64 bytes_read = 0;
        if (R_FAILED(fsFileRead(&file, offset, chunk, sizeof(chunk), FsReadOption_None, &bytes_read))) {
            ok = false;
            break;
        }
        if (bytes_read == 0)
            break;
        sha256ContextUpdate(&ctx, chunk, static_cast<size_t>(bytes_read));
        offset += static_cast<s64>(bytes_read);
    }
    fsFileClose(&file);
    if (!ok)
        return false;

    u8 digest[SHA256_HASH_SIZE];
    sha256ContextGetHash(&ctx, digest);
    formatSha256Hex(digest, out_hex);
    return true;
}

/// Records the plugin name and its SHA-256 before starting it, so a crash
/// before HEN's grace window expires causes the next boot to quarantine it
/// unless the user replaced the binary with a different build.
inline void writePluginBootGuard(Handle fs_root, const char* name) {
    if (fs_root == INVALID_HANDLE || !name || !name[0])
        return;
    const size_t name_len = __builtin_strlen(name);
    char line[160];
    if (name_len + 1 + PluginGuardHashHexLen + 1 >= sizeof(line))
        return;

    char hash_hex[PluginGuardHashHexLen + 1] = {};
    bool have_hash = false;
    FsFileSystem sd = {};
    if (R_SUCCEEDED(openSdCardFileSystem(fs_root, &sd))) {
        have_hash = hashPluginFile(&sd, name, hash_hex);
        fsFsClose(&sd);
    }

    size_t pos = 0;
    __builtin_memcpy(line + pos, name, name_len);
    pos += name_len;
    if (have_hash) {
        line[pos++] = ' ';
        __builtin_memcpy(line + pos, hash_hex, PluginGuardHashHexLen);
        pos += PluginGuardHashHexLen;
    }
    line[pos++] = '\n';

    SdWriter writer;
    if (R_SUCCEEDED(writer.begin(fs_root, PluginBootGuardPath, pos)) &&
        R_SUCCEEDED(writer.write(line, pos))) {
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

/// If a boot-guard file was left behind by a crashed boot, checks whether
/// `/kaihen/plugins/<name>.nso` still has the same SHA-256 as the crashed
/// build. If it matches (or no hash was recorded), renames it to
/// `.nso.disabled` and removes its cached `.nsp`. If the user updated the
/// plugin between boots (hash changed), clears the guard and lets it load.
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

    PluginBootGuardEntry entry = {};
    bool quarantined = false;
    if (R_SUCCEEDED(read_rc) && bytes_read > 0 &&
        parseLastGuardEntry(buf, static_cast<size_t>(bytes_read), &entry)) {
        char current_hash[PluginGuardHashHexLen + 1] = {};
        const bool hashed = entry.has_hash && hashPluginFile(sd, entry.name, current_hash);
        if (shouldQuarantinePlugin(entry, hashed ? current_hash : nullptr)) {
            char src[FS_MAX_PATH];
            char dst[FS_MAX_PATH];
            char pkg[FS_MAX_PATH];
            if (formatPluginGuardPath(src, sizeof(src), "/kaihen/plugins/", entry.name, ".nso") &&
                formatPluginGuardPath(dst, sizeof(dst), "/kaihen/plugins/", entry.name, ".nso.disabled")) {
                fsFsDeleteFile(sd, dst);
                if (R_SUCCEEDED(fsFsRenameFile(sd, src, dst))) {
                    quarantined = true;
                    if (formatPluginGuardPath(pkg, sizeof(pkg), "/kaihen/plugin-packages/", entry.name, ".nsp"))
                        fsFsDeleteFile(sd, pkg);
                    const size_t nlen = __builtin_strlen(entry.name);
                    if (nlen < out_capacity)
                        __builtin_memcpy(out_name, entry.name, nlen + 1);
                }
            }
        }
    }
    fsFsCommit(sd);
    return quarantined;
}

} // namespace ounce
#endif
