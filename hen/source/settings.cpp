// SPDX-License-Identifier: GPL-2.0-only
#include "settings.hpp"

#include <cstdio>
#include <cstring>

#include "../../common/sd_writer.hpp"

namespace {

constexpr const char* SettingsPath       = "/kaihen/config/hen-settings.json";
constexpr const char* LegacySettingsPath = "/kaihen/hen-settings.json";
constexpr u64 MaxSettingsSize = 256;

/// Parses {"notifications":true|false}. Unknown fields are ignored, so a
/// newer or hand-edited file does not lose the values this build knows.
bool parseNotifications(const char* text) {
    const char* key = std::strstr(text, "\"notifications\"");
    if (!key)
        return true;
    const char* value = std::strchr(key, ':');
    if (!value)
        return true;
    return std::strstr(value + 1, "true") != nullptr;
}

} // namespace

Result HenSettings::load(Handle fs_root) {
    if (fs_root == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);

    SdReader reader;
    u64 size = 0;
    Result rc = reader.begin(fs_root, SettingsPath, &size);
    if (R_FAILED(rc) && R_DESCRIPTION(rc) == 0x202)
        rc = reader.begin(fs_root, LegacySettingsPath, &size);
    if (R_FAILED(rc)) {
        // First boot (or a removed file): keep the compiled defaults. The
        // first SetNotificationSetting writes the complete file. Startup does
        // not write, so a slow SD card cannot delay the native bootstrap.
        if (R_DESCRIPTION(rc) == 0x202)
            return 0;
        return rc;
    }
    if (size > MaxSettingsSize) {
        reader.close();
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    char text[MaxSettingsSize + 1] = {};
    u64 count = 0;
    rc = reader.read(text, MaxSettingsSize, &count);
    reader.close();
    if (R_SUCCEEDED(rc)) {
        text[count] = '\0';
        notifications_ = parseNotifications(text);
    }
    return rc;
}

Result HenSettings::save(Handle fs_root) const {
    if (fs_root == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);

    char text[64];
    const int length = std::snprintf(text, sizeof(text), "{\"notifications\":%s}\n",
                                     notifications_ ? "true" : "false");
    if (length < 0 || static_cast<size_t>(length) >= sizeof(text))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);

    SdWriter writer;
    Result rc = writer.begin(fs_root, SettingsPath, static_cast<u64>(length));
    if (R_SUCCEEDED(rc))
        rc = writer.write(text, static_cast<size_t>(length));
    if (R_SUCCEEDED(rc))
        rc = writer.finish();
    else
        writer.close();
    return rc;
}
