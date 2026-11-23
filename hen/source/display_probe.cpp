// SPDX-License-Identifier: GPL-2.0-only
#include "display_probe.hpp"

#include <cstdio>
#include <cstring>

#include "../../common/sd_writer.hpp"
#include "sm_proxy.hpp"

namespace {

/// The services a toast overlay would need. disp:s is the Switch 2 display
/// composition service; vi2:* are the graphics/display system transports.
/// Availability through HEN's SM session is the open question.
constexpr const char* Services[] = {
    "disp:s", "disp:ev", "vi2:m1", "vi2:m2", "vi2:v", "vi:u", "vi:s",
};
constexpr const char* ProbePath = "/kaihen/display-probe.txt";

} // namespace

Result probeDisplayServices(SmProxy& sm, Handle fs_root) {
    if (fs_root == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);

    char text[512] = {};
    size_t used = 0;
    const int header = std::snprintf(text, sizeof(text),
        "kaiHEN display probe\n"
        "HEN policy: migration (040000000000003a)\n"
        "lookups use the retained FS SM session\n\n");
    if (header < 0 || static_cast<size_t>(header) >= sizeof(text))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    used = static_cast<size_t>(header);

    for (const char* name : Services) {
        Handle handle = INVALID_HANDLE;
        const Result rc = sm.openService(name, &handle);
        if (R_SUCCEEDED(rc) && handle != INVALID_HANDLE)
            svcCloseHandle(handle);
        const int written = std::snprintf(text + used, sizeof(text) - used,
            "%-10s %s 0x%08x\n", name, R_SUCCEEDED(rc) ? "ok  " : "fail", rc);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(text) - used)
            break;
        used += static_cast<size_t>(written);
    }

    SdWriter writer;
    Result rc = writer.begin(fs_root, ProbePath, used);
    if (R_SUCCEEDED(rc))
        rc = writer.write(text, used);
    if (R_SUCCEEDED(rc))
        rc = writer.finish();
    else
        writer.close();
    return rc;
}
