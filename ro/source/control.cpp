// SPDX-License-Identifier: GPL-2.0-only
#include "control.h"
#include "../../common/control.h"

namespace {

Service g_hen_control = {};
bool g_hen_control_ready = false;
u64 g_hen_pid = 0;

} // namespace

Result roControlAdopt(Handle copied_session, u64 caller_pid, u64* out_hen_pid) {
    if (g_hen_control_ready && caller_pid != g_hen_pid) {
        svcCloseHandle(copied_session);
        return MAKERESULT(Module_Libnx, LibnxError_AlreadyInitialized);
    }

    Service incoming = {};
    serviceCreate(&incoming, copied_session);
    HenStatus status = {};
    Result rc = henGetStatus(&incoming, &status);
    if (R_FAILED(rc)) {
        svcCloseHandle(copied_session);
        return rc;
    }

    // A CMIF Close would end the session for its other holders as well.
    if (g_hen_control_ready)
        svcCloseHandle(g_hen_control.session);
    g_hen_control = incoming;
    g_hen_control_ready = true;
    g_hen_pid = status.process_id;
    *out_hen_pid = status.process_id;
    return 0;
}

Result roControlCreateHomebrewSession(Handle process, Handle* out_client) {
    if (!g_hen_control_ready) {
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    }
    return henCreateHomebrewSession(&g_hen_control, process, out_client);
}
