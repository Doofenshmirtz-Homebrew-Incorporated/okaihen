// SPDX-License-Identifier: GPL-2.0-only
// plugin-host.nso: single resident kaiHEN plugin host that dynamically loads,
// multiplexes, and hot-reloads .nro plugins via kaiHEN's patched ldr:ro.
#include <cstdio>
#include <cstring>
#include <switch.h>

#include <kaihen/plugin.h>
#include <kaihen/plugin_nro.h>
#include "../../common/plugin_host_protocol.h"
#include "../../libkaihen/source/cmif_server.hpp"

#include "crash_guard.hpp"
#include "host_api.hpp"
#include "ipc_mux.hpp"
#include "nro_loader.hpp"

extern "C" {
u32 __nx_applet_type = AppletType_None;
size_t __nx_heap_size = 0x200000; // Start small (2 MiB); expands lazily on demand.
u32 __nx_fs_num_sessions = 2;
void __appInit(void) {}
void __appExit(void) {}
}

namespace {

bool extractPluginName(const ounce::CmifRequest& req, char out[HEN_PLUGIN_NAME_SIZE]) {
    if (req.data_size < sizeof(HenPluginName) || !req.data)
        return false;
    std::memcpy(out, req.data, HEN_PLUGIN_NAME_SIZE);
    return std::memchr(out, '\0', HEN_PLUGIN_NAME_SIZE) != nullptr && out[0] != '\0';
}

bool serveControlLoop(Handle control_session, plugin_host::IpcMux& mux,
                      plugin_host::NroLoader& loader) {
    for (;;) {
        s32 idx = -1;
        Result rc = svcReplyAndReceive(&idx, &control_session, 1, INVALID_HANDLE, UINT64_MAX);
        if (R_FAILED(rc))
            return true;

        void* message = armGetTls();
        const ounce::CmifRequest req = ounce::parseRequest(message);
        if (!req.valid || req.hipc.meta.type == CmifCommandType_Close) {
            ounce::closeRequestHandles(req);
            if (req.valid && req.hipc.meta.type == CmifCommandType_Close) {
                ounce::writeReply(message, 0, nullptr, 0);
                (void)ounce::sendReply(control_session);
            }
            return true;
        }

        if (req.hipc.meta.type == CmifCommandType_Control) {
            ounce::closeRequestHandles(req);
            if (req.command_id == 3) { // QueryPointerBufferSize
                u16 zero = 0;
                ounce::writeReply(message, 0, &zero, sizeof(zero));
            } else {
                ounce::writeReply(message, KAIHEN_RESULT_UNKNOWN_COMMAND, nullptr, 0);
            }
            if (R_FAILED(ounce::sendReply(control_session))) return false;
            continue;
        }

        bool retained_fs = false;
        Handle copy_reply = INVALID_HANDLE;
        u8 reply_data[sizeof(HenPluginName)] = {};
        size_t reply_size = 0;
        Result cmd_rc = MAKERESULT(Module_Libnx, LibnxError_BadInput);
        bool should_exit = false;

        switch (req.command_id) {
        case HEN_PLUGIN_CONTROL_CREATE_SESSION: {
            cmd_rc = 0;
            if (req.hipc.meta.num_copy_handles == 1) {
                const Result acc = pluginRuntimeAcceptFilesystemProcess(req.hipc.data.copy_handles[0]);
                retained_fs = R_SUCCEEDED(acc);
                if (acc != 0 && acc != MAKERESULT(Module_Libnx, LibnxError_AlreadyInitialized))
                    cmd_rc = acc;
            }
            if (R_SUCCEEDED(cmd_rc)) {
                cmd_rc = mux.openSession(HEN_PLUGIN_HOST_NAME, &copy_reply);
            }
            break;
        }
        case HEN_PLUGIN_CONTROL_REQUEST_EXIT:
            cmd_rc = 0;
            should_exit = true;
            break;
        case PluginHostCmd_GetModuleCount: {
            const u32 count = loader.moduleCount();
            std::memcpy(reply_data, &count, sizeof(count));
            reply_size = sizeof(count);
            cmd_rc = 0;
            break;
        }
        case PluginHostCmd_GetModuleName: {
            if (req.data_size >= sizeof(u32) && req.data) {
                u32 index = 0;
                std::memcpy(&index, req.data, sizeof(index));
                char mod_name[KAIHEN_NRO_NAME_SIZE] = {};
                if (loader.moduleNameAt(index, mod_name)) {
                    HenPluginName out = {};
                    std::snprintf(out.name, sizeof(out.name), "%s", mod_name);
                    std::memcpy(reply_data, &out, sizeof(out));
                    reply_size = sizeof(out);
                    cmd_rc = 0;
                } else {
                    cmd_rc = MAKERESULT(Module_Libnx, LibnxError_NotFound);
                }
            }
            break;
        }
        case PluginHostCmd_LoadModule: {
            char name[HEN_PLUGIN_NAME_SIZE] = {};
            if (extractPluginName(req, name))
                cmd_rc = loader.loadModule(name);
            break;
        }
        case PluginHostCmd_UnloadModule: {
            char name[HEN_PLUGIN_NAME_SIZE] = {};
            if (extractPluginName(req, name))
                cmd_rc = loader.unloadModule(name);
            break;
        }
        case PluginHostCmd_ReloadModule: {
            char name[HEN_PLUGIN_NAME_SIZE] = {};
            if (extractPluginName(req, name))
                cmd_rc = loader.reloadModule(name);
            break;
        }
        case PluginHostCmd_OpenModuleSession: {
            char name[HEN_PLUGIN_NAME_SIZE] = {};
            if (extractPluginName(req, name))
                cmd_rc = mux.openSession(name, &copy_reply);
            break;
        }
        case PluginHostCmd_GetModuleState: {
            char name[HEN_PLUGIN_NAME_SIZE] = {};
            if (extractPluginName(req, name)) {
                const u32 state = loader.isLoaded(name) ? HenPluginState_Running
                                                        : HenPluginState_Stopped;
                std::memcpy(reply_data, &state, sizeof(state));
                reply_size = sizeof(state);
                cmd_rc = 0;
            }
            break;
        }
        default:
            cmd_rc = KAIHEN_RESULT_UNKNOWN_COMMAND;
            break;
        }

        if (!retained_fs)
            ounce::closeRequestHandles(req);

        if (R_SUCCEEDED(cmd_rc)) {
            ounce::writeReply(message, 0, reply_size ? reply_data : nullptr, reply_size,
                              copy_reply != INVALID_HANDLE ? &copy_reply : nullptr,
                              copy_reply != INVALID_HANDLE ? 1 : 0);
        } else {
            ounce::writeReply(message, cmd_rc, nullptr, 0);
        }
        const Result send_rc = ounce::sendReply(control_session);
        if (copy_reply != INVALID_HANDLE)
            svcCloseHandle(copy_reply);
        if (R_FAILED(send_rc) || should_exit)
            return true;
    }
}

} // namespace

int main() {
    Handle ready_event = INVALID_HANDLE;
    Handle control_session = INVALID_HANDLE;
    Result rc = pluginRuntimeInitializeWithService(&ready_event, &control_session);
    if (R_FAILED(rc))
        return static_cast<int>(rc);

    plugin_host::crashGuardSetFsRoot(pluginRuntimeBorrowFilesystemRoot());

    plugin_host::IpcMux mux;
    rc = plugin_host::hostApiInitialize(&mux);
    if (R_SUCCEEDED(rc))
        rc = mux.start();

    plugin_host::NroLoader loader(mux);
    if (R_SUCCEEDED(rc)) {
        (void)loader.initialize();
        loader.scanAndLoadAll();
        plugin_host::hostApiLog("host", "ready");
    }

    svcSignalEvent(ready_event);

    if (R_SUCCEEDED(rc)) {
        serveControlLoop(control_session, mux, loader);
    }

    loader.unloadAll();
    mux.stop();
    plugin_host::hostApiExit();
    pluginRuntimeExit();
    return 0;
}
