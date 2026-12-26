// SPDX-License-Identifier: GPL-2.0-only
#include "crash_guard.hpp"

#ifdef __SWITCH__
#include <cstdio>
#include <switch.h>
#include "../../common/sd_writer.hpp"
#endif

namespace plugin_host {

namespace {
CrashModuleMap g_crash_map;
uint32_t g_fs_root = 0;
} // namespace

CrashModuleMap& crashModuleMap() {
    return g_crash_map;
}

void crashGuardSetFsRoot(uint32_t fs_root_handle) {
    g_fs_root = fs_root_handle;
}

uint32_t crashGuardFsRoot() {
    return g_fs_root;
}

} // namespace plugin_host

#ifdef __SWITCH__
extern "C" {

alignas(16) u8 __nx_exception_stack[0x2000];
u64 __nx_exception_stack_size = sizeof(__nx_exception_stack);

void __libnx_exception_handler(ThreadExceptionDump* ctx) {
    uint64_t mod_off = 0;
    const plugin_host::CrashModuleEntry* module =
        plugin_host::crashModuleMap().findFault(ctx->pc.x, ctx->lr.x, &mod_off);

    const Handle fs_root = plugin_host::crashGuardFsRoot();
    if (fs_root != INVALID_HANDLE) {
        char log[512] = {};
        const int n = std::snprintf(
            log, sizeof(log),
            "plugin-host exception: type=0x%x pc=0x%016llx lr=0x%016llx far=0x%016llx "
            "esr=0x%08x module=%s offset=0x%llx\n",
            static_cast<unsigned>(ctx->error_desc),
            static_cast<unsigned long long>(ctx->pc.x),
            static_cast<unsigned long long>(ctx->lr.x),
            static_cast<unsigned long long>(ctx->far.x),
            static_cast<unsigned>(ctx->esr),
            module ? module->name : "(host)",
            static_cast<unsigned long long>(mod_off));
        if (n > 0) {
            SdWriter writer;
            const size_t len = static_cast<size_t>(n) < sizeof(log) ? static_cast<size_t>(n) : sizeof(log) - 1;
            if (R_SUCCEEDED(writer.begin(fs_root, "/kaihen/logs/plugin-host-crash.log", len)) &&
                R_SUCCEEDED(writer.write(log, len)))
                writer.finish();
        }
        if (module) {
            char flag_path[128] = {};
            std::snprintf(flag_path, sizeof(flag_path), "/kaihen/plugins/%s.nro.crash", module->name);
            SdWriter q;
            char marker[96] = {};
            const int size = std::snprintf(marker, sizeof(marker), "%s %s\n",
                                           plugin_host::CrashMarkerTag, module->sha256);
            if (size > 0 && R_SUCCEEDED(q.begin(fs_root, flag_path, static_cast<u64>(size))) &&
                R_SUCCEEDED(q.write(marker, static_cast<size_t>(size))))
                q.finish();
        }
    }
    svcExitProcess();
}

} // extern "C"
#endif
