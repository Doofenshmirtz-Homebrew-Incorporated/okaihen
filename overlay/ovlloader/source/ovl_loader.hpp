// SPDX-License-Identifier: MIT
// Switch 2 kaiHEN .ovl (NRO) loader loop using ldr:ro (no svcMapProcessCodeMemory).
#pragma once

#include "ovl_fb.hpp"
#include "vi_nv_virt.hpp"
#include <switch.h>
#include <atomic>
#include <cstdint>

namespace ovlloader {

class OvlLoader {
public:
    static constexpr const char* kDefaultOvlPath = "sdmc:/switch/.overlays/ovlmenu.ovl";

    /// Initializes the loader with virtual service handles and HEN's FS/SM roots.
    Result start(VirtualFramebuffer* fb, SmVirtualizer* sm_virt,
                 const VirtServiceHandles& virt_handles,
                 Handle fs_override_handle, Handle upstream_sm_handle);

    /// Initializes the loader for synchronous single-shot execution on the caller's thread.
    void initDirect(VirtualFramebuffer* fb, SmVirtualizer* sm_virt,
                    const VirtServiceHandles& virt_handles,
                    Handle fs_override_handle, Handle upstream_sm_handle,
                    Handle host_thread_handle);

    /// Runs a single Switch 1 .ovl synchronously and returns any envSetNextLoad chainload target.
    Result runOnce(const char* path, const char* argv_str,
                   char* out_next_path, size_t next_path_cap,
                   char* out_next_argv, size_t next_argv_cap,
                   int32_t* out_ret);

    void stop();

    /// Requests loading/switching to a specific .ovl path on the next cycle
    /// (or immediately if idle).
    Result requestLaunch(const char* path);

private:
    static void threadEntry(void* arg);
    void runLoop();
    Result loadAndRunOne(const char* path, const char* argv_str, int32_t* out_ret);

    VirtualFramebuffer* m_fb = nullptr;
    SmVirtualizer*      m_sm_virt = nullptr;
    VirtServiceHandles  m_virt{};
    Handle m_fs_override = INVALID_HANDLE;
    Handle m_upstream_sm = INVALID_HANDLE;
    Handle m_host_thread = INVALID_HANDLE;

    Thread m_thread{};
    bool   m_thread_started = false;
    std::atomic<bool> m_stop{false};

    Mutex m_req_lock{};
    char  m_next_path[512] = {};
    char  m_next_argv[2048] = {};
    char  m_pending_launch[512] = {};
    bool  m_has_pending_launch = false;

    void*  m_ovl_heap = nullptr;
    size_t m_ovl_heap_size = 0;
    u128   m_user_id_storage = 0;
    Result m_last_ret = 0;
};

} // namespace ovlloader
