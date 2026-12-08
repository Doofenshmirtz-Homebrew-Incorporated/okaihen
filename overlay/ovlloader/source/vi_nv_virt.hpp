// SPDX-License-Identifier: MIT
// Virtual vi:m / IHOSBinderDriver / nvdrv (/dev/nvmap) / hid:sys server
// for Switch 2 nx-ovlloader, redirecting libtesla's software framebuffer into
// VirtualFramebuffer so libinject (subsdk9) can blit it onto the game swapchain.
#pragma once

#include "ovl_fb.hpp"
#include <switch.h>
#include <cstddef>
#include <cstdint>

namespace ovlloader {

/// Maximum concurrent virtual sessions (vi:m, app/sys/mgr display, binder, nvdrv, hidsys).
constexpr int kMaxVirtSessions = 24;

enum class VirtSessionKind : uint8_t {
    None = 0,
    SmProxy,
    ViManager,
    ViAppDisplay,
    ViSysDisplay,
    ViMgrDisplay,
    ViBinder,
    NvDrv,
    Hid,
    HidAppletRes,
    HidSys,
    FatalTrap,
    PlUser,
};

struct NvMapEntry {
    bool     used   = false;
    uint32_t handle = 0;
    uint32_t id     = 0;
    uint32_t size   = 0;
    uint64_t addr   = 0; ///< CPU address in the shared plugin/.ovl address space
};

struct PreallocSlot {
    bool     used              = false;
    int32_t  nvmap_id          = 0;
    uint32_t width             = 0;
    uint32_t height            = 0;
    uint32_t stride_px         = 0;
    uint32_t pitch_bytes       = 0;
    uint32_t format            = 0;
    uint32_t layout            = 0; // 0 = Pitch, 1 = BlockLinear
    uint32_t block_height_log2 = 4;
    uint32_t offset            = 0;
    uint8_t  raw_parcel[0x200] = {};
    uint32_t raw_parcel_size   = 0;
};

/// Tegra 16Bx2 block-linear deswizzler (exposed for host unit tests).
/// Converts a Tegra GOB-swizzled buffer into a linear RGBA4444/RGBA8888 buffer.
void deswizzleBlockLinear(const uint8_t* src, uint8_t* dst,
                          uint32_t width, uint32_t height,
                          uint32_t bpp, uint32_t block_height_log2);

/// Virtual client handles exported by SmVirtualizer for Switch 1 libnx
/// EntryType_OverrideService (Switch 1 libnx _smInitialize ignores "sm:" override
/// and instead checks per-service overrides in smGetServiceWrapper).
struct VirtServiceHandles {
    Handle sm_proxy = INVALID_HANDLE;
    Handle vi_mgr   = INVALID_HANDLE;
    Handle nvdrv    = INVALID_HANDLE;
    Handle hid      = INVALID_HANDLE;
    Handle hidsys   = INVALID_HANDLE;
    Handle pl_user  = INVALID_HANDLE;
    Handle fatal    = INVALID_HANDLE;
};

/// Virtual service host running on a single background thread inside nx-ovlloader.
class SmVirtualizer {
public:
    /// Starts the local SM + virtual vi/nvdrv/hidsys server thread.
    /// `upstream_sm` is HEN's real SM session (from pluginRuntimeBorrowSmSession).
    Result start(VirtualFramebuffer* fb, Handle upstream_sm, VirtServiceHandles* out_handles);
    void stop();

    /// Queries Switch 2 pl:u cmd 2000 (cached) and returns the real shared-font
    /// SharedMemory size in bytes (0 if unavailable).
    u32 queryRealPlShmemSize();

private:
    struct SessionSlot {
        Handle          handle = INVALID_HANDLE;
        VirtSessionKind kind   = VirtSessionKind::None;
    };

    static void threadEntry(void* arg);
    void runLoop();

    bool addSession(VirtSessionKind kind, Handle* out_client);
    void closeSlot(int slot);

    void serveRequest(int slot);
    void handleSmProxy(int slot);
    void handleViManager(int slot);
    void handleViAppDisplay(int slot);
    void handleViSysDisplay(int slot);
    void handleViMgrDisplay(int slot);
    void handleViBinder(int slot);
    void handleNvDrv(int slot);
    void handleHid(int slot);
    void handleHidAppletRes(int slot);
    void handleHidSys(int slot);
    void handleFatalTrap(int slot);
    void handlePlUser(int slot);

    bool handleBinderTransact(uint32_t code, const uint8_t* in_parcel, size_t in_size,
                              uint8_t* out_parcel, size_t out_cap, size_t* out_size);
    void onQueueBuffer(int32_t buf_slot);

    NvMapEntry* findNvMapByHandle(uint32_t handle);
    NvMapEntry* findNvMapById(uint32_t id);
    NvMapEntry* allocNvMap(uint32_t size);

    VirtualFramebuffer* m_fb = nullptr;
    Handle m_upstream_sm = INVALID_HANDLE;
    Handle m_stop_write       = INVALID_HANDLE;
    Handle m_stop_read        = INVALID_HANDLE;
    Handle m_dummy_event_w    = INVALID_HANDLE; ///< Always signaled (binder buffer release)
    Handle m_dummy_event_r    = INVALID_HANDLE;
    Handle m_unsignaled_evt_w = INVALID_HANDLE; ///< Never signaled (home/sleep button events)
    Handle m_unsignaled_evt_r = INVALID_HANDLE;
    Handle m_vsync_evt_w      = INVALID_HANDLE; ///< 60 Hz paced vsync event for libtesla/libultra
    Handle m_vsync_evt_r      = INVALID_HANDLE;

    Thread m_thread{};
    Thread m_vsync_thread{};
    bool   m_started       = false;
    bool   m_vsync_started = false;

    // Optional passthrough to real Switch 2 nvdrv:t / nvdrv:s for non-nvmap
    // devices such as /dev/nvhost-ctrl-gpu (used by Ultrahand / Status Monitor).
    Service        m_real_nvdrv{};
    TransferMemory m_real_nvdrv_tmem{};
    bool           m_real_nvdrv_ready = false;

    // Real Switch 2 pl:u session for translating Switch 1 pl:u cmds 0..5 -> Switch 2 2000/2010.
    Service m_real_pl{};
    bool    m_real_pl_ready = false;
    Handle  m_pl_shmem_handle = INVALID_HANDLE;
    u32     m_pl_shmem_size = 0;

    // Virtual HidSharedMemory (0x40000 bytes) fed from VirtualFramebuffer::getInput()
    // at 60 Hz, avoiding hid ARUID/session conflicts with libinject-plugin.nso.
    SharedMemory m_hid_shmem{};
    bool         m_hid_shmem_owned = false;
    Handle       m_hid_shmem_handle = INVALID_HANDLE;
    u64          m_hid_sample_num = 1;
    int          m_combo_pulse_frames = 0;

    void initVirtualHidShmem();
    void updateVirtualHidShmem();

    void ensureRealNvDrv();
    void ensureRealPl();
    static void vsyncThreadEntry(void* arg);

    SessionSlot m_sessions[kMaxVirtSessions]{};
    NvMapEntry  m_nvmaps[16]{};
    uint32_t    m_next_nvmap_id = 1;
    PreallocSlot m_slots[4]{};
    int32_t     m_next_dequeue_slot = 0;
};

} // namespace ovlloader
