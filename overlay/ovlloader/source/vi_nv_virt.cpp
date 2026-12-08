// SPDX-License-Identifier: MIT
// Local SM proxy + virtual vi:m / IHOSBinderDriver / nvdrv (/dev/nvmap) / hid:sys
// server for Switch 2 nx-ovlloader.
#include "vi_nv_virt.hpp"

#include <switch/display/parcel.h>
#include <switch/nvidia/graphic_buffer.h>
#include <switch/nvidia/ioctl.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" void ovlLogLine(const char* line);

namespace ovlloader {

namespace {

inline void virtLog(const char* line) {
    ovlLogLine(line);
}

constexpr size_t kVirtThreadStack = 0x10000;
constexpr int    kVirtThreadPrio  = 0x32;
constexpr size_t kTlsMsgSize      = 0x100;

constexpr u32 kCmifControl_QueryPointerBufferSize = 3;

// IGraphicBufferProducer transaction codes (Android / libnx buffer_producer.h).
constexpr u32 kBqRequestBuffer         = 1;
constexpr u32 kBqDequeueBuffer         = 3;
constexpr u32 kBqDetachBuffer          = 4;
constexpr u32 kBqQueueBuffer           = 7;
constexpr u32 kBqCancelBuffer          = 8;
constexpr u32 kBqQuery                 = 9;
constexpr u32 kBqConnect               = 10;
constexpr u32 kBqDisconnect            = 11;
constexpr u32 kBqSetPreallocatedBuffer = 14;

// nvmap ioctl numbers (_NV_IOWR(0x01, nr, struct)).
constexpr u32 kNvMapIocCreate = 0xC0080101u;
constexpr u32 kNvMapIocFromId = 0xC0080103u;
constexpr u32 kNvMapIocAlloc  = 0xC0200104u;
constexpr u32 kNvMapIocFree   = 0xC0180105u;
constexpr u32 kNvMapIocParam  = 0xC00C0109u;
constexpr u32 kNvMapIocGetId  = 0xC008010Eu;

struct ParsedMsg {
    HipcParsedRequest hipc;
    bool      valid;
    u32       cmd_id;
    const u8* data;
    size_t    data_size;
};

ParsedMsg parseMsg(void* tls) {
    ParsedMsg m{};
    m.hipc = hipcParseRequest(tls);
    if (m.hipc.meta.type == CmifCommandType_Close)
        return m;
    const auto* hdr = static_cast<const CmifInHeader*>(
        cmifGetAlignedDataStart(m.hipc.data.data_words, tls));
    const auto* data = reinterpret_cast<const u8*>(hdr + 1);
    const auto* end = reinterpret_cast<const u8*>(
        m.hipc.data.data_words + m.hipc.meta.num_data_words);
    const auto* msg_end = static_cast<const u8*>(tls) + kTlsMsgSize;
    m.valid = (end <= msg_end && data <= end && hdr->magic == CMIF_IN_HEADER_MAGIC);
    if (m.valid) {
        m.cmd_id = hdr->command_id;
        m.data = data;
        m.data_size = static_cast<size_t>(end - data);
    }
    return m;
}

void closeReqHandles(const HipcParsedRequest& h) {
    for (u32 i = 0; i < h.meta.num_copy_handles; ++i)
        svcCloseHandle(h.data.copy_handles[i]);
    for (u32 i = 0; i < h.meta.num_move_handles; ++i)
        svcCloseHandle(h.data.move_handles[i]);
}

void writeCmifReply(void* tls, Result rc, const void* data, size_t size,
                    Handle move_handle = INVALID_HANDLE,
                    Handle copy_handle = INVALID_HANDLE) {
    std::memset(tls, 0, kTlsMsgSize);
    const u32 words = static_cast<u32>((0x10 + sizeof(CmifOutHeader) + size + 3) / 4);
    HipcRequest rep = hipcMakeRequestInline(tls,
        .num_data_words   = words,
        .num_copy_handles = (copy_handle != INVALID_HANDLE) ? 1u : 0u,
        .num_move_handles = (move_handle != INVALID_HANDLE) ? 1u : 0u,
    );
    if (copy_handle != INVALID_HANDLE) rep.copy_handles[0] = copy_handle;
    if (move_handle != INVALID_HANDLE) rep.move_handles[0] = move_handle;

    auto* hdr = static_cast<CmifOutHeader*>(cmifGetAlignedDataStart(rep.data_words, tls));
    hdr->magic  = CMIF_OUT_HEADER_MAGIC;
    hdr->result = rc;
    if (size && data)
        std::memcpy(hdr + 1, data, size);
}

void sendReply(Handle session) {
    s32 idx = -1;
    svcReplyAndReceive(&idx, nullptr, 0, session, 0);
}

bool getSendBuf(const HipcParsedRequest& h, const u8** out_ptr, size_t* out_sz) {
    if (h.meta.num_send_buffers > 0) {
        *out_ptr = static_cast<const u8*>(hipcGetBufferAddress(&h.data.send_buffers[0]));
        *out_sz  = hipcGetBufferSize(&h.data.send_buffers[0]);
        return *out_ptr != nullptr;
    }
    if (h.meta.num_send_statics > 0) {
        *out_ptr = static_cast<const u8*>(hipcGetStaticAddress(&h.data.send_statics[0]));
        *out_sz  = hipcGetStaticSize(&h.data.send_statics[0]);
        return *out_ptr != nullptr;
    }
    *out_ptr = nullptr;
    *out_sz  = 0;
    return false;
}

bool getRecvBuf(const HipcParsedRequest& h, u8** out_ptr, size_t* out_sz) {
    if (h.meta.num_recv_buffers > 0) {
        *out_ptr = static_cast<u8*>(hipcGetBufferAddress(&h.data.recv_buffers[0]));
        *out_sz  = hipcGetBufferSize(&h.data.recv_buffers[0]);
        return *out_ptr != nullptr;
    }
    *out_ptr = nullptr;
    *out_sz  = 0;
    return false;
}

bool nameEquals(const SmServiceName& sn, const char* lit) {
    const SmServiceName ref = smEncodeName(lit);
    return std::memcmp(sn.name, ref.name, sizeof(sn.name)) == 0;
}

/// Helper to read a little-endian u32 from a parcel payload.
bool readU32(const u8* buf, size_t len, size_t* pos, u32* out) {
    if (*pos + 4 > len) return false;
    std::memcpy(out, buf + *pos, 4);
    *pos += 4;
    return true;
}

/// Skips Android Parcel interface token (u32 strict_policy + u32 utf16_len + utf16 chars padded to 4).
bool skipInterfaceToken(const u8* buf, size_t len, size_t* pos) {
    u32 strict = 0, chars = 0;
    if (!readU32(buf, len, pos, &strict)) return false;
    if (!readU32(buf, len, pos, &chars))  return false;
    const size_t bytes = ((static_cast<size_t>(chars) + 1u) * 2u + 3u) & ~static_cast<size_t>(3u);
    if (*pos + bytes > len) return false;
    *pos += bytes;
    return true;
}

/// Builds a Parcel (ParcelHeader + payload) into out_parcel.
bool finalizeParcel(u8* out_parcel, size_t out_cap, const u8* payload, size_t payload_sz, size_t* out_size) {
    const size_t total = sizeof(ParcelHeader) + payload_sz;
    if (total > out_cap) return false;
    ParcelHeader hdr{};
    hdr.payload_size = static_cast<u32>(payload_sz);
    hdr.payload_off  = sizeof(ParcelHeader);
    hdr.objects_size = 0;
    hdr.objects_off  = static_cast<u32>(total);
    std::memcpy(out_parcel, &hdr, sizeof(hdr));
    if (payload_sz > 0)
        std::memcpy(out_parcel + sizeof(hdr), payload, payload_sz);
    *out_size = total;
    return true;
}

bool writeNativeWindowParcel(const HipcParsedRequest& hipc, u64* out_len) {
    *out_len = 0;
    u8* recv = nullptr;
    size_t recv_sz = 0;
    if (!getRecvBuf(hipc, &recv, &recv_sz))
        return false;
    struct NativeWindowPayload {
        u32 magic;       // 2
        u32 process_id;  // 0
        u32 binder_id;   // 1
        u32 unk[3];      // 0
        char str[8];     // "dispdrv\0"
        u32 pad[2];      // 0
    } nw{};
    nw.magic     = 2;
    nw.binder_id = 1;
    std::memcpy(nw.str, "dispdrv", 8);
    size_t total = 0;
    if (!finalizeParcel(recv, recv_sz, reinterpret_cast<const u8*>(&nw), sizeof(nw), &total))
        return false;
    *out_len = total;
    return true;
}

// Temporary linear conversion buffer for block-linear deswizzling (448*720*4 = 1.23 MiB),
// allocated lazily on first QUEUE_BUFFER to keep idle boot footprint minimal.
u8* g_deswizzle_tmp = nullptr;

} // namespace

Result SmVirtualizer::start(VirtualFramebuffer* fb, Handle upstream_sm, VirtServiceHandles* out_handles) {
    if (!fb || !out_handles)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    m_fb = fb;
    m_upstream_sm = upstream_sm;
    *out_handles = {};

    for (auto& s : m_sessions) { s.handle = INVALID_HANDLE; s.kind = VirtSessionKind::None; }
    for (auto& e : m_nvmaps)   e = {};
    for (auto& sl : m_slots)   sl = {};

    Result rc = svcCreateEvent(&m_stop_write, &m_stop_read);
    if (R_FAILED(rc)) return rc;

    rc = svcCreateEvent(&m_dummy_event_w, &m_dummy_event_r);
    if (R_FAILED(rc)) {
        svcCloseHandle(m_stop_write); svcCloseHandle(m_stop_read);
        return rc;
    }
    svcSignalEvent(m_dummy_event_w);

    rc = svcCreateEvent(&m_unsignaled_evt_w, &m_unsignaled_evt_r);
    if (R_FAILED(rc)) {
        stop();
        return rc;
    }

    rc = svcCreateEvent(&m_vsync_evt_w, &m_vsync_evt_r);
    if (R_FAILED(rc)) {
        stop();
        return rc;
    }
    svcSignalEvent(m_vsync_evt_w);

    VirtServiceHandles vh{};
    if (!addSession(VirtSessionKind::SmProxy, &vh.sm_proxy) ||
        !addSession(VirtSessionKind::ViManager, &vh.vi_mgr) ||
        !addSession(VirtSessionKind::NvDrv, &vh.nvdrv) ||
        !addSession(VirtSessionKind::Hid, &vh.hid) ||
        !addSession(VirtSessionKind::HidSys, &vh.hidsys) ||
        !addSession(VirtSessionKind::PlUser, &vh.pl_user) ||
        !addSession(VirtSessionKind::FatalTrap, &vh.fatal)) {
        if (vh.sm_proxy != INVALID_HANDLE) svcCloseHandle(vh.sm_proxy);
        if (vh.vi_mgr   != INVALID_HANDLE) svcCloseHandle(vh.vi_mgr);
        if (vh.nvdrv    != INVALID_HANDLE) svcCloseHandle(vh.nvdrv);
        if (vh.hid      != INVALID_HANDLE) svcCloseHandle(vh.hid);
        if (vh.hidsys   != INVALID_HANDLE) svcCloseHandle(vh.hidsys);
        if (vh.pl_user  != INVALID_HANDLE) svcCloseHandle(vh.pl_user);
        if (vh.fatal    != INVALID_HANDLE) svcCloseHandle(vh.fatal);
        stop();
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }

    rc = threadCreate(&m_thread, threadEntry, this, nullptr, kVirtThreadStack, kVirtThreadPrio, -2);
    if (R_FAILED(rc)) {
        svcCloseHandle(vh.sm_proxy);
        svcCloseHandle(vh.vi_mgr);
        svcCloseHandle(vh.nvdrv);
        svcCloseHandle(vh.hidsys);
        svcCloseHandle(vh.pl_user);
        stop();
        return rc;
    }
    rc = threadStart(&m_thread);
    if (R_FAILED(rc)) {
        threadClose(&m_thread);
        svcCloseHandle(vh.sm_proxy);
        svcCloseHandle(vh.vi_mgr);
        svcCloseHandle(vh.nvdrv);
        svcCloseHandle(vh.hidsys);
        svcCloseHandle(vh.pl_user);
        stop();
        return rc;
    }

    if (R_SUCCEEDED(threadCreate(&m_vsync_thread, vsyncThreadEntry, this, nullptr, 0x2000, kVirtThreadPrio + 1, -2))) {
        if (R_SUCCEEDED(threadStart(&m_vsync_thread)))
            m_vsync_started = true;
        else
            threadClose(&m_vsync_thread);
    }

    m_started = true;
    *out_handles = vh;
    return 0;
}

void SmVirtualizer::vsyncThreadEntry(void* arg) {
    auto* self = static_cast<SmVirtualizer*>(arg);
    // 60 Hz pacing (~16.67 ms) so libtesla/libultrahand waitForVSync() never spins,
    // and feed VirtualFramebuffer::getInput() into our virtual HidSharedMemory.
    while (svcWaitSynchronizationSingle(self->m_stop_read, 16666667ULL) == KERNELRESULT(TimedOut)) {
        self->updateVirtualHidShmem();
        svcSignalEvent(self->m_vsync_evt_w);
    }
}

void SmVirtualizer::initVirtualHidShmem() {
    if (m_hid_shmem_handle != INVALID_HANDLE)
        return;
    // Note: mig NPDM does not permit svcCreateSharedMemory (SVC 0x50).
    // Borrow real hid's SharedMemory handle via libinject-plugin's already-open
    // hid session (or upstream SM) while virtualizing all hid setup commands
    // (ActivateTouchScreen / ActivateNpad / SetSupportedNpad*) as no-op success
    // so padConfigureInput() never conflicts or aborts.
    auto tryAcquireFromHid = [&](Service* hid_s) -> bool {
        if (!hid_s || !serviceIsActive(hid_s))
            return false;
        u64 aruid = 0;
        Handle ar_h = INVALID_HANDLE;
        if (R_SUCCEEDED(serviceDispatchIn(hid_s, 0, aruid,
                .in_send_pid = true,
                .out_handle_attrs = { SfOutHandleAttr_HipcMove },
                .out_handles = &ar_h)) && ar_h != INVALID_HANDLE) {
            Service ar_s{};
            serviceCreate(&ar_s, ar_h);
            Handle sh_h = INVALID_HANDLE;
            const Result rc = serviceDispatch(&ar_s, 0,
                .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
                .out_handles = &sh_h);
            serviceClose(&ar_s);
            if (R_SUCCEEDED(rc) && sh_h != INVALID_HANDLE) {
                m_hid_shmem_handle = sh_h;
                virtLog("hid: borrowed real shmem OK\n");
                return true;
            }
        }
        return false;
    };

    if (tryAcquireFromHid(hidGetServiceSession()))
        return;

    if (m_upstream_sm != INVALID_HANDLE) {
        Service up{};
        serviceCreate(&up, m_upstream_sm);
        up.own_handle = false;
        const SmServiceName sn = smEncodeName("hid");
        Handle hid_h = INVALID_HANDLE;
        if (R_SUCCEEDED(serviceDispatchIn(&up, 1, sn,
                .out_handle_attrs = { SfOutHandleAttr_HipcMove },
                .out_handles = &hid_h)) && hid_h != INVALID_HANDLE) {
            Service hid_s{};
            serviceCreate(&hid_s, hid_h);
            (void)tryAcquireFromHid(&hid_s);
            serviceClose(&hid_s);
        }
    }
    if (m_hid_shmem_handle == INVALID_HANDLE)
        virtLog("hid: borrow shmem FAILED\n");
}

void SmVirtualizer::updateVirtualHidShmem() {
    if (!m_hid_shmem_owned || !m_fb)
        return;
    auto* mem = static_cast<HidSharedMemory*>(shmemGetAddr(&m_hid_shmem));
    if (!mem)
        return;
    OvlInputState in{};
    m_fb->getInput(&in);
    if (in.toggle_requested)
        m_combo_pulse_frames = 4;

    u64 btns = in.buttons;
    if (m_combo_pulse_frames > 0) {
        --m_combo_pulse_frames;
        // Inject default Tesla/Ultrahand combo (L + D-Down + R-Stick) so D-Right + ZR
        // opens overlays automatically without needing config.ini edits.
        btns |= HidNpadButton_L | HidNpadButton_Down | HidNpadButton_StickR;
    }

    const u64 seq = ++m_hid_sample_num;
    const u64 slot = seq % 17u;
    auto pushLifo = [&](HidNpadCommonLifo& lifo) {
        auto& st = lifo.storage[slot];
        st.state.sampling_number = seq;
        st.state.buttons = btns;
        st.state.analog_stick_l.x = in.lstick_x;
        st.state.analog_stick_l.y = in.lstick_y;
        st.state.analog_stick_r.x = in.rstick_x;
        st.state.analog_stick_r.y = in.rstick_y;
        st.state.attributes = HidNpadAttribute_IsConnected;
        __atomic_store_n(&st.sampling_number, seq, __ATOMIC_RELEASE);
        __atomic_store_n(&lifo.header.tail, slot, __ATOMIC_RELEASE);
        if (lifo.header.count < 17)
            __atomic_store_n(&lifo.header.count, lifo.header.count + 1, __ATOMIC_RELEASE);
    };
    pushLifo(mem->npad.entries[0].internal_state.full_key_lifo);
    pushLifo(mem->npad.entries[8].internal_state.handheld_lifo);
}

void SmVirtualizer::ensureRealNvDrv() {
    if (m_real_nvdrv_ready)
        return;
    Result rc = smGetService(&m_real_nvdrv, "nvdrv:t");
    if (R_FAILED(rc))
        rc = smGetService(&m_real_nvdrv, "nvdrv:s");
    if (R_FAILED(rc))
        return;

    if (R_SUCCEEDED(tmemCreate(&m_real_nvdrv_tmem, 0x1000, Perm_None))) {
        const u32 tmem_sz = 0x1000;
        s32 nv_err = 0;
        rc = serviceDispatchInOut(&m_real_nvdrv, 3, tmem_sz, nv_err,
            .in_num_handles = 2,
            .in_handles = { CUR_PROCESS_HANDLE, m_real_nvdrv_tmem.handle },
        );
        if (R_SUCCEEDED(rc) && nv_err == 0) {
            m_real_nvdrv_ready = true;
            return;
        }
        tmemClose(&m_real_nvdrv_tmem);
    }
    serviceClose(&m_real_nvdrv);
}

void SmVirtualizer::ensureRealPl() {
    if (m_real_pl_ready || m_upstream_sm == INVALID_HANDLE)
        return;
    Service up{};
    serviceCreate(&up, m_upstream_sm);
    up.own_handle = false;
    const SmServiceName sn = smEncodeName("pl:u");
    Handle h = INVALID_HANDLE;
    if (R_SUCCEEDED(serviceDispatchIn(&up, 1, sn,
            .out_handle_attrs = { SfOutHandleAttr_HipcMove },
            .out_handles = &h)) && h != INVALID_HANDLE) {
        serviceCreate(&m_real_pl, h);
        m_real_pl_ready = true;
    }
}

u32 SmVirtualizer::queryRealPlShmemSize() {
    ensureRealPl();
    if (!m_real_pl_ready)
        return 0;
    if (m_pl_shmem_handle == INVALID_HANDLE) {
        u32 shmem_sz = 0;
        Handle h = INVALID_HANDLE;
        const Result rc = serviceDispatchOut(&m_real_pl, 2000, shmem_sz,
            .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
            .out_handles = &h,
        );
        if (R_SUCCEEDED(rc) && h != INVALID_HANDLE) {
            m_pl_shmem_handle = h;
            m_pl_shmem_size   = shmem_sz;
        }
    }
    return m_pl_shmem_size;
}

void SmVirtualizer::stop() {
    if (m_started) {
        svcSignalEvent(m_stop_write);
        threadWaitForExit(&m_thread);
        threadClose(&m_thread);
        m_started = false;
    }
    if (m_vsync_started) {
        threadWaitForExit(&m_vsync_thread);
        threadClose(&m_vsync_thread);
        m_vsync_started = false;
    }
    for (int i = 0; i < kMaxVirtSessions; ++i)
        closeSlot(i);
    if (m_real_nvdrv_ready) {
        serviceClose(&m_real_nvdrv);
        tmemClose(&m_real_nvdrv_tmem);
        m_real_nvdrv_ready = false;
    }
    if (m_hid_shmem_owned) {
        shmemClose(&m_hid_shmem);
        m_hid_shmem_owned = false;
        m_hid_shmem_handle = INVALID_HANDLE;
    } else if (m_hid_shmem_handle != INVALID_HANDLE) {
        svcCloseHandle(m_hid_shmem_handle);
        m_hid_shmem_handle = INVALID_HANDLE;
    }
    if (m_pl_shmem_handle != INVALID_HANDLE) {
        svcCloseHandle(m_pl_shmem_handle);
        m_pl_shmem_handle = INVALID_HANDLE;
    }
    if (m_real_pl_ready) {
        serviceClose(&m_real_pl);
        m_real_pl_ready = false;
    }
    if (m_vsync_evt_w != INVALID_HANDLE)      { svcCloseHandle(m_vsync_evt_w);      m_vsync_evt_w = INVALID_HANDLE; }
    if (m_vsync_evt_r != INVALID_HANDLE)      { svcCloseHandle(m_vsync_evt_r);      m_vsync_evt_r = INVALID_HANDLE; }
    if (m_unsignaled_evt_w != INVALID_HANDLE) { svcCloseHandle(m_unsignaled_evt_w); m_unsignaled_evt_w = INVALID_HANDLE; }
    if (m_unsignaled_evt_r != INVALID_HANDLE) { svcCloseHandle(m_unsignaled_evt_r); m_unsignaled_evt_r = INVALID_HANDLE; }
    if (m_dummy_event_w != INVALID_HANDLE)    { svcCloseHandle(m_dummy_event_w);    m_dummy_event_w = INVALID_HANDLE; }
    if (m_dummy_event_r != INVALID_HANDLE)    { svcCloseHandle(m_dummy_event_r);    m_dummy_event_r = INVALID_HANDLE; }
    if (m_stop_write != INVALID_HANDLE)       { svcCloseHandle(m_stop_write);       m_stop_write = INVALID_HANDLE; }
    if (m_stop_read != INVALID_HANDLE)        { svcCloseHandle(m_stop_read);        m_stop_read = INVALID_HANDLE; }
}

bool SmVirtualizer::addSession(VirtSessionKind kind, Handle* out_client) {
    for (int i = 0; i < kMaxVirtSessions; ++i) {
        if (m_sessions[i].handle == INVALID_HANDLE) {
            Handle srv = INVALID_HANDLE, cli = INVALID_HANDLE;
            if (R_FAILED(svcCreateSession(&srv, &cli, false, 0)))
                return false;
            m_sessions[i].handle = srv;
            m_sessions[i].kind   = kind;
            *out_client = cli;
            return true;
        }
    }
    return false;
}

void SmVirtualizer::closeSlot(int slot) {
    if (slot < 0 || slot >= kMaxVirtSessions) return;
    if (m_sessions[slot].handle != INVALID_HANDLE) {
        svcCloseHandle(m_sessions[slot].handle);
        m_sessions[slot].handle = INVALID_HANDLE;
    }
    m_sessions[slot].kind = VirtSessionKind::None;
}

void SmVirtualizer::threadEntry(void* arg) {
    static_cast<SmVirtualizer*>(arg)->runLoop();
}

void SmVirtualizer::runLoop() {
    for (;;) {
        Handle wait_h[1 + kMaxVirtSessions];
        int    slot_map[1 + kMaxVirtSessions];
        s32    count = 0;

        wait_h[count] = m_stop_read;
        slot_map[count] = -1;
        ++count;

        for (int i = 0; i < kMaxVirtSessions; ++i) {
            if (m_sessions[i].handle != INVALID_HANDLE) {
                wait_h[count]   = m_sessions[i].handle;
                slot_map[count] = i;
                ++count;
            }
        }

        s32 idx = -1;
        const Result rc = svcReplyAndReceive(&idx, wait_h, count, INVALID_HANDLE, UINT64_MAX);
        if (idx == 0 && R_SUCCEEDED(rc))
            break; // Stop event signaled
        if (idx <= 0 || idx >= count) {
            if (R_FAILED(rc) && rc != KERNELRESULT(TimedOut))
                svcSleepThread(10000000ULL); // Never spin 100% CPU on unexpected kernel error
            continue;
        }

        const int slot = slot_map[idx];
        if (rc == KERNELRESULT(ConnectionClosed)) {
            closeSlot(slot);
            continue;
        }
        if (R_FAILED(rc))
            continue;

        serveRequest(slot);
    }
}

void SmVirtualizer::serveRequest(int slot) {
    void* tls = armGetTls();
    const HipcParsedRequest h = hipcParseRequest(tls);
    if (h.meta.type == CmifCommandType_Close) {
        if (m_sessions[slot].kind == VirtSessionKind::PlUser)
            virtLog("pl: Close\n");
        closeSlot(slot);
        return;
    }

    const ParsedMsg m = parseMsg(tls);
    if (m.valid && m.hipc.meta.type == CmifCommandType_Control &&
        m.cmd_id == kCmifControl_QueryPointerBufferSize) {
        closeReqHandles(m.hipc);
        const u16 ptr_sz = 0;
        writeCmifReply(tls, 0, &ptr_sz, sizeof(ptr_sz));
        sendReply(m_sessions[slot].handle);
        return;
    }

    switch (m_sessions[slot].kind) {
    case VirtSessionKind::SmProxy:      handleSmProxy(slot);      break;
    case VirtSessionKind::ViManager:    handleViManager(slot);    break;
    case VirtSessionKind::ViAppDisplay: handleViAppDisplay(slot); break;
    case VirtSessionKind::ViSysDisplay: handleViSysDisplay(slot); break;
    case VirtSessionKind::ViMgrDisplay: handleViMgrDisplay(slot); break;
    case VirtSessionKind::ViBinder:     handleViBinder(slot);     break;
    case VirtSessionKind::NvDrv:        handleNvDrv(slot);        break;
    case VirtSessionKind::Hid:          handleHid(slot);          break;
    case VirtSessionKind::HidAppletRes: handleHidAppletRes(slot); break;
    case VirtSessionKind::HidSys:       handleHidSys(slot);       break;
    case VirtSessionKind::PlUser:       handlePlUser(slot);       break;
    case VirtSessionKind::FatalTrap:    handleFatalTrap(slot);    break;
    default:
        closeReqHandles(m.hipc);
        writeCmifReply(tls, MAKERESULT(Module_Libnx, LibnxError_NotFound), nullptr, 0);
        sendReply(m_sessions[slot].handle);
        break;
    }
}

static void smLogLine(const char* line) {
    FsFileSystem sdmc{};
    if (R_FAILED(fsOpenSdCardFileSystem(&sdmc)))
        return;
    fsFsCreateDirectory(&sdmc, "/kaihen/logs");
    fsFsCreateFile(&sdmc, "/kaihen/logs/nx-ovlloader.log", 0, 0);
    FsFile f{};
    if (R_SUCCEEDED(fsFsOpenFile(&sdmc, "/kaihen/logs/nx-ovlloader.log",
                                 FsOpenMode_Write | FsOpenMode_Append, &f))) {
        s64 sz = 0;
        fsFileGetSize(&f, &sz);
        fsFileWrite(&f, sz, line, std::strlen(line), FsWriteOption_Flush);
        fsFileClose(&f);
        fsFsCommit(&sdmc);
    }
    fsFsClose(&sdmc);
}

void SmVirtualizer::handleFatalTrap(int slot) {
    void* tls = armGetTls();
    const ParsedMsg m = parseMsg(tls);
    closeReqHandles(m.hipc);
    u32 err = 0;
    if (m.valid && m.data_size >= sizeof(u32))
        std::memcpy(&err, m.data, sizeof(err));
    char buf[128];
    std::snprintf(buf, sizeof(buf),
                  "[sm] trapped fatal:u cmd=%u rc=0x%08x (2%03u-%04u)\n",
                  (unsigned)m.cmd_id, (unsigned)err,
                  (unsigned)(err & 0x1ffu), (unsigned)((err >> 9) & 0x1fffu));
    smLogLine(buf);
    writeCmifReply(tls, 0, nullptr, 0);
    sendReply(m_sessions[slot].handle);
}

void SmVirtualizer::handleSmProxy(int slot) {
    void* tls = armGetTls();
    const ParsedMsg m = parseMsg(tls);
    closeReqHandles(m.hipc);

    if (!m.valid) {
        writeCmifReply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), nullptr, 0);
        sendReply(m_sessions[slot].handle);
        return;
    }

    // SM commands: 0 = RegisterClient, 1 = GetServiceHandle, 4 = DetachClient
    if (m.cmd_id == 0 || m.cmd_id == 4) {
        writeCmifReply(tls, 0, nullptr, 0);
        sendReply(m_sessions[slot].handle);
        return;
    }

    if (m.cmd_id == 1 && m.data_size >= sizeof(SmServiceName)) {
        SmServiceName req_name{};
        std::memcpy(&req_name, m.data, sizeof(req_name));

        Handle out_h = INVALID_HANDLE;
        Result rc = 0;

        if (nameEquals(req_name, "vi:m") || nameEquals(req_name, "vi:s") || nameEquals(req_name, "vi:u")) {
            if (!addSession(VirtSessionKind::ViManager, &out_h))
                rc = MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
        } else if (nameEquals(req_name, "nvdrv") || nameEquals(req_name, "nvdrv:a") ||
                   nameEquals(req_name, "nvdrv:s") || nameEquals(req_name, "nvdrv:t")) {
            if (!addSession(VirtSessionKind::NvDrv, &out_h))
                rc = MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
        } else if (nameEquals(req_name, "hid")) {
            if (!addSession(VirtSessionKind::Hid, &out_h))
                rc = MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
        } else if (nameEquals(req_name, "hid:sys")) {
            if (!addSession(VirtSessionKind::HidSys, &out_h))
                rc = MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
        } else if (nameEquals(req_name, "pl:u") || nameEquals(req_name, "pl:s")) {
            if (!addSession(VirtSessionKind::PlUser, &out_h))
                rc = MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
        } else if (nameEquals(req_name, "fatal:u")) {
            if (!addSession(VirtSessionKind::FatalTrap, &out_h))
                rc = MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
        } else if (m_upstream_sm != INVALID_HANDLE) {
            // Forward all other services verbatim to HEN's SM proxy!
            Service up{};
            serviceCreate(&up, m_upstream_sm);
            up.own_handle = false;
            rc = serviceDispatchIn(&up, 1, req_name,
                .out_handle_attrs = { SfOutHandleAttr_HipcMove },
                .out_handles = &out_h,
            );
            if (R_FAILED(rc)) {
                char svc[9] = {};
                std::memcpy(svc, req_name.name, 8);
                char buf[128];
                std::snprintf(buf, sizeof(buf),
                              "[sm] GetServiceHandle('%.8s') failed: 0x%08x (2%03u-%04u)\n",
                              svc, (unsigned)rc,
                              (unsigned)(rc & 0x1ffu), (unsigned)((rc >> 9) & 0x1fffu));
                smLogLine(buf);
            }
        } else {
            rc = MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
        }

        writeCmifReply(tls, rc, nullptr, 0, R_SUCCEEDED(rc) ? out_h : INVALID_HANDLE);
        sendReply(m_sessions[slot].handle);
        return;
    }

    writeCmifReply(tls, MAKERESULT(Module_Libnx, LibnxError_NotFound), nullptr, 0);
    sendReply(m_sessions[slot].handle);
}

void SmVirtualizer::handleViManager(int slot) {
    void* tls = armGetTls();
    const ParsedMsg m = parseMsg(tls);
    closeReqHandles(m.hipc);

    // GetDisplayService: cmd 0 (vi:u), cmd 1 (vi:s), cmd 2 (vi:m)
    if (m.valid && (m.cmd_id == 0 || m.cmd_id == 1 || m.cmd_id == 2)) {
        Handle h = INVALID_HANDLE;
        if (addSession(VirtSessionKind::ViAppDisplay, &h)) {
            writeCmifReply(tls, 0, nullptr, 0, h);
        } else {
            writeCmifReply(tls, MAKERESULT(Module_Libnx, LibnxError_OutOfMemory), nullptr, 0);
        }
        sendReply(m_sessions[slot].handle);
        return;
    }
    writeCmifReply(tls, 0, nullptr, 0);
    sendReply(m_sessions[slot].handle);
}

void SmVirtualizer::handleViAppDisplay(int slot) {
    void* tls = armGetTls();
    const ParsedMsg m = parseMsg(tls);
    closeReqHandles(m.hipc);

    if (!m.valid) {
        writeCmifReply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), nullptr, 0);
        sendReply(m_sessions[slot].handle);
        return;
    }

    Handle move_h = INVALID_HANDLE;
    const char* post_log = nullptr;
    switch (m.cmd_id) {
    case 100: // GetRelayService
    case 105: // GetIndirectDisplayTransactionService
        addSession(VirtSessionKind::ViBinder, &move_h);
        writeCmifReply(tls, move_h != INVALID_HANDLE ? 0 : MAKERESULT(Module_Libnx, LibnxError_OutOfMemory),
                       nullptr, 0, move_h);
        post_log = "vi: GetRelayService\n";
        break;
    case 101: // GetSystemDisplayService
        addSession(VirtSessionKind::ViSysDisplay, &move_h);
        writeCmifReply(tls, move_h != INVALID_HANDLE ? 0 : MAKERESULT(Module_Libnx, LibnxError_OutOfMemory),
                       nullptr, 0, move_h);
        post_log = "vi: GetSystemDisplayService\n";
        break;
    case 102: // GetManagerDisplayService
        addSession(VirtSessionKind::ViMgrDisplay, &move_h);
        writeCmifReply(tls, move_h != INVALID_HANDLE ? 0 : MAKERESULT(Module_Libnx, LibnxError_OutOfMemory),
                       nullptr, 0, move_h);
        post_log = "vi: GetManagerDisplayService\n";
        break;
    case 1010: { // OpenDisplay
        const u64 display_id = 1;
        writeCmifReply(tls, 0, &display_id, sizeof(display_id));
        post_log = "vi: OpenDisplay\n";
        break;
    }
    case 1102: { // GetDisplayResolution
        const u64 res[2] = { 1280, 720 };
        writeCmifReply(tls, 0, res, sizeof(res));
        break;
    }
    case 2020: { // OpenLayer -> writes NativeWindow parcel (binder_id = 1, "dispdrv")
        u64 out_len = 0;
        writeNativeWindowParcel(m.hipc, &out_len);
        writeCmifReply(tls, 0, &out_len, sizeof(out_len));
        post_log = "vi: OpenLayer\n";
        break;
    }
    case 2030: { // CreateStrayLayer (IApplicationDisplayService) -> { u64 layer_id, u64 parcel_size }
        struct { u64 layer_id; u64 parcel_size; } out = { 1, 0 };
        writeNativeWindowParcel(m.hipc, &out.parcel_size);
        writeCmifReply(tls, 0, &out, sizeof(out));
        post_log = "vi: CreateStrayLayer(2030)\n";
        break;
    }
    case 5202: { // GetDisplayVsyncEvent -> 60 Hz paced vsync event handle
        writeCmifReply(tls, 0, nullptr, 0, INVALID_HANDLE, m_vsync_evt_r);
        post_log = "vi: GetDisplayVsyncEvent\n";
        break;
    }
    default:
        // CloseDisplay (1020), CloseLayer (2021), SetLayerScalingMode (2101), etc.
        writeCmifReply(tls, 0, nullptr, 0);
        break;
    }
    sendReply(m_sessions[slot].handle);
    if (post_log) virtLog(post_log);
}

void SmVirtualizer::handleViSysDisplay(int slot) {
    void* tls = armGetTls();
    const ParsedMsg m = parseMsg(tls);
    closeReqHandles(m.hipc);

    if (m.valid) {
        switch (m.cmd_id) {
        case 1200: { // GetZOrderCountMin
            const s64 min_z = 0;
            writeCmifReply(tls, 0, &min_z, sizeof(min_z));
            sendReply(m_sessions[slot].handle);
            return;
        }
        case 1202: { // GetZOrderCountMax
            const s64 max_z = 100;
            writeCmifReply(tls, 0, &max_z, sizeof(max_z));
            sendReply(m_sessions[slot].handle);
            return;
        }
        case 2201: // SetLayerPosition(float x, float y, u64 layer_id)
            if (m_fb && m.data_size >= 8) {
                float x = 0.0f, y = 0.0f;
                std::memcpy(&x, m.data, 4);
                std::memcpy(&y, m.data + 4, 4);
                m_fb->setLayerPos(static_cast<int16_t>(x), static_cast<int16_t>(y));
            }
            break;
        case 2203: // SetLayerSize(u64 layer_id, s64 w, s64 h)
            if (m_fb && m.data_size >= 24) {
                s64 w = 0, h = 0;
                std::memcpy(&w, m.data + 8, 8);
                std::memcpy(&h, m.data + 16, 8);
                if (w > 0 && h > 0)
                    m_fb->setLayerSize(static_cast<uint16_t>(w), static_cast<uint16_t>(h));
            }
            break;
        case 2207: // SetLayerVisibility(u8 visible, u64 layer_id)
            if (m_fb && m.data_size >= 1)
                m_fb->setVisible(m.data[0] != 0);
            break;
        case 2312: { // CreateStrayLayer (ISystemDisplayService, HOS < 7.0.0)
            struct { u64 layer_id; u64 parcel_size; } out = { 1, 0 };
            writeNativeWindowParcel(m.hipc, &out.parcel_size);
            writeCmifReply(tls, 0, &out, sizeof(out));
            sendReply(m_sessions[slot].handle);
            virtLog("vi: CreateStrayLayer(2312)\n");
            return;
        }
        default:
            break;
        }
    }
    writeCmifReply(tls, 0, nullptr, 0);
    sendReply(m_sessions[slot].handle);
}

void SmVirtualizer::handleViMgrDisplay(int slot) {
    void* tls = armGetTls();
    const ParsedMsg m = parseMsg(tls);
    closeReqHandles(m.hipc);

    const char* post_log = nullptr;
    if (m.valid && m.cmd_id == 2010) { // CreateManagedLayer
        const u64 layer_id = 1;
        writeCmifReply(tls, 0, &layer_id, sizeof(layer_id));
        post_log = "vi: CreateManagedLayer(2010)\n";
    } else if (m.valid && m.cmd_id == 2012) { // CreateStrayLayer (IManagerDisplayService, HOS >= 7.0.0)
        struct { u64 layer_id; u64 parcel_size; } out = { 1, 0 };
        writeNativeWindowParcel(m.hipc, &out.parcel_size);
        writeCmifReply(tls, 0, &out, sizeof(out));
        post_log = "vi: CreateStrayLayer(2012)\n";
    } else {
        writeCmifReply(tls, 0, nullptr, 0);
    }
    sendReply(m_sessions[slot].handle);
    if (post_log) virtLog(post_log);
}

void SmVirtualizer::handleViBinder(int slot) {
    void* tls = armGetTls();
    const ParsedMsg m = parseMsg(tls);
    closeReqHandles(m.hipc);

    if (!m.valid) {
        writeCmifReply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), nullptr, 0);
        sendReply(m_sessions[slot].handle);
        return;
    }

    switch (m.cmd_id) {
    case 0: // TransactParcel
    case 3: // TransactParcelAuto
    {
        u32 code = 0;
        if (m.data_size >= 8)
            std::memcpy(&code, m.data + 4, 4); // { s32 id, u32 code, u32 flags }
        const u8* in_buf = nullptr;
        size_t in_sz = 0;
        u8* out_buf = nullptr;
        size_t out_cap = 0;
        getSendBuf(m.hipc, &in_buf, &in_sz);
        getRecvBuf(m.hipc, &out_buf, &out_cap);

        size_t out_sz = 0;
        if (out_buf && out_cap >= sizeof(ParcelHeader)) {
            handleBinderTransact(code, in_buf, in_sz, out_buf, out_cap, &out_sz);
        }
        writeCmifReply(tls, 0, nullptr, 0);
        sendReply(m_sessions[slot].handle);
        {
            static int s_bq_logs = 0;
            if (s_bq_logs < 12) {
                ++s_bq_logs;
                char bbuf[64];
                std::snprintf(bbuf, sizeof(bbuf), "bq: code=%u out=%zu\n", (unsigned)code, out_sz);
                virtLog(bbuf);
            }
        }
        return;
    }
    case 1: // AdjustRefcount
        writeCmifReply(tls, 0, nullptr, 0);
        break;
    case 2: // GetNativeHandle -> return signaled dummy event
        writeCmifReply(tls, 0, nullptr, 0, INVALID_HANDLE, m_dummy_event_r);
        break;
    default:
        writeCmifReply(tls, 0, nullptr, 0);
        break;
    }
    sendReply(m_sessions[slot].handle);
}

bool SmVirtualizer::handleBinderTransact(uint32_t code, const uint8_t* in_parcel, size_t in_size,
                                         uint8_t* out_parcel, size_t out_cap, size_t* out_size) {
    *out_size = 0;
    const u8* payload = nullptr;
    size_t payload_sz = 0;
    if (in_parcel && in_size >= sizeof(ParcelHeader)) {
        ParcelHeader hdr{};
        std::memcpy(&hdr, in_parcel, sizeof(hdr));
        if (hdr.payload_off <= in_size && hdr.payload_size <= in_size - hdr.payload_off) {
            payload    = in_parcel + hdr.payload_off;
            payload_sz = hdr.payload_size;
        }
    }

    u8 reply[0x240] = {};
    size_t reply_sz = 0;
    auto pushU32 = [&](u32 v) {
        if (reply_sz + 4 <= sizeof(reply)) {
            std::memcpy(reply + reply_sz, &v, 4);
            reply_sz += 4;
        }
    };

    size_t pos = 0;
    if (payload)
        skipInterfaceToken(payload, payload_sz, &pos);

    switch (code) {
    case kBqConnect: {
        // BqBufferOutput { width, height, transformHint, numPendingBuffers } + status(0)
        pushU32(OVLLOADER_FB_MAX_W);
        pushU32(OVLLOADER_FB_MAX_H);
        pushU32(0);
        pushU32(0);
        pushU32(0); // status = OK
        break;
    }
    case kBqDisconnect:
    case kBqDetachBuffer:
    case kBqCancelBuffer: {
        pushU32(0); // status = OK
        break;
    }
    case kBqQuery: {
        pushU32(0); // value
        pushU32(0); // status = OK
        break;
    }
    case kBqSetPreallocatedBuffer: {
        u32 slot_idx = 0, has_buf = 0;
        if (payload && readU32(payload, payload_sz, &pos, &slot_idx) &&
            readU32(payload, payload_sz, &pos, &has_buf) && slot_idx < 4 && has_buf) {
            // Flattened object: u32 flat_len, u32 fd_count, then BqGraphicBuffer fields + NvGraphicBuffer
            u32 flat_len = 0, fd_count = 0;
            if (readU32(payload, payload_sz, &pos, &flat_len) &&
                readU32(payload, payload_sz, &pos, &fd_count) &&
                pos + flat_len <= payload_sz && flat_len >= 0x40) {
                PreallocSlot& sl = m_slots[slot_idx];
                sl = {};
                sl.used = true;
                const size_t save_len = flat_len < sizeof(sl.raw_parcel) ? flat_len : sizeof(sl.raw_parcel);
                std::memcpy(sl.raw_parcel, payload + pos, save_len);
                sl.raw_parcel_size = static_cast<uint32_t>(save_len);

                // Android GraphicBuffer flatten header:
                // [0] magic ('GBFR' = 0x47424652), [1] width, [2] height, [3] stride,
                // [4] format, [5] usage, [6] pad/pid, [7] ref, [8] numFds, [9] numInts,
                // followed by NvGraphicBuffer starting at offset 0x20 (after NativeHandle header)!
                u32 gb[10] = {};
                std::memcpy(gb, payload + pos, sizeof(gb));
                sl.width     = gb[1];
                sl.height    = gb[2];
                sl.stride_px = gb[3];
                sl.format    = gb[4];

                // Locate NvGraphicBuffer by its magic 0xDAFFCAFF inside the flattened buffer.
                for (size_t off = 0x20; off + sizeof(NvGraphicBuffer) <= flat_len; off += 4) {
                    u32 cand = 0;
                    std::memcpy(&cand, payload + pos + off + offsetof(NvGraphicBuffer, magic), 4);
                    if (cand == 0xDAFFCAFFu) {
                        NvGraphicBuffer nvgb{};
                        std::memcpy(&nvgb, payload + pos + off, sizeof(nvgb));
                        sl.nvmap_id          = nvgb.nvmap_id;
                        sl.pitch_bytes       = nvgb.planes[0].pitch;
                        sl.layout            = static_cast<uint32_t>(nvgb.planes[0].layout);
                        sl.block_height_log2 = nvgb.planes[0].block_height_log2;
                        sl.offset            = nvgb.planes[0].offset;
                        break;
                    }
                }
            }
        }
        pushU32(0); // status = OK
        break;
    }
    case kBqRequestBuffer: {
        u32 slot_idx = 0;
        if (payload && readU32(payload, payload_sz, &pos, &slot_idx) &&
            slot_idx < 4 && m_slots[slot_idx].used) {
            const PreallocSlot& sl = m_slots[slot_idx];
            pushU32(1); // non-null buffer
            pushU32(sl.raw_parcel_size);
            pushU32(0); // fd_count
            if (reply_sz + sl.raw_parcel_size <= sizeof(reply)) {
                std::memcpy(reply + reply_sz, sl.raw_parcel, sl.raw_parcel_size);
                reply_sz += sl.raw_parcel_size;
            }
            pushU32(0); // status = OK
        } else {
            pushU32(0); // null buffer
            pushU32(0); // status = OK
        }
        break;
    }
    case kBqDequeueBuffer: {
        const s32 s = m_next_dequeue_slot;
        m_next_dequeue_slot = (m_next_dequeue_slot + 1) & 1;
        pushU32(static_cast<u32>(s)); // slot
        pushU32(1);                   // has_fence = 1
        pushU32(sizeof(NvMultiFence));
        pushU32(0);
        NvMultiFence empty_fence{};
        if (reply_sz + sizeof(empty_fence) <= sizeof(reply)) {
            std::memcpy(reply + reply_sz, &empty_fence, sizeof(empty_fence));
            reply_sz += sizeof(empty_fence);
        }
        pushU32(0); // status = OK
        break;
    }
    case kBqQueueBuffer: {
        u32 slot_idx = 0;
        if (payload && readU32(payload, payload_sz, &pos, &slot_idx))
            onQueueBuffer(static_cast<int32_t>(slot_idx));
        pushU32(OVLLOADER_FB_MAX_W);
        pushU32(OVLLOADER_FB_MAX_H);
        pushU32(0);
        pushU32(0);
        pushU32(0); // status = OK
        break;
    }
    default:
        pushU32(0);
        break;
    }

    return finalizeParcel(out_parcel, out_cap, reply, reply_sz, out_size);
}

void SmVirtualizer::onQueueBuffer(int32_t buf_slot) {
    if (!m_fb || buf_slot < 0 || buf_slot >= 4 || !m_slots[buf_slot].used)
        return;
    const PreallocSlot& sl = m_slots[buf_slot];
    NvMapEntry* map = findNvMapById(static_cast<uint32_t>(sl.nvmap_id));
    if (!map || !map->addr)
        return;

    const u8* src = reinterpret_cast<const u8*>(static_cast<uintptr_t>(map->addr)) + sl.offset;
    const uint16_t w = static_cast<uint16_t>(sl.width  ? sl.width  : OVLLOADER_FB_MAX_W);
    const uint16_t h = static_cast<uint16_t>(sl.height ? sl.height : OVLLOADER_FB_MAX_H);
    const bool is_4444 = (sl.format == PIXEL_FORMAT_RGBA_4444 || sl.format == 7u);
    const OvlFbFormat fmt = is_4444 ? OvlFbFormat_RGBA4444 : OvlFbFormat_RGBA8888;
    const uint32_t bpp = is_4444 ? 2u : 4u;

    if (sl.layout == static_cast<uint32_t>(NvLayout_BlockLinear)) {
        if (!g_deswizzle_tmp)
            g_deswizzle_tmp = static_cast<u8*>(std::malloc(OVLLOADER_FB_MAX_PIXELS * 4u));
        if (!g_deswizzle_tmp)
            return;
        const uint32_t cw = w > OVLLOADER_FB_MAX_W ? OVLLOADER_FB_MAX_W : w;
        const uint32_t ch = h > OVLLOADER_FB_MAX_H ? OVLLOADER_FB_MAX_H : h;
        deswizzleBlockLinear(src, g_deswizzle_tmp, cw, ch, bpp, sl.block_height_log2);
        m_fb->submitFrame(g_deswizzle_tmp, static_cast<uint16_t>(cw), static_cast<uint16_t>(ch),
                          fmt, cw * bpp);
    } else {
        m_fb->submitFrame(src, w, h, fmt, sl.pitch_bytes ? sl.pitch_bytes : (w * bpp));
    }
}

void SmVirtualizer::handleNvDrv(int slot) {
    void* tls = armGetTls();
    const ParsedMsg m = parseMsg(tls);
    closeReqHandles(m.hipc);

    if (!m.valid) {
        writeCmifReply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), nullptr, 0);
        sendReply(m_sessions[slot].handle);
        return;
    }

    switch (m.cmd_id) {
    case 0: { // Open(path) -> { s32 fd, u32 err }
        const u8* path_buf = nullptr;
        size_t path_sz = 0;
        getSendBuf(m.hipc, &path_buf, &path_sz);
        // Virtualize /dev/nvmap for libtesla/libultrahand framebufferCreate;
        // forward other devices (e.g. /dev/nvhost-ctrl-gpu) to real nvdrv:t/s.
        bool is_nvmap = true;
        bool is_nvctrl = false;
        char path_str[64] = {};
        if (path_buf && path_sz > 0) {
            const size_t n = path_sz < sizeof(path_str) - 1 ? path_sz : sizeof(path_str) - 1;
            std::memcpy(path_str, path_buf, n);
            path_str[n] = '\0';
            is_nvmap  = (std::strcmp(path_str, "/dev/nvmap") == 0);
            is_nvctrl = (std::strcmp(path_str, "/dev/nvhost-ctrl") == 0);
        }
        if (is_nvmap) {
            const u32 resp[2] = { 100u, 0u }; // Virtual /dev/nvmap fd = 100
            writeCmifReply(tls, 0, resp, sizeof(resp));
        } else if (is_nvctrl) {
            const u32 resp[2] = { 101u, 0u }; // Virtual /dev/nvhost-ctrl fd = 101 (nvFenceInit)
            writeCmifReply(tls, 0, resp, sizeof(resp));
        } else {
            ensureRealNvDrv();
            struct { s32 fd; s32 err; } out = { -1, 1 };
            if (m_real_nvdrv_ready) {
                const Result fwd_rc = serviceDispatchOut(&m_real_nvdrv, 0, out,
                    .buffer_attrs = { SfBufferAttr_In | SfBufferAttr_HipcMapAlias },
                    .buffers = { { path_str, std::strlen(path_str) } },
                );
                if (R_SUCCEEDED(fwd_rc) && out.err == 0 && out.fd >= 0) {
                    // Tag real fds with bit 16 so Ioctl/Close route back to m_real_nvdrv.
                    out.fd |= 0x10000;
                }
            }
            writeCmifReply(tls, 0, &out, sizeof(out));
        }
        break;
    }
    case 1: { // Ioctl(u32 fd, u32 request)
        u32 fd = 0, req = 0;
        if (m.data_size >= 8) {
            std::memcpy(&fd, m.data, 4);
            std::memcpy(&req, m.data + 4, 4);
        }
        const u8* in_buf = nullptr;
        size_t in_sz = 0;
        u8* out_buf = nullptr;
        size_t out_sz = 0;
        getSendBuf(m.hipc, &in_buf, &in_sz);
        getRecvBuf(m.hipc, &out_buf, &out_sz);

        if ((fd & 0x10000u) != 0 && m_real_nvdrv_ready) {
            const struct { u32 real_fd; u32 request; } in = { fd & 0xFFFFu, req };
            s32 nv_err = 1;
            serviceDispatchInOut(&m_real_nvdrv, 1, in, nv_err,
                .buffer_attrs = {
                    SfBufferAttr_In  | SfBufferAttr_HipcAutoSelect,
                    SfBufferAttr_Out | SfBufferAttr_HipcAutoSelect,
                },
                .buffers = {
                    { in_buf,  in_buf  ? in_sz  : 0 },
                    { out_buf, out_buf ? out_sz : 0 },
                },
            );
            writeCmifReply(tls, 0, &nv_err, sizeof(nv_err));
            break;
        }

        s32 nv_err = 0;
        if (req == kNvMapIocCreate && in_buf && out_buf && in_sz >= 8 && out_sz >= 8) {
            u32 sz = 0;
            std::memcpy(&sz, in_buf, 4);
            NvMapEntry* e = allocNvMap(sz);
            if (e) {
                std::memcpy(out_buf, in_buf, 8);
                std::memcpy(out_buf + 4, &e->handle, 4);
            } else {
                nv_err = 6; // ENOMEM
            }
        } else if (req == kNvMapIocFromId && in_buf && out_buf && in_sz >= 8 && out_sz >= 8) {
            u32 id = 0;
            std::memcpy(&id, in_buf, 4);
            NvMapEntry* e = findNvMapById(id);
            if (e) {
                std::memcpy(out_buf, in_buf, 8);
                std::memcpy(out_buf + 4, &e->handle, 4);
            } else {
                nv_err = 4; // EINVAL
            }
        } else if (req == kNvMapIocAlloc && in_buf && out_buf && in_sz >= 32 && out_sz >= 32) {
            u32 handle = 0;
            u64 addr = 0;
            std::memcpy(&handle, in_buf, 4);
            std::memcpy(&addr, in_buf + 24, 8);
            NvMapEntry* e = findNvMapByHandle(handle);
            if (e) e->addr = addr;
            std::memcpy(out_buf, in_buf, 32);
        } else if (req == kNvMapIocGetId && in_buf && out_buf && in_sz >= 8 && out_sz >= 8) {
            u32 handle = 0;
            std::memcpy(&handle, in_buf + 4, 4);
            NvMapEntry* e = findNvMapByHandle(handle);
            if (e) {
                std::memcpy(out_buf, &e->id, 4);
                std::memcpy(out_buf + 4, &e->handle, 4);
            } else {
                nv_err = 4;
            }
        } else if (req == kNvMapIocFree && in_buf && in_sz >= 4) {
            u32 handle = 0;
            std::memcpy(&handle, in_buf, 4);
            NvMapEntry* e = findNvMapByHandle(handle);
            if (e) e->used = false;
            if (out_buf && out_sz >= 24) std::memset(out_buf, 0, 24);
        } else if (req == kNvMapIocParam && in_buf && out_buf && in_sz >= 12 && out_sz >= 12) {
            u32 handle = 0, param = 0;
            std::memcpy(&handle, in_buf, 4);
            std::memcpy(&param, in_buf + 4, 4);
            NvMapEntry* e = findNvMapByHandle(handle);
            u32 val = (e && param == 1) ? e->size : 0x1000u;
            std::memcpy(out_buf, in_buf, 8);
            std::memcpy(out_buf + 8, &val, 4);
        }
        writeCmifReply(tls, 0, &nv_err, sizeof(nv_err));
        break;
    }
    case 2: { // Close(u32 fd)
        u32 fd = 0;
        if (m.data_size >= 4) std::memcpy(&fd, m.data, 4);
        s32 nv_err = 0;
        if ((fd & 0x10000u) != 0 && m_real_nvdrv_ready) {
            const u32 real_fd = fd & 0xFFFFu;
            serviceDispatchInOut(&m_real_nvdrv, 2, real_fd, nv_err);
        }
        writeCmifReply(tls, 0, &nv_err, sizeof(nv_err));
        break;
    }
    case 3: // Initialize
    case 4: // QueryEvent
    case 8: // SetClientPid
    default: {
        const s32 nv_err = 0;
        writeCmifReply(tls, 0, &nv_err, sizeof(nv_err));
        break;
    }
    }
    sendReply(m_sessions[slot].handle);
}

void SmVirtualizer::handleHid(int slot) {
    void* tls = armGetTls();
    const ParsedMsg m = parseMsg(tls);
    closeReqHandles(m.hipc);

    if (!m.valid) {
        writeCmifReply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), nullptr, 0);
        sendReply(m_sessions[slot].handle);
        return;
    }

    if (m.cmd_id == 0) { // CreateAppletResource -> IAppletResource
        Handle cli = INVALID_HANDLE;
        if (addSession(VirtSessionKind::HidAppletRes, &cli))
            writeCmifReply(tls, 0, nullptr, 0, cli);
        else
            writeCmifReply(tls, MAKERESULT(Module_Libnx, LibnxError_OutOfMemory), nullptr, 0);
        sendReply(m_sessions[slot].handle);
        virtLog("hid: CreateAppletResource\n");
        return;
    }

    // ActivateTouchScreen (11), SetSupportedNpadStyleSet (100), SetSupportedNpadIdType (102),
    // ActivateNpad (103), ActivateNpadWithRevision (109), etc. -> return success.
    writeCmifReply(tls, 0, nullptr, 0);
    sendReply(m_sessions[slot].handle);
}

void SmVirtualizer::handleHidAppletRes(int slot) {
    void* tls = armGetTls();
    const ParsedMsg m = parseMsg(tls);
    closeReqHandles(m.hipc);

    if (m.valid && m.cmd_id == 0) { // GetSharedMemoryHandle
        initVirtualHidShmem();
        if (m_hid_shmem_handle != INVALID_HANDLE) {
            writeCmifReply(tls, 0, nullptr, 0, INVALID_HANDLE, m_hid_shmem_handle);
        } else {
            writeCmifReply(tls, MAKERESULT(Module_Libnx, LibnxError_OutOfMemory), nullptr, 0);
        }
        sendReply(m_sessions[slot].handle);
        return;
    }
    writeCmifReply(tls, 0, nullptr, 0);
    sendReply(m_sessions[slot].handle);
}

void SmVirtualizer::handleHidSys(int slot) {
    void* tls = armGetTls();
    const ParsedMsg m = parseMsg(tls);
    closeReqHandles(m.hipc);

    // Return 0 and an UNSIGNALED event handle for AcquireHomeButton/SleepButton/
    // CaptureButtonEventHandle (101, 121, 141) so libtesla/libultrahand never
    // immediately close the overlay thinking Home/Power was pressed!
    if (m.valid && (m.cmd_id == 101 || m.cmd_id == 121 || m.cmd_id == 141)) {
        writeCmifReply(tls, 0, nullptr, 0, INVALID_HANDLE, m_unsignaled_evt_r);
    } else {
        writeCmifReply(tls, 0, nullptr, 0);
    }
    sendReply(m_sessions[slot].handle);
    {
        static int s_hidsys_logs = 0;
        if (m.valid && s_hidsys_logs < 10) {
            ++s_hidsys_logs;
            char hbuf[48];
            std::snprintf(hbuf, sizeof(hbuf), "hidsys: cmd=%u\n", (unsigned)m.cmd_id);
            virtLog(hbuf);
        }
    }
}

void SmVirtualizer::handlePlUser(int slot) {
    // Switch 2 pl:u returns 0x3e80aa (2170-8000) for legacy Switch 1 cmds 0..6.
    // Translate Switch 1 pl:u cmds 0..5 to Switch 2 pl:u cmds 2000 & 2010
    // (verified in ns2research CompatibilityPa COMPAT2-WIRE.md / COMPAT2-REPLIES.md).
    void* tls = armGetTls();
    const ParsedMsg m = parseMsg(tls);
    closeReqHandles(m.hipc);

    if (!m.valid) {
        writeCmifReply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), nullptr, 0);
        sendReply(m_sessions[slot].handle);
        return;
    }

    ensureRealPl();
    if (!m_real_pl_ready) {
        writeCmifReply(tls, MAKERESULT(Module_Libnx, LibnxError_NotInitialized), nullptr, 0);
        sendReply(m_sessions[slot].handle);
        return;
    }

    char post_log[128] = {};
    auto queryFont2010 = [&](u16 font_type, u8* out_loaded, u32* out_off, u32* out_sz) -> Result {
        // Verified from ns2research/research/modules/glue.md lines 468-485:
        // Input (2 bytes): { u8 font_id, u8 variant (0=default) }
        // Output (16 bytes): +0 u8 loaded, +1..3 pad,
        //                    +4 FontInfo12 { u8 font_id, u8 variant, u8 pad[2], u32 offset, u32 size }
        //                    => offset is u32 at +8, size is u32 at +12!
        const u8 in_req[2] = { static_cast<u8>(font_type), 0u };
        u8 raw[16] = {};
        const Result rc = serviceDispatchInOut(&m_real_pl, 2010, in_req, raw);
        u32 off = 0;
        u32 sz  = 0;
        if (R_SUCCEEDED(rc)) {
            std::memcpy(&off, raw + 8,  4);
            std::memcpy(&sz,  raw + 12, 4);
            if (out_loaded) *out_loaded = raw[0];
            if (out_off)    *out_off    = off;
            if (out_sz)     *out_sz     = sz;
        }
        std::snprintf(post_log, sizeof(post_log), "pl: 2010(id=%u) rc=0x%x loaded=%u off=0x%x sz=0x%x\n",
                      static_cast<unsigned>(font_type), rc, static_cast<unsigned>(raw[0]), off, sz);
        if (R_SUCCEEDED(rc) && m_pl_shmem_handle != INVALID_HANDLE && off + 8 <= m_pl_shmem_size) {
            static u32 s_probed_mask = 0;
            const u32 bit = (font_type < 32) ? (1u << font_type) : 0u;
            if (bit && !(s_probed_mask & bit)) {
                s_probed_mask |= bit;
                SharedMemory sm{};
                shmemLoadRemote(&sm, m_pl_shmem_handle, m_pl_shmem_size, Perm_R);
                if (R_SUCCEEDED(shmemMap(&sm))) {
                    const auto* p = static_cast<const u8*>(shmemGetAddr(&sm)) + off;
                    std::snprintf(post_log, sizeof(post_log),
                                  "pl: 2010(id=%u) off=0x%x sz=0x%x hdr=%02x%02x%02x%02x %02x%02x%02x%02x\n",
                                  static_cast<unsigned>(font_type), off, sz,
                                  p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]);
                    shmemUnmap(&sm);
                }
            }
        }
        return rc;
    };

    u32 ft = 0;
    if (m.data_size >= 4) std::memcpy(&ft, m.data, 4);
    const u32 cmd_id = m.cmd_id;

    switch (cmd_id) {
    case 0: { // RequestLoad(u32 font_type) -> no-op on Switch 2
        writeCmifReply(tls, 0, nullptr, 0);
        break;
    }
    case 1: { // GetLoadState(u32 font_type) -> u32 load_state (1 = Loaded)
        u8 loaded = 0;
        const Result rc = queryFont2010(static_cast<u16>(ft), &loaded, nullptr, nullptr);
        if (post_log[0]) virtLog(post_log);
        const u32 state = (R_SUCCEEDED(rc) && loaded) ? 1u : 0u;
        writeCmifReply(tls, rc, &state, sizeof(state));
        break;
    }
    case 2: { // GetSize(u32 font_type) -> u32 size
        u32 sz = 0;
        const Result rc = queryFont2010(static_cast<u16>(ft), nullptr, nullptr, &sz);
        if (post_log[0]) virtLog(post_log);
        writeCmifReply(tls, rc, &sz, sizeof(sz));
        break;
    }
    case 3: { // GetSharedMemoryAddressOffset(u32 font_type) -> u32 offset
        u32 off = 0;
        const Result rc = queryFont2010(static_cast<u16>(ft), nullptr, &off, nullptr);
        if (post_log[0]) virtLog(post_log);
        writeCmifReply(tls, rc, &off, sizeof(off));
        break;
    }
    case 4: { // GetSharedMemoryNativeHandle() -> copy handle via Switch 2 pl:u cmd 2000
        if (m_pl_shmem_handle == INVALID_HANDLE) {
            u32 shmem_sz = 0;
            Handle h = INVALID_HANDLE;
            const Result rc = serviceDispatchOut(&m_real_pl, 2000, shmem_sz,
                .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
                .out_handles = &h,
            );
            if (R_FAILED(rc) || h == INVALID_HANDLE) {
                writeCmifReply(tls, R_FAILED(rc) ? rc : MAKERESULT(Module_Libnx, LibnxError_IoError), nullptr, 0);
                break;
            }
            m_pl_shmem_handle = h;
            m_pl_shmem_size   = shmem_sz;
        }
        std::snprintf(post_log, sizeof(post_log), "pl: cmd 4 shmem_sz=0x%x\n", m_pl_shmem_size);
        virtLog(post_log);
        writeCmifReply(tls, 0, nullptr, 0, INVALID_HANDLE, m_pl_shmem_handle);
        break;
    }
    case 5: { // GetSharedFontInOrderOfPriority -> 3 recv buffers: types, offsets, sizes
        u32* out_types   = (m.hipc.meta.num_recv_buffers >= 1) ? static_cast<u32*>(hipcGetBufferAddress(&m.hipc.data.recv_buffers[0])) : nullptr;
        u32* out_offsets = (m.hipc.meta.num_recv_buffers >= 2) ? static_cast<u32*>(hipcGetBufferAddress(&m.hipc.data.recv_buffers[1])) : nullptr;
        u32* out_sizes   = (m.hipc.meta.num_recv_buffers >= 3) ? static_cast<u32*>(hipcGetBufferAddress(&m.hipc.data.recv_buffers[2])) : nullptr;
        const size_t max_n = (m.hipc.meta.num_recv_buffers >= 1) ? (hipcGetBufferSize(&m.hipc.data.recv_buffers[0]) / 4u) : 0u;
        u32 count = 0;
        for (u16 id = 0; id < 6 && count < max_n; ++id) {
            u8 loaded = 0;
            u32 off = 0, sz = 0;
            if (R_SUCCEEDED(queryFont2010(id, &loaded, &off, &sz)) && loaded && sz > 0) {
                if (out_types)   out_types[count]   = id;
                if (out_offsets) out_offsets[count] = off;
                if (out_sizes)   out_sizes[count]   = sz;
                ++count;
            }
        }
        struct { u8 loaded; u8 pad[3]; u32 count; } rep = { 1u, {}, count };
        writeCmifReply(tls, 0, &rep, sizeof(rep));
        break;
    }
    default:
        writeCmifReply(tls, 0, nullptr, 0);
        break;
    }
    sendReply(m_sessions[slot].handle);
}

NvMapEntry* SmVirtualizer::findNvMapByHandle(uint32_t handle) {
    for (auto& e : m_nvmaps)
        if (e.used && e.handle == handle) return &e;
    return nullptr;
}

NvMapEntry* SmVirtualizer::findNvMapById(uint32_t id) {
    for (auto& e : m_nvmaps)
        if (e.used && e.id == id) return &e;
    return nullptr;
}

NvMapEntry* SmVirtualizer::allocNvMap(uint32_t size) {
    for (auto& e : m_nvmaps) {
        if (!e.used) {
            e.used   = true;
            e.id     = m_next_nvmap_id++;
            e.handle = 0x1000u + e.id;
            e.size   = size;
            e.addr   = 0;
            return &e;
        }
    }
    return nullptr;
}

} // namespace ovlloader
