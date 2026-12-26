// SPDX-License-Identifier: GPL-2.0-only
#include "ipc_mux.hpp"

#include <cstring>

#ifdef __SWITCH__
#include "../../libkaihen/source/cmif_server.hpp"
#endif

namespace plugin_host {

namespace {

constexpr Result BadInput    = 0x00000201u; // LibnxError_BadInput
constexpr Result NotFound    = 0x00000202u; // LibnxError_NotFound
constexpr Result OutOfMemory = 0x00000203u; // LibnxError_OutOfMemory

#ifdef __SWITCH__
constexpr size_t WorkerStackSize = 0x8000;
constexpr int WorkerPriority = 0x2C;
constexpr s32 Wait_Stop = 0;
constexpr s32 Wait_Wake = 1;
constexpr s32 Wait_FirstSession = 2;

struct ScopedLock {
    Mutex* m;
    explicit ScopedLock(Mutex* mtx) : m(mtx) { mutexLock(m); }
    ~ScopedLock() { mutexUnlock(m); }
};
#define MUX_LOCK() ScopedLock _guard(&lock_)
#else
#define MUX_LOCK() std::lock_guard<std::mutex> _guard(lock_)
#endif

bool sameName(const char* a, const char* b) {
    return a && b && std::strcmp(a, b) == 0;
}

struct PendingCloseCallback {
    void (*fn)(u32, void*);
    u32 session_id;
    void* context;
    u32 service_index;
};

} // namespace

IpcMux::IpcMux() {
#ifdef __SWITCH__
    mutexInit(&lock_);
#endif
}

IpcMux::~IpcMux() {
    stop();
}

Result IpcMux::start() {
#ifdef __SWITCH__
    if (running_) return 0;
    Result rc = svcCreateEvent(&stop_write_, &stop_read_);
    if (R_FAILED(rc)) return rc;
    rc = svcCreateEvent(&wake_write_, &wake_read_);
    if (R_FAILED(rc)) {
        svcCloseHandle(stop_write_); svcCloseHandle(stop_read_);
        stop_write_ = stop_read_ = INVALID_HANDLE;
        return rc;
    }
    rc = threadCreate(&worker_, workerMain, this, nullptr, WorkerStackSize, WorkerPriority, -2);
    if (R_SUCCEEDED(rc)) {
        rc = threadStart(&worker_);
        if (R_FAILED(rc)) threadClose(&worker_);
    }
    if (R_FAILED(rc)) {
        svcCloseHandle(stop_write_); svcCloseHandle(stop_read_);
        svcCloseHandle(wake_write_); svcCloseHandle(wake_read_);
        stop_write_ = stop_read_ = wake_write_ = wake_read_ = INVALID_HANDLE;
        return rc;
    }
    running_ = true;
#endif
    return 0;
}

void IpcMux::stop() {
#ifdef __SWITCH__
    if (!running_) return;
    svcSignalEvent(stop_write_);
    threadWaitForExit(&worker_);
    threadClose(&worker_);
    running_ = false;
    {
        MUX_LOCK();
        for (u32 i = 0; i < MuxMaxSessions; i++) {
            if (sessions_[i].active && sessions_[i].server_handle != INVALID_HANDLE) {
                svcCloseHandle(sessions_[i].server_handle);
            }
            sessions_[i] = {};
        }
    }
    ounce::closeHandle(&stop_write_);
    ounce::closeHandle(&stop_read_);
    ounce::closeHandle(&wake_write_);
    ounce::closeHandle(&wake_read_);
#endif
}

int IpcMux::findServiceLocked(const char* name) const {
    if (!name || !name[0]) return -1;
    for (size_t i = 0; i < MuxMaxServices; i++) {
        if (services_[i].active && sameName(services_[i].name, name))
            return static_cast<int>(i);
    }
    return -1;
}

bool IpcMux::hasSessionsForServiceLocked(u32 service_index) const {
    for (size_t i = 0; i < MuxMaxSessions; i++) {
        if (sessions_[i].active && sessions_[i].service_index == service_index)
            return true;
    }
    return false;
}

void IpcMux::decrementInFlight(u32 service_index) {
    if (service_index >= MuxMaxServices) return;
#ifdef __SWITCH__
    MUX_LOCK();
    if (services_[service_index].in_flight > 0)
        services_[service_index].in_flight--;
#else
    {
        std::lock_guard<std::mutex> guard(lock_);
        if (services_[service_index].in_flight > 0)
            services_[service_index].in_flight--;
    }
    cv_.notify_all();
#endif
}

/// Closes sessions marked `closing` (only ever run on the worker thread while
/// running, or directly during non-threaded teardown) and invokes their
/// `on_session_closed` callbacks outside `lock_` with `in_flight` held.
void IpcMux::reapClosingSessions() {
    PendingCloseCallback pending[MuxMaxSessions] = {};
    size_t pending_count = 0;

    {
        MUX_LOCK();
        bool service_idle[MuxMaxServices] = {};
        for (size_t s = 0; s < MuxMaxServices; s++)
            service_idle[s] = (services_[s].in_flight == 0);

        for (size_t i = 0; i < MuxMaxSessions; i++) {
            if (!sessions_[i].active || !sessions_[i].closing)
                continue;
            const u32 sidx = sessions_[i].service_index;
            if (sidx < MuxMaxServices && !service_idle[sidx])
                continue;
            const u32 sid = sessions_[i].session_id;
#ifdef __SWITCH__
            if (sessions_[i].server_handle != INVALID_HANDLE)
                svcCloseHandle(sessions_[i].server_handle);
#endif
            sessions_[i] = {};
            if (sidx < MuxMaxServices && services_[sidx].active &&
                services_[sidx].on_session_closed) {
                services_[sidx].in_flight++;
                pending[pending_count++] = {
                    services_[sidx].on_session_closed, sid,
                    services_[sidx].context, sidx
                };
            }
        }
    }

    for (size_t i = 0; i < pending_count; i++) {
        pending[i].fn(pending[i].session_id, pending[i].context);
        decrementInFlight(pending[i].service_index);
    }
}

Result IpcMux::registerService(const char* name, PluginServiceHandler handler,
                               PluginServiceHandlerEx handler_ex,
                               void (*on_session_closed)(u32, void*), void* context) {
    if (!name || !name[0] || (!handler && !handler_ex))
        return BadInput;
    MUX_LOCK();
    int idx = findServiceLocked(name);
    if (idx >= 0 && services_[idx].retiring)
        return BadInput;
    if (idx < 0) {
        for (size_t i = 0; i < MuxMaxServices; i++) {
            if (!services_[i].active) {
                idx = static_cast<int>(i);
                break;
            }
        }
    }
    if (idx < 0) return OutOfMemory;

    MuxServiceSlot& slot = services_[idx];
    slot.active = true;
    slot.retiring = false;
    slot.in_flight = 0;
    size_t n = 0;
    for (; n + 1 < KAIHEN_NRO_NAME_SIZE && name[n]; n++)
        slot.name[n] = name[n];
    slot.name[n] = '\0';
    slot.handler = handler;
    slot.handler_ex = handler_ex;
    slot.on_session_closed = on_session_closed;
    slot.context = context;
    return 0;
}

void IpcMux::unregisterService(const char* name) {
    int idx = -1;
    {
        MUX_LOCK();
        idx = findServiceLocked(name);
        if (idx < 0) return;
        services_[idx].retiring = true;
    }

    const u32 sidx = static_cast<u32>(idx);

    // 1. Wait until every in-flight command on this service has finished
    //    (including its sendReply) before closing any client session handles.
#ifdef __SWITCH__
    for (;;) {
        bool drained = false;
        {
            MUX_LOCK();
            drained = (services_[sidx].in_flight == 0);
        }
        if (drained) break;
        svcSleepThread(1000000LL);
    }

    // 2. Mark all client sessions for this service as closing and wake the
    //    worker thread (the sole owner that closes active session handles).
    bool wait_for_worker = false;
    {
        MUX_LOCK();
        for (size_t i = 0; i < MuxMaxSessions; i++) {
            if (sessions_[i].active && sessions_[i].service_index == sidx)
                sessions_[i].closing = true;
        }
        wait_for_worker = running_;
    }

    if (wait_for_worker) {
        for (;;) {
            if (wake_write_ != INVALID_HANDLE)
                svcSignalEvent(wake_write_);
            bool done = false;
            {
                MUX_LOCK();
                done = !hasSessionsForServiceLocked(sidx) &&
                       services_[sidx].in_flight == 0;
            }
            if (done) break;
            svcSleepThread(1000000LL);
        }
    } else {
        reapClosingSessions();
    }
#else
    {
        std::unique_lock<std::mutex> lk(lock_);
        cv_.wait(lk, [&]() { return services_[sidx].in_flight == 0; });
        for (size_t i = 0; i < MuxMaxSessions; i++) {
            if (sessions_[i].active && sessions_[i].service_index == sidx)
                sessions_[i].closing = true;
        }
    }
    reapClosingSessions();
#endif

    // 3. Zero the service slot now that zero commands and zero sessions remain.
    {
        MUX_LOCK();
        services_[sidx] = {};
    }
}

u32 IpcMux::serviceCount() const {
    MUX_LOCK();
    u32 count = 0;
    for (const auto& s : services_)
        if (s.active && !s.retiring) count++;
    return count;
}

bool IpcMux::serviceNameAt(u32 index, char out[KAIHEN_NRO_NAME_SIZE]) const {
    if (!out) return false;
    MUX_LOCK();
    u32 seen = 0;
    for (const auto& s : services_) {
        if (!s.active || s.retiring) continue;
        if (seen == index) {
            std::memcpy(out, s.name, KAIHEN_NRO_NAME_SIZE);
            return true;
        }
        seen++;
    }
    return false;
}

bool IpcMux::hasService(const char* name) const {
    MUX_LOCK();
    const int idx = findServiceLocked(name);
    return idx >= 0 && !services_[idx].retiring;
}

Result IpcMux::openSession(const char* name, Handle* out_client) {
    if (!name || !name[0] || !out_client)
        return BadInput;
    *out_client = INVALID_HANDLE;
    MUX_LOCK();
    const int svc_idx = findServiceLocked(name);
    if (svc_idx < 0 || services_[svc_idx].retiring)
        return NotFound;

    for (size_t i = 0; i < MuxMaxSessions; i++) {
        if (sessions_[i].active) continue;
#ifdef __SWITCH__
        Handle server = INVALID_HANDLE;
        Handle client = INVALID_HANDLE;
        const Result rc = svcCreateSession(&server, &client, false, 0);
        if (R_FAILED(rc)) return rc;
        sessions_[i].active = true;
        sessions_[i].closing = false;
        sessions_[i].server_handle = server;
        sessions_[i].service_index = static_cast<u32>(svc_idx);
        sessions_[i].session_id = next_session_id_++;
        *out_client = client;
        if (wake_write_ != INVALID_HANDLE)
            svcSignalEvent(wake_write_);
        return 0;
#else
        sessions_[i].active = true;
        sessions_[i].closing = false;
        sessions_[i].server_handle = static_cast<Handle>(i + 1);
        sessions_[i].service_index = static_cast<u32>(svc_idx);
        sessions_[i].session_id = next_session_id_++;
        *out_client = static_cast<Handle>(0x100 + i);
        return 0;
#endif
    }
    return OutOfMemory;
}

Result IpcMux::dispatchScalar(const char* name, u32 command_id,
                              const void* input, size_t input_size,
                              void* output, size_t* output_size,
                              PluginServiceBuffers* buffers) {
    u32 svc_idx = MuxMaxServices;
    PluginServiceHandler h = nullptr;
    PluginServiceHandlerEx hex = nullptr;
    void* ctx = nullptr;
    {
        MUX_LOCK();
        const int idx = findServiceLocked(name);
        if (idx < 0 || services_[idx].retiring) return NotFound;
        svc_idx = static_cast<u32>(idx);
        h = services_[svc_idx].handler;
        hex = services_[svc_idx].handler_ex;
        ctx = services_[svc_idx].context;
        services_[svc_idx].in_flight++;
    }

    struct Guard {
        IpcMux* mux;
        u32 idx;
        ~Guard() { mux->decrementInFlight(idx); }
    } guard{this, svc_idx};

    if (hex)
        return hex(command_id, input, input_size, output, output_size, buffers, ctx);
    if (h)
        return h(command_id, input, input_size, output, output_size, ctx);
    return NotFound;
}

#ifdef __SWITCH__
void IpcMux::workerMain(void* arg) {
    static_cast<IpcMux*>(arg)->workerLoop();
}

void IpcMux::workerLoop() {
    for (;;) {
        if (wake_read_ != INVALID_HANDLE)
            svcClearEvent(wake_read_);
        reapClosingSessions();

        Handle wait_handles[2 + MuxMaxSessions] = {};
        u32 slot_map[2 + MuxMaxSessions] = {};
        s32 count = 0;
        wait_handles[count++] = stop_read_;
        wait_handles[count++] = wake_read_;
        {
            MUX_LOCK();
            for (u32 i = 0; i < MuxMaxSessions; i++) {
                if (sessions_[i].active && !sessions_[i].closing &&
                    sessions_[i].server_handle != INVALID_HANDLE) {
                    const u32 sidx = sessions_[i].service_index;
                    if (sidx < MuxMaxServices && services_[sidx].retiring)
                        continue;
                    slot_map[count] = i;
                    wait_handles[count++] = sessions_[i].server_handle;
                }
            }
        }
        s32 idx = -1;
        const Result rc = svcWaitSynchronization(&idx, wait_handles, count, UINT64_MAX);
        if (rc == KERNELRESULT(InvalidHandle)) {
            // Re-collect cleanly if a handle ever changed unexpectedly.
            continue;
        }
        if (R_FAILED(rc) || idx == Wait_Stop)
            break;
        if (idx == Wait_Wake) {
            continue;
        }
        if (idx >= Wait_FirstSession && idx < count) {
            serveSession(slot_map[idx]);
        }
    }
}

void IpcMux::serveSession(u32 slot_index) {
    Handle server = INVALID_HANDLE;
    u32 svc_idx = MuxMaxServices;
    u32 sid = 0;
    PluginServiceHandler h = nullptr;
    PluginServiceHandlerEx hex = nullptr;
    void (*on_close)(u32, void*) = nullptr;
    void* ctx = nullptr;

    {
        MUX_LOCK();
        if (!sessions_[slot_index].active || sessions_[slot_index].closing)
            return;
        svc_idx = sessions_[slot_index].service_index;
        if (svc_idx >= MuxMaxServices || !services_[svc_idx].active ||
            services_[svc_idx].retiring)
            return;
        server = sessions_[slot_index].server_handle;
        sid = sessions_[slot_index].session_id;
        h = services_[svc_idx].handler;
        hex = services_[svc_idx].handler_ex;
        on_close = services_[svc_idx].on_session_closed;
        ctx = services_[svc_idx].context;
        services_[svc_idx].in_flight++;
    }

    // Covers every early return, sendReply(), and on_close() callback.
    struct InFlightGuard {
        IpcMux* mux;
        u32 idx;
        ~InFlightGuard() { mux->decrementInFlight(idx); }
    } in_flight_guard{this, svc_idx};

    s32 dummy = 0;
    Result rc = svcReplyAndReceive(&dummy, &server, 1, INVALID_HANDLE, 0);
    if (R_FAILED(rc)) {
        bool closed = false;
        {
            MUX_LOCK();
            if (sessions_[slot_index].active && sessions_[slot_index].session_id == sid) {
                svcCloseHandle(sessions_[slot_index].server_handle);
                sessions_[slot_index] = {};
                closed = true;
            }
        }
        if (closed && on_close) on_close(sid, ctx);
        return;
    }

    void* message = armGetTls();
    const ounce::CmifRequest request = ounce::parseRequest(message);
    if (!request.valid || request.hipc.meta.type == CmifCommandType_Close) {
        ounce::closeRequestHandles(request);
        if (request.valid && request.hipc.meta.type == CmifCommandType_Close) {
            ounce::writeReply(message, 0, nullptr, 0);
            (void)ounce::sendReply(server);
        }
        bool closed = false;
        {
            MUX_LOCK();
            if (sessions_[slot_index].active && sessions_[slot_index].session_id == sid) {
                svcCloseHandle(sessions_[slot_index].server_handle);
                sessions_[slot_index] = {};
                closed = true;
            }
        }
        if (closed && on_close) on_close(sid, ctx);
        return;
    }

    if (request.hipc.meta.type == CmifCommandType_Control) {
        ounce::closeRequestHandles(request);
        if (request.command_id == 3) { // QueryPointerBufferSize
            u16 size = 0;
            ounce::writeReply(message, 0, &size, sizeof(size));
        } else {
            ounce::writeReply(message, KAIHEN_RESULT_UNKNOWN_COMMAND, nullptr, 0);
        }
        (void)ounce::sendReply(server);
        return;
    }

    u8 in_copy[KAIHEN_PLUGIN_MESSAGE_SIZE] = {};
    const size_t in_size = request.data_size <= sizeof(in_copy) ? request.data_size : sizeof(in_copy);
    if (in_size > 0 && request.data)
        std::memcpy(in_copy, request.data, in_size);

    PluginServiceBuffers bufs = {};
    if (request.hipc.meta.num_send_buffers > 0) {
        bufs.send_buf = hipcGetBufferAddress(&request.hipc.data.send_buffers[0]);
        bufs.send_buf_size = hipcGetBufferSize(&request.hipc.data.send_buffers[0]);
    }
    if (request.hipc.meta.num_recv_buffers > 0) {
        bufs.recv_buf = hipcGetBufferAddress(&request.hipc.data.recv_buffers[0]);
        bufs.recv_buf_size = hipcGetBufferSize(&request.hipc.data.recv_buffers[0]);
    }
    bufs.out_copy_handle = INVALID_HANDLE;
    ounce::closeRequestHandles(request);

    u8 out_buf[KAIHEN_PLUGIN_MESSAGE_SIZE] = {};
    size_t out_size = 0;
    Result cmd_rc = NotFound;
    if (hex) {
        cmd_rc = hex(request.command_id, in_size ? in_copy : nullptr, in_size,
                     out_buf, &out_size, &bufs, ctx);
    } else if (h) {
        cmd_rc = h(request.command_id, in_size ? in_copy : nullptr, in_size,
                   out_buf, &out_size, ctx);
    }
    if (out_size > sizeof(out_buf)) out_size = sizeof(out_buf);

    if (R_SUCCEEDED(cmd_rc)) {
        Handle hcopy = bufs.out_copy_handle;
        ounce::writeReply(message, 0, out_size ? out_buf : nullptr, out_size,
                          hcopy != INVALID_HANDLE ? &hcopy : nullptr,
                          hcopy != INVALID_HANDLE ? 1 : 0);
    } else {
        ounce::writeReply(message, cmd_rc, nullptr, 0);
    }
    (void)ounce::sendReply(server);
}
#endif

} // namespace plugin_host
