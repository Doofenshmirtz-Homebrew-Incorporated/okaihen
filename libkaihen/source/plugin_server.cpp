// SPDX-License-Identifier: ISC
// A small CMIF server for opt-in kaiHEN plugin services
// (include/kaihen/plugin.h).
//
// HEN sends CreateSession on the control session for each homebrew program
// that opens the plugin, and waits for the reply in its only thread. The
// control thread answers it: it creates a session pair, keeps the server end
// in the session table and returns the client end. It never runs the
// plugin's handler, so a slow command cannot hold HEN.
//
// The worker thread waits on the client sessions in the table and passes
// their requests to the handler. The control thread wakes it with the wake
// event after it adds a session, so that it waits on the new one too.
#include <cstring>
#include <switch.h>

#include "../include/kaihen/plugin.h"
#include "cmif_server.hpp"

namespace {

using ounce::closeHandle;

constexpr u32 MaxSessions = KAIHEN_PLUGIN_MAX_SESSIONS;
constexpr size_t ThreadStackSize = 0x4000;
constexpr int ThreadPriority = 0x2c;

// The control thread waits on the control session and the stop event.
constexpr s32 ControlWait_Control = 0;
constexpr s32 ControlWait_Stop = 1;

// The worker waits on the stop event, the wake event, then the sessions.
constexpr s32 WorkerWait_Stop = 0;
constexpr s32 WorkerWait_Wake = 1;
constexpr s32 WorkerWait_FirstSession = 2;

//-----------------------------------------------------------------------------
// The control thread
//-----------------------------------------------------------------------------

// The running application, as HEN reported it last. The control thread writes
// it; pluginRunningApplication reads it.
Mutex gApplicationLock;
u64 gApplicationProgramId = 0;

bool isControlCommand(const ounce::CmifRequest& request, u32 command) {
    return request.valid && request.hipc.meta.type == CmifCommandType_Request &&
        request.command_id == command &&
        (command == HEN_PLUGIN_CONTROL_CREATE_SESSION || ounce::hasOnlyInlineData(request));
}

/// Creates a session pair in a free slot of the table, wakes the worker and
/// returns the client end.
Result createClientSession(PluginService* service, Handle* out_client) {
    Result rc = MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    mutexLock(&service->sessions_lock);
    for (u32 slot = 0; slot < MaxSessions; slot++) {
        if (service->sessions[slot] == INVALID_HANDLE) {
            rc = svcCreateSession(&service->sessions[slot], out_client, false, 0);
            break;
        }
    }
    mutexUnlock(&service->sessions_lock);

    if (R_SUCCEEDED(rc))
        svcSignalEvent(service->wake_write);
    return rc;
}

/// Serves a request on the control session: CreateSession or RequestExit.
Result serveControlRequest(PluginService* service) {
    void* message = armGetTls();
    const ounce::CmifRequest request = ounce::parseRequest(message);
    Handle client = INVALID_HANDLE;

    Result rc = MAKERESULT(Module_Libnx, LibnxError_BadInput);
    bool retained_fs = false;
    if (isControlCommand(request, HEN_PLUGIN_CONTROL_CREATE_SESSION)) {
        rc = 0;
        if (request.hipc.meta.num_copy_handles == 1) {
            const Handle incoming = request.hipc.data.copy_handles[0];
            rc = pluginRuntimeAcceptFilesystemProcess(incoming);
            retained_fs = R_SUCCEEDED(rc);
            if (rc == MAKERESULT(Module_Libnx, LibnxError_AlreadyInitialized))
                rc = 0; // A later open reuses the first retained FS handle.
        }
        if (R_SUCCEEDED(rc))
            rc = createClientSession(service, &client);
    } else if (isControlCommand(request, HEN_PLUGIN_CONTROL_REQUEST_EXIT) &&
               __atomic_load_n(&service->handles_exit, __ATOMIC_ACQUIRE)) {
        rc = svcSignalEvent(service->exit_write);
    } else if (isControlCommand(request, HEN_PLUGIN_CONTROL_APPLICATION) &&
               request.data_size >= sizeof(u64)) {
        u64 programId = 0;
        std::memcpy(&programId, request.data, sizeof(programId));
        mutexLock(&gApplicationLock);
        gApplicationProgramId = programId;
        mutexUnlock(&gApplicationLock);
        rc = 0;
    }
    if (!retained_fs)
        ounce::closeRequestHandles(request);

    if (R_SUCCEEDED(rc))
        ounce::writeReply(message, 0, nullptr, 0, &client, client != INVALID_HANDLE ? 1 : 0);
    else
        ounce::writeReply(message, rc, nullptr, 0);

    const Result send_rc = ounce::sendReply(service->control_session);
    // The reply gave HEN a copy of the client end.
    closeHandle(&client);
    return send_rc;
}

/// Serves the control session until the stop event is signaled or HEN
/// closes the session.
Result runControl(PluginService* service) {
    const Handle handles[] = {service->control_session, service->stop_read};
    for (;;) {
        s32 index = -1;
        Result rc = svcReplyAndReceive(&index, handles, 2, INVALID_HANDLE, UINT64_MAX);
        if (rc == KERNELRESULT(ConnectionClosed))
            return 0;
        if (R_FAILED(rc))
            return rc;
        if (index == ControlWait_Stop)
            return 0;

        rc = serveControlRequest(service);
        if (rc == KERNELRESULT(ConnectionClosed))
            return 0;
        if (R_FAILED(rc))
            return rc;
    }
}

void controlThread(void* argument) {
    auto* service = static_cast<PluginService*>(argument);
    service->control_result = runControl(service);
}

//-----------------------------------------------------------------------------
// The worker thread
//-----------------------------------------------------------------------------

/// The handles that the worker waits on, and the table slot of each session.
struct WaitList {
    Handle handles[WorkerWait_FirstSession + MaxSessions] = {};
    u32 slots[WorkerWait_FirstSession + MaxSessions] = {};
    s32 count = 0;
};

WaitList makeWaitList(PluginService* service) {
    WaitList list;
    list.handles[WorkerWait_Stop] = service->stop_read;
    list.handles[WorkerWait_Wake] = service->wake_read;
    list.count = WorkerWait_FirstSession;

    mutexLock(&service->sessions_lock);
    for (u32 slot = 0; slot < MaxSessions; slot++) {
        if (service->sessions[slot] == INVALID_HANDLE)
            continue;
        list.handles[list.count] = service->sessions[slot];
        list.slots[list.count] = slot;
        list.count++;
    }
    mutexUnlock(&service->sessions_lock);
    return list;
}

/// Closes a client session and frees its slot. Only the worker closes
/// sessions, and the control thread only fills free slots, so a slot in the
/// worker's wait list still holds the same session.
void closeClientSession(PluginService* service, u32 slot) {
    mutexLock(&service->sessions_lock);
    closeHandle(&service->sessions[slot]);
    mutexUnlock(&service->sessions_lock);
}

void closeAllClientSessions(PluginService* service) {
    mutexLock(&service->sessions_lock);
    for (Handle& session : service->sessions) {
        closeHandle(&session);
    }
    mutexUnlock(&service->sessions_lock);
}

bool isPluginCommand(const ounce::CmifRequest& request, bool allow_buffers) {
    const u32 type = request.hipc.meta.type;
    if (!request.valid ||
        (type != CmifCommandType_Request && type != CmifCommandType_RequestWithContext))
        return false;
    if (!allow_buffers)
        return ounce::hasOnlyInlineData(request);
    const HipcMetadata& meta = request.hipc.meta;
    return !meta.num_send_statics && !meta.num_recv_statics &&
        meta.num_send_buffers <= 1 && meta.num_recv_buffers <= 1 &&
        !meta.num_exch_buffers && !meta.num_copy_handles &&
        !meta.num_move_handles;
}

/// Calls the plugin's handler with a copy of the request data, so that the
/// handler may make IPC calls of its own.
Result callHandler(PluginService* service, const ounce::CmifRequest& request,
                   u8 output[KAIHEN_PLUGIN_MESSAGE_SIZE], size_t* output_size,
                   Handle* out_copy_handle) {
    *out_copy_handle = INVALID_HANDLE;
    if (request.data_size > KAIHEN_PLUGIN_MESSAGE_SIZE)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);

    u8 input[KAIHEN_PLUGIN_MESSAGE_SIZE] = {};
    std::memcpy(input, request.data, request.data_size);
    Result rc = MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    if (service->handler_ex) {
        PluginServiceBuffers buffers = {};
        buffers.out_copy_handle = INVALID_HANDLE;
        if (request.hipc.meta.num_send_buffers == 1) {
            buffers.send_buf = hipcGetBufferAddress(&request.hipc.data.send_buffers[0]);
            buffers.send_buf_size = hipcGetBufferSize(&request.hipc.data.send_buffers[0]);
        }
        if (request.hipc.meta.num_recv_buffers == 1) {
            buffers.recv_buf = hipcGetBufferAddress(&request.hipc.data.recv_buffers[0]);
            buffers.recv_buf_size = hipcGetBufferSize(&request.hipc.data.recv_buffers[0]);
        }
        rc = service->handler_ex(request.command_id,
                                 request.data_size ? input : nullptr,
                                 request.data_size, output, output_size,
                                 &buffers, service->context);
        *out_copy_handle = buffers.out_copy_handle;
    } else if (service->handler) {
        rc = service->handler(request.command_id,
                              request.data_size ? input : nullptr,
                              request.data_size, output, output_size,
                              service->context);
    }
    if (*output_size > KAIHEN_PLUGIN_MESSAGE_SIZE)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return rc;
}

/// Serves a request on a client session and leaves the reply in the message
/// buffer, for the worker's next wait to send.
void serveSessionRequest(PluginService* service) {
    void* message = armGetTls();
    const ounce::CmifRequest request = ounce::parseRequest(message);
    if (ounce::isQueryPointerBufferSize(request)) {
        ounce::writePointerBufferSizeReply(message);
        return;
    }

    u8 output[KAIHEN_PLUGIN_MESSAGE_SIZE] = {};
    size_t output_size = 0;
    Handle out_copy_handle = INVALID_HANDLE;
    Result rc = MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (isPluginCommand(request, service->handler_ex != nullptr))
        rc = callHandler(service, request, output, &output_size, &out_copy_handle);
    ounce::closeRequestHandles(request);

    if (R_FAILED(rc)) {
        output_size = 0;
        out_copy_handle = INVALID_HANDLE;
    }
    if (out_copy_handle != INVALID_HANDLE)
        ounce::writeReply(message, rc, output, output_size, &out_copy_handle, 1);
    else
        ounce::writeReply(message, rc, output, output_size);
}

/// Handles what the worker received on a client session: a request, a close
/// request, or the client closing the session. Sets reply when the message
/// buffer has a reply to send on that session.
Result serveSession(PluginService* service, u32 slot, Result receive_rc, bool* reply) {
    if (receive_rc == KERNELRESULT(ConnectionClosed)) {
        closeClientSession(service, slot);
        return 0;
    }
    if (R_FAILED(receive_rc))
        return receive_rc;

    if (hipcParseRequest(armGetTls()).meta.type == CmifCommandType_Close) {
        closeClientSession(service, slot);
        return 0;
    }

    serveSessionRequest(service);
    *reply = true;
    return 0;
}

/// Serves the client sessions until the stop event is signaled or a wait
/// fails. Each wait first sends the reply to the request before it, so
/// nothing between the two may use the message buffer.
Result runWorker(PluginService* service) {
    bool reply = false;
    u32 reply_slot = 0;
    for (;;) {
        const WaitList list = makeWaitList(service);
        const bool replied = reply;
        reply = false;
        s32 index = -1;
        Result rc = svcReplyAndReceive(&index, list.handles, list.count,
                                       replied ? service->sessions[reply_slot] : INVALID_HANDLE,
                                       UINT64_MAX);

        // The client left before its reply. The kernel has not waited then.
        if (replied && index < 0 && rc == KERNELRESULT(ConnectionClosed)) {
            closeClientSession(service, reply_slot);
            continue;
        }

        if (index == WorkerWait_Stop && R_SUCCEEDED(rc))
            return 0;

        // A session was added. Clear the event before the next wait list is
        // made, so that a later addition signals it again.
        if (index == WorkerWait_Wake && R_SUCCEEDED(rc)) {
            svcClearEvent(service->wake_read);
            continue;
        }

        if (index < WorkerWait_FirstSession || index >= list.count) {
            if (R_FAILED(rc))
                return rc;
            continue;
        }

        reply_slot = list.slots[index];
        rc = serveSession(service, reply_slot, rc, &reply);
        if (R_FAILED(rc))
            return rc;
    }
}

void workerThread(void* argument) {
    auto* service = static_cast<PluginService*>(argument);
    service->worker_result = runWorker(service);
    closeAllClientSessions(service);
}

Result startThread(PluginService* service, Thread* thread, ThreadFunc entry) {
    Result rc = threadCreate(thread, entry, service, nullptr, ThreadStackSize, ThreadPriority, -2);
    if (R_FAILED(rc))
        return rc;

    rc = threadStart(thread);
    if (R_FAILED(rc))
        threadClose(thread);
    return rc;
}

void stopThread(Thread* thread) {
    threadWaitForExit(thread);
    threadClose(thread);
}

void closeEvents(PluginService* service) {
    closeHandle(&service->wake_write);
    closeHandle(&service->wake_read);
    closeHandle(&service->stop_write);
    closeHandle(&service->stop_read);
    closeHandle(&service->exit_write);
    closeHandle(&service->exit_read);
}

Result startPluginServiceCommon(PluginService* service, Handle control_session,
                                PluginServiceHandler handler,
                                PluginServiceHandlerEx handler_ex,
                                void* context) {
    if (!service || (!handler && !handler_ex) || control_session == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);

    *service = {};
    service->control_session = control_session;
    service->handler = handler;
    service->handler_ex = handler_ex;
    service->context = context;
    mutexInit(&service->sessions_lock);

    Result rc = svcCreateEvent(&service->stop_write, &service->stop_read);
    if (R_FAILED(rc))
        return rc;

    rc = svcCreateEvent(&service->wake_write, &service->wake_read);
    if (R_FAILED(rc))
        goto fail_events;

    rc = startThread(service, &service->worker_thread, workerThread);
    if (R_FAILED(rc))
        goto fail_events;

    rc = startThread(service, &service->control_thread, controlThread);
    if (R_FAILED(rc))
        goto fail_worker;

    service->started = true;
    return 0;

fail_worker:
    svcSignalEvent(service->stop_write);
    stopThread(&service->worker_thread);
fail_events:
    closeEvents(service);
    return rc;
}

} // namespace

Result pluginServiceStart(PluginService* service, Handle control_session,
                          PluginServiceHandler handler, void* context) {
    return startPluginServiceCommon(service, control_session, handler, nullptr, context);
}

Result pluginServiceStartEx(PluginService* service, Handle control_session,
                            PluginServiceHandlerEx handler_ex, void* context) {
    return startPluginServiceCommon(service, control_session, nullptr, handler_ex, context);
}

Result pluginServiceAcceptExit(PluginService* service, Handle* out_event) {
    if (!service || !service->started || !out_event)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    if (service->exit_read == INVALID_HANDLE) {
        const Result rc = svcCreateEvent(&service->exit_write, &service->exit_read);
        if (R_FAILED(rc))
            return rc;
    }
    *out_event = service->exit_read;
    __atomic_store_n(&service->handles_exit, true, __ATOMIC_RELEASE);
    return 0;
}

u64 pluginRunningApplication(void) {
    mutexLock(&gApplicationLock);
    const u64 programId = gApplicationProgramId;
    mutexUnlock(&gApplicationLock);
    return programId;
}

Result pluginServiceStop(PluginService* service) {
    if (!service || !service->started)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);

    Result rc = svcSignalEvent(service->stop_write);
    if (R_FAILED(rc))
        return rc;

    // Stop the control thread first, so that no session is added while the
    // worker closes them.
    stopThread(&service->control_thread);
    stopThread(&service->worker_thread);
    closeEvents(service);
    service->started = false;

    return R_FAILED(service->worker_result) ? service->worker_result : service->control_result;
}
