// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <kaihen/plugin_nro.h>

#ifdef __SWITCH__
#include <switch.h>
#else
#include <condition_variable>
#include <mutex>
#endif

namespace plugin_host {

constexpr size_t MuxMaxServices = 16;
constexpr size_t MuxMaxSessions = 32;

struct MuxServiceSlot {
    bool active;
    bool retiring;
    u32 in_flight;
    char name[KAIHEN_NRO_NAME_SIZE];
    PluginServiceHandler handler;
    PluginServiceHandlerEx handler_ex;
    void (*on_session_closed)(u32 session_id, void* context);
    void* context;
};

struct MuxSessionSlot {
    bool active;
    bool closing;
    Handle server_handle;
    u32 service_index;
    u32 session_id;
};

/// Multiplexes client IPC sessions across all dynamically loaded .nro plugins
/// on a single dedicated worker thread so plugin-host's control thread never
/// stalls HEN.
class IpcMux {
  public:
    IpcMux();
    ~IpcMux();
    IpcMux(const IpcMux&) = delete;
    IpcMux& operator=(const IpcMux&) = delete;

    Result start();
    void stop();

    Result registerService(const char* name, PluginServiceHandler handler,
                           PluginServiceHandlerEx handler_ex,
                           void (*on_session_closed)(u32, void*), void* context);
    void unregisterService(const char* name);

    u32 serviceCount() const;
    bool serviceNameAt(u32 index, char out[KAIHEN_NRO_NAME_SIZE]) const;
    bool hasService(const char* name) const;

    /// Creates a new kernel session pair bound to @p name and returns its
    /// client handle in @p out_client. Refuses retiring services.
    Result openSession(const char* name, Handle* out_client);

    /// Host-testable dispatch helper (tracks in_flight identically to worker).
    Result dispatchScalar(const char* name, u32 command_id,
                          const void* input, size_t input_size,
                          void* output, size_t* output_size,
                          PluginServiceBuffers* buffers);

  private:
    int findServiceLocked(const char* name) const;
    bool hasSessionsForServiceLocked(u32 service_index) const;
    void reapClosingSessions();
    void decrementInFlight(u32 service_index);

#ifdef __SWITCH__
    static void workerMain(void* arg);
    void workerLoop();
    void serveSession(u32 slot_index);

    mutable Mutex lock_ = {};
    Handle stop_write_ = INVALID_HANDLE;
    Handle stop_read_ = INVALID_HANDLE;
    Handle wake_write_ = INVALID_HANDLE;
    Handle wake_read_ = INVALID_HANDLE;
    Thread worker_ = {};
    bool running_ = false;
#else
    mutable std::mutex lock_;
    std::condition_variable cv_;
#endif

    MuxServiceSlot services_[MuxMaxServices] = {};
    MuxSessionSlot sessions_[MuxMaxSessions] = {};
    u32 next_session_id_ = 1;
};

} // namespace plugin_host
