/* SPDX-License-Identifier: ISC
 * Copyright 2026 kaiHEN contributors
 *
 * Startup for an kaiHEN plugin: a native program (NSO) that the bootstrap
 * starts as its own process before HEN.
 *
 * At startup, the bootstrap reads every /kaihen/plugins/<name>/<name>.nso on
 * the SD card, packages it with the migration program's policy, and starts
 * it. An optional toolbox.json in the folder sets auto_start and
 * load_priority (../PLUGINS.md).
 * Then it hands the plugin an initialized SM session and the FS root through
 * a temporary mig:usr service. pluginRuntimeInitialize() receives those
 * handles and installs them as libounce service overrides, so that
 * smGetService() works afterwards. Plugins that need FS call fsInitialize()
 * and fsExit() themselves; plugins without FS work need no FS sessions.
 * The runtime defaults __nx_fs_num_sessions to 1. A plugin may define a
 * strong value before linking to select a larger pool.
 *
 * The bootstrap waits up to 5 seconds for the ready event that
 * pluginRuntimeInitialize() returns. Signal the event (svcSignalEvent) once
 * the plugin's own setup is done. A plugin that is not ready in time keeps
 * running, but HEN does not list its service. The bootstrap skips a plugin
 * whose folder name is too long, whose .nso is incomplete, whose package it
 * cannot write, whose process the system refuses to create, or that fails to
 * start (after terminating its process), and goes on with the next one. If a
 * plugin crashes the console before HEN clears its boot guard, the next boot
 * quarantines it to <name>.nso.disabled unless its SHA-256 changed.
 * /kaihen/plugin-status.txt says what happened to each plugin.
 *
 * A plugin has no services before pluginRuntimeInitialize(), so it replaces
 * libounce's application setup and sets a heap of its own:
 *
 *     u32 __nx_applet_type = AppletType_None;
 *     size_t __nx_heap_size = 0x200000;
 *     void __appInit(void) {}
 *     void __appExit(void) {}
 *
 *     int main(void) {
 *         Handle ready;
 *         Result rc = pluginRuntimeInitialize(&ready);
 *         if (R_FAILED(rc))
 *             return rc;
 *         // ... set up the plugin, then:
 *         svcSignalEvent(ready);
 *         // ... the plugin's work ...
 *         pluginRuntimeExit();
 *         return 0;
 *     }
 *
 * Link with -lkaihen_plugin -lounce_core (libounce without mimalloc: its
 * fixed costs do not fit a heap of a few MiB), and convert the ELF to an NSO
 * with elf2nso. The devkit's examples/plugin-echo builds one.
 */
#pragma once

#include <switch.h>
#include "protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Receives the SM session and FS root from the bootstrap and makes
 *        them the program's services.
 * @param[out] out_ready_event Event to signal when the plugin is ready. It
 *        belongs to the runtime until pluginRuntimeExit().
 */
Result pluginRuntimeInitialize(Handle* out_ready_event);

/**
 * @brief Initializes a plugin and publishes an IPC session factory through HEN.
 * @param[out] out_ready_event Signal after the plugin's own setup completes.
 * @param[out] out_control_session Borrowed server session. Serve requests to
 *        create client sessions until pluginRuntimeExit; do not close it separately.
 * @note Plugins that use pluginRuntimeInitialize are not listed by HEN.
 */
Result pluginRuntimeInitializeWithService(Handle* out_ready_event,
                                          Handle* out_control_session);

/// Maximum scalar request and reply size supported by PluginService.
/// Must exceed 64 bytes to accommodate CMIF alignment padding on 64-byte structs.
#define KAIHEN_PLUGIN_MESSAGE_SIZE 128

/**
 * @brief Handles one scalar CMIF command. The request data is copied before
 *        the callback, so the callback may make other IPC calls.
 * @param command_id The plugin's own command number.
 * @param input Input bytes, or NULL when input_size is zero.
 * @param input_size Number of input bytes.
 * @param output Buffer of KAIHEN_PLUGIN_MESSAGE_SIZE bytes.
 * @param[out] output_size Bytes written to output on success.
 * @param context Caller-owned context kept alive until pluginServiceStop.
 * @note For mapped buffers, transferred handles, or domains, implement a
 *       custom server with libounce-nx's IPC primitives instead.
 */
typedef Result (*PluginServiceHandler)(u32 command_id, const void* input,
                                       size_t input_size, void* output,
                                       size_t* output_size, void* context);

/// Optional HIPC MapAlias buffers and reply handle for PluginServiceHandlerEx.
typedef struct {
    const void* send_buf;      ///< First HIPC send buffer (In), or NULL
    size_t      send_buf_size;
    void*       recv_buf;      ///< First HIPC recv buffer (Out), or NULL
    size_t      recv_buf_size;
    Handle      out_copy_handle; ///< Set to a handle to copy into the reply (default INVALID_HANDLE)
} PluginServiceBuffers;

/**
 * @brief Extended CMIF command handler supporting up to one HIPC MapAlias send
 *        buffer, one HIPC MapAlias recv buffer, and one reply copy handle.
 * @note The kernel maps send_buf/recv_buf into the server only for the duration
 *       of the handler call. Do not retain pointers after returning.
 */
typedef Result (*PluginServiceHandlerEx)(u32 command_id, const void* input,
                                         size_t input_size, void* output,
                                         size_t* output_size,
                                         PluginServiceBuffers* buffers,
                                         void* context);

/// Maximum number of client sessions that a PluginService serves at once.
#define KAIHEN_PLUGIN_MAX_SESSIONS 16

/**
 * @brief A simple scalar-command server.
 * @note Two threads serve it. The control thread answers HEN's requests to
 *       create a client session, so that HEN never waits for the handler.
 *       The worker thread serves the client sessions and calls the handler.
 *       The fields belong to the server between Start and Stop.
 */
typedef struct {
    Handle control_session;                       ///< Borrowed from pluginRuntimeInitializeWithService.
    Handle stop_write;
    Handle stop_read;
    Handle wake_write;                            ///< Signaled when the control thread adds a session.
    Handle wake_read;
    Thread worker_thread;
    Thread control_thread;
    Mutex sessions_lock;
    Handle sessions[KAIHEN_PLUGIN_MAX_SESSIONS]; ///< Server ends of the client sessions.
    PluginServiceHandler handler;
    PluginServiceHandlerEx handler_ex;
    void* context;
    Result worker_result;
    Result control_result;
    bool started;
    /// For pluginServiceAcceptExit.
    Handle exit_write;
    Handle exit_read;
    bool handles_exit;
} PluginService;

/// Starts the threads that create client sessions through the control session and serve them.
Result pluginServiceStart(PluginService* service, Handle control_session,
                          PluginServiceHandler handler, void* context);

/// Starts a PluginService using the extended handler (supports HIPC MapAlias buffers & reply handles).
Result pluginServiceStartEx(PluginService* service, Handle control_session,
                            PluginServiceHandlerEx handler_ex, void* context);

/**
 * @brief Accepts HEN's requests to exit, so that the plugin can clean up
 *        when the user stops or restarts it. Without this, HEN ends it.
 * @param[out] out_event Signaled when the plugin should clean up and return
 *        from main. The service owns it: it closes in pluginServiceStop.
 * @note There is no time limit, but after 5 seconds the user is told that
 *       the plugin still runs, and can force it to close.
 */
Result pluginServiceAcceptExit(PluginService* service, Handle* out_event);

/**
 * @brief The running application's program ID, as HEN last reported it: 0 for
 *        the Home Menu, and until HEN reports one.
 * @note Returns at once and needs no session, since HEN sends the value on
 *       the plugin's control session.
 */
u64 pluginRunningApplication(void);

/**
 * @brief Stops the threads and closes the client sessions. The borrowed
 *        control session stays open.
 * @return The first failure of the worker or control thread, or 0. HEN
 *         closing the control session is not a failure.
 */
Result pluginServiceStop(PluginService* service);

/// Default worker stack size used by pluginRunWithStack when stack_size is 0.
#define KAIHEN_PLUGIN_DEFAULT_STACK_SIZE 0x10000

/**
 * @brief Runs `entry(context)` on a stack of at least `stack_size` bytes
 *        (or KAIHEN_PLUGIN_DEFAULT_STACK_SIZE when `stack_size` is zero).
 * @details Multi-core plugins ("multicore": true in toolbox.json) start on
 *        the bsdsocket program's 8 KiB main thread stack. Calling this from
 *        main() runs `entry` directly when the current stack is already large
 *        enough, and otherwise runs it on a dedicated thread with the
 *        requested stack size and the current thread's priority.
 * @return The return value of `entry`, or a nonzero Result if thread creation
 *         fails.
 */
int pluginRunWithStack(int (*entry)(void* context), void* context,
                       size_t stack_size);

/// Closes the services and the handles from the bootstrap.
void pluginRuntimeExit(void);

/// Borrows the FS process handle from the bootstrap's game-arm handoff.
Handle pluginRuntimeBorrowFilesystemProcess(void);
/// Validates and retains one FS process handle; used by the plugin control server.
Result pluginRuntimeAcceptFilesystemProcess(Handle process);
/// Borrows the FS proxy root retained from the bootstrap.
Handle pluginRuntimeBorrowFilesystemRoot(void);
/// Borrows the SM proxy session retained from the bootstrap.
Handle pluginRuntimeBorrowSmSession(void);

#ifdef __cplusplus
}
#endif
