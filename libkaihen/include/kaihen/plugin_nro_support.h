/* SPDX-License-Identifier: ISC
 * Copyright 2026 kaiHEN contributors
 *
 * Support for .nro plugins that link libounce (-lounce_core). Included in
 * libkaihen_nro.a (pulled in via -u smGetServiceOverride in kaihen_nro.specs)
 * and may also be compiled directly into a plugin: without it, libounce's own
 * sm.o and startup code are linked in and clash with libkaihen_nro.a.
 */
#pragma once

#include <switch.h>
#include <kaihen/plugin_nro.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Opens an SD card filesystem of the plugin's own from the host's FS
 *        session, so that libounce's fsFs*, fsFile* and fsDir* calls work.
 * @note Close it with fsFsClose(). Never call fsInitialize() or fsExit().
 */
Result kaihenNroOpenSdCard(FsFileSystem* out);

/// A plugin's main thread and the gate its command handler passes through.
typedef struct {
    void   (*run)(Handle exit_event);
    void*  thread;
    Handle exit_write;
    Handle exit_read;
    Mutex  command_lock;
    bool   accepting;
} KaihenNroWorker;

/**
 * @brief Starts run(exit_event) on a host thread. Call from the plugin's init.
 * @param run Must return soon after exit_event is signaled.
 * @param heap Bytes to grow the host's heap by, or 0. All plugins share it, it
 *             grows in 2 MiB steps up to 16 MiB and never shrinks: pass 0
 *             unless the plugin needs megabytes.
 */
Result kaihenNroWorkerStart(KaihenNroWorker* w, void (*run)(Handle exit_event),
                            size_t stack_size, size_t heap);

/// Lets commands in from now on.
void kaihenNroWorkerAccept(KaihenNroWorker* w);

/// Call around the command handler. False: the plugin is starting or stopping.
bool kaihenNroWorkerEnter(KaihenNroWorker* w);
void kaihenNroWorkerLeave(KaihenNroWorker* w);

/**
 * @brief Signals exit_event, waits for run() and for a command in progress, and
 *        turns later commands away. Call first in the plugin's shutdown; after
 *        it, nothing else in the plugin runs.
 */
void kaihenNroWorkerStop(KaihenNroWorker* w);

#ifdef __cplusplus
}
#endif
