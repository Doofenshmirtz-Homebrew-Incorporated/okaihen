/* SPDX-License-Identifier: ISC
 * Copyright 2026 kaiHEN contributors
 *
 * Client functions for the kaiHEN services that Switch 2 homebrew can use.
 *
 * An NRO that hbloader starts gets RO's ldr:ro session as a service
 * override. On it, the NRO can open a HEN homebrew session:
 *
 *     Service ro, hen;
 *     HenStatus status;
 *     Result rc = kaihenGetRoSession(&ro);
 *     if (R_SUCCEEDED(rc))
 *         rc = kaihenOpenHomebrewSession(&ro, &hen);
 *     if (R_SUCCEEDED(rc)) {
 *         rc = henGetStatus(&hen, &status);
 *         serviceClose(&hen);
 *     }
 *
 * libounce's Jit API uses RO's JIT commands through the hooks in libkaihen
 * (link -lkaihen). A program does not send those commands itself.
 */
#pragma once

#include <switch.h>

#include "kaihen/protocol.h"
#include "kaihen/attach_mem.h"

/// Gets the ldr:ro session that hbloader passes to the NRO. The Service does
/// not own the handle: do not close it. Returns LibnxError_NotFound when the
/// program did not start from hbloader.
NX_INLINE Result kaihenGetRoSession(Service* out) {
    const Handle session = smGetServiceOverride(smEncodeName("ldr:ro"));
    if (session == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    serviceCreate(out, session);
    out->own_handle = 0;
    return 0;
}

/// Retains a writable RO view of an executable JIT mapping. The caller
/// keeps the RX mapping alive and later closes it with jitClose. The returned
/// address belongs to RO and is useful only for diagnostics.
NX_INLINE Result kaihenMapJitAlias(Jit* code, KaihenJitAliasInfo* out_info) {
    Service ro;
    Result rc = kaihenGetRoSession(&ro);
    if (R_FAILED(rc))
        return rc;
    const struct {
        u64 pid_placeholder;
        u64 destination;
        u64 size;
    } in = {0, (u64)jitGetRxAddr(code), code->size};
    return serviceDispatchInOut(&ro, KaihenRoCommand_MapJitAlias, in, *out_info,
                                .in_send_pid = true);
}

/// Copies staged bytes into the retained RO alias and cleans that alias's
/// data cache. After success, invalidate the matching RX instruction range
/// in the game before executing it.
NX_INLINE Result kaihenPublishJitAlias(Jit* code, size_t offset,
                                         const void* bytes, size_t size) {
    Service ro;
    Result rc = kaihenGetRoSession(&ro);
    if (R_FAILED(rc))
        return rc;
    const struct {
        u64 pid_placeholder;
        u64 destination;
        u64 offset;
        u64 size;
    } in = {0, (u64)jitGetRxAddr(code), offset, size};
    return serviceDispatchIn(&ro, KaihenRoCommand_PublishJitAlias, in,
                             .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_In},
                             .buffers = {{bytes, size}},
                             .in_send_pid = true);
}

/**
 * @brief Publishes staged JIT ranges in one RO request.
 * @param code JIT object using kaiHEN's persistent alias backend.
 * @param ranges Byte ranges within jitGetRwAddr(code), in publication order.
 * @param count Number of ranges.
 * @note This invalidates the calling thread's RX instruction ranges after RO
 *       has cleaned its writes. Other executing threads must synchronize and
 *       invalidate before entering updated code. Do not modify a running block.
 */
#ifdef __cplusplus
extern "C" {
#endif
Result kaihenJitPublishRanges(Jit* code, const KaihenJitRange* ranges, size_t count);
#ifdef __cplusplus
}
#endif

/**
 * @brief Maps an image whose code and data must stay together, such as a
 *        position-independent ELF, as one RO mapping.
 * @param destination Free address in the process, from virtmemFindCodeMemory.
 * @param source Page-aligned heap pages that hold the image. They are not
 *        accessible until kaihenUnmapJitImage.
 * @param ranges Pages of the image and their permissions, in ascending
 *        order. The pages that no range covers are R.
 * @note Clean the source's data cache before, and invalidate the code's
 *       instruction cache after.
 */
NX_INLINE Result kaihenMapJitImage(void* destination, void* source, size_t size,
                                   const KaihenJitImageRange* ranges, size_t count) {
    Service ro;
    Result rc = kaihenGetRoSession(&ro);
    if (R_FAILED(rc))
        return rc;
    const struct {
        u64 pid_placeholder;
        u64 destination;
        u64 source;
        u64 size;
        u64 count;
    } in = {0, (u64)destination, (u64)source, size, count};
    return serviceDispatchIn(&ro, KaihenRoCommand_MapJitImage, in,
                             .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_In},
                             .buffers = {{ranges, count * sizeof(*ranges)}},
                             .in_send_pid = true);
}

/// Unmaps an image that kaihenMapJitImage mapped. The source pages are the
/// caller's heap again.
NX_INLINE Result kaihenUnmapJitImage(void* destination, void* source, size_t size) {
    Service ro;
    Result rc = kaihenGetRoSession(&ro);
    if (R_FAILED(rc))
        return rc;
    const struct {
        u64 pid_placeholder;
        u64 destination;
        u64 source;
        u64 size;
    } in = {0, (u64)destination, (u64)source, size};
    return serviceDispatchIn(&ro, KaihenRoCommand_UnmapJitCode, in, .in_send_pid = true);
}

/**
 * @brief Writes into the calling process's own code: its static executable
 *        and read-only segments, such as a hook's branch in a function.
 * @param ro An ldr:ro session bound to this process: kaihenGetRoSession in an
 *        NRO, or in a game module a session that kaihenAttachProcess bound.
 * @param writes Ranges in the order RO writes them. Each holds at most
 *        KAIHEN_CODE_WRITE_MAX_RANGE_SIZE bytes, in one memory region.
 * @param payload The bytes of each range in order: its expected bytes and
 *        then its replacement with KaihenCodeWriteFlag_CheckExpected, else
 *        only its replacement. At most KAIHEN_CODE_WRITE_MAX_PAYLOAD bytes.
 * @param[out] out_written Optional: the number of ranges written.
 * @return KAIHEN_RESULT_CODE_MISMATCH, with nothing written, when expected
 *         bytes differ. RO checks every range before it writes any.
 * @note RO publishes the code to every core's instruction fetch. The caller
 *       makes sure that no thread executes a range while it is written.
 */
NX_INLINE Result kaihenWriteCode(Service* ro, const KaihenCodeWrite* writes, size_t count,
                                 const void* payload, size_t payload_size, u32* out_written) {
    const struct {
        u64 pid_placeholder;
        u64 count;
    } in = {0, count};
    u64 written = 0;
    const Result rc = serviceDispatchInOut(ro, KaihenRoCommand_WriteCode, in, written,
        .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_In,
                         SfBufferAttr_HipcMapAlias | SfBufferAttr_In},
        .buffers = {{writes, count * sizeof(*writes)}, {payload, payload_size}},
        .in_send_pid = true);
    if (out_written)
        *out_written = R_SUCCEEDED(rc) ? (u32)written : 0;
    return rc;
}

/**
 * @brief Binds a new ldr:ro session to the calling process without making
 *        it the process's NRO context, so that the game can still use
 *        nn::ro. A module inside a game sends it on a session of its own;
 *        the session can then send kaiHEN's commands, such as
 *        kaihenWriteCode and kaihenOpenHomebrewSession, but not load NROs.
 *        While it is open, RO finds the game for kaihenGetApplicationProcess.
 */
NX_INLINE Result kaihenAttachProcess(Service* ro) {
    const u64 pid_placeholder = 0;
    return serviceDispatchIn(ro, KaihenRoCommand_AttachProcess, pid_placeholder,
        .in_send_pid = true,
        .in_num_handles = 1,
        .in_handles = {CUR_PROCESS_HANDLE});
}

/// Opens a new HEN homebrew session through RO. The caller owns *out and
/// closes it with serviceClose.
NX_INLINE Result kaihenOpenHomebrewSession(Service* ro, Service* out) {
    Handle session = INVALID_HANDLE;
    const u64 pid_placeholder = 0;
    const Result rc = serviceDispatchIn(ro, KaihenRoCommand_GetHomebrewSession,
        pid_placeholder,
        .in_send_pid = true,
        .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
        .out_handles = &session,
    );
    if (R_SUCCEEDED(rc))
        serviceCreate(out, session);
    return rc;
}

/// Gets HEN's status. The caller keeps ownership of the session.
NX_INLINE Result henGetStatus(Service* s, HenStatus* out) {
    return serviceDispatchOut(s, HenHomebrewCommand_GetStatus, *out);
}

/// Reports built-in LayeredFS installation, including a recoverable failure.
NX_INLINE Result henGetLayeredFsStatus(Service* s, HenLayeredFsStatus* out) {
    return serviceDispatchOut(s, HenHomebrewCommand_GetLayeredFsStatus, *out);
}

NX_INLINE Result henGetApplicationLaunchStatus(Service* s,
                                                HenApplicationLaunchStatus* out) {
    return serviceDispatchOut(s, HenHomebrewCommand_GetApplicationLaunchStatus, *out);
}

/// Gets a new clone of HEN's FS proxy root session. The caller owns the
/// handle.
NX_INLINE Result henGetFilesystemRoot(Service* s, Handle* out) {
    return serviceDispatch(s, HenHomebrewCommand_GetFilesystemRoot,
        .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
        .out_handles = out,
    );
}

/// Gets a new clone of HEN's set:sys session. The caller owns the handle.
NX_INLINE Result henGetSettingsSession(Service* s, Handle* out) {
    return serviceDispatch(s, HenHomebrewCommand_GetSettingsSession,
        .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
        .out_handles = out,
    );
}

/// Gets a COPY of the calling program's process handle. The caller owns it.
NX_INLINE Result henGetProcessHandle(Service* s, Handle* out) {
    return serviceDispatch(s, HenHomebrewCommand_GetProcessHandle,
        .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
        .out_handles = out,
    );
}

/// Gets a COPY of the currently running game's process handle. The caller
/// owns it. Returns NotFound if RO has not supplied that process's handle to
/// HEN, including games that have not opened a kaiHEN homebrew session.
/// kaihenGetApplicationProcess also finds a game that has only an ldr:ro
/// session.
NX_INLINE Result henGetCurrentGameProcessHandle(Service* s, Handle* out) {
    return serviceDispatch(s, HenHomebrewCommand_GetCurrentGameProcessHandle,
        .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
        .out_handles = out,
    );
}

/// Gets a COPY of FS's process handle, which kaihen/patch.h's functions take.
/// The caller owns it. HEN answers NotInitialized while startup has not
/// given it the handle yet. Protocol version 14.
NX_INLINE Result henGetFilesystemProcess(Service* s, Handle* out) {
    return serviceDispatch(s, HenHomebrewCommand_GetFilesystemProcess,
        .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
        .out_handles = out,
    );
}

/// Gets a borrowed FS-identity SM session by COPY. The caller owns its
/// kernel handle but must not send SM Initialize or Close on this session.
NX_INLINE Result henGetServiceManager(Service* s, Handle* out) {
    return serviceDispatch(s, HenHomebrewCommand_GetServiceManager,
        .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
        .out_handles = out,
    );
}

/// Gets a new clone of HEN's fsp-ldr root. The caller owns it. libounce
/// uses it as the fsp-ldr override and does not send SetCurrentProcess on it.
NX_INLINE Result henGetLoaderRoot(Service* s, Handle* out) {
    return serviceDispatch(s, HenHomebrewCommand_GetLoaderRoot,
        .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
        .out_handles = out,
    );
}

/// Returns the number of plugins that published an IPC service.
NX_INLINE Result henGetPluginCount(Service* s, u32* out_count) {
    return serviceDispatchOut(s, HenHomebrewCommand_GetPluginCount, *out_count);
}

/// Returns the name at index. The name is NUL-terminated.
NX_INLINE Result henGetPluginName(Service* s, u32 index, HenPluginName* out_name) {
    return serviceDispatchInOut(s, HenHomebrewCommand_GetPluginName, index, *out_name);
}

/// Posts a notification to the home menu's overlay queue. See
/// HenNotification for why text is fixed by the operation number.
NX_INLINE Result henSendNotification(Service* s, const HenNotification* notification) {
    return serviceDispatchIn(s, HenHomebrewCommand_SendNotification, *notification);
}

/// Reads HEN's notification setting. The value is 0 or 1.
NX_INLINE Result henGetNotificationSetting(Service* s, u8* out_enabled) {
    return serviceDispatchOut(s, HenHomebrewCommand_GetNotificationSetting, *out_enabled);
}

/// Writes and persists HEN's notification setting.
NX_INLINE Result henSetNotificationSetting(Service* s, u8 enabled) {
    return serviceDispatchIn(s, HenHomebrewCommand_SetNotificationSetting, enabled);
}

/// Launches an arbitrary BuiltInSystem program ID with a custom NSO from SD
/// under that system module's signed ACID via pm:shell + fsp-ldr gate.
NX_INLINE Result henLaunchDonorProgram(Service* s, const HenDonorLaunchRequest* req) {
    return serviceDispatchIn(s, HenHomebrewCommand_LaunchDonorProgram, *req);
}

/// Polls the status of the current or last henLaunchDonorProgram request.
NX_INLINE Result henGetDonorLaunchStatus(Service* s, HenDonorLaunchStatus* out) {
    return serviceDispatchOut(s, HenHomebrewCommand_GetDonorLaunchStatus, *out);
}

/// Asks HEN to open adraw:a and create its applet sessions.
NX_INLINE Result henProbeAdraw(Service* s, HenAdrawProbeResult* out) {
    return serviceDispatchOut(s, HenHomebrewCommand_ProbeAdraw, *out);
}

/// Opens a fresh session to a published plugin. The caller closes it.
NX_INLINE Result henOpenPlugin(Service* s, const HenPluginName* name, Service* out) {
    Handle session = INVALID_HANDLE;
    Result rc = serviceDispatchIn(s, HenHomebrewCommand_OpenPlugin, *name,
        .out_handle_attrs = {SfOutHandleAttr_HipcCopy},
        .out_handles = &session);
    if (R_SUCCEEDED(rc))
        serviceCreate(out, session);
    return rc;
}

/// Arms a one-shot override ExeFS package path for the next armed launch.
NX_INLINE Result henSetNextPackage(Service* s, const HenNextPackage* next_pkg) {
    return serviceDispatchIn(s, HenHomebrewCommand_SetNextPackage, *next_pkg);
}

/// Clears any pending one-shot override ExeFS package path.
NX_INLINE Result henClearNextPackage(Service* s) {
    return serviceDispatch(s, HenHomebrewCommand_ClearNextPackage);
}

/// Auto-arms the next game launch without holding R.
NX_INLINE Result henArmNextLaunch(Service* s) {
    return serviceDispatch(s, HenHomebrewCommand_ArmNextLaunch);
}

/// Starts, stops or restarts a plugin. Follow it with
/// henGetPluginActionStatus.
NX_INLINE Result henRunPluginAction(Service* s, const HenPluginName* name,
                                    HenPluginAction action) {
    HenPluginActionRequest in = {*name, (u32)action, 0};
    return serviceDispatchIn(s, HenHomebrewCommand_RunPluginAction, in);
}

/// Gets the state of the last plugin action.
NX_INLINE Result henGetPluginActionStatus(Service* s, HenPluginActionStatus* out) {
    return serviceDispatchOut(s, HenHomebrewCommand_GetPluginActionStatus, *out);
}

/// Adds the modules in a folder of the SD card, core.nso and plugins/, to the
/// games that start while the session is open. The plugin keeps the session
/// open for as long as it runs. Protocol version 15.
NX_INLINE Result henAddGameModules(Service* s, const HenGameModuleFolder* folder) {
    return serviceDispatchIn(s, HenHomebrewCommand_AddGameModules, *folder);
}

/// Gets the name of a running plugin. NotFound ends the list.
NX_INLINE Result henGetRunningPluginName(Service* s, u32 index, HenPluginName* out_name) {
    return serviceDispatchInOut(s, HenHomebrewCommand_GetRunningPluginName, index, *out_name);
}

/// Gets whether the named plugin runs, and its process ID.
NX_INLINE Result henGetPluginProcess(Service* s, const HenPluginName* name,
                                     HenPluginProcess* out) {
    return serviceDispatchInOut(s, HenHomebrewCommand_GetPluginProcess, *name, *out);
}

/// Replaces the running HEN and RO with the ones in /kaihen/bin and restarts
/// the plugins, while the calling application stays open. Only the new HEN
/// answers on *out, so a request waits there until it has started; the
/// session closes when the reload fails. Meanwhile henGetReloadStatus works
/// on s until the old HEN exits. Keep s open until then: closing it withdraws
/// the reload when that is still possible. Afterwards every session that the
/// program got from the old HEN is gone, its service manager included: the
/// program must exit to the HOME Menu, not to its loader. Its session with RO
/// is gone too, and it must not use it or RO's services during the reload.
NX_INLINE Result henReloadFromApplication(Service* s, Service* out) {
    Handle session = INVALID_HANDLE;
    Result rc = serviceDispatch(s, HenHomebrewCommand_ReloadHenFromApplication,
        .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
        .out_handles = &session,
    );
    if (R_SUCCEEDED(rc)) {
        // serviceCreate would ask for the pointer buffer size, and wait.
        *out = (Service){0};
        out->session = session;
        out->own_handle = 1;
    }
    return rc;
}

/// Gets the state of the last reload. After one, the new HEN answers.
NX_INLINE Result henGetReloadStatus(Service* s, HenReloadStatus* out) {
    return serviceDispatchOut(s, HenHomebrewCommand_GetReloadStatus, *out);
}

/// Re-reads /kaihen/config/kaihen.ini live without rebooting or reloading HEN.
NX_INLINE Result henReloadConfig(Service* s, HenConfigReloadResult* out) {
    HenConfigReloadResult result = {};
    Result rc = serviceDispatchOut(s, HenHomebrewCommand_ReloadConfig, result);
    if (R_SUCCEEDED(rc) && out)
        *out = result;
    return rc;
}

/// Withdraws a reload that has changed nothing yet.
NX_INLINE Result henCancelReload(Service* s) {
    return serviceDispatch(s, HenHomebrewCommand_CancelReload);
}

//-----------------------------------------------------------------------------
// The running application's memory, through RO's ro:dmnt service, as
// Atmosphère's dmnt:cht gives a cheat program. RO answers only for an
// application process. A program that keeps the application's process handle
// keeps the process's memory allocated after it exits: close the handle
// when the game exits.
//-----------------------------------------------------------------------------

/// Opens RO's ro:dmnt service. The caller closes it with serviceClose.
NX_INLINE Result kaihenOpenProcessMemoryService(Service* out) {
    return smGetService(out, "ro:dmnt");
}

/**
 * @brief Gets a COPY of the application's process handle from RO. The caller
 *        owns it.
 * @param process_id The application's process ID, as
 *        pmdmntGetApplicationProcessId reports it.
 * @return NotFound when the application has no ldr:ro session with RO. A
 *         game that loads NROs and every program that hbloader starts have
 *         one, and every 64-bit Switch 1/2 game does while kaiHEN's attach
 *         module is on ([modules] attach of kaiHEN's configuration).
 */
NX_INLINE Result kaihenGetApplicationProcess(Service* ro, u64 process_id, Handle* out) {
    return serviceDispatchIn(ro, KaihenRoMemoryCommand_GetApplicationProcess, process_id,
        .out_handle_attrs = {SfOutHandleAttr_HipcCopy},
        .out_handles = out);
}

/// Gets the memory region of the application that holds @p address.
NX_INLINE Result kaihenQueryApplicationMemory(Service* ro, Handle process, u64 address,
                                              MemoryInfo* out) {
    KaihenApplicationMemoryRange range = {0, address, 0};
    Result rc = svcGetProcessId(&range.process_id, process);
    if (R_FAILED(rc))
        return rc;
    return serviceDispatchIn(ro, KaihenRoMemoryCommand_QueryApplicationMemory, range,
        .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_Out |
                         SfBufferAttr_HipcMapTransferAllowsNonSecure},
        .buffers = {{out, sizeof(*out)}},
        .in_num_handles = 1,
        .in_handles = {process});
}

/// Reads at most KAIHEN_APPLICATION_READ_MAX bytes of the application's code
/// or data, within one memory region. Heap memory is not available.
NX_INLINE Result kaihenReadApplicationMemory(Service* ro, Handle process, u64 address,
                                             void* out, size_t size) {
    KaihenApplicationMemoryRange range = {0, address, size};
    Result rc = svcGetProcessId(&range.process_id, process);
    if (R_FAILED(rc))
        return rc;
    return serviceDispatchIn(ro, KaihenRoMemoryCommand_ReadApplicationMemory, range,
        .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_Out |
                         SfBufferAttr_HipcMapTransferAllowsNonSecure},
        .buffers = {{out, size}},
        .in_num_handles = 1,
        .in_handles = {process});
}

/// Writes at most KAIHEN_APPLICATION_WRITE_MAX bytes of the application's
/// code or data, within one memory region. Heap memory is not available. A
/// write to executable memory is published to every core's instruction fetch.
NX_INLINE Result kaihenWriteApplicationMemory(Service* ro, Handle process, u64 address,
                                              const void* data, size_t size) {
    KaihenApplicationMemoryRange range = {0, address, size};
    Result rc = svcGetProcessId(&range.process_id, process);
    if (R_FAILED(rc))
        return rc;
    return serviceDispatchIn(ro, KaihenRoMemoryCommand_WriteApplicationMemory, range,
        .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_In},
        .buffers = {{data, size}},
        .in_num_handles = 1,
        .in_handles = {process});
}

//-----------------------------------------------------------------------------
// In-process memory bridge (HKMEM001) hosted by kaiHEN's attach module.
// Gives ro:dmnt clients validated read/write/query access to game heap and
// alias regions that svcMapProcessMemory cannot map directly.
//-----------------------------------------------------------------------------

/// Finds the attach module's HKMEM001 mailbox VA inside @p process by walking
/// writable code regions via ro:dmnt.
NX_INLINE Result kaihenAttachFindMailbox(Service* ro, Handle process, u64* out_mailbox_va) {
    if (!ro || process == INVALID_HANDLE || !out_mailbox_va)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    *out_mailbox_va = 0;

    u64 addr = 0;
    for (;;) {
        MemoryInfo info = {};
        Result rc = kaihenQueryApplicationMemory(ro, process, addr, &info);
        if (R_FAILED(rc))
            return rc;
        if ((info.type == MemType_CodeMutable || info.type == MemType_ModuleCodeMutable) &&
            (info.perm & Perm_Rw) == Perm_Rw &&
            info.size >= KAIHEN_MEM_OFFSET + sizeof(KaihenMemMailbox)) {
            u64 magic = 0;
            if (R_SUCCEEDED(kaihenReadApplicationMemory(ro, process,
                                                        info.addr + KAIHEN_MEM_OFFSET,
                                                        &magic, sizeof(magic))) &&
                magic == KAIHEN_MEM_MAGIC) {
                *out_mailbox_va = info.addr + KAIHEN_MEM_OFFSET;
                return 0;
            }
        }
        if (info.size == 0 || info.addr > UINT64_MAX - info.size)
            break;
        const u64 next = info.addr + info.size;
        if (next <= addr)
            break;
        addr = next;
    }
    return MAKERESULT(Module_Libnx, LibnxError_NotFound);
}

/// Issues a single validated mailbox transaction and waits up to @p timeout_ms
/// (default 500 ms when 0) for attach's thread to complete it.
NX_INLINE Result kaihenAttachMailboxCall(Service* ro, Handle process, u64 mailbox_va,
                                         u32 cmd, u64 address, void* io_buf, u32 size,
                                         MemoryInfo* out_info, u32 timeout_ms) {
    if (!ro || process == INVALID_HANDLE || !mailbox_va || size > KAIHEN_MEM_DATA_MAX)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);

    struct {
        u32 req_seq;
        u32 ack_seq;
        u32 cmd;
        u32 size;
        u64 address;
    } hdr = {};
    Result rc = kaihenReadApplicationMemory(ro, process,
                                            mailbox_va + __builtin_offsetof(KaihenMemMailbox, req_seq),
                                            &hdr, sizeof(hdr));
    if (R_FAILED(rc))
        return rc;

    if (cmd == KaihenMemCmd_Write && size > 0) {
        if (!io_buf) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        rc = kaihenWriteApplicationMemory(ro, process,
                                          mailbox_va + __builtin_offsetof(KaihenMemMailbox, data),
                                          io_buf, size);
        if (R_FAILED(rc))
            return rc;
    }

    const u32 next_seq = hdr.req_seq + 1u;
    struct {
        u32 cmd;
        u32 size;
        u64 address;
    } args = {cmd, size, address};
    rc = kaihenWriteApplicationMemory(ro, process,
                                      mailbox_va + __builtin_offsetof(KaihenMemMailbox, cmd),
                                      &args, sizeof(args));
    if (R_FAILED(rc))
        return rc;
    rc = kaihenWriteApplicationMemory(ro, process,
                                      mailbox_va + __builtin_offsetof(KaihenMemMailbox, req_seq),
                                      &next_seq, sizeof(next_seq));
    if (R_FAILED(rc))
        return rc;

    const u32 limit_ms = timeout_ms ? timeout_ms : 500u;
    const u64 deadline = armGetSystemTick() + armNsToTicks((u64)limit_ms * 1000000ull);
    struct {
        u32 ack_seq;
        u32 cmd;
        u32 size;
        u64 address;
        Result result;
        u32 page_info;
        MemoryInfo mem_info;
    } reply = {};
    for (;;) {
        rc = kaihenReadApplicationMemory(ro, process,
                                         mailbox_va + __builtin_offsetof(KaihenMemMailbox, ack_seq),
                                         &reply, sizeof(reply));
        if (R_FAILED(rc))
            return rc;
        if (reply.ack_seq == next_seq)
            break;
        if (armGetSystemTick() >= deadline)
            return KERNELRESULT(TimedOut);
        svcSleepThread(1000000LL);
    }

    if (out_info)
        *out_info = reply.mem_info;
    if (R_FAILED(reply.result))
        return reply.result;

    if (cmd == KaihenMemCmd_Read && size > 0) {
        if (!io_buf) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        return kaihenReadApplicationMemory(ro, process,
                                           mailbox_va + __builtin_offsetof(KaihenMemMailbox, data),
                                           io_buf, size);
    }
    return 0;
}

NX_INLINE Result kaihenAttachQueryMemory(Service* ro, Handle process, u64 mailbox_va,
                                         u64 address, MemoryInfo* out_info) {
    return kaihenAttachMailboxCall(ro, process, mailbox_va, KaihenMemCmd_Query,
                                   address, NULL, 0, out_info, 500);
}

NX_INLINE Result kaihenAttachReadMemory(Service* ro, Handle process, u64 mailbox_va,
                                        u64 address, void* out_buf, size_t size) {
    if (!out_buf && size > 0)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    u8* dst = (u8*)out_buf;
    size_t done = 0;
    while (done < size) {
        const u32 chunk = (size - done > KAIHEN_MEM_DATA_MAX)
                              ? KAIHEN_MEM_DATA_MAX
                              : (u32)(size - done);
        const Result rc = kaihenAttachMailboxCall(ro, process, mailbox_va, KaihenMemCmd_Read,
                                                  address + done, dst + done, chunk, NULL, 500);
        if (R_FAILED(rc))
            return rc;
        done += chunk;
    }
    return 0;
}

NX_INLINE Result kaihenAttachWriteMemory(Service* ro, Handle process, u64 mailbox_va,
                                         u64 address, const void* in_buf, size_t size) {
    if (!in_buf && size > 0)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    const u8* src = (const u8*)in_buf;
    size_t done = 0;
    while (done < size) {
        const u32 chunk = (size - done > KAIHEN_MEM_DATA_MAX)
                              ? KAIHEN_MEM_DATA_MAX
                              : (u32)(size - done);
        const Result rc = kaihenAttachMailboxCall(ro, process, mailbox_va, KaihenMemCmd_Write,
                                                  address + done, (void*)(src + done), chunk,
                                                  NULL, 500);
        if (R_FAILED(rc))
            return rc;
        done += chunk;
    }
    return 0;
}
