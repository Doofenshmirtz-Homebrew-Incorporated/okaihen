/*
 * Copyright (c) ouncebrew
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

// kaiHEN's attach module. LayeredFS adds it to a Switch 2 game's code as one
// more subsdk when [modules] attach of kaiHEN's configuration is on. rtld
// runs its initializer before the game's main. It gives RO the game's
// process handle on an ldr:ro session that stays open while the game runs
// (KaihenRoCommand_AttachProcess), so that plugins find the game through
// RO's GetApplicationProcess. The session is not the game's NRO context: the
// game can still use nn::ro.
//
// A process can hold one connection to the sm: port at a time, and the
// game's SDK holds it, so the module asks SM through the SDK, whose
// functions rtld binds. It uses libounce's IPC helpers, which need only the
// thread's message buffer, and nothing of libounce's process runtime.
#include <switch/types.h>
#include <switch/result.h>
#include <switch/sf/service.h>
#include <switch/kernel/svc.h>
#include <kaihen/protocol.h>
#include "fps.h"
#include "mem_bridge.h"

/// rtld keeps its record of this module here; MOD0 points at it.
__attribute__((visibility("hidden"), aligned(16))) u8 kaihenModuleObject[0x400];

// The game SDK's SM client. They are weak: a game whose SDK lacks them
// starts without the module's work instead of failing to start.
extern Result nnSmInitialize(void) __asm__("_ZN2nn2sm10InitializeEv")
    __attribute__((weak));
extern void nnSmFinalize(void) __asm__("_ZN2nn2sm8FinalizeEv")
    __attribute__((weak));
extern Result nnSmGetServiceHandle(Handle* out, const char* name, size_t length)
    __asm__("_ZN2nn2sm16GetServiceHandleEPNS_3svc6HandleEPKcm") __attribute__((weak));

/// Opens ldr:ro through the game's SM session. The SDK's SM initialization
/// is reference-counted; the module returns it to its count.
static Result openRo(Handle* out_session) {
    if (!nnSmInitialize || !nnSmFinalize || !nnSmGetServiceHandle)
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    Result rc = nnSmInitialize();
    if (R_FAILED(rc))
        return rc;
    static const char Name[] = "ldr:ro";
    rc = nnSmGetServiceHandle(out_session, Name, sizeof(Name) - 1);
    nnSmFinalize();
    return rc;
}

/// Gives RO this process's handle on an attached session. The session stays
/// open for the rest of the process's life: RO holds the handle while it is.
static void attach(void) {
    Handle session = INVALID_HANDLE;
    if (R_FAILED(openRo(&session)))
        return;
    Service ro;
    serviceCreate(&ro, session);
    const u64 pid_placeholder = 0;
    const Result rc = serviceDispatchIn(&ro, KaihenRoCommand_AttachProcess, pid_placeholder,
        .in_send_pid = true,
        .in_num_handles = 1,
        .in_handles = {CUR_PROCESS_HANDLE});
    if (R_FAILED(rc))
        serviceClose(&ro);
}

//-----------------------------------------------------------------------------
// Core load for Status Monitor. A plugin's threads run on the system's core
// only (its policy allows core 63, which the system places on core 7), and
// the kernel gives a core's idle time only to a thread on that core. The
// game's threads may run on the game's cores (0-5 on Switch 2), so one thread
// here visits each of them in turn and keeps what it read in the block below,
// at the start of the module's data: Status Monitor finds it by its magic
// through ro:dmnt and only reads it. The thread runs at the game's lowest
// priority, only reads idle times and sleeps, and writes nothing but the
// block. If the game can't give it a thread, nothing is sampled.
//-----------------------------------------------------------------------------

// (KaihenCpuLoad and the frame rate's block: fps.h)

/// First in the module's data (attach.ld): the start of its read-write region.
/// The core sampler's block at 0, the frame rate's at 0x100.
__attribute__((visibility("hidden"), section(".data.kaihen_cpu"), aligned(64)))
volatile KaihenBlocks kaihenBlocks = { 0 };

#define CPU_SAMPLE_NS   100000000LL   /* each core's window: 100 ms */
#define CPU_SETTLE_NS     1000000LL   /* waits for the move to a core: 1 ms */
#define MEM_BURST_STEP_NS 2000000LL   /* fast mailbox poll step while active: 2 ms */
#define MEM_BURST_TICKS   20          /* stay in fast poll for 20 x 100ms = 2 s */

static __attribute__((aligned(16))) u8 s_samplerStack[0x2000];

static inline u64 systemTick(void) {
    u64 tick;
    __asm__ __volatile__("mrs %0, cntpct_el0" : "=r"(tick));
    return tick;
}

/// The idle ticks of core, read on that core (the kernel answers only there).
/// Moves this thread there first; false if it couldn't.
static bool readIdleOn(s32 core, u64* out) {
    for (int attempt = 0; attempt < 20; attempt++) {
        if (R_SUCCEEDED(svcGetInfo(out, InfoType_IdleTickCount, INVALID_HANDLE, (u64)core)))
            return true;
        svcSleepThread(CPU_SETTLE_NS);
    }
    return false;
}

static void sampler(void* arg) {
    const u32 mask = (u32)(uintptr_t)arg;
    u32 burst_windows = 0;
    for (;;) {
        for (s32 core = 0; core < KAIHEN_CPU_CORES; core++) {
            if (!(mask & (1u << core)))
                continue;
            if (R_FAILED(svcSetThreadCoreMask(CUR_THREAD_HANDLE, core, 1u << core)))
                continue;
            u64 before = 0, after = 0;
            if (!readIdleOn(core, &before))
                continue;
            const u64 t0 = systemTick();
            if (burst_windows > 0) {
                /* Active burst: service mailbox every 2 ms across the 100 ms window. */
                bool saw_req = false;
                for (u32 step = 0; step < (CPU_SAMPLE_NS / MEM_BURST_STEP_NS); step++) {
                    if (kaihenMemBridgePoll(&kaihenMemBox, svcQueryMemory))
                        saw_req = true;
                    svcSleepThread(MEM_BURST_STEP_NS);
                }
                burst_windows = saw_req ? MEM_BURST_TICKS : (burst_windows - 1);
            } else {
                svcSleepThread(CPU_SAMPLE_NS);
                if (kaihenMemBridgePoll(&kaihenMemBox, svcQueryMemory))
                    burst_windows = MEM_BURST_TICKS;
            }
            if (!readIdleOn(core, &after))
                continue;
            const u64 t1 = systemTick();

            __atomic_add_fetch(&kaihenCpuLoad.seq, 1, __ATOMIC_RELEASE);   /* odd: writing */
            kaihenCpuLoad.idle[core]    = after - before;
            kaihenCpuLoad.window[core]  = t1 - t0;
            kaihenCpuLoad.updated[core] = t1;
            __atomic_add_fetch(&kaihenCpuLoad.seq, 1, __ATOMIC_RELEASE);   /* even: done */
#if KAIHEN_ATTACH_FPS
            kaihenFpsPoll();   // (every 100 ms: the SDK's present variables, once filled)
#endif
        }
    }
}

/// Starts the sampler on the game's cores (of 0-7), at the game's lowest
/// priority. The block is published either way: status says why there is no
/// sampler when the game's policy or thread limit says no.
static void startCpuSampler(void) {
    u64 cores = 0, priorities = 0;
    Result rc = svcGetInfo(&cores, InfoType_CoreMask, CUR_PROCESS_HANDLE, 0);
    if (R_SUCCEEDED(rc))
        rc = svcGetInfo(&priorities, InfoType_PriorityMask, CUR_PROCESS_HANDLE, 0);
    const u32 mask = (u32)(cores & 0xFF);
    if (R_SUCCEEDED(rc) && (!mask || !priorities))
        rc = MAKERESULT(Module_Libnx, LibnxError_NotFound);

    kaihenCpuLoad.version   = KAIHEN_CPU_VERSION;
    kaihenCpuLoad.core_mask = mask;

    if (R_SUCCEEDED(rc)) {
        int lowest = 63;   /* the highest number is the lowest priority */
        while (lowest > 0 && !(priorities & (1ull << lowest)))
            lowest--;
        Handle thread = INVALID_HANDLE;
        rc = svcCreateThread(&thread, (void*)sampler, (void*)(uintptr_t)mask,
                             s_samplerStack + sizeof(s_samplerStack), lowest, -2);
        if (R_SUCCEEDED(rc)) {
            rc = svcStartThread(thread);
            svcCloseHandle(thread);   /* (a started thread runs on; only our handle goes) */
        }
    }
    kaihenCpuLoad.status = rc;
    __atomic_store_n(&kaihenCpuLoad.magic, KAIHEN_CPU_MAGIC, __ATOMIC_RELEASE);
    if (R_SUCCEEDED(rc))
        kaihenMemBridgeInit(&kaihenMemBox);
}

/// rtld runs this (DT_INIT) after it relocated the game's modules, before the
/// game's main.
__attribute__((visibility("hidden"))) void kaihenAttachInit(void) {
    attach();
    startCpuSampler();
#if KAIHEN_ATTACH_FPS
    kaihenFpsInit();   // (build/subsdk_fps: the game's frame rate)
#endif
}
