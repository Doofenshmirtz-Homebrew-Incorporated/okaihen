// SPDX-License-Identifier: MIT
// GPU compute session shared by CUBIN-RUN and the GPU-UNMAP/GPU-FREE tests.
// The setup is the sequence proven by SASS-POC.
#pragma once

#include "probe_common.h"

#include <switch2/services/gsv.h>

// One GPU allocation per job, mapped at GPU_BASE.
#define GPU_BASE     0x08000000ULL
#define GPU_MAX      0x08000000ULL   // 128 MiB; stays far below the 0xfe000000 windows
#define OFF_PB       0x0000ULL
#define OFF_QMD      0x1000ULL
#define OFF_SEM      0x2000ULL
#define OFF_BANK     0x4000ULL       // c[0x0], CUBIN_CBANK_MAX
#define OFF_CONST3   0x10000ULL      // c[0x3], CUBIN_CONST3_MAX
#define OFF_CODE     0x20000ULL
#define CODE_PAD     0x1000ULL       // instruction prefetch past the end
#define MAX_CODE     (1024u * 1024u)
#define SEM_DONE     0x5A5A0000u

typedef struct {
    FILE* f;
    const char* name;      // log prefix
    bool nv, sync_open, slot_ev_open, client_reg, err_ev_open, notifier;
    bool leaked;           // GPU side still holds a job's memory
    GsvSync sync;
    GsvGpu gpu;            // borrowed from the text console, never closed here
    Event slot_ev, err_ev;
    u32 slot, vm_id, as_fd, ctrl_fd, tsg_fd, ch_fd;
    u8 client;
    bool last_done, last_fault;  // state of the last job
    u64 kick_tick;
} Gpu;

typedef struct {
    u8* buf;
    u64 va;                // GPU address
    u64 size;
    u32 range_id;
    bool attr, reg, mapped;
} GpuMem;

__attribute__((format(printf, 2, 3)))
void gpu_say(FILE* f, const char* fmt, ...);
Result gpu_set_uncached(void* p, u64 size, bool on);
void gpu_flush(void* p, size_t size);
bool gpu_open(Gpu* g);              // caller sets f and name first
void gpu_close_channel(Gpu* g);
void gpu_close(Gpu* g);
bool mem_alloc(Gpu* g, GpuMem* m, u64 va, u64 size);
bool mem_free(Gpu* g, GpuMem* m);
// Launches the QMD in m, which must be mapped at GPU_BASE.
bool gpu_dispatch(Gpu* g, GpuMem* m, u32 timeout_ms);
// The two halves of gpu_dispatch(), for work while the job runs. gpu_poll()
// updates last_done/last_fault and returns true once either is set.
bool gpu_kick(Gpu* g, GpuMem* m);
bool gpu_poll(Gpu* g, GpuMem* m);
bool gpu_wait(Gpu* g, GpuMem* m, u32 timeout_ms);
