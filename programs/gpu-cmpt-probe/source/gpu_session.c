// SPDX-License-Identifier: MIT
// GPU compute session setup, memory mapping and launch; see gpu_session.h.
#include "gpu_session.h"

#include <inttypes.h>
#include <malloc.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "../../common/cubin_launch.h"

// Start of libounce's CPU-window state; see probe_sass_poc.c.
typedef struct { bool open; GsvSync sync; GsvGpu gpu; Event slot0_event; } CpuWinHead;
_Static_assert(offsetof(CpuWinHead, gpu) == 0x10, "cpuwin layout");
_Static_assert(offsetof(CpuWinHead, slot0_event) == 0x18, "cpuwin layout");
extern CpuWinHead* cpuwinGetDefault(void);

void gpu_say(FILE* f, const char* fmt, ...) {
    char line[320];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    probe_log_line(f, line);
}

static bool step(Gpu* g, const char* what, Result rc) {
    if (R_FAILED(rc))
        gpu_say(g->f, "[%s] %s failed: 0x%08x", g->name, what, rc);
    return R_SUCCEEDED(rc);
}
#define STEP(what, expr) do { if (!step(g, (what), (expr))) return false; } while (0)

Result gpu_set_uncached(void* p, u64 size, bool on) {
    register u64 x0 __asm__("x0") = (u64)p;
    register u64 x1 __asm__("x1") = size;
    register u32 w2 __asm__("w2") = 0x20u;
    register u32 w3 __asm__("w3") = on ? 0x20u : 0u;
    __asm__ __volatile__("svc #0x80" : "+r"(x0) : "r"(x1), "r"(w2), "r"(w3) : "memory");
    return (Result)x0;
}

void gpu_flush(void* p, size_t size) {
    armDCacheFlush(p, size);
    __asm__ __volatile__("dsb sy" ::: "memory");
}

static Result set_notifier(u32 ch_fd, bool on) {
    struct { u64 offset, size; u32 mem, pad; } en = { 0, on ? 0x1000u : 0u, on ? 1u : 0u, 0 };
    return nvIoctl(ch_fd, 0xc018480cu, &en);
}

bool gpu_open(Gpu* g) {
    STEP("nvInitialize", nvInitialize());
    g->nv = true;
    STEP("gsvOpenSync", gsvOpenSync(&g->sync));
    g->sync_open = true;

    CpuWinHead* win = cpuwinGetDefault();
    if (!win || !win->open || !win->gpu.main.session || !win->gpu.worker.session) {
        gpu_say(g->f, "[%s] console GPU session not available", g->name);
        return false;
    }
    g->gpu = win->gpu;

    u32 first = 0, last = 0;
    STEP("gsvGpuGetSlotRange", gsvGpuGetSlotRange(&g->gpu, &first, &last));
    // The console owns slot 0. nvkernel accepts one event per slot and has no
    // call to remove it, so every session in this process needs a new slot.
    static u32 next_slot = 1;
    if (next_slot < first)
        next_slot = first;
    g->slot = next_slot;
    if (g->slot > last) {
        gpu_say(g->f, "[%s] no free slot; restart the launcher", g->name);
        return false;
    }
    STEP("gsvGpuCreateSlotEvent", gsvGpuCreateSlotEvent(&g->gpu, g->slot, &g->slot_ev, false));
    g->slot_ev_open = true;
    next_slot++;
    STEP("gsvGpuRegisterClient", gsvGpuRegisterClient(&g->gpu, 0x6b76786eULL, &g->client));
    g->client_reg = true;
    STEP("gsvGpuCreateVm", gsvGpuCreateVm(&g->gpu, &g->vm_id));

    GsvGpuVaRange usr[4] = {}, gsv = {};
    u32 cnt = 0;
    STEP("gsvGpuGetVmUserRanges", gsvGpuGetVmUserRanges(&g->gpu, g->vm_id, usr, &cnt));
    STEP("gsvGpuGetVmGsvRange", gsvGpuGetVmGsvRange(&g->gpu, g->vm_id, &gsv));
    if (cnt == 0 || usr[0].first > GPU_BASE || usr[0].last < GPU_BASE + GPU_MAX - 1) {
        gpu_say(g->f, "[%s] unexpected GPU address range", g->name);
        return false;
    }
    STEP("gsvRegisterVm", gsvRegisterVm(g->vm_id));

    STEP("open nvhost-as-gpu", nvOpen(&g->as_fd, "/dev/nvhost-as-gpu"));
    struct { u32 flags, vm, big_page, pad; u64 start, end, split; } as = {
        .flags = 5u, .vm = g->vm_id, .start = usr[0].first, .end = usr[0].last + 1ULL };
    STEP("AllocAsEx", nvIoctl(g->as_fd, 0x40284109u, &as));

    STEP("open nvhost-ctrl-gpu", nvOpen(&g->ctrl_fd, "/dev/nvhost-ctrl-gpu"));
    struct { u32 bytes, pad0; u64 pad1; } hdr = {};
    u32 eng[64 * 4] = {};
    STEP("engine list", nvIoctl3(g->ctrl_fd, 0xc010471fu, &hdr, eng, sizeof(eng)));
    u32 runlist = 0;
    bool found = false;
    for (u32 i = 0; hdr.bytes <= sizeof(eng) && i < hdr.bytes / 16u; i++)
        if (eng[i * 4] == 0u && eng[i * 4 + 1] == 0u) {
            runlist = eng[i * 4 + 2];
            found = true;
        }
    if (!found) {
        gpu_say(g->f, "[%s] graphics/compute engine not listed", g->name);
        return false;
    }

    STEP("open nvhost-tsg-gpu", nvOpen(&g->tsg_fd, "/dev/nvhost-tsg-gpu"));
    STEP("open nvhost-gpu", nvOpen(&g->ch_fd, "/dev/nvhost-gpu"));
    STEP("SET_RUNLIST", nvIoctl(g->ch_fd, 0x40044820u, &runlist));
    STEP("AS bind channel", nvIoctl(g->as_fd, 0x40044101u, &g->ch_fd));
    u32 bind[6] = { g->ch_fd };
    STEP("TSG bind channel", nvIoctl(g->tsg_fd, 0xc018540bu, bind));
    u32 sb[8] = { 0x800u, 0x8u, 0x2u };
    STEP("SETUP_BIND", nvIoctl(g->ch_fd, 0xc020481au, sb));
    u64 um[2] = {};
    STEP("ioctl 481e", nvIoctl(g->ch_fd, 0xc010481eu, um));
    struct { u32 cls, flags; u64 obj_id; } obj = { 0xc797u, 0u, 0xdeadbeefULL };
    STEP("ALLOC_OBJ_CTX", nvIoctl(g->ch_fd, 0xc0104809u, &obj));
    g->err_ev_open = R_SUCCEEDED(nvQueryEvent(g->ch_fd, 7, &g->err_ev));
    STEP("SET_ERROR_NOTIFIER", set_notifier(g->ch_fd, true));
    g->notifier = true;
    u32 timeout_ms = 1000u;
    STEP("SET_TIMEOUT", nvIoctl(g->ch_fd, 0x40044803u, &timeout_ms));
    u32 c481f[2] = { 0u, 2u };
    STEP("ioctl 481f", nvIoctl(g->ch_fd, 0xc008481fu, c481f));
    return true;
}

void gpu_close_channel(Gpu* g) {
    if (g->notifier) set_notifier(g->ch_fd, false);
    if (g->ch_fd) nvClose(g->ch_fd);
    if (g->tsg_fd) nvClose(g->tsg_fd);
    g->notifier = false;
    g->ch_fd = g->tsg_fd = 0;
}

bool mem_alloc(Gpu* g, GpuMem* m, u64 va, u64 size) {
    m->va = va;
    m->size = (size + 0xffffULL) & ~0xffffULL;
    m->buf = memalign(0x10000, m->size);
    if (!m->buf) {
        gpu_say(g->f, "[%s] not enough memory for %" PRIu64 " KiB", g->name, m->size >> 10);
        return false;
    }
    memset(m->buf, 0, m->size);
    STEP("set uncached", gpu_set_uncached(m->buf, m->size, true));
    m->attr = true;
    STEP("gsvGpuRegisterMemory",
         gsvGpuRegisterMemory(&g->gpu, (u64)m->buf, m->size, g->client, &m->range_id));
    m->reg = true;
    const GsvGpuMapping map = { .vm_id = g->vm_id, .va = va, .size = m->size,
                                .range_id = m->range_id, .client = g->client };
    u8 kind = 0xff;
    STEP("gsvGpuMap", gsvGpuMap(&g->gpu, &map, g->slot, &kind));
    m->mapped = true;
    STEP("gsvGpuMap completion", eventWait(&g->slot_ev, 5000000000ULL));
    return true;
}

// Returns false if the GPU side still holds the memory; it is then leaked on
// purpose, because reusing those pages would let the GPU write into our heap.
bool mem_free(Gpu* g, GpuMem* m) {
    if (m->mapped) {
        STEP("gsvGpuUnmap", gsvGpuUnmap(&g->gpu, g->vm_id, m->va, m->size, g->slot));
        STEP("gsvGpuUnmap completion", eventWait(&g->slot_ev, 2000000000ULL));
        m->mapped = false;
    }
    if (m->reg) {
        STEP("gsvGpuUnregisterMemory", gsvGpuUnregisterMemory(&g->gpu, m->range_id, g->slot));
        STEP("gsvGpuUnregisterMemory completion", eventWait(&g->slot_ev, 2000000000ULL));
        m->reg = false;
    }
    if (m->attr) {
        Result rc = 0;
        for (u32 i = 0; i < 50; i++) {
            if (R_SUCCEEDED(rc = gpu_set_uncached(m->buf, m->size, false)))
                break;
            svcSleepThread(10000000ULL);
        }
        STEP("restore cached memory", rc);
        m->attr = false;
    }
    free(m->buf);
    m->buf = NULL;
    return true;
}

void gpu_close(Gpu* g) {
    gpu_close_channel(g);
    if (g->as_fd) nvClose(g->as_fd);
    if (g->ctrl_fd) nvClose(g->ctrl_fd);
    if (g->err_ev_open) eventClose(&g->err_ev);
    if (g->client_reg && !g->leaked) gsvGpuReleaseClient(&g->gpu, g->client);
    if (g->slot_ev_open) eventClose(&g->slot_ev);
    if (g->sync_open) gsvSyncClose(&g->sync);
    if (g->nv) nvExit();
}

static u32 pb_incr(u32 mth, u32 count) { return (1u << 29) | (count << 16) | (1u << 13) | (mth >> 2); }
static u32 pb_immd(u32 mth, u32 val)   { return (4u << 29) | (val << 16) | (1u << 13) | (mth >> 2); }

bool gpu_kick(Gpu* g, GpuMem* m) {
    g->last_done = g->last_fault = false;
    const u64 qmd_va = GPU_BASE + OFF_QMD, sem_va = GPU_BASE + OFF_SEM;
    volatile u32* sem = (volatile u32*)(void*)(m->buf + OFF_SEM);
    sem[0] = 0;
    u32* pb = (u32*)(void*)(m->buf + OFF_PB);
    u32 n = 0;
    pb[n++] = pb_incr(0x0000, 1); pb[n++] = 0xc7c0u;               // SET_OBJECT AMPERE_COMPUTE_B
    pb[n++] = pb_incr(0x02a0, 2); pb[n++] = 0; pb[n++] = CUBIN_SHARED_WINDOW;
    pb[n++] = pb_incr(0x07b0, 2); pb[n++] = 0; pb[n++] = CUBIN_LOCAL_WINDOW;
    pb[n++] = pb_incr(0x0310, 1); pb[n++] = 0x806u;                // SET_SPA_VERSION
    pb[n++] = pb_immd(0x1698, 0x1011);                             // invalidate code/data/constants
    pb[n++] = pb_incr(0x02b4, 1); pb[n++] = (u32)(qmd_va >> 8);    // SEND_PCAS_A
    pb[n++] = pb_immd(0x02c0, 3);                                  // SEND_SIGNALING_PCAS2_B
    pb[n++] = pb_immd(0x0110, 0);                                  // WAIT_FOR_IDLE
    pb[n++] = pb_immd(0x021c, 0x14);                               // flush shader data
    pb[n++] = pb_incr(0x1b00, 4);                                  // REPORT_SEMAPHORE release
    pb[n++] = (u32)(sem_va >> 32); pb[n++] = (u32)sem_va; pb[n++] = SEM_DONE; pb[n++] = 0;
    gpu_flush(m->buf, m->size);

    struct { u64 gpfifo; u32 num, flags, fence_id, fence_val; } kick = { 0, 1u, 0x6u, 0, 0 };
    u32 entry[2] = { (u32)GPU_BASE, (1u << 9) | (n << 10) };
    STEP("kickoff", nvIoctl2(g->ch_fd, 0xc018481bu, &kick, entry, sizeof(entry)));

    g->kick_tick = armGetSystemTick();
    return true;
}

static bool fault_event(Gpu* g, u64 timeout_ns) {
    return g->err_ev_open && R_SUCCEEDED(eventWait(&g->err_ev, timeout_ns));
}

bool gpu_poll(Gpu* g, GpuMem* m) {
    volatile u32* sem = (volatile u32*)(void*)(m->buf + OFF_SEM);
    gpu_flush((void*)sem, 64);
    g->last_done = g->last_done || sem[0] == SEM_DONE;
    g->last_fault = g->last_fault || fault_event(g, 0);
    return g->last_done || g->last_fault;
}

bool gpu_wait(Gpu* g, GpuMem* m, u32 timeout_ms) {
    while (!gpu_poll(g, m) &&
           armTicksToNs(armGetSystemTick() - g->kick_tick) < timeout_ms * 1000000ULL)
        svcSleepThread(100000ULL);
    const u64 us = armTicksToNs(armGetSystemTick() - g->kick_tick) / 1000u;
    // A shader fault can arrive just after the semaphore.
    if (!g->last_fault)
        g->last_fault = fault_event(g, 50000000ULL);
    gpu_say(g->f, "[%s]   GPU: done=%u fault=%u time=%" PRIu64 " us", g->name, g->last_done,
            g->last_fault, us);
    gpu_flush(m->buf, m->size);
    return g->last_done && !g->last_fault;
}

// Launch the QMD in the buffer and wait for its semaphore.
bool gpu_dispatch(Gpu* g, GpuMem* m, u32 timeout_ms) {
    return gpu_kick(g, m) && gpu_wait(g, m, timeout_ms);
}
