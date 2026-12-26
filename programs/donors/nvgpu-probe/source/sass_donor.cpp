// SPDX-License-Identifier: MIT
// Donor-side SASS-POC: full launch chain from inside nvservices.
// Adapted from probe_sass_poc.c — the GSV permanent-mode calls require
// the nvservices process identity, which the launcher NRO doesn't have.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <malloc.h>
#include <switch.h>
#include <switch2/services/gsv.h>
#include <inttypes.h>

#include "fecs_common.hpp"

#include "../../../common/cubin_launch.h"

using nvgpu_audit::AppendFn;

// libounce config: which nvdrv* service nvInitialize() opens. Default is Auto,
// which resolves by applet type — in this donor process it resolves to plain
// "nv"/nvdrv, which is NOT in the donor's accessible service set
// (nvInitialize() returned 0x0000e401 = sm error). Force NvServiceType_Factory
// (=3) -> "nvdrv:t", the service gmmu_donor.cpp proved opens fine here.
extern "C" u32 __nx_nv_service_type;

#define SASS_GPU_BASE   0x0000000008000000ULL
#define SASS_BUF_SIZE   0x10000ULL
#define SASS_OFF_PB     0x0000ULL
#define SASS_OFF_QMD    0x1000ULL
#define SASS_OFF_CODE   0x2000ULL
#define SASS_OFF_OUT    0x3000ULL
#define SASS_OFF_IN     0x4000ULL
#define SASS_OFF_SEM    0x5000ULL

#define SASS_NUM_THREADS 32u
#define SASS_MAGIC_ADD   0x1337C0DEu
#define SASS_SEM_DONE    0x5A5A1337u

static Result sass_svc80(u64 va, u64 size, u32 mask, u32 val) {
    register u64 x0 __asm__("x0") = va;
    register u64 x1 __asm__("x1") = size;
    register u32 w2 __asm__("w2") = mask;
    register u32 w3 __asm__("w3") = val;
    __asm__ __volatile__("svc #0x80"
                         : "+r"(x0)
                         : "r"(x1), "r"(w2), "r"(w3)
                         : "memory");
    return (Result)x0;
}

static inline void sass_dmb_flush(void* p, size_t sz) {
    armDCacheFlush(p, sz);
    __asm__ __volatile__("dsb sy" ::: "memory");
}

static inline void qmd_set_bits(u32 qmd[64], u32 lo_bit, u32 hi_bit_excl, u64 val) {
    for (u32 b = lo_bit; b < hi_bit_excl; b++) {
        const u32 w = b >> 5;
        const u32 s = b & 31u;
        if ((val >> (b - lo_bit)) & 1ULL)
            qmd[w] |= (1u << s);
        else
            qmd[w] &= ~(1u << s);
    }
}

// Build a bit-exact Ampere QMD v3.0 (64 dwords = 256 bytes, 256B-aligned).
// Verified against Mesa NAK Qmd3_0A and live Switch 2 0xdf700000 QMD.
static void build_ampere_qmd_v3(u32 qmd[64], u64 prog_va,
                                u32 grid_x, u32 block_x, u32 reg_count) {
    memset(qmd, 0, 64 * sizeof(u32));

    // Qmd3_0A::new() defaults:
    qmd_set_bits(qmd, 576, 580, 0);          // QMD_VERSION = 0
    qmd_set_bits(qmd, 580, 584, 3);          // QMD_MAJOR_VERSION = 3
    qmd_set_bits(qmd, 378, 379, 1);          // SM_GLOBAL_CACHING_ENABLE = 1
    qmd_set_bits(qmd, 134, 135, 1);          // SAMPLER_INDEX = 1

    // Global grid size (CTA_RASTER_WIDTH/HEIGHT/DEPTH):
    qmd_set_bits(qmd, 384, 416, grid_x);
    qmd_set_bits(qmd, 416, 432, 1);
    qmd_set_bits(qmd, 448, 464, 1);

    // Local CTA thread dimensions:
    qmd_set_bits(qmd, 592, 608, block_x);
    qmd_set_bits(qmd, 608, 624, 1);
    qmd_set_bits(qmd, 624, 640, 1);

    // Shared memory config (0 bytes used; min=1 [8 KiB], max=0x1a, target=1):
    qmd_set_bits(qmd, 544, 562, 0);          // SHARED_MEMORY_SIZE = 0
    qmd_set_bits(qmd, 562, 568, 1);          // MIN_SM_CONFIG_SHARED_MEM_SIZE = 1
    qmd_set_bits(qmd, 569, 575, 0x1a);       // MAX_SM_CONFIG_SHARED_MEM_SIZE = 0x1a
    qmd_set_bits(qmd, 657, 663, 1);          // TARGET_SM_CONFIG_SHARED_MEM_SIZE = 1

    // Register count:
    qmd_set_bits(qmd, 648, 657, reg_count);  // REGISTER_COUNT_V

    // Program address (64-bit direct SASS entry; no SPH for compute QMD v3.0):
    qmd_set_bits(qmd, 1536, 1568, prog_va & 0xffffffffULL);
    qmd_set_bits(qmd, 1568, 1585, (prog_va >> 32) & 0x1ffffULL);

    // Bits 1600-1623 (qmd[50]) are SHADER_LOCAL_MEMORY_LOW_SIZE and stay 0: we
    // set up no local memory. With that, this equals nak_fill_qmd() for 0xC7C0.
}

// Emit our hand-assembled 11-instruction Ampere SM 8.6 (GA10F) compute shader.
// Every opcode, predicate, register field, and scoreboard barrier is verified
// against live Switch 2 SM 8.6 shaders in gpupool-full-33e9.bin.
//
// Kernel semantics (per thread tid = SR_TID.X in 0..31):
//   uint32_t v = in[tid];
//   out[tid] = v + 0x1337C0DEu + tid;
static size_t emit_custom_sm86_shader(u64* code, u32 in_va_lo, u32 out_va_lo) {
    size_t n = 0;
    #define EMIT(lo, hi) do { code[n++] = (lo); code[n++] = (hi); } while (0)

    // 0: S2R R0, SR_TID.X             (wr_bar=1, rd=7, yield=1, stall=15)
    EMIT(0x0000000000007919ULL, 0x000e7e0000002100ULL);

    // 1: IMAD R2, R0, 4, RZ           (wait_bar=1 [mask=0x02], stall=15) -> R2 = tid * 4
    EMIT(0x0000000400027824ULL, 0x002ffe00078e00ffULL);

    // 2: IADD3 R4, R2, in_va_lo, RZ   (stall=15) -> R4 = in_va_lo + tid * 4
    EMIT(((u64)in_va_lo << 32) | 0x02047810ULL, 0x000ffe0007ffe0ffULL);

    // 3: MOV R5, 0x00000000           (stall=15) -> R5 = 0 (addr hi32)
    EMIT(0x0000000000057802ULL, 0x000ffe0000000f00ULL);

    // 4: LDG.E.32 R6, [R4.64]         (wr_bar=2, rd=7, yield=1, stall=15) -> R6 = in[tid]
    EMIT(0x0000000004067381ULL, 0x000ebe00001ee900ULL);

    // 5: IADD3 R6, R6, 0x1337C0DE, R0 (wait_bar=2 [mask=0x04], stall=15) -> R6 = in[tid] + MAGIC + tid
    EMIT(((u64)SASS_MAGIC_ADD << 32) | 0x06067810ULL, 0x004ffe0007ffe000ULL);

    // 6: IADD3 R8, R2, out_va_lo, RZ  (stall=15) -> R8 = out_va_lo + tid * 4
    EMIT(((u64)out_va_lo << 32) | 0x02087810ULL, 0x000ffe0007ffe0ffULL);

    // 7: MOV R9, 0x00000000           (stall=15) -> R9 = 0 (addr hi32)
    EMIT(0x0000000000097802ULL, 0x000ffe0000000f00ULL);

    // 8: STG.E.32 [R8.64], R6         (stall=15) -> out[tid] = R6
    EMIT(0x0000000608007386ULL, 0x000ffe0000100900ULL);

    // 9: EXIT                         (stall=5)
    EMIT(0x000000000000794dULL, 0x000fea0003800000ULL);

    // 10: BRA -0x10                   (post-EXIT trap)
    EMIT(0xfffffff000007947ULL, 0x000fc0000383ffffULL);

    #undef EMIT
    return n * sizeof(u64);
}

// Pushbuffer header helpers (GPFIFO NV_PUSH_INCR / IMMD on subchannel 1 = compute).
static inline u32 pb_incr(u32 subch, u32 mth_bytes, u32 count) {
    return (1u << 29) | (count << 16) | (subch << 13) | (mth_bytes >> 2);
}

static inline u32 pb_immd(u32 subch, u32 mth_bytes, u32 val13) {
    return (4u << 29) | ((val13 & 0x1fffu) << 16) | (subch << 13) | (mth_bytes >> 2);
}


// ============================================================================
// CUBIN LOADER (added 2026-12-25)
// Parses a CUDA cubin from SD, extracts .text/.nv.info, and launches it
// through the same GSV+GPFIFO path as the hand-assembled POC.
// Usage: build tools/cuda13.5/kaihen_test.cu with s2-nvcc and copy it to SD
// as /kaihen/cubin.bin. Parsing lives in programs/common/cubin_launch.h.
// ============================================================================

#define CUBIN_PATH      "sdmc:/kaihen/cubin.bin"
#define CUBIN_MAX_SIZE  (256 * 1024)

#define SASS_OFF_CBANK  0x6000ULL  // constant buffer 0 for cubin kernels


void sass_donor_launch(AppendFn append) {
    char line[256];

    append("  [sd-sass] Bare-metal GA10F compute shader launcher (donor-side)");

    bool nv_inited = false, sync_open = false, gpu_open = false;
    bool slot_ev_open = false, client_reg = false, mapped = false, mem_reg = false, attr_set = false;
    bool err_ev_open = false, err_notifier_set = false, err_fired = false;
    u32 as_fd = 0, ctrl_fd = 0, tsg_fd = 0, ch_fd = 0;
    u8* buf = NULL;
    GsvSync sync = {};
    GsvGpu gpu = {};
    Event slot_ev = {}, err_ev = {};
    u32 slot = 0, vm_id = 0, range_id = 0;
    u8 client = 0;
    u32 syncpt_id = 0;
    size_t code_bytes = 0;
    bool cubin_mode = false;
    u32 pw = 0;
    u64 perm_mode = 0;
    u32 slot_first = 0, slot_last = 0;
    u32 runlist_id = 0;
    u32 matched = 0;
    u32 waited_ms = 0;
    bool done = false;

    // === BODY (all gotos contained in this scope) ===
    {
    __nx_nv_service_type = NvServiceType_Factory;  // -> "nvdrv:t" (donor-accessible)
    Result rc = nvInitialize();
    snprintf(line, sizeof(line), "[sass-poc] nvInitialize()=0x%08x", rc);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;
    nv_inited = true;

    rc = gsvOpenSync(&sync);
    snprintf(line, sizeof(line), "[sass-poc] gsvOpenSync()=0x%08x cap=%u", rc, sync.capacity);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;
    sync_open = true;

    rc = gsvRegisterFrame(2, &perm_mode);
    snprintf(line, sizeof(line), "[sass-poc] gsvRegisterFrame(2)=0x%08x perm=0x%" PRIx64, rc, perm_mode);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;

    rc = gsvOpenGpu(&gpu);
    snprintf(line, sizeof(line), "[sass-poc] gsvOpenGpu()=0x%08x", rc);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;
    gpu_open = true;

    rc = gsvGpuGetSlotRange(&gpu, &slot_first, &slot_last);
    snprintf(line, sizeof(line), "[sass-poc] gsvGpuGetSlotRange()=0x%08x [%u..%u]", rc, slot_first, slot_last);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;
    slot = slot_first;

    rc = gsvGpuCreateSlotEvent(&gpu, slot, &slot_ev, false);
    snprintf(line, sizeof(line), "[sass-poc] gsvGpuCreateSlotEvent(%u)=0x%08x", slot, rc);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;
    slot_ev_open = true;

    rc = gsvGpuOpenWorker(&gpu, slot, &slot_ev);
    snprintf(line, sizeof(line), "[sass-poc] gsvGpuOpenWorker()=0x%08x", rc);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;

    rc = gsvGpuRegisterClient(&gpu, 0x6b76786eULL /* "nxvk" */, &client);
    snprintf(line, sizeof(line), "[sass-poc] gsvGpuRegisterClient()=0x%08x client=%u", rc, client);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;
    client_reg = true;

    rc = gsvGpuCreateVm(&gpu, &vm_id);
    snprintf(line, sizeof(line), "[sass-poc] gsvGpuCreateVm()=0x%08x vm_id=0x%x", rc, vm_id);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;

    GsvGpuVaRange usr_rng[4] = {};
    u32 usr_cnt = 0;
    GsvGpuVaRange gsv_rng = {};
    rc = gsvGpuGetVmUserRanges(&gpu, vm_id, usr_rng, &usr_cnt);
    if (R_SUCCEEDED(rc))
        rc = gsvGpuGetVmGsvRange(&gpu, vm_id, &gsv_rng);
    snprintf(line, sizeof(line), "[sass-poc] vm ranges rc=0x%08x usr_cnt=%u usr0=[0x%" PRIx64 "..0x%" PRIx64 "]",
             rc, usr_cnt, usr_rng[0].first, usr_rng[0].last);
    append(line);
    if (R_FAILED(rc) || usr_cnt == 0)
        goto cleanup;

    rc = gsvRegisterVm(vm_id);
    snprintf(line, sizeof(line), "[sass-poc] gsvRegisterVm(0x%x)=0x%08x", vm_id, rc);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;

    // Open & initialize /dev/nvhost-as-gpu with flags=5 + vm_id (exact OunceVK sequence).
    rc = nvOpen(&as_fd, "/dev/nvhost-as-gpu");
    snprintf(line, sizeof(line), "[sass-poc] nvOpen(as-gpu)=0x%08x fd=%u", rc, as_fd);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;

    {
        struct {
            u32 flags;
            u32 as_fd_or_vm;
            u32 big_page_size;
            u32 pad;
            u64 va_range_start;
            u64 va_range_end;
            u64 va_range_split;
        } as_args = {
            .flags = 5u,
            .as_fd_or_vm = vm_id,
            .big_page_size = 0u,
            .pad = 0u,
            .va_range_start = usr_rng[0].first,
            .va_range_end = usr_rng[0].last + 1ULL,
            .va_range_split = 0ULL,
        };
        rc = nvIoctl(as_fd, 0x40284109u, &as_args);
        snprintf(line, sizeof(line), "[sass-poc] AllocAsEx(0x40284109 flags=5 vm=0x%x)=0x%08x", vm_id, rc);
        append(line);
        if (R_FAILED(rc))
            goto cleanup;
    }

    // Query GR/Compute runlist_id via /dev/nvhost-ctrl-gpu ioctl3 0xc010471f.
    rc = nvOpen(&ctrl_fd, "/dev/nvhost-ctrl-gpu");
    if (R_SUCCEEDED(rc)) {
        struct { u32 bytes; u32 pad0; u64 pad1; } hdr = {};
        u32 eng[64 * 4] = {};
        rc = nvIoctl3(ctrl_fd, 0xc010471fu, &hdr, eng, sizeof(eng));
        bool found_gr = false;
        if (R_SUCCEEDED(rc)) {
            const u32 count = (hdr.bytes <= sizeof(eng)) ? (hdr.bytes / 16u) : 0u;
            for (u32 i = 0; i < count; i++) {
                if (eng[i * 4 + 0] == 0u && eng[i * 4 + 1] == 0u) {
                    runlist_id = eng[i * 4 + 2];
                    found_gr = true;
                }
            }
        }
        snprintf(line, sizeof(line), "[sass-poc] engine_list(0xc010471f)=0x%08x bytes=%u gr_runlist=%u (found=%u)",
                 rc, hdr.bytes, runlist_id, found_gr ? 1u : 0u);
        append(line);
        if (R_FAILED(rc) || !found_gr)
            goto cleanup;
    } else {
        snprintf(line, sizeof(line), "[sass-poc] nvOpen(ctrl-gpu)=0x%08x", rc);
        append(line);
        goto cleanup;
    }

    // Open TSG + GPU channel and bind in exact OunceVK order:
    //   SET_RUNLIST (0x40044820) -> AS_BIND (0x40044101) -> TSG_BIND_EX (0xc018540b)
    rc = nvOpen(&tsg_fd, "/dev/nvhost-tsg-gpu");
    if (R_SUCCEEDED(rc))
        rc = nvOpen(&ch_fd, "/dev/nvhost-gpu");
    snprintf(line, sizeof(line), "[sass-poc] open(tsg/ch)=0x%08x tsg=%u ch=%u", rc, tsg_fd, ch_fd);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;

    rc = nvIoctl(ch_fd, 0x40044820u, &runlist_id);
    snprintf(line, sizeof(line), "[sass-poc] ch SET_RUNLIST(%u)=0x%08x", runlist_id, rc);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;

    rc = nvIoctl(as_fd, 0x40044101u, &ch_fd);
    snprintf(line, sizeof(line), "[sass-poc] as BIND_CHANNEL(%u)=0x%08x", ch_fd, rc);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;

    {
        u32 tsg_bind[6] = { ch_fd, 0, 0, 0, 0, 0 };
        rc = nvIoctl(tsg_fd, 0xc018540bu, tsg_bind);
        snprintf(line, sizeof(line), "[sass-poc] tsg BIND_CHANNEL_EX=0x%08x", rc);
        append(line);
        if (R_FAILED(rc))
            goto cleanup;
    }

    // Channel setup: SETUP_BIND (0xc020481a) -> 0xc010481e -> ALLOC_OBJ_CTX (0xc797)
    // -> error notifier -> SET_TIMEOUT (1000) -> 0xc008481f.
    {
        u32 sb[8] = { 0x800u, 0x8u, 0x2u, 0, 0, 0, 0, 0 };
        rc = nvIoctl(ch_fd, 0xc020481au, sb);
        syncpt_id = sb[3];
        snprintf(line, sizeof(line), "[sass-poc] SETUP_BIND(0xc020481a)=0x%08x syncpt=%u", rc, syncpt_id);
        append(line);
        if (R_FAILED(rc))
            goto cleanup;
    }
    {
        u64 um[2] = {};
        rc = nvIoctl(ch_fd, 0xc010481eu, um);
        snprintf(line, sizeof(line), "[sass-poc] ch_481e=0x%08x w0=0x%" PRIx64, rc, um[0]);
        append(line);
        if (R_FAILED(rc))
            goto cleanup;
    }
    {
        struct { u32 cls; u32 flags; u64 obj_id; } obj = { 0xc797u, 0u, 0xdeadbeefULL };
        rc = nvIoctl(ch_fd, 0xc0104809u, &obj);
        snprintf(line, sizeof(line), "[sass-poc] ALLOC_OBJ_CTX(0xc797)=0x%08x obj=0x%" PRIx64, rc, obj.obj_id);
        append(line);
        if (R_FAILED(rc))
            goto cleanup;
    }

    rc = nvQueryEvent(ch_fd, 7, &err_ev);
    if (R_SUCCEEDED(rc))
        err_ev_open = true;

    // nvservices keeps the error record itself and only tests mem != 0; it takes
    // no nvmap handle (confirmed on console with SASS-POC).
    {
        struct { u64 off; u64 sz; u32 mem; u32 pad; } en = { 0, 0x1000, 1u, 0 };
        rc = nvIoctl(ch_fd, 0xc018480cu, &en);
    }
    err_notifier_set = R_SUCCEEDED(rc);
    snprintf(line, sizeof(line), "[sass-poc] SET_ERROR_NOTIFIER=0x%08x err_event=%u", rc, err_ev_open ? 1u : 0u);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;

    {
        u32 timeout_ms = 1000u;
        rc = nvIoctl(ch_fd, 0x40044803u, &timeout_ms);
        u32 c481f[2] = { 0u, 2u };
        if (R_SUCCEEDED(rc))
            rc = nvIoctl(ch_fd, 0xc008481fu, c481f);
        snprintf(line, sizeof(line), "[sass-poc] timeout+481f=0x%08x", rc);
        append(line);
        if (R_FAILED(rc))
            goto cleanup;
    }

    // Allocate 64 KiB GPU-visible work buffer (PB + QMD + SASS + OUT + IN + SEM)
    // and map it at GPU VA 0x08000000 (uncached for direct CPU<->GPU coherence).
    buf = static_cast<u8*>(memalign(0x1000, SASS_BUF_SIZE));
    if (!buf) {
        snprintf(line, sizeof(line), "[sass-poc] memalign(64K) failed"); append(line);
        goto cleanup;
    }
    memset(buf, 0, SASS_BUF_SIZE);

    rc = sass_svc80((u64)buf, SASS_BUF_SIZE, 0x20u, 0x20u);
    snprintf(line, sizeof(line), "[sass-poc] svc80(set 0x20, buf=%p)=0x%08x", (void*)buf, rc);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;
    attr_set = true;

    rc = gsvGpuRegisterMemory(&gpu, (u64)buf, SASS_BUF_SIZE, client, &range_id);
    snprintf(line, sizeof(line), "[sass-poc] gsvGpuRegisterMemory()=0x%08x range_id=0x%x", rc, range_id);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;
    mem_reg = true;

    {
        const GsvGpuMapping m = {
            .vm_id = vm_id,
            .va = SASS_GPU_BASE,
            .size = SASS_BUF_SIZE,
            .range_id = range_id,
            .range_offset = 0ULL,
            .kind = 0,
            .fallback_kind = 0,
            .gpu_cacheable = false,
            .client = client,
        };
        u8 eff_kind = 0xff;
        rc = gsvGpuMap(&gpu, &m, slot, &eff_kind);
        if (R_SUCCEEDED(rc))
            rc = eventWait(&slot_ev, 5000000000ULL);
        snprintf(line, sizeof(line), "[sass-poc] gsvGpuMap(va=0x%08" PRIx64 ")=0x%08x kind=%u",
                 (u64)SASS_GPU_BASE, rc, eff_kind);
        append(line);
        if (R_FAILED(rc))
            goto cleanup;
        mapped = true;
    }

    // Populate Input, Output (sentinel 0xDEADBEEF), Semaphore (0), SASS shader, QMD v3.0, and Pushbuffer.
    u32* pb   = (u32*)(void*)(buf + SASS_OFF_PB);
    u32* qmd  = (u32*)(void*)(buf + SASS_OFF_QMD);
    u64* code = (u64*)(void*)(buf + SASS_OFF_CODE);
    u32* out  = (u32*)(void*)(buf + SASS_OFF_OUT);
    u32* in   = (u32*)(void*)(buf + SASS_OFF_IN);
    volatile u32* sem = (volatile u32*)(void*)(buf + SASS_OFF_SEM);

    for (u32 t = 0; t < SASS_NUM_THREADS; t++) {
        in[t]  = 0x10000000u + t * 0x00010001u;
        out[t] = 0xDEADBEEFu;
    }
    sem[0] = 0u;

    const u64 qmd_va  = SASS_GPU_BASE + SASS_OFF_QMD;
    const u64 code_va = SASS_GPU_BASE + SASS_OFF_CODE;
    const u64 out_va  = SASS_GPU_BASE + SASS_OFF_OUT;
    const u64 in_va   = SASS_GPU_BASE + SASS_OFF_IN;
    const u64 sem_va  = SASS_GPU_BASE + SASS_OFF_SEM;

    // CUBIN LOADER: if /kaihen/cubin.bin exists, load and launch it instead
    // of the hand-assembled shader. Falls back to the POC kernel on failure.
    CubinInfo cub = {};
    {
        FILE* cf = fopen(CUBIN_PATH, "rb");
        if (cf) {
            static u8 cub_data[CUBIN_MAX_SIZE];
            const size_t csize = fread(cub_data, 1, CUBIN_MAX_SIZE, cf);
            fclose(cf);
            if (cubin_parse(cub_data, csize, SASS_OFF_OUT - SASS_OFF_CODE, &cub) &&
                cubin_fill_params(&cub, buf + SASS_OFF_CBANK, in_va, out_va,
                                  SASS_MAGIC_ADD, SASS_NUM_THREADS)) {
                cubin_mode = true;
                code_bytes = cub.text_size;
                memcpy(code, cub.text, cub.text_size);
                snprintf(line, sizeof(line),
                         "[sass-poc] CUBIN loaded: %s (%zu B, %zu bundles, %u params)",
                         CUBIN_PATH, code_bytes, code_bytes / 16, cub.param_count);
                append(line);
            } else {
                snprintf(line, sizeof(line), "[sass-poc] cubin rejected (need one kaihen_test-style kernel, <= 4 KiB), using POC shader"); append(line);
            }
        }
    }
    if (!cubin_mode) {
        code_bytes = emit_custom_sm86_shader(code, (u32)in_va, (u32)out_va);
    }

    if (cubin_mode) {
        build_ampere_qmd_v3(qmd, code_va, 1u, SASS_NUM_THREADS, cub.reg_count);
        const u64 cbank_va = SASS_GPU_BASE + SASS_OFF_CBANK;
        cubin_qmd_bind_cb0(qmd, cbank_va, CUBIN_CBANK_SIZE);
        snprintf(line, sizeof(line),
                 "[sass-poc] QMD CB0: va=0x%08llx size=0x%x params=%u@0x%x regs=%u",
                 (unsigned long long)cbank_va, CUBIN_CBANK_SIZE, cub.param_count,
                 cub.param_base, cub.reg_count);
        append(line);
    } else {
        build_ampere_qmd_v3(qmd, code_va, 1u, SASS_NUM_THREADS, 16u);
    }

    // Minimal AMPERE_COMPUTE_B (0xC7C0) pushbuffer (matches nvk_push_dispatch_state_init + nvk_CmdDispatchBase):
    pb[pw++] = pb_incr(1, 0x0000, 1);  pb[pw++] = 0x0000c7c0u;         // SET_OBJECT = AMPERE_COMPUTE_B
    pb[pw++] = pb_incr(1, 0x02a0, 2);  pb[pw++] = 0x00000000u;         // SHARED_MEM_WINDOW_A
                                       pb[pw++] = 0xfe000000u;         // SHARED_MEM_WINDOW_B
    pb[pw++] = pb_incr(1, 0x07b0, 2);  pb[pw++] = 0x00000000u;         // LOCAL_MEM_WINDOW_A
                                       pb[pw++] = 0xff000000u;         // LOCAL_MEM_WINDOW_B
    pb[pw++] = pb_incr(1, 0x0310, 1);  pb[pw++] = 0x00000806u;         // SET_SPA_VERSION = SM 8.6
    pb[pw++] = pb_immd(1, 0x1698, 0x1011);                             // INVALIDATE_SHADER_CACHES_NO_WFI: code, data, constants
    pb[pw++] = pb_incr(1, 0x02b4, 1);  pb[pw++] = (u32)(qmd_va >> 8);  // SEND_PCAS_A
    pb[pw++] = pb_immd(1, 0x02c0, 3);                                  // SEND_SIGNALING_PCAS2_B = 3
    // The semaphore must not fire before the shader has finished and its
    // writes are visible (same two methods NVK uses for a compute barrier).
    pb[pw++] = pb_immd(1, 0x0110, 0);                                  // WAIT_FOR_IDLE
    pb[pw++] = pb_immd(1, 0x021c, 0x14);                               // INVALIDATE_SHADER_CACHES: DATA | FLUSH_DATA
    pb[pw++] = pb_incr(1, 0x1b00, 4);  pb[pw++] = (u32)(sem_va >> 32); // REPORT_SEMAPHORE_A
                                       pb[pw++] = (u32)sem_va;         // REPORT_SEMAPHORE_B
                                       pb[pw++] = SASS_SEM_DONE;       // REPORT_SEMAPHORE_C
                                       pb[pw++] = 0x00000000u;         // REPORT_SEMAPHORE_D (RELEASE, flush enabled)

    sass_dmb_flush(buf, SASS_BUF_SIZE);
    snprintf(line, sizeof(line),
             "[sass-poc] built: shader=%zuB (%u insns) pb=%u dwords -> KICKOFF!",
             code_bytes, (u32)(code_bytes / 16u), pw);
    append(line);

    // Submit GPFIFO via nvIoctl2(ch_fd, 0xc018481b, hdr, entry, 8).
    struct {
        u64 gpfifo;
        u32 num_entries;
        u32 flags;
        u32 fence_id;
        u32 fence_val;
    } kickoff = {
        .gpfifo = 0ULL,
        .num_entries = 1u,
        .flags = 0x6u, // FENCE_GET | HW_FORMAT, as OunceVK submits
        .fence_id = 0u,
        .fence_val = 0u,
    };
    u32 gpfifo_entry[2] = {
        (u32)(SASS_GPU_BASE & 0xfffffffcu),
        (u32)((SASS_GPU_BASE >> 32) & 0xffu) | (1u << 9) | (pw << 10),
    };
    rc = nvIoctl2(ch_fd, 0xc018481bu, &kickoff, gpfifo_entry, sizeof(gpfifo_entry));
    snprintf(line, sizeof(line),
             "[sass-poc] KICKOFF(0xc018481b)=0x%08x fence=(id=%u val=%u)",
             rc, kickoff.fence_id, kickoff.fence_val);
    append(line);
    if (R_FAILED(rc))
        goto cleanup;

    // Wait up to 2 s for GPU semaphore release (checking error notifier if stalled).
    for (u32 i = 0; i < 200; i++) {
        sass_dmb_flush((void*)(buf + SASS_OFF_SEM), 0x1000);
        if (sem[0] == SASS_SEM_DONE) {
            done = true;
            break;
        }
        if (err_ev_open && R_SUCCEEDED(eventWait(&err_ev, 0))) {
            err_fired = true;
            break;
        }
        svcSleepThread(10000000ULL);
        waited_ms += 10;
    }

    sass_dmb_flush((void*)(buf + SASS_OFF_OUT), 0x1000);
    snprintf(line, sizeof(line), "[sass-poc] wait: sem=0x%08x (want 0x%08x) done=%u waited=%ums",
             sem[0], SASS_SEM_DONE, done ? 1u : 0u, waited_ms);
    append(line);

    // A shader fault can arrive after the semaphore.
    if (!err_fired)
        err_fired = err_ev_open && R_SUCCEEDED(eventWait(&err_ev, 100000000ULL));
    snprintf(line, sizeof(line), "[sass-poc] channel error event=%u", err_fired ? 1u : 0u);
    append(line);

    for (u32 t = 0; t < SASS_NUM_THREADS; t++) {
        const u32 want = in[t] + SASS_MAGIC_ADD + t;
        if (out[t] == want)
            matched++;
    }
    snprintf(line, sizeof(line),
             "[sass-poc] VERDICT: %u/%u threads MATCHED! out[0]=0x%08x (want 0x%08x) out[1]=0x%08x out[31]=0x%08x",
             matched, SASS_NUM_THREADS,
             out[0], in[0] + SASS_MAGIC_ADD,
             out[1], out[31]);
    append(line);
    } // end BODY

cleanup:
    // Close the channel before unmapping, so the GPU can no longer be using the buffer.
    if (err_notifier_set) {
        struct { u64 off; u64 sz; u32 mem; u32 pad; } en = {};
        nvIoctl(ch_fd, 0xc018480cu, &en);
    }
    if (ch_fd) nvClose(ch_fd);
    if (tsg_fd) nvClose(tsg_fd);
    if (mapped)
        mapped = R_FAILED(gsvGpuUnmap(&gpu, vm_id, SASS_GPU_BASE, SASS_BUF_SIZE, slot)) ||
                 R_FAILED(eventWait(&slot_ev, 2000000000ULL));
    if (mem_reg && !mapped)
        mem_reg = R_FAILED(gsvGpuUnregisterMemory(&gpu, range_id, slot)) ||
                  R_FAILED(eventWait(&slot_ev, 2000000000ULL));
    if (as_fd) nvClose(as_fd);
    if (ctrl_fd) nvClose(ctrl_fd);
    if (err_ev_open) eventClose(&err_ev);
    if (client_reg && !mem_reg) gsvGpuReleaseClient(&gpu, client);
    if (slot_ev_open) eventClose(&slot_ev);
    if (gpu_open) gsvGpuClose(&gpu);
    if (sync_open) gsvSyncClose(&sync);
    if (nv_inited) nvExit();
    // If the pages are still registered the GPU side references them: leak them.
    if (buf && !mem_reg) {
        if (attr_set) {
            for (u32 i = 0; i < 50; i++) {
                if (R_SUCCEEDED(sass_svc80((u64)buf, SASS_BUF_SIZE, 0x20u, 0x0u)))
                    break;
                svcSleepThread(10000000ULL);
            }
        }
        MemoryInfo mi = {};
        u32 pi = 0;
        if (R_SUCCEEDED(svcQueryMemory(&mi, &pi, (u64)buf)) && mi.attr == 0)
            free(buf);
    }
    append("  [sd-sass] done");
}

// (sass_donor_launch is defined above in the file)

namespace nvgpu_audit {
void sass_donor_launch(AppendFn append) {
    ::sass_donor_launch(append);
}
} // namespace nvgpu_audit
