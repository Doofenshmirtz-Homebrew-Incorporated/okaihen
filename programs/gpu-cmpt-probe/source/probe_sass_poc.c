// SPDX-License-Identifier: MIT
// Bare-metal Switch 2 GA10F (Ampere SM 8.6) custom compute shader POC.
// Zero Vulkan / GLES — submits our own hand-assembled 128-bit SM 8.6 SASS
// compute kernel directly through:
//   GSV1 (gsvOpenSync / the console's borrowed GsvGpu / gsvGpuCreateVm /
//         gsvRegisterVm / gsvGpuRegisterMemory / gsvGpuMap)
//   + delegated nvservices (/dev/nvhost-as-gpu, /dev/nvhost-tsg-gpu,
//                           /dev/nvhost-gpu, /dev/nvhost-ctrl-gpu, /dev/nvmap)
//   + raw AMPERE_COMPUTE_B (0xC7C0) QMD v3.0 + GPFIFO kickoff (0xc018481b).
//
// Every ioctl, QMD v3.0 bitfield, pushbuffer method, and 128-bit SM 8.6 SASS
// instruction was verified against OunceVK (libounce / Mesa NVK/NAK) and live
// Switch 2 hardware captures (gpupool-full-33e9.bin & gpupool-full-5628.bin).
#include "probe_common.h"

#include <switch.h>
#include <switch2/services/gsv.h>

#include <inttypes.h>
#include <malloc.h>
#include <stdio.h>
#include <string.h>

#include "../../common/cubin_launch.h"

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

// ============================================================================
// SASS-GSV (2026-12-25): launcher-side compute launch on the PROVEN gpuk:gsv
// KGsv ladder. The libounce gsv application API refuses privileged GPU access
// for a synthetic homebrew client (gsvRegisterFrame(1/2) and gsvOpenGpu all
// 0x000200f3 from the gsv server), so the address space is created by the
// native gpuk:gsv ladder — root cmd 1 -> KGsv26 factory (mode=1, profile=2,
// 256 KiB donation) -> Main33 -> as_handle, Main201/202 VA partitions,
// KGsv24 class-4 alias — the exact path that wrote a live GA10F GMMU v2 PTE
// on 2026-12-25. The work buffer is mapped with KGsv101 + KGsv12 + KGsv211.
// The channel/QMD/GPFIFO code is the proven probe_sass_poc sequence, with
// AllocAsEx attaching the REAL Main33 as_handle instead of a gsvCreateVm id
// (GMMU-GSV phase 4, the previously untested selector).
// ============================================================================
void probe_sass_gsv(Service* hen, Service* sm_proxy, FILE* f) {
    (void)hen;
    char line[256];

    probe_log_line(f, "[sass-gsv] gpuk:gsv KGsv ladder + KGsv211 map + 0xC7C0 QMD v3.0 + GPFIFO (launcher-side)");

    Handle root_h = INVALID_HANDLE;
    TipcService root_t = {}, kgsv = {}, main_session = {};
    bool kgsv_open = false, main_open = false;
    TransferMemory don = {};
    u32 ctx_token = 0, as_handle = 0, alias = 0;
    struct { u64 start; u64 end; } usr_rng = {}, gsv_rng = {};

    bool nv_inited = false;
    u32 as_fd = 0, ctrl_fd = 0, tsg_fd = 0, ch_fd = 0, nvmap_fd = 0;
    u32 err_nvmap_id = 0;
    u8* buf = NULL;
    u8* err_buf = NULL;
    bool attr_set = false, buf_mapped = false;
    u32 mem_tok = 0;
    Handle gsv_ev = INVALID_HANDLE;
    u8 raw211[64] = {};
    u64 gpu_base = 0;

    Result rc = 0;

    /* The KGsv26 context key must be our ARUID. nvservices' AllocAsEx looks the
     * context up with KGsv21(client key), and GSV1 cmd 1402 supplies the ARUID
     * that gsvInitialize sent it as that key. */
    const u64 ctx_key = appletGetAppletResourceUserId();
    snprintf(line, sizeof(line), "[sass-gsv] ctx key = ARUID = 0x%llx",
             (unsigned long long)ctx_key);
    probe_log_line(f, line);
    if (ctx_key == 0) {
        probe_log_line(f, "[sass-gsv] no ARUID (applet not initialized?); stopping");
        return;
    }

    // ---- Phase A: gpuk:gsv KGsv ladder (mode=1, profile=2, 0x40000 donation).
    rc = probe_open_via_proxy(sm_proxy, "gpuk:gsv", &root_h);
    snprintf(line, sizeof(line), "[sass-gsv] open('gpuk:gsv')=0x%08x h=0x%x", rc, root_h);
    probe_log_line(f, line);
    if (R_FAILED(rc) || root_h == INVALID_HANDLE)
        return;

    tipcCreate(&root_t, root_h);
    const u32 caller_id = 0x4b414901u;
    rc = tipcDispatchIn(&root_t, 1, caller_id,
        .in_num_handles = 1,
        .in_handles = { CUR_PROCESS_HANDLE },
        .out_num_objects = 1, .out_objects = &kgsv);
    tipcClose(&root_t);
    snprintf(line, sizeof(line), "[sass-gsv] root cmd1(0x4b414901)=0x%08x kgsv=0x%x",
             rc, kgsv.session);
    probe_log_line(f, line);
    if (R_FAILED(rc) || kgsv.session == INVALID_HANDLE || kgsv.session == 0)
        return;
    kgsv_open = true;

    const u32 kDonSize = 0x40000u;
    rc = tmemCreate(&don, kDonSize, Perm_None);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof(line), "[sass-gsv] tmemCreate(0x%x)=0x%08x", kDonSize, rc);
        probe_log_line(f, line);
        goto cleanup;
    }

    {
        u8 raw26[32] = {};
        const u32 mode = 1u;
        const u64 profile = 2ULL;
        const u64 size = (u64)kDonSize;
        memcpy(raw26 + 0x00, &ctx_key, 8);
        memcpy(raw26 + 0x08, &mode, 4);
        memcpy(raw26 + 0x0c, &profile, 8);
        raw26[0x14] = 0; /* claim */
        memcpy(raw26 + 0x18, &size, 8);
        Handle out_h[2] = { INVALID_HANDLE, INVALID_HANDLE };
        u32 token = 0;
        rc = tipcDispatchInOut(&kgsv, 26, raw26, token,
            .in_num_handles = 2,
            .in_handles = { CUR_PROCESS_HANDLE, don.handle },
            .out_handle_attrs = { SfOutHandleAttr_HipcMove,
                                  SfOutHandleAttr_HipcMove },
            .out_handles = out_h);
        tmemCloseHandle(&don);
        const Handle mainh = out_h[0];
        const Handle evh = out_h[1];
        if (evh != INVALID_HANDLE && evh != 0)
            svcCloseHandle(evh);
        snprintf(line, sizeof(line),
                 "[sass-gsv] KGsv26(mode=1 prof=2)=0x%08x mainh=0x%x token=0x%x",
                 rc, mainh, token);
        probe_log_line(f, line);
        if (rc == 0x200f3u)
            probe_log_line(f, "[sass-gsv] our ARUID already has a context (the console's); use SASS-POC, which borrows it");
        if (R_FAILED(rc) || mainh == INVALID_HANDLE || mainh == 0)
            goto cleanup;
        tipcCreate(&main_session, mainh);
        main_open = true;
        ctx_token = token;
    }

    {
        u32 zero_in = 0;
        rc = tipcDispatchInOut(&main_session, 33, zero_in, as_handle);
        snprintf(line, sizeof(line), "[sass-gsv] Main33(0)=0x%08x as_handle=0x%x", rc, as_handle);
        probe_log_line(f, line);
        if (R_FAILED(rc) || as_handle == 0)
            goto cleanup;
    }

    {
        Result r201 = tipcDispatchInOut(&main_session, 201, as_handle, usr_rng);
        Result r202 = tipcDispatchInOut(&main_session, 202, as_handle, gsv_rng);
        snprintf(line, sizeof(line),
                 "[sass-gsv] Main201=0x%08x usr=[0x%010llx..0x%010llx] Main202=0x%08x gsv=[0x%010llx..0x%010llx]",
                 r201, (unsigned long long)usr_rng.start, (unsigned long long)usr_rng.end,
                 r202, (unsigned long long)gsv_rng.start, (unsigned long long)gsv_rng.end);
        probe_log_line(f, line);
    }

    {
        struct { u32 ctx; u32 as_h; } reg_in = { ctx_token, as_handle };
        rc = tipcDispatchInOut(&kgsv, 24, reg_in, alias);
        snprintf(line, sizeof(line), "[sass-gsv] KGsv24(ctx=0x%x as=0x%x)=0x%08x alias=0x%x",
                 ctx_token, as_handle, rc, alias);
        probe_log_line(f, line);
        if (R_FAILED(rc) || alias == 0)
            goto cleanup;
    }

    // ---- Phase B: nv session (launcher-proven) + as-gpu attach + channels.
    rc = nvInitialize();
    snprintf(line, sizeof(line), "[sass-gsv] nvInitialize()=0x%08x", rc);
    probe_log_line(f, line);
    if (R_FAILED(rc))
        goto cleanup;
    nv_inited = true;

    rc = nvOpen(&as_fd, "/dev/nvhost-as-gpu");
    snprintf(line, sizeof(line), "[sass-gsv] nvOpen(as-gpu)=0x%08x fd=%u", rc, as_fd);
    probe_log_line(f, line);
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
            .as_fd_or_vm = as_handle,
            .big_page_size = 0u,
            .pad = 0u,
            .va_range_start = usr_rng.start,
            .va_range_end = usr_rng.end + 1ULL,
            .va_range_split = 0ULL,
        };
        rc = nvIoctl(as_fd, 0x40284109u, &as_args);
        snprintf(line, sizeof(line),
                 "[sass-gsv] AllocAsEx(flags=5 as=0x%x)=0x%08x", as_handle, rc);
        probe_log_line(f, line);
        if (R_FAILED(rc)) {
            /* Fallback: gmmu_donor mode-21 shape (as_handle@+4, bps@+8 only). */
            u32 irec[10] = {};
            irec[1] = as_handle;
            rc = nvIoctl(as_fd, 0x40284109u, irec);
            snprintf(line, sizeof(line),
                     "[sass-gsv] AllocAsEx(alt as=0x%x)=0x%08x", as_handle, rc);
            probe_log_line(f, line);
        }
        if (R_FAILED(rc)) {
            /* Does the key resolve to our context, and does GSV1 want the VM
             * registered first (as probe_sass_poc does)? */
            u32 tok21 = 0;
            Result r21 = tipcDispatchInOut(&kgsv, 21, ctx_key, tok21);
            Result rreg = gsvRegisterVm(as_handle);
            snprintf(line, sizeof(line),
                     "[sass-gsv] diag: KGsv21(key)=0x%08x tok=0x%x (own 0x%x) gsvRegisterVm=0x%08x",
                     r21, tok21, ctx_token, rreg);
            probe_log_line(f, line);
            if (R_SUCCEEDED(rreg)) {
                rc = nvIoctl(as_fd, 0x40284109u, &as_args);
                snprintf(line, sizeof(line), "[sass-gsv] AllocAsEx(after RegisterVm)=0x%08x", rc);
                probe_log_line(f, line);
            }
        }
        if (R_FAILED(rc))
            goto cleanup;
    }

    {
        u32 runlist_id = 0;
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
            snprintf(line, sizeof(line),
                     "[sass-gsv] engine_list=0x%08x gr_runlist=%u found=%u",
                     rc, runlist_id, found_gr ? 1u : 0u);
            probe_log_line(f, line);
            if (R_FAILED(rc) || !found_gr)
                goto cleanup;
        } else {
            snprintf(line, sizeof(line), "[sass-gsv] nvOpen(ctrl-gpu)=0x%08x", rc);
            probe_log_line(f, line);
            goto cleanup;
        }

        rc = nvOpen(&tsg_fd, "/dev/nvhost-tsg-gpu");
        if (R_SUCCEEDED(rc))
            rc = nvOpen(&ch_fd, "/dev/nvhost-gpu");
        snprintf(line, sizeof(line), "[sass-gsv] open(tsg/ch)=0x%08x tsg=%u ch=%u",
                 rc, tsg_fd, ch_fd);
        probe_log_line(f, line);
        if (R_FAILED(rc))
            goto cleanup;

        rc = nvIoctl(ch_fd, 0x40044820u, &runlist_id);
        snprintf(line, sizeof(line), "[sass-gsv] ch SET_RUNLIST(%u)=0x%08x", runlist_id, rc);
        probe_log_line(f, line);
        if (R_FAILED(rc))
            goto cleanup;

        rc = nvIoctl(as_fd, 0x40044101u, &ch_fd);
        snprintf(line, sizeof(line), "[sass-gsv] as BIND_CHANNEL(%u)=0x%08x", ch_fd, rc);
        probe_log_line(f, line);
        if (R_FAILED(rc))
            goto cleanup;

        {
            u32 tsg_bind[6] = { ch_fd, 0, 0, 0, 0, 0 };
            rc = nvIoctl(tsg_fd, 0xc018540bu, tsg_bind);
            snprintf(line, sizeof(line), "[sass-gsv] tsg BIND_CHANNEL_EX=0x%08x", rc);
            probe_log_line(f, line);
            if (R_FAILED(rc))
                goto cleanup;
        }

        {
            u32 sb[8] = { 0x800u, 0x8u, 0x2u, 0, 0, 0, 0, 0 };
            rc = nvIoctl(ch_fd, 0xc020481au, sb);
            snprintf(line, sizeof(line), "[sass-gsv] SETUP_BIND=0x%08x syncpt=%u", rc, sb[3]);
            probe_log_line(f, line);
            if (R_FAILED(rc))
                goto cleanup;
        }
        {
            u64 um[2] = {};
            rc = nvIoctl(ch_fd, 0xc010481eu, um);
            snprintf(line, sizeof(line), "[sass-gsv] ch_481e=0x%08x", rc);
            probe_log_line(f, line);
            if (R_FAILED(rc))
                goto cleanup;
        }
        {
            struct { u32 cls; u32 flags; u64 obj_id; } obj = { 0xc797u, 0u, 0xdeadbeefULL };
            rc = nvIoctl(ch_fd, 0xc0104809u, &obj);
            snprintf(line, sizeof(line), "[sass-gsv] ALLOC_OBJ_CTX(0xc797)=0x%08x", rc);
            probe_log_line(f, line);
            if (R_FAILED(rc))
                goto cleanup;
        }

        /* Error notifier (nvmap-backed). */
        err_buf = (u8*)memalign(0x1000, 0x1000);
        if (!err_buf)
            goto cleanup;
        memset(err_buf, 0, 0x1000);
        rc = nvOpen(&nvmap_fd, "/dev/nvmap");
        if (R_SUCCEEDED(rc)) {
            u32 cr[2] = { 0x1000u, 0u };
            rc = nvIoctl(nvmap_fd, 0xc0080101u, cr);
            if (R_SUCCEEDED(rc)) {
                err_nvmap_id = cr[1];
                u32 al[8] = { err_nvmap_id, 0, 1, 0x1000u, 0, 0, 0, 0 };
                *(u64*)(void*)(al + 6) = (u64)err_buf;
                rc = nvIoctl(nvmap_fd, 0xc0200104u, al);
            }
        }
        if (R_SUCCEEDED(rc) && err_nvmap_id != 0) {
            struct { u64 off; u64 sz; u32 mem; u32 pad; } en = { 0, 0x1000, err_nvmap_id, 0 };
            rc = nvIoctl(ch_fd, 0xc018480cu, &en);
        }
        snprintf(line, sizeof(line), "[sass-gsv] SET_ERROR_NOTIFIER=0x%08x id=0x%x", rc, err_nvmap_id);
        probe_log_line(f, line);
        if (R_FAILED(rc))
            goto cleanup;

        {
            u32 timeout_ms = 1000u;
            rc = nvIoctl(ch_fd, 0x40044803u, &timeout_ms);
            u32 c481f[2] = { 0u, 2u };
            if (R_SUCCEEDED(rc))
                rc = nvIoctl(ch_fd, 0xc008481fu, c481f);
            snprintf(line, sizeof(line), "[sass-gsv] timeout+481f=0x%08x", rc);
            probe_log_line(f, line);
            if (R_FAILED(rc))
                goto cleanup;
        }
    }

    // ---- Phase C: work buffer + KGsv101/KGsv12/KGsv211 mapping.
    buf = (u8*)memalign(0x1000, SASS_BUF_SIZE);
    if (!buf) {
        probe_log_line(f, "[sass-gsv] memalign(64K) failed");
        goto cleanup;
    }
    memset(buf, 0, SASS_BUF_SIZE);

    rc = sass_svc80((u64)buf, SASS_BUF_SIZE, 0x20u, 0x20u);
    snprintf(line, sizeof(line), "[sass-gsv] svc80(set 0x20, buf=%p)=0x%08x", (void*)buf, rc);
    probe_log_line(f, line);
    if (R_FAILED(rc))
        goto cleanup;
    attr_set = true;

    {
        u8 raw101[24] = {};
        const u64 cpu_s = (u64)buf;
        const u64 cpu_e = cpu_s + SASS_BUF_SIZE - 1ULL;
        memcpy(raw101 + 0x00, &cpu_s, 8);
        memcpy(raw101 + 0x08, &cpu_e, 8);
        raw101[0x10] = 0; /* checked_boolean */
        raw101[0x14] = 0; /* device */
        rc = tipcDispatchInOut(&kgsv, 101, raw101, mem_tok);
        snprintf(line, sizeof(line), "[sass-gsv] KGsv101(buf 64K)=0x%08x mem_tok=0x%x", rc, mem_tok);
        probe_log_line(f, line);
        if (R_FAILED(rc) || mem_tok == 0)
            goto cleanup;
    }

    {
        u32 ev_idx = 0;
        rc = tipcDispatchIn(&kgsv, 12, ev_idx,
            .out_handle_attrs = { SfOutHandleAttr_HipcMove },
            .out_handles = &gsv_ev);
        snprintf(line, sizeof(line), "[sass-gsv] KGsv12(ev=0)=0x%08x h=0x%x", rc, gsv_ev);
        probe_log_line(f, line);
        if (R_FAILED(rc) || gsv_ev == INVALID_HANDLE || gsv_ev == 0)
            goto cleanup;
    }

    /* GPU VA: usr partition first (32-bit addressing keeps the hand-assembled
     * shader valid); fall back to the gsv partition (64-bit — cubin only). */
    {
        u64 cand[2] = { usr_rng.start, gsv_rng.start };
        for (u32 i = 0; i < 2u && !buf_mapped; i++) {
            const u64 gpu_s = cand[i];
            const u64 gpu_e = gpu_s + SASS_BUF_SIZE - 1ULL;
            memset(raw211, 0, sizeof(raw211));
            memcpy(raw211 + 0x00, &alias, 4);
            memcpy(raw211 + 0x04, &gpu_s, 8);
            memcpy(raw211 + 0x0c, &gpu_e, 8);
            memcpy(raw211 + 0x14, &mem_tok, 4);
            raw211[0x20] = 1; /* permission RW */
            raw211[0x24] = 1; /* cache */
            raw211[0x38] = 1; /* completion */
            /* ev_idx@0x3c = 0 */
            u8 eff_kind = 0xff;
            rc = tipcDispatchInOut(&kgsv, 211, raw211, eff_kind);
            snprintf(line, sizeof(line),
                     "[sass-gsv] KGsv211(gpu=0x%010llx)=0x%08x eff_kind=0x%x",
                     (unsigned long long)gpu_s, rc, eff_kind & 0xffu);
            probe_log_line(f, line);
            if (R_SUCCEEDED(rc)) {
                buf_mapped = true;
                gpu_base = gpu_s;
                if (gsv_ev != INVALID_HANDLE && gsv_ev != 0) {
                    s32 widx = -1;
                    Result wr = svcWaitSynchronization(&widx, &gsv_ev, 1, 2000000000ULL);
                    snprintf(line, sizeof(line), "[sass-gsv] KGsv211 completion wait=0x%08x", wr);
                    probe_log_line(f, line);
                }
            }
        }
        if (!buf_mapped)
            goto cleanup;
        snprintf(line, sizeof(line), "[sass-gsv] MAPPED: cpu=%p -> gpu_va=0x%010llx (64K)",
                 (void*)buf, (unsigned long long)gpu_base);
        probe_log_line(f, line);
    }

    // ---- Phase D: populate + QMD + pushbuffer + kickoff + poll (POC code).
    {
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

        const u64 qmd_va  = gpu_base + SASS_OFF_QMD;
        const u64 code_va = gpu_base + SASS_OFF_CODE;
        const u64 out_va  = gpu_base + SASS_OFF_OUT;
        const u64 in_va   = gpu_base + SASS_OFF_IN;
        const u64 sem_va  = gpu_base + SASS_OFF_SEM;

        /* CUBIN LOADER (same API as probe_sass_poc: ../common/cubin_launch.h). */
        size_t code_bytes = 0;
        CubinInfo cub = {};
        bool cubin_mode = false;
        {
            FILE* cf = fopen(CUBIN_PATH, "rb");
            if (cf) {
                static u8 cub_data[CUBIN_MAX_SIZE];
                const size_t csize = fread(cub_data, 1, CUBIN_MAX_SIZE, cf);
                fclose(cf);
                u8* bank = (u8*)(void*)(buf + SASS_OFF_CBANK);
                if (csize > 64 &&
                    cubin_parse(cub_data, csize, NULL, SASS_OFF_OUT - SASS_OFF_CODE, &cub) &&
                    cubin_fill_params(&cub, bank, in_va, out_va,
                                      SASS_MAGIC_ADD, SASS_NUM_THREADS)) {
                    cubin_mode = true;
                    code_bytes = cub.text_size;
                    memcpy(code, cub.text, cub.text_size);
                    snprintf(line, sizeof(line),
                             "[sass-gsv] CUBIN loaded: %s (%zu B, %zu bundles, %u params)",
                             CUBIN_PATH, code_bytes, code_bytes / 16, cub.param_count);
                    probe_log_line(f, line);
                } else {
                    probe_log_line(f, "[sass-gsv] cubin rejected (need one kaihen_test-style kernel, <= 4 KiB; use CUBIN-RUN for others), using POC shader");
                }
            }
        }

        /* The hand-assembled shader embeds 32-bit addresses; on a 64-bit gsv
         * partition VA it is invalid — require the cubin there. */
        const bool va32 = (gpu_base <= 0xffffffffULL);
        if (!va32 && !cubin_mode) {
            probe_log_line(f, "[sass-gsv] 64-bit gsv VA + hand-assembled 32-bit shader: launch skipped (cubin required)");
        } else {
            if (cubin_mode) {
                code_bytes = cub.text_size;
                build_ampere_qmd_v3(qmd, code_va, 1u, SASS_NUM_THREADS, cub.reg_count);
                const u64 cbank_va = gpu_base + SASS_OFF_CBANK;
                cubin_qmd_bind_cb0(qmd, cbank_va, CUBIN_CBANK_SIZE);
                snprintf(line, sizeof(line),
                         "[sass-gsv] QMD CB0: va=0x%010llx size=0x%x params=%u@0x%x regs=%u",
                         (unsigned long long)cbank_va, CUBIN_CBANK_SIZE, cub.param_count,
                         cub.param_base, cub.reg_count);
                probe_log_line(f, line);
            } else {
                code_bytes = emit_custom_sm86_shader(code, (u32)in_va, (u32)out_va);
                build_ampere_qmd_v3(qmd, code_va, 1u, SASS_NUM_THREADS, 16u);
            }

            u32 pw = 0;
            pb[pw++] = pb_incr(1, 0x0000, 1);  pb[pw++] = 0x0000c7c0u;
            pb[pw++] = pb_incr(1, 0x02a0, 2);  pb[pw++] = 0x00000000u;
                                               pb[pw++] = 0xfe000000u;
            pb[pw++] = pb_incr(1, 0x07b0, 2);  pb[pw++] = 0x00000000u;
                                               pb[pw++] = 0xff000000u;
            pb[pw++] = pb_incr(1, 0x0310, 1);  pb[pw++] = 0x00000806u;
            pb[pw++] = pb_incr(1, 0x02b4, 1);  pb[pw++] = (u32)(qmd_va >> 8);
            pb[pw++] = pb_immd(1, 0x02c0, 3);
            pb[pw++] = pb_incr(1, 0x1b00, 4);  pb[pw++] = (u32)(sem_va >> 32);
                                               pb[pw++] = (u32)sem_va;
                                               pb[pw++] = SASS_SEM_DONE;
                                               pb[pw++] = 0x00000004u;

            sass_dmb_flush(buf, SASS_BUF_SIZE);
            snprintf(line, sizeof(line),
                     "[sass-gsv] built: shader=%zuB (%u insns) pb=%u dwords -> KICKOFF!",
                     code_bytes, (u32)(code_bytes / 16u), pw);
            probe_log_line(f, line);

            struct {
                u64 gpfifo;
                u32 num_entries;
                u32 flags;
                u32 fence_id;
                u32 fence_val;
            } kickoff = {
                .gpfifo = 0ULL,
                .num_entries = 1u,
                .flags = 0x104u,
                .fence_id = 0u,
                .fence_val = 0u,
            };
            u32 gpfifo_entry[2] = {
                (u32)(gpu_base & 0xfffffffcu),
                (u32)((gpu_base >> 32) & 0xffu) | (1u << 9) | (pw << 10),
            };
            rc = nvIoctl2(ch_fd, 0xc018481bu, &kickoff, gpfifo_entry, sizeof(gpfifo_entry));
            snprintf(line, sizeof(line),
                     "[sass-gsv] KICKOFF(0xc018481b)=0x%08x fence=(id=%u val=%u)",
                     rc, kickoff.fence_id, kickoff.fence_val);
            probe_log_line(f, line);
            if (R_FAILED(rc))
                goto cleanup;

            bool done = false;
            u32 waited_ms = 0;
            for (u32 i = 0; i < 200; i++) {
                sass_dmb_flush((void*)(buf + SASS_OFF_SEM), 0x1000);
                if (sem[0] == SASS_SEM_DONE) {
                    done = true;
                    break;
                }
                svcSleepThread(10000000ULL);
                waited_ms += 10;
            }

            sass_dmb_flush((void*)(buf + SASS_OFF_OUT), 0x1000);
            snprintf(line, sizeof(line), "[sass-gsv] wait: sem=0x%08x (want 0x%08x) done=%u waited=%ums",
                     sem[0], SASS_SEM_DONE, done ? 1u : 0u, waited_ms);
            probe_log_line(f, line);

            u32 matched = 0;
            for (u32 t = 0; t < SASS_NUM_THREADS; t++) {
                const u32 want = in[t] + SASS_MAGIC_ADD + t;
                if (out[t] == want)
                    matched++;
            }
            snprintf(line, sizeof(line),
                     "[sass-gsv] VERDICT: %u/%u threads MATCHED! out[0]=0x%08x (want 0x%08x) out[1]=0x%08x out[31]=0x%08x",
                     matched, SASS_NUM_THREADS,
                     out[0], in[0] + SASS_MAGIC_ADD,
                     out[1], out[31]);
            probe_log_line(f, line);
        }
    }

cleanup:
    if (buf_mapped) {
        u8 raw202[32];
        memcpy(raw202, raw211, 32);
        Result r202u = tipcDispatchIn(&kgsv, 202, raw202);
        snprintf(line, sizeof(line), "[sass-gsv] KGsv202(unmap)=0x%08x", r202u);
        probe_log_line(f, line);
    }
    if (gsv_ev != INVALID_HANDLE && gsv_ev != 0)
        svcCloseHandle(gsv_ev);
    if (ch_fd) nvClose(ch_fd);
    if (tsg_fd) nvClose(tsg_fd);
    if (as_fd) nvClose(as_fd);
    if (ctrl_fd) nvClose(ctrl_fd);
    if (nvmap_fd) {
        if (err_nvmap_id) {
            u32 fr[6] = { err_nvmap_id, 0, 0, 0, 0, 0 };
            nvIoctl(nvmap_fd, 0xc0180105u, fr);
        }
        nvClose(nvmap_fd);
    }
    if (nv_inited) nvExit();
    if (main_open)
        tipcClose(&main_session);
    if (ctx_token != 0 && kgsv_open) {
        Result r22 = tipcDispatchIn(&kgsv, 22, ctx_token);
        snprintf(line, sizeof(line), "[sass-gsv] KGsv22(0x%x)=0x%08x", ctx_token, r22);
        probe_log_line(f, line);
    }
    if (kgsv_open)
        tipcClose(&kgsv);
    if (buf) {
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
    free(err_buf);
    /* Donation tmem: kernel restores perms asynchronously once the donation
     * is released (KGsv22 above). Wait for RW restore before freeing. */
    if (don.src_addr) {
        for (u32 i = 0; i < 200; i++) {
            MemoryInfo mi = {};
            u32 pi = 0;
            if (R_SUCCEEDED(svcQueryMemory(&mi, &pi, (u64)don.src_addr)) &&
                (mi.perm & Perm_Rw) == Perm_Rw && mi.attr == 0) {
                tmemClose(&don);
                memset(&don, 0, sizeof(don));
                break;
            }
            svcSleepThread(10000000ULL);
        }
        if (don.src_addr)
            tmemClose(&don);
    }
    probe_log_line(f, "[sass-gsv] done");
}

/* The text console draws through libounce's CPU window, which already owns this
 * process's only GSV GPU context (cpuwinOpen: gsvRegisterFrame + gsvOpenGpu).
 * A second gsvOpenGpu, or a KGsv26 under our ARUID, returns 0x200f3, and
 * consoleExit does not release it. Borrow its sessions instead.
 * libounce exports cpuwinGetDefault without a header; this is the start of its
 * state as cpuwinOpen fills it. */
typedef struct {
    bool open;
    GsvSync sync;
    GsvGpu gpu;       ///< main session + opened worker
    Event slot0_event;
} CpuWinHead;
_Static_assert(offsetof(CpuWinHead, gpu) == 0x10, "cpuwin layout");
_Static_assert(offsetof(CpuWinHead, slot0_event) == 0x18, "cpuwin layout");
extern CpuWinHead* cpuwinGetDefault(void);

/* mem is only a nonzero "enabled" token here; all zero disables the notifier. */
static Result sass_set_error_notifier(u32 ch_fd, bool enable) {
    struct { u64 offset; u64 size; u32 mem; u32 pad; } en = {};
    if (enable) {
        en.size = 0x1000u;
        en.mem = 1u;
    }
    return nvIoctl(ch_fd, 0xc018480cu, &en);
}

void probe_sass_poc(Service* hen, Service* sm_proxy, FILE* f) {
    (void)hen;
    (void)sm_proxy;
    char line[256];

    probe_log_line(f, "[sass-poc] Bare-metal GA10F SM 8.6 compute shader POC (0xC7C0 QMD v3.0, no Vulkan)");

    bool nv_inited = false, sync_open = false;
    bool slot_ev_open = false, client_reg = false, mapped = false, mem_reg = false, attr_set = false;
    bool err_ev_open = false, err_notifier_set = false;
    u32 as_fd = 0, ctrl_fd = 0, tsg_fd = 0, ch_fd = 0;
    u8* buf = NULL;
    GsvSync sync = {};
    GsvGpu gpu = {};
    Event slot_ev = {}, err_ev = {};
    u32 slot = 0, vm_id = 0, range_id = 0;
    u8 client = 0;

    Result rc = nvInitialize();
    snprintf(line, sizeof(line), "[sass-poc] nvInitialize()=0x%08x", rc);
    probe_log_line(f, line);
    if (R_FAILED(rc))
        goto cleanup;
    nv_inited = true;

    rc = gsvOpenSync(&sync);
    snprintf(line, sizeof(line), "[sass-poc] gsvOpenSync()=0x%08x cap=%u", rc, sync.capacity);
    probe_log_line(f, line);
    if (R_FAILED(rc))
        goto cleanup;
    sync_open = true;

    /* Borrowed: never close these sessions here, the console still needs them. */
    CpuWinHead* win = cpuwinGetDefault();
    if (!win || !win->open || !win->gpu.main.session || !win->gpu.worker.session) {
        probe_log_line(f, "[sass-poc] console GPU session not available; stopping");
        goto cleanup;
    }
    gpu = win->gpu;
    snprintf(line, sizeof(line), "[sass-poc] borrowed console GPU session: main=0x%x worker=0x%x",
             gpu.main.session, gpu.worker.session);
    probe_log_line(f, line);

    u32 slot_first = 0, slot_last = 0;
    rc = gsvGpuGetSlotRange(&gpu, &slot_first, &slot_last);
    snprintf(line, sizeof(line), "[sass-poc] gsvGpuGetSlotRange()=0x%08x [%u..%u]", rc, slot_first, slot_last);
    probe_log_line(f, line);
    if (R_FAILED(rc))
        goto cleanup;
    /* The console owns the event of slot 0. */
    slot = slot_first > 0 ? slot_first : 1;
    if (slot > slot_last) {
        probe_log_line(f, "[sass-poc] no free slot; stopping");
        goto cleanup;
    }

    rc = gsvGpuCreateSlotEvent(&gpu, slot, &slot_ev, false);
    snprintf(line, sizeof(line), "[sass-poc] gsvGpuCreateSlotEvent(%u)=0x%08x", slot, rc);
    probe_log_line(f, line);
    if (R_FAILED(rc))
        goto cleanup;
    slot_ev_open = true;

    rc = gsvGpuRegisterClient(&gpu, 0x6b76786eULL /* "nxvk" */, &client);
    snprintf(line, sizeof(line), "[sass-poc] gsvGpuRegisterClient()=0x%08x client=%u", rc, client);
    probe_log_line(f, line);
    if (R_FAILED(rc))
        goto cleanup;
    client_reg = true;

    rc = gsvGpuCreateVm(&gpu, &vm_id);
    snprintf(line, sizeof(line), "[sass-poc] gsvGpuCreateVm()=0x%08x vm_id=0x%x", rc, vm_id);
    probe_log_line(f, line);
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
    probe_log_line(f, line);
    if (R_FAILED(rc) || usr_cnt == 0)
        goto cleanup;

    rc = gsvRegisterVm(vm_id);
    snprintf(line, sizeof(line), "[sass-poc] gsvRegisterVm(0x%x)=0x%08x", vm_id, rc);
    probe_log_line(f, line);
    if (R_FAILED(rc))
        goto cleanup;

    // Open & initialize /dev/nvhost-as-gpu with flags=5 + vm_id (exact OunceVK sequence).
    rc = nvOpen(&as_fd, "/dev/nvhost-as-gpu");
    snprintf(line, sizeof(line), "[sass-poc] nvOpen(as-gpu)=0x%08x fd=%u", rc, as_fd);
    probe_log_line(f, line);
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
        probe_log_line(f, line);
        if (R_FAILED(rc))
            goto cleanup;
    }

    // Query GR/Compute runlist_id via /dev/nvhost-ctrl-gpu ioctl3 0xc010471f.
    u32 runlist_id = 0;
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
        probe_log_line(f, line);
        if (R_FAILED(rc) || !found_gr)
            goto cleanup;
    } else {
        snprintf(line, sizeof(line), "[sass-poc] nvOpen(ctrl-gpu)=0x%08x", rc);
        probe_log_line(f, line);
        goto cleanup;
    }

    // Open TSG + GPU channel and bind in exact OunceVK order:
    //   SET_RUNLIST (0x40044820) -> AS_BIND (0x40044101) -> TSG_BIND_EX (0xc018540b)
    rc = nvOpen(&tsg_fd, "/dev/nvhost-tsg-gpu");
    if (R_SUCCEEDED(rc))
        rc = nvOpen(&ch_fd, "/dev/nvhost-gpu");
    snprintf(line, sizeof(line), "[sass-poc] open(tsg/ch)=0x%08x tsg=%u ch=%u", rc, tsg_fd, ch_fd);
    probe_log_line(f, line);
    if (R_FAILED(rc))
        goto cleanup;

    rc = nvIoctl(ch_fd, 0x40044820u, &runlist_id);
    snprintf(line, sizeof(line), "[sass-poc] ch SET_RUNLIST(%u)=0x%08x", runlist_id, rc);
    probe_log_line(f, line);
    if (R_FAILED(rc))
        goto cleanup;

    rc = nvIoctl(as_fd, 0x40044101u, &ch_fd);
    snprintf(line, sizeof(line), "[sass-poc] as BIND_CHANNEL(%u)=0x%08x", ch_fd, rc);
    probe_log_line(f, line);
    if (R_FAILED(rc))
        goto cleanup;

    {
        u32 tsg_bind[6] = { ch_fd, 0, 0, 0, 0, 0 };
        rc = nvIoctl(tsg_fd, 0xc018540bu, tsg_bind);
        snprintf(line, sizeof(line), "[sass-poc] tsg BIND_CHANNEL_EX=0x%08x", rc);
        probe_log_line(f, line);
        if (R_FAILED(rc))
            goto cleanup;
    }

    // Channel setup: SETUP_BIND (0xc020481a) -> 0xc010481e -> ALLOC_OBJ_CTX (0xc797)
    // -> error notifier -> SET_TIMEOUT (1000) -> 0xc008481f.
    u32 syncpt_id = 0;
    {
        u32 sb[8] = { 0x800u, 0x8u, 0x2u, 0, 0, 0, 0, 0 };
        rc = nvIoctl(ch_fd, 0xc020481au, sb);
        syncpt_id = sb[3];
        snprintf(line, sizeof(line), "[sass-poc] SETUP_BIND(0xc020481a)=0x%08x syncpt=%u", rc, syncpt_id);
        probe_log_line(f, line);
        if (R_FAILED(rc))
            goto cleanup;
    }
    {
        u64 um[2] = {};
        rc = nvIoctl(ch_fd, 0xc010481eu, um);
        snprintf(line, sizeof(line), "[sass-poc] ch_481e=0x%08x w0=0x%" PRIx64, rc, um[0]);
        probe_log_line(f, line);
        if (R_FAILED(rc))
            goto cleanup;
    }
    {
        struct { u32 cls; u32 flags; u64 obj_id; } obj = { 0xc797u, 0u, 0xdeadbeefULL };
        rc = nvIoctl(ch_fd, 0xc0104809u, &obj);
        snprintf(line, sizeof(line), "[sass-poc] ALLOC_OBJ_CTX(0xc797)=0x%08x obj=0x%" PRIx64, rc, obj.obj_id);
        probe_log_line(f, line);
        if (R_FAILED(rc))
            goto cleanup;
    }

    rc = nvQueryEvent(ch_fd, 7, &err_ev);
    if (R_SUCCEEDED(rc))
        err_ev_open = true;

    // Error notifier, as OunceVK sets it. nvservices keeps the record itself and
    // only tests mem != 0; it takes no nvmap handle, and this session may not
    // open /dev/nvmap (0x255c).
    rc = sass_set_error_notifier(ch_fd, true);
    err_notifier_set = R_SUCCEEDED(rc);
    snprintf(line, sizeof(line), "[sass-poc] SET_ERROR_NOTIFIER=0x%08x err_event=%u", rc, err_ev_open ? 1u : 0u);
    probe_log_line(f, line);
    if (R_FAILED(rc))
        goto cleanup;

    {
        u32 timeout_ms = 1000u;
        rc = nvIoctl(ch_fd, 0x40044803u, &timeout_ms);
        u32 c481f[2] = { 0u, 2u };
        if (R_SUCCEEDED(rc))
            rc = nvIoctl(ch_fd, 0xc008481fu, c481f);
        snprintf(line, sizeof(line), "[sass-poc] timeout+481f=0x%08x", rc);
        probe_log_line(f, line);
        if (R_FAILED(rc))
            goto cleanup;
    }

    // Allocate 64 KiB GPU-visible work buffer (PB + QMD + SASS + OUT + IN + SEM)
    // and map it at GPU VA 0x08000000 (uncached for direct CPU<->GPU coherence).
    buf = memalign(0x1000, SASS_BUF_SIZE);
    if (!buf) {
        probe_log_line(f, "[sass-poc] memalign(64K) failed");
        goto cleanup;
    }
    memset(buf, 0, SASS_BUF_SIZE);

    rc = sass_svc80((u64)buf, SASS_BUF_SIZE, 0x20u, 0x20u);
    snprintf(line, sizeof(line), "[sass-poc] svc80(set 0x20, buf=%p)=0x%08x", (void*)buf, rc);
    probe_log_line(f, line);
    if (R_FAILED(rc))
        goto cleanup;
    attr_set = true;

    rc = gsvGpuRegisterMemory(&gpu, (u64)buf, SASS_BUF_SIZE, client, &range_id);
    snprintf(line, sizeof(line), "[sass-poc] gsvGpuRegisterMemory()=0x%08x range_id=0x%x", rc, range_id);
    probe_log_line(f, line);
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
        probe_log_line(f, line);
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
    size_t code_bytes = 0;
    CubinInfo cub = {};
    bool cubin_mode = false;
    {
        FILE* cf = fopen(CUBIN_PATH, "rb");
        if (cf) {
            static u8 cub_data[CUBIN_MAX_SIZE];
            const size_t csize = fread(cub_data, 1, CUBIN_MAX_SIZE, cf);
            fclose(cf);
            if (cubin_parse(cub_data, csize, NULL, SASS_OFF_OUT - SASS_OFF_CODE, &cub) &&
                cubin_fill_params(&cub, buf + SASS_OFF_CBANK, in_va, out_va,
                                  SASS_MAGIC_ADD, SASS_NUM_THREADS)) {
                cubin_mode = true;
                code_bytes = cub.text_size;
                memcpy(code, cub.text, cub.text_size);
                snprintf(line, sizeof(line),
                         "[sass-poc] CUBIN loaded: %s (%zu B, %zu bundles, %u params)",
                         CUBIN_PATH, code_bytes, code_bytes / 16, cub.param_count);
                probe_log_line(f, line);
            } else {
                probe_log_line(f, "[sass-poc] cubin rejected (need one kaihen_test-style kernel, <= 4 KiB; use CUBIN-RUN for others), using POC shader");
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
        probe_log_line(f, line);
    } else {
        build_ampere_qmd_v3(qmd, code_va, 1u, SASS_NUM_THREADS, 16u);
    }

    // Minimal AMPERE_COMPUTE_B (0xC7C0) pushbuffer (matches nvk_push_dispatch_state_init + nvk_CmdDispatchBase):
    u32 pw = 0;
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
    probe_log_line(f, line);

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
    probe_log_line(f, line);
    if (R_FAILED(rc))
        goto cleanup;

    // Wait up to 2 s for GPU semaphore release (checking error notifier if stalled).
    bool done = false, err_fired = false;
    u32 waited_ms = 0;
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
    probe_log_line(f, line);

    // Always report the channel state: a shader fault can arrive after the
    // semaphore, and "no error" is needed to read a 0/32 result.
    {
        if (!err_fired)
            err_fired = err_ev_open && R_SUCCEEDED(eventWait(&err_ev, 100000000ULL));
        NvError err = {};
        const Result err_rc = nvioctlChannel_GetErrorInfo(ch_fd, &err);
        snprintf(line, sizeof(line),
                 "[sass-poc] channel error: event=%u rc=0x%08x type=%u info={0x%x, 0x%x, 0x%x, 0x%x}",
                 err_fired ? 1u : 0u, err_rc, err.type,
                 err.info[0], err.info[1], err.info[2], err.info[3]);
        probe_log_line(f, line);
    }

    u32 matched = 0;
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
    probe_log_line(f, line);

cleanup:
    // Close the channel before unmapping, so the GPU can no longer be using the
    // buffer. Each step is logged: the last line shows where a crash happened.
    if (err_notifier_set) sass_set_error_notifier(ch_fd, false);
    if (ch_fd) nvClose(ch_fd);
    if (tsg_fd) nvClose(tsg_fd);
    probe_log_line(f, "[sass-poc] cleanup: channel closed");
    if (mapped) {
        rc = gsvGpuUnmap(&gpu, vm_id, SASS_GPU_BASE, SASS_BUF_SIZE, slot);
        if (R_SUCCEEDED(rc))
            rc = eventWait(&slot_ev, 2000000000ULL);
        mapped = R_FAILED(rc);
        snprintf(line, sizeof(line), "[sass-poc] cleanup: unmap=0x%08x", rc);
        probe_log_line(f, line);
    }
    if (mem_reg && !mapped) {
        rc = gsvGpuUnregisterMemory(&gpu, range_id, slot);
        if (R_SUCCEEDED(rc))
            rc = eventWait(&slot_ev, 2000000000ULL);
        mem_reg = R_FAILED(rc);
        snprintf(line, sizeof(line), "[sass-poc] cleanup: unregister=0x%08x", rc);
        probe_log_line(f, line);
    }
    if (as_fd) nvClose(as_fd);
    if (ctrl_fd) nvClose(ctrl_fd);
    if (err_ev_open) eventClose(&err_ev);
    if (client_reg && !mem_reg) gsvGpuReleaseClient(&gpu, client);
    if (slot_ev_open) eventClose(&slot_ev);
    if (sync_open) gsvSyncClose(&sync);
    if (nv_inited) nvExit();
    if (buf && mem_reg) {
        // The GPU side still references these pages: leak them, never reuse them.
        probe_log_line(f, "[sass-poc] cleanup: buffer still registered, keeping it");
    } else if (buf) {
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
    probe_log_line(f, "[sass-poc] done");
}
