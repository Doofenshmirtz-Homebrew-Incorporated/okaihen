// SPDX-License-Identifier: MIT
// GMMU probe v1h — add the nvGpuInit bootstrap before the as-gpu ioctls.
//
// v1g result: nvmap chain fully works (Create/Param/Alloc/Free), but ALL
// as-gpu ioctls (GetVARegions, InitializeEx, MapBufferEx) returned 0x3000f.
// Decode from the project's nvservices RE: 0x3000f = untranslated native
// error; native -25 (the bootstrap-check value in the RE fixtures) maps to
// 0x3000f.  The as-gpu masked dispatch requires session GPU state, and the
// canonical bootstrap (libounce nvGpuInit, disassembled) is:
//   GetCharacteristics -> ZCullGetCtxSize -> ZCullGetInfo -> GetTpcMasks
// GetCharacteristics = 0xc0b04705 (176B record {u64 0xa0, u64 1, zero...};
// the 160-byte characteristics payload comes back at record+16).
// nvn2 fd-route RE (nvn2_mapping_native_replay.py) supplies the last fields:
// AllocAsEx record+4 = GPU AS handle (0x2000000, the GetGpuAddressSpaceHandle
// constant), and the real MapBufferEx fd route = 0xc0284106 with kind as two
// u16 (kind0=kind1=6).
//
// v1h order (each step logged separately):
//   session -> nodes -> GetCharacteristics (NEW, ctrl-gpu fd)
//   -> Create (0x1000 -> 0x10000) -> Param sanity
//   -> Alloc (32B id-first, RISK LAST among nvmap ops)
//   -> InitializeEx (0x40284109; bps 0x20000 then 0x10000)
//   -> GetVARegions (0xc0404108, capacity=0x30 at record+8 per RE doc)
//   -> MapBufferEx (0xc0284109) -> IOVA proof -> UnmapBuffer -> Free
#include "probe_common.h"

#include <switch.h>
#include <switch/services/nv.h>

#include <malloc.h>
#include <stdio.h>
#include <string.h>

#define GMMU_BUF_ALIGN 0x1000ULL

static Result gmmu_open_dev(Service* drv, const char* path, s32* out_fd,
                            u32* out_status) {
    struct {
        s32 fd;
        u32 status;
    } out = { -1, 0xffffffffu };
    Result rc = serviceDispatchOut(drv, 0 /* Open */, out,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = {{ path, strlen(path) }});
    *out_fd = out.fd;
    *out_status = out.status;
    return rc;
}

static Result gmmu_ioctl1(Service* drv, s32 fd, u32 request, void* buf,
                          size_t sz, u32* out_status) {
    const struct {
        u32 fd;
        u32 request;
    } in = { (u32)fd, request };
    *out_status = 0xffffffffu;
    return serviceDispatchInOut(drv, 1 /* Ioctl */, in, *out_status,
        .buffer_attrs = {
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_In,
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out,
        },
        .buffers = {
            { buf, sz },
            { buf, sz },
        });
}

static Result gmmu_init_session(Service* drv, TransferMemory* tmem,
                                u32* out_init_st) {
    Result rc = tmemCreate(tmem, 0x10000, Perm_None);
    if (R_FAILED(rc))
        return rc;
    const u32 tmem_sz = 0x10000;
    *out_init_st = 0xffffffffu;
    rc = serviceDispatchInOut(drv, 3 /* Initialize */, tmem_sz, *out_init_st,
        .in_num_handles = 2,
        .in_handles = { CUR_PROCESS_HANDLE, tmem->handle });
    tmemCloseHandle(tmem);
    return rc;
}

static void gmmu_cleanup_session(Service* drv, TransferMemory* tmem, FILE* f) {
    char line[192];
    serviceClose(drv);
    bool restored = false;
    u32 last_perm = 0;
    u32 waited_ms = 0;
    if (tmem->src_addr) {
        for (u32 i = 0; i < 200; i++) {
            MemoryInfo mi = {};
            u32 pi = 0;
            if (R_SUCCEEDED(svcQueryMemory(&mi, &pi, (u64)tmem->src_addr))) {
                last_perm = mi.perm;
                if ((mi.perm & Perm_Rw) == Perm_Rw) {
                    restored = true;
                    break;
                }
            }
            svcSleepThread(10000000ULL);
            waited_ms += 10;
        }
    }
    snprintf(line, sizeof(line),
             "[gmmu1i] cleanup: tmem_rw=%u perm=%u waited=%ums", restored ? 1u : 0u,
             last_perm, waited_ms);
    probe_log_line(f, line);
    if (restored)
        tmemClose(tmem);
    else
        memset(tmem, 0, sizeof(*tmem));
}

static void gmmu_fill_pattern(u32* p, u64 words, u32 seed) {
    for (u64 i = 0; i < words; i++)
        p[i] = seed ^ (u32)i;
}

// probe_nvdrv.c-proven Ioctl3 shape (CMIF cmd 12): hdr buffer in+out +
// separate extra_out buffer.  This is the route the S2 GetCharacteristics
// (0xc0104705, 0xd8 payload) is proven on.
static Result gmmu_ioctl3(Service* drv, s32 fd, u32 req, void* hdr,
                          size_t hdr_sz, void* extra_out, size_t extra_sz,
                          u32* out_status) {
    const struct {
        u32 fd;
        u32 request;
    } in = { (u32)fd, req };
    *out_status = 0xffffffffu;
    return serviceDispatchInOut(drv, 12 /* Ioctl3 */, in, *out_status,
        .buffer_attrs = {
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_In,
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out,
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out,
        },
        .buffers = {
            { hdr, hdr_sz },
            { hdr, hdr_sz },
            { extra_out, extra_sz },
        });
}

static void gmmu_hexline(const u32* w, u32 from, u32 to, char* out,
                         size_t sz) {    size_t off = 0;
    out[0] = '\0';
    for (u32 i = from; i < to && off + 9 < sz; i++)
        off += (size_t)snprintf(out + off, sz - off, "%08x ", w[i]);
}

// Phase 4 helper: the launcher-proven as-gpu chain, but with the REAL AS
// handle from MainSession cmd 33 in the AllocAsEx record.
static void gmmu_as_chain_probe(Service* sm_proxy, FILE* f, u32 as_handle) {
    (void)sm_proxy;
    char line[256];
    TransferMemory tmem = {};

    Service drv = {};
    Result rc = probe_open_service(sm_proxy, "nvdrv:t", &drv);
    snprintf(line, sizeof(line), "[gmmu-chain] open('nvdrv:t')=0x%08x", rc);
    probe_log_line(f, line);
    if (R_FAILED(rc))
        return;
    u32 init_st = 0xffffffffu;
    rc = gmmu_init_session(&drv, &tmem, &init_st);
    snprintf(line, sizeof(line),
             "[gmmu-chain] Initialize=0x%08x status=0x%x", rc, init_st);
    probe_log_line(f, line);
    if (R_FAILED(rc)) {
        serviceClose(&drv);
        tmemClose(&tmem);
        return;
    }

    static const char* kNodes[] = { "/dev/nvmap", "/dev/nvhost-as-gpu" };
    s32 fds[2] = { -1, -1 };
    for (u32 i = 0; i < 2; i++) {
        u32 status = 0xffffffffu;
        const Result orc = gmmu_open_dev(&drv, kNodes[i], &fds[i], &status);
        snprintf(line, sizeof(line),
                 "[gmmu-chain] open_dev('%s')=0x%08x st=0x%x fd=%d", kNodes[i],
                 orc, status, fds[i]);
        probe_log_line(f, line);
    }
    s32 nvmap_fd = fds[0];
    s32 as_fd = fds[1];
    if (nvmap_fd < 0 || as_fd < 0) {
        gmmu_cleanup_session(&drv, &tmem, f);
        return;
    }

    // nvmap Create + Alloc over a heap buffer (proven shapes).
    u32 nvmap_handle = 0;
    u32 status = 0xffffffffu;
    {
        u32 req[2] = { 0x1000u, 0 };
        rc = gmmu_ioctl1(&drv, nvmap_fd, 0xc0080101u, req, sizeof(req), &status);
        nvmap_handle = req[1];
        snprintf(line, sizeof(line),
                 "[gmmu-chain] Create=0x%08x st=0x%x w1=0x%x", rc, status,
                 req[1]);
        probe_log_line(f, line);
    }
    u8* src = memalign(0x1000, 0x1000);
    if (R_SUCCEEDED(rc) && status == 0 && nvmap_handle != 0 && src) {
        u32 alloc[8] = {};
        alloc[0] = nvmap_handle;
        alloc[2] = 1;
        alloc[3] = 0x1000;
        *(u64*)(void*)(alloc + 6) = (u64)src;
        rc = gmmu_ioctl1(&drv, nvmap_fd, 0xc0200104u, alloc, sizeof(alloc),
                         &status);
        snprintf(line, sizeof(line),
                 "[gmmu-chain] Alloc=0x%08x st=0x%x addr=%p", rc, status,
                 (void*)src);
        probe_log_line(f, line);

        // AllocAsEx with the REAL handle.
        u32 irec[10] = {};
        irec[1] = as_handle;
        u32 ist = 0xffffffffu;
        rc = gmmu_ioctl1(&drv, as_fd, 0x40284109u, irec, sizeof(irec), &ist);
        snprintf(line, sizeof(line),
                 "[gmmu-chain] AllocAsEx(handle=0x%x)=0x%08x st=0x%x", as_handle,
                 rc, ist);
        probe_log_line(f, line);
        if (R_SUCCEEDED(rc) && ist == 0) {
            u32 srec[6] = { 0x10, 0x1000, 0, 0, 0, 0 };
            u32 sst = 0xffffffffu;
            const Result src2 = gmmu_ioctl1(&drv, as_fd, 0xc0184102u, srec,
                                            sizeof(srec), &sst);
            snprintf(line, sizeof(line),
                     "[gmmu-chain] AllocSpace=0x%08x st=0x%x off=0x%016llx",
                     src2, sst, (unsigned long long) * (u64*)(void*)(srec + 4));
            probe_log_line(f, line);

            u32 mrec[10] = {};
            mrec[0] = 1;
            mrec[1] = 0x00060006u;
            mrec[2] = nvmap_handle;
            mrec[3] = 0x1000;
            *(u64*)(void*)(mrec + 6) = 0x1000ULL;
            static const u32 kMapReq[2] = { 0xc0284106u, 0xc0284109u };
            u32 map_st = 0xffffffffu;
            for (u32 i = 0; i < 2 && map_st != 0; i++) {
                rc = gmmu_ioctl1(&drv, as_fd, kMapReq[i], mrec, sizeof(mrec),
                                 &map_st);
                const u64 iova = *(u64*)(void*)(mrec + 8);
                snprintf(line, sizeof(line),
                         "[gmmu-chain] MapBufferEx(0x%08x)=0x%08x st=0x%x iova=0x%016llx",
                         kMapReq[i], rc, map_st, (unsigned long long)iova);
                probe_log_line(f, line);
                if (map_st == 0 && iova != 0) {
                    snprintf(line, sizeof(line),
                             "[gmmu-chain] GMMU MAP PROOF: heap %p -> iova=0x%016llx",
                             (void*)src, (unsigned long long)iova);
                    probe_log_line(f, line);
                    u64 uoff = iova;
                    u32 ust = 0xffffffffu;
                    gmmu_ioctl1(&drv, as_fd, 0xc0084105u, &uoff, sizeof(uoff),
                                &ust);
                    break;
                }
            }
        }
    }
    if (nvmap_handle != 0) {
        u32 frec[6] = { nvmap_handle, 0, 0, 0, 0, 0 };
        u32 fst = 0;
        gmmu_ioctl1(&drv, nvmap_fd, 0xc0180105u, frec, sizeof(frec), &fst);
    }
    free(src);
    gmmu_cleanup_session(&drv, &tmem, f);
}

// GMMU-GSV: the S2-native address-space path from the nvkernel RE.
// Wire contracts verified bit-for-bit against libnx tipc.h/hipc.h and
// ns2research/HANDOVER-NVKERNEL-{ROOT-REGISTRATIONS,FACTORY,AS-INIT,GSV-MAPPINGS}.md:
//   Phase 1: gpuk:gsv root TIPC cmd 1 (u32 caller_id + copy CUR_PROCESS_HANDLE)
//            -> moved KGsvSession child handle.
//   Phase 2: KGsvSession TIPC cmd 26 (32B packed {key, mode, profile, claim,
//            donation_size} + 2 copy handles {CUR_PROCESS_HANDLE, don.handle})
//            -> moved KUserMainSession + moved lifetime event + u32 ctx_token.
//   Phase 3: KUserMainSession TIPC cmd 33 (s32 0=user) -> u32 as_handle (0x02000000|idx),
//            Main201 (usr range) + Main202 (gsv range),
//            KGsv24 ({ctx_token, as_handle}) -> u32 class4 alias (0x04000000|(slot<<8)|idx),
//            plus direct GSV native map probe (KGsv101 + KGsv12 + KGsv211 + KGsv202).
//   Phase 4: nvdrv:t /dev/nvhost-as-gpu AllocAsEx(0x40284109) with real as_handle
//            -> AllocSpace / MapBufferEx.
static Result gmmu_svc80(u64 va, u64 size, u32 mask, u32 val) {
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

static void gmmu_wait_mem_restore(void* addr, const char* tag, FILE* f,
                                  bool* out_restored) {
    char line[192];
    bool restored = false;
    u32 last_perm = 0;
    u32 last_attr = 0;
    u32 waited_ms = 0;
    if (addr) {
        for (u32 i = 0; i < 200; i++) {
            MemoryInfo mi = {};
            u32 pi = 0;
            if (R_SUCCEEDED(svcQueryMemory(&mi, &pi, (u64)addr))) {
                last_perm = mi.perm;
                last_attr = mi.attr;
                if ((mi.perm & Perm_Rw) == Perm_Rw && mi.attr == 0) {
                    restored = true;
                    break;
                }
            }
            svcSleepThread(10000000ULL);
            waited_ms += 10;
        }
    }
    snprintf(line, sizeof(line),
             "[gmmu-gsv] cleanup(%s): restored=%u perm=0x%x attr=0x%x waited=%ums",
             tag, restored ? 1u : 0u, last_perm, last_attr, waited_ms);
    probe_log_line(f, line);
    if (out_restored)
        *out_restored = restored;
}

void probe_gmmu_gsv(Service* hen, Service* sm_proxy, FILE* f) {
    (void)hen;
    char line[256];
    TransferMemory don = {};

    probe_log_line(f, "[gmmu-gsv] S2-native path (v2 fixed): gpuk:gsv root1 -> KGsv26 -> Main33 -> KGsv24/101/211 + as-gpu");

    // Phase 0: open gpuk:gsv raw handle directly (do NOT wrap in Service and
    // serviceClose — closing Service closes the underlying session handle -> 0xe401).
    Handle root_h = INVALID_HANDLE;
    Result rc = probe_open_via_proxy(sm_proxy, "gpuk:gsv", &root_h);
    snprintf(line, sizeof(line), "[gmmu-gsv] open('gpuk:gsv')=0x%08x h=0x%x", rc, root_h);
    probe_log_line(f, line);
    if (R_FAILED(rc) || root_h == INVALID_HANDLE)
        return;

    // Phase 1: root TIPC cmd 1 -> KGsvSession.
    // Request: u64 0x8000000100000011, special 2, copied CUR_PROCESS_HANDLE@+c,
    // u32 nonzero caller_id@+10.  Use distinctive IDs first to avoid colliding
    // with live system services (duplicate -> 0x200f3).
    TipcService root_t = {};
    tipcCreate(&root_t, root_h);
    TipcService kgsv = {};
    bool kgsv_ok = false;
    static const u32 kCallerIds[5] = {
        0x4b414901u, 0x4b414902u, 0x4b414903u, 1u, 2u,
    };
    for (u32 i = 0; i < 5 && !kgsv_ok; i++) {
        u32 cid = kCallerIds[i];
        rc = tipcDispatchIn(&root_t, 1, cid,
            .in_num_handles = 1,
            .in_handles = { CUR_PROCESS_HANDLE },
            .out_num_objects = 1, .out_objects = &kgsv);
        snprintf(line, sizeof(line),
                 "[gmmu-gsv] root cmd1 TIPC (id=0x%x)=0x%08x kgsv_h=0x%x",
                 cid, rc, kgsv.session);
        probe_log_line(f, line);
        if (R_SUCCEEDED(rc) && kgsv.session != INVALID_HANDLE && kgsv.session != 0)
            kgsv_ok = true;
    }
    tipcClose(&root_t);
    if (!kgsv_ok) {
        probe_log_line(f, "[gmmu-gsv] root cmd1 failed on all caller IDs; stopping");
        return;
    }

    // Phase 2 + 3: KGsvSession cmd 26 (factory) + Main33 (Create AS).
    // Give 256 KiB donation (0x40000; gate requires > 0x4000 and 0x1000-aligned,
    // real heap allocates owner 0x1000 + task 0x2000 + AS structs/pages).
    // Probe (mode, profile) until Main33 succeeds (in case a profile lacks cap bit 8).
    static const struct { u32 mode; u64 profile; } kConfigs[6] = {
        { 1u, 2ULL }, { 1u, 3ULL }, { 1u, 4ULL },
        { 2u, 2ULL }, { 2u, 3ULL }, { 2u, 4ULL },
    };
    const size_t kDonSize = 0x40000u;
    TipcService main_session = {};
    u32 ctx_token = 0;
    u32 as_handle = 0;
    bool have_main = false;
    bool have_as = false;

    for (u32 c = 0; c < 6 && !have_as; c++) {
        memset(&don, 0, sizeof(don));
        rc = tmemCreate(&don, kDonSize, Perm_None);
        if (R_FAILED(rc)) {
            snprintf(line, sizeof(line), "[gmmu-gsv] tmemCreate(0x%zx)=0x%08x",
                     kDonSize, rc);
            probe_log_line(f, line);
            break;
        }

        u8 raw[32] = {};
        const u64 key = 0x4b41494800ULL + c;
        const u32 mode = kConfigs[c].mode;
        const u64 profile = kConfigs[c].profile;
        const u8 claim = 0;
        const u64 size = (u64)kDonSize;
        memcpy(raw + 0x00, &key, 8);
        memcpy(raw + 0x08, &mode, 4);
        memcpy(raw + 0x0c, &profile, 8);
        memcpy(raw + 0x14, &claim, 1);
        memcpy(raw + 0x18, &size, 8);

        Handle out_h[2] = { INVALID_HANDLE, INVALID_HANDLE };
        u32 token = 0;
        rc = tipcDispatchInOut(&kgsv, 26, raw, token,
            .in_num_handles = 2,
            .in_handles = { CUR_PROCESS_HANDLE, don.handle },
            .out_handle_attrs = { SfOutHandleAttr_HipcMove,
                                  SfOutHandleAttr_HipcMove },
            .out_handles = out_h);
        const Handle mainh = out_h[0];
        const Handle evh = out_h[1];
        // Close our local TransferMemory handle now so kernel can restore
        // don.src_addr back to RW as soon as nvkernel unmaps & closes its copy.
        tmemCloseHandle(&don);

        snprintf(line, sizeof(line),
                 "[gmmu-gsv] factory26(mode=%u prof=%llu)=0x%08x mainh=0x%x evh=0x%x token=0x%x",
                 mode, (unsigned long long)profile, rc, mainh, evh, token);
        probe_log_line(f, line);
        if (evh != INVALID_HANDLE && evh != 0)
            svcCloseHandle(evh);

        if (R_FAILED(rc) || mainh == INVALID_HANDLE || mainh == 0) {
            bool restored = false;
            gmmu_wait_mem_restore(don.src_addr, "don-retry", f, &restored);
            if (restored)
                tmemClose(&don);
            else
                memset(&don, 0, sizeof(don));
            continue;
        }

        tipcCreate(&main_session, mainh);
        ctx_token = token;
        have_main = true;

        // Phase 3: KUserMainSession cmd 33 -> AS handle (s32 0 = user layout).
        u32 zero_in = 0;
        as_handle = 0;
        rc = tipcDispatchInOut(&main_session, 33, zero_in, as_handle);
        snprintf(line, sizeof(line),
                 "[gmmu-gsv] Main33(mode=%u prof=%llu)=0x%08x as_handle=0x%x",
                 mode, (unsigned long long)profile, rc, as_handle);
        probe_log_line(f, line);

        if (R_SUCCEEDED(rc) && as_handle != 0) {
            have_as = true;
            break;
        }

        // If Main33 returned denied capability (0x2f3), cleanly tear down this
        // context and try the next (mode, profile) pair.
        tipcClose(&main_session);
        have_main = false;
        if (ctx_token != 0) {
            Result r22 = tipcDispatchIn(&kgsv, 22, ctx_token);
            snprintf(line, sizeof(line), "[gmmu-gsv] KGsv22(0x%x)=0x%08x",
                     ctx_token, r22);
            probe_log_line(f, line);
            ctx_token = 0;
        }
        bool restored = false;
        gmmu_wait_mem_restore(don.src_addr, "don-cap", f, &restored);
        if (restored)
            tmemClose(&don);
        else
            memset(&don, 0, sizeof(don));
        if (rc != 0x000002f3u)
            break;
    }

    u8* gsv_buf = NULL;
    bool gsv_buf_attr_set = false;
    u32 alias = 0;
    if (have_as) {
        // Query usr (Main201) and gsv (Main202) VA partitions for confirmation.
        struct { u64 start; u64 end; } usr_rng = {}, gsv_rng = {};
        Result r201 = tipcDispatchInOut(&main_session, 201, as_handle, usr_rng);
        Result r202 = tipcDispatchInOut(&main_session, 202, as_handle, gsv_rng);
        snprintf(line, sizeof(line),
                 "[gmmu-gsv] Main201=0x%08x usr=[0x%010llx..0x%010llx] Main202=0x%08x gsv=[0x%010llx..0x%010llx]",
                 r201, (unsigned long long)usr_rng.start, (unsigned long long)usr_rng.end,
                 r202, (unsigned long long)gsv_rng.start, (unsigned long long)gsv_rng.end);
        probe_log_line(f, line);

        // Register (ctx_token, as_handle) on KGsvSession -> class 4 alias.
        struct { u32 ctx; u32 as_h; } reg_in = { ctx_token, as_handle };
        Result r24 = tipcDispatchInOut(&kgsv, 24, reg_in, alias);
        snprintf(line, sizeof(line),
                 "[gmmu-gsv] KGsv24(ctx=0x%x as=0x%x)=0x%08x alias=0x%x",
                 ctx_token, as_handle, r24, alias);
        probe_log_line(f, line);

        // Phase 3b: Direct native gpuk:gsv GMMU mapping proof (KGsv101 + KGsv12 + KGsv211 + KGsv202).
        if (R_SUCCEEDED(r24) && alias != 0) {
            gsv_buf = memalign(0x1000, 0x1000);
            if (gsv_buf) {
                gmmu_fill_pattern((u32*)gsv_buf, 0x1000 / 4, 0x47535631u);
                // Switch 2 SVC 0x81 (called by nvkernel KGsv101) requires attr 0x20
                // set via SVC 0x80 on the caller's pages (otherwise returns 0xd401).
                Result r80s = gmmu_svc80((u64)gsv_buf, 0x1000ULL, 0x20u, 0x20u);
                snprintf(line, sizeof(line),
                         "[gmmu-gsv] svc80(set 0x20, buf=%p)=0x%08x",
                         (void*)gsv_buf, r80s);
                probe_log_line(f, line);
                if (R_SUCCEEDED(r80s))
                    gsv_buf_attr_set = true;

                u8 raw101[24] = {};
                const u64 cpu_s = (u64)gsv_buf;
                const u64 cpu_e = cpu_s + 0xfffULL;
                memcpy(raw101 + 0x00, &cpu_s, 8);
                memcpy(raw101 + 0x08, &cpu_e, 8);
                raw101[0x10] = 0; // checked_boolean
                raw101[0x14] = 0; // device
                u32 mem_tok = 0;
                Result r101 = tipcDispatchInOut(&kgsv, 101, raw101, mem_tok);
                snprintf(line, sizeof(line),
                         "[gmmu-gsv] KGsv101(buf=%p)=0x%08x mem_tok=0x%x",
                         (void*)gsv_buf, r101, mem_tok);
                probe_log_line(f, line);

                if (R_SUCCEEDED(r101) && mem_tok != 0) {
                    u32 ev_idx = 0;
                    Handle gsv_ev = INVALID_HANDLE;
                    Result r12 = tipcDispatchIn(&kgsv, 12, ev_idx,
                        .out_handle_attrs = { SfOutHandleAttr_HipcMove },
                        .out_handles = &gsv_ev);
                    snprintf(line, sizeof(line),
                             "[gmmu-gsv] KGsv12(ev=0)=0x%08x h=0x%x", r12, gsv_ev);
                    probe_log_line(f, line);

                    const u64 gpu_s = (R_SUCCEEDED(r202) && gsv_rng.start != 0)
                                          ? gsv_rng.start
                                          : 0xc800000000ULL;
                    const u64 gpu_e = gpu_s + 0xfffULL;
                    u8 raw211[64] = {};
                    memcpy(raw211 + 0x00, &alias, 4);
                    memcpy(raw211 + 0x04, &gpu_s, 8);
                    memcpy(raw211 + 0x0c, &gpu_e, 8);
                    memcpy(raw211 + 0x14, &mem_tok, 4);
                    // memory_offset@0x18 = 0
                    raw211[0x20] = 1; // permission (RW)
                    raw211[0x24] = 1; // cache
                    raw211[0x28] = 0; // primary_kind (pitch)
                    raw211[0x2c] = 0; // fallback_kind
                    raw211[0x30] = 0; // raw_texture
                    raw211[0x34] = 0; // device
                    raw211[0x38] = 1; // completion
                    memcpy(raw211 + 0x3c, &ev_idx, 4);

                    u32 eff_kind = 0;
                    Result r211 = tipcDispatchInOut(&kgsv, 211, raw211, eff_kind);
                    snprintf(line, sizeof(line),
                             "[gmmu-gsv] KGsv211(gpu=0x%010llx)=0x%08x eff_kind=0x%x",
                             (unsigned long long)gpu_s, r211, eff_kind & 0xffu);
                    probe_log_line(f, line);
                    if (R_SUCCEEDED(r211)) {
                        snprintf(line, sizeof(line),
                                 "[gmmu-gsv] NATIVE GSV GMMU MAP PROOF: cpu=%p -> gpu_va=0x%010llx (alias=0x%x mem=0x%x)",
                                 (void*)gsv_buf, (unsigned long long)gpu_s, alias, mem_tok);
                        probe_log_line(f, line);
                        if (gsv_ev != INVALID_HANDLE && gsv_ev != 0) {
                            s32 widx = -1;
                            Result wr = svcWaitSynchronization(&widx, &gsv_ev, 1, 500000000ULL);
                            snprintf(line, sizeof(line),
                                     "[gmmu-gsv] KGsv211 completion wait=0x%08x", wr);
                            probe_log_line(f, line);
                        }
                        u8 raw202[32];
                        memcpy(raw202, raw211, 32);
                        Result r202u = tipcDispatchIn(&kgsv, 202, raw202);
                        snprintf(line, sizeof(line),
                                 "[gmmu-gsv] KGsv202(unmap)=0x%08x", r202u);
                        probe_log_line(f, line);
                    }
                    if (gsv_ev != INVALID_HANDLE && gsv_ev != 0)
                        svcCloseHandle(gsv_ev);
                }
            }
        }

        // Phase 4: nvdrv:t as-gpu chain with the REAL Main33 AS handle (while
        // both main_session and kgsv are still open!).
        probe_log_line(f, "[gmmu-gsv] phase 4: nvdrv:t as-gpu chain with real AS handle");
        gmmu_as_chain_probe(sm_proxy, f, as_handle);
    }

    // Clean teardown in reverse dependency order.
    if (alias != 0) {
        Result r25 = tipcDispatchIn(&kgsv, 25, alias);
        snprintf(line, sizeof(line), "[gmmu-gsv] KGsv25(0x%x)=0x%08x", alias, r25);
        probe_log_line(f, line);
    }
    if (have_main)
        tipcClose(&main_session);
    if (ctx_token != 0) {
        Result r22 = tipcDispatchIn(&kgsv, 22, ctx_token);
        snprintf(line, sizeof(line), "[gmmu-gsv] KGsv22(0x%x)=0x%08x", ctx_token, r22);
        probe_log_line(f, line);
    }
    tipcClose(&kgsv);

    if (don.src_addr) {
        bool restored = false;
        gmmu_wait_mem_restore(don.src_addr, "don-final", f, &restored);
        if (restored)
            tmemClose(&don);
        else
            memset(&don, 0, sizeof(don));
    }
    if (gsv_buf) {
        if (gsv_buf_attr_set) {
            Result r80c = 0xffffffffu;
            for (u32 i = 0; i < 50; i++) {
                r80c = gmmu_svc80((u64)gsv_buf, 0x1000ULL, 0x20u, 0x0u);
                if (R_SUCCEEDED(r80c))
                    break;
                svcSleepThread(10000000ULL);
            }
            snprintf(line, sizeof(line),
                     "[gmmu-gsv] svc80(clr 0x20, buf=%p)=0x%08x",
                     (void*)gsv_buf, r80c);
            probe_log_line(f, line);
        }
        bool restored = false;
        gmmu_wait_mem_restore(gsv_buf, "gsv-buf", f, &restored);
        if (restored)
            free(gsv_buf);
    }
    probe_log_line(f, "[gmmu-gsv] done");
}

void probe_gmmu_dma(Service* hen, Service* sm_proxy, FILE* f) {    (void)hen;
    (void)sm_proxy;
    char line[256];
    char hex[128];
    TransferMemory tmem = {};

    u8* src_small = memalign(GMMU_BUF_ALIGN, 0x1000);
    u8* src_big = memalign(GMMU_BUF_ALIGN, 0x10000);
    if (!src_small || !src_big) {
        probe_log_line(f, "[gmmu1i] heap alloc failed");
        free(src_small);
        free(src_big);
        return;
    }
    gmmu_fill_pattern((u32*)src_small, 0x1000 / 4, 0x5a5aa5a5u);
    gmmu_fill_pattern((u32*)src_big, 0x10000 / 4, 0x5a5aa5a5u ^ 0x1000u);

    probe_log_line(f,
                   "[gmmu1i] nvdrv:t + GetCharacteristics bootstrap before as-gpu ioctls");

    Service drv = {};
    Result rc = probe_open_service(sm_proxy, "nvdrv:t", &drv);
    snprintf(line, sizeof(line), "[gmmu1i] open('nvdrv:t')=0x%08x", rc);
    probe_log_line(f, line);
    if (R_FAILED(rc)) {
        rc = probe_open_service(sm_proxy, "nvdrv:s", &drv);
        snprintf(line, sizeof(line), "[gmmu1i] open('nvdrv:s')=0x%08x", rc);
        probe_log_line(f, line);
    }
    if (R_FAILED(rc)) {
        free(src_small);
        free(src_big);
        return;
    }

    probe_log_line(f, "[gmmu1i] step 2: session Initialize (tmem + cmd 3)");
    u32 init_st = 0xffffffffu;
    rc = gmmu_init_session(&drv, &tmem, &init_st);
    snprintf(line, sizeof(line),
             "[gmmu1i] Initialize=0x%08x status=0x%x", rc, init_st);
    probe_log_line(f, line);
    if (R_FAILED(rc)) {
        serviceClose(&drv);
        tmemClose(&tmem);
        free(src_small);
        free(src_big);
        return;
    }

    probe_log_line(f, "[gmmu1i] step 3: device opens");
    static const char* kNodes[] = {
        "/dev/nvmap", "/dev/nvhost-as-gpu", "/dev/nvhost-ctrl-gpu",
        "/dev/nvhost-gpu",
    };
    s32 fds[4] = { -1, -1, -1, -1 };
    for (u32 i = 0; i < 4; i++) {
        u32 status = 0xffffffffu;
        const Result orc = gmmu_open_dev(&drv, kNodes[i], &fds[i], &status);
        snprintf(line, sizeof(line),
                 "[gmmu1i] open_dev('%s')=0x%08x status=0x%x fd=%d", kNodes[i],
                 orc, status, fds[i]);
        probe_log_line(f, line);
    }

    s32 nvmap_fd = fds[0];
    s32 as_fd = fds[1];
    s32 ctrl_fd = fds[2];
    if (nvmap_fd < 0) {
        probe_log_line(f, "[gmmu1i] no nvmap fd; stopping");
        gmmu_cleanup_session(&drv, &tmem, f);
        free(src_small);
        free(src_big);
        return;
    }

    // Step 4: ctrl-gpu proven shapes (probe_nvdrv.c).  S2 selectors differ
    // from libounce/S1 values: GetCharacteristics = 0xc0104705 via Ioctl3
    // (cmd 12), hdr {0xd8, 0}, 0xd8 payload; ZCullGetCtxSize = 0x80044701
    // (cmd 1); ZCullGetInfo = 0x80284702 (cmd 1).  The cmd-1 controls
    // isolate whether the GPU-family cmd-1 forwarding works at all from
    // this launcher.
    if (ctrl_fd >= 0) {
        probe_log_line(f, "[gmmu1i] step 4: ctrl-gpu proven shapes");
        {
            struct { u64 buf_size; u64 buf_addr; } ghdr = { 0xd8, 0 };
            u8 graw[0xd8] = {};
            u32 gst = 0xffffffffu;
            const Result grc = gmmu_ioctl3(&drv, ctrl_fd, 0xc0104705u, &ghdr,
                                           sizeof(ghdr), graw, sizeof(graw),
                                           &gst);
            snprintf(line, sizeof(line),
                     "[gmmu1i] GetChar3(0xc0104705)=0x%08x st=0x%x buf=0x%016llx",
                     grc, gst, (unsigned long long)ghdr.buf_size);
            probe_log_line(f, line);
            if (R_SUCCEEDED(grc) && gst == 0) {
                const u32* w = (const u32*)graw;
                for (u32 b = 0; b < 0xd8 / 4; b += 8) {
                    const u32 e = (b + 8 <= 0xd8 / 4) ? b + 8 : 0xd8 / 4;
                    gmmu_hexline(w, b, e, hex, sizeof(hex));
                    snprintf(line, sizeof(line),
                             "[gmmu1i] gch3[%u..%u]: %s", b, e - 1, hex);
                    probe_log_line(f, line);
                }
                char chip[9] = {};
                memcpy(chip, graw + 0xa4, 8);
                snprintf(line, sizeof(line), "[gmmu1i] chip@+0xa4='%s'", chip);
                probe_log_line(f, line);
            }
        }
        {
            u32 zcs = 0;
            u32 zst = 0xffffffffu;
            const Result zrc = gmmu_ioctl1(&drv, ctrl_fd, 0x80044701u, &zcs,
                                           sizeof(zcs), &zst);
            snprintf(line, sizeof(line),
                     "[gmmu1i] ZCullGetCtxSize(0x80044701 cmd1)=0x%08x st=0x%x "
                     "val=%u", zrc, zst, zcs);
            probe_log_line(f, line);
        }
        {
            u32 zi[10] = {};
            u32 zst2 = 0xffffffffu;
            const Result zrc = gmmu_ioctl1(&drv, ctrl_fd, 0x80284702u, zi,
                                           sizeof(zi), &zst2);
            snprintf(line, sizeof(line),
                     "[gmmu1i] ZCullGetInfo(0x80284702 cmd1)=0x%08x st=0x%x",
                     zrc, zst2);
            probe_log_line(f, line);
        }
    }

    // Step 5: Create — proven size 0x1000 first, then 0x10000.  Both words.
    probe_log_line(f, "[gmmu1i] step 5: NVMAP Create (sizes 0x1000 -> 0x10000)");
    u32 nvmap_handle = 0;
    u32 created_size = 0;
    static const u32 kSizes[2] = { 0x1000u, 0x10000u };
    u32 status = 0xffffffffu;
    for (u32 i = 0; i < 2 && nvmap_handle == 0; i++) {
        u32 req[2] = { kSizes[i], 0 };
        rc = gmmu_ioctl1(&drv, nvmap_fd, 0xc0080101u /* Create */, req, 8,
                         &status);
        snprintf(line, sizeof(line),
                 "[gmmu1i] Create(size=0x%x)=0x%08x status=0x%x w0=0x%x w1=0x%x",
                 kSizes[i], rc, status, req[0], req[1]);
        probe_log_line(f, line);
        if (R_SUCCEEDED(rc) && status == 0) {
            if (req[0] != kSizes[i] && req[0] != 0) {
                nvmap_handle = req[0];
            } else if (req[1] != 0) {
                nvmap_handle = req[1];
            }
            if (nvmap_handle != 0)
                created_size = kSizes[i];
        }
    }

    if (nvmap_handle == 0) {
        probe_log_line(f, "[gmmu1i] Create refused on both sizes; stopping");
        gmmu_cleanup_session(&drv, &tmem, f);
        free(src_small);
        free(src_big);
        return;
    }

    u8* src = (created_size == 0x1000u) ? src_small : src_big;

    // Param sanity (proven recipe): sel=1 = NvMapParam_Size.
    probe_log_line(f, "[gmmu1i] step 6: NVMAP Param(size) sanity");
    {
        u32 pm[3] = { nvmap_handle, 1, 0 };
        u32 pst = 0;
        const Result prc = gmmu_ioctl1(&drv, nvmap_fd, 0xc00c0109u /* Param */,
                                       pm, sizeof(pm), &pst);
        snprintf(line, sizeof(line),
                 "[gmmu1i] Param(0xc00c0109 sel=1)=0x%08x st=0x%x val=0x%x "
                 "(want 0x%x)", prc, pst, pm[2], created_size);
        probe_log_line(f, line);
    }

    // Alloc — id-first 32B record (PROVEN in v1f: status=0x0).
    probe_log_line(f, "[gmmu1i] step 7: NVMAP Alloc (32B record, id-first)");
    u32 alloc[8] = {};
    alloc[0] = nvmap_handle;
    alloc[1] = 0;                          // heapmask
    alloc[2] = 1;                          // flags = 1
    alloc[3] = (u32)GMMU_BUF_ALIGN;        // align
    alloc[4] = 0;                          // kind
    alloc[5] = 0;                          // pad
    *(u64*)(void*)(alloc + 6) = (u64)src;  // addr = caller heap (offset 24)
    {
        gmmu_hexline(alloc, 0, 8, hex, sizeof(hex));
        snprintf(line, sizeof(line), "[gmmu1i] alloc record (pre):  %s", hex);
        probe_log_line(f, line);
    }
    rc = gmmu_ioctl1(&drv, nvmap_fd, 0xc0200104u /* Alloc */, alloc,
                     sizeof(alloc), &status);
    {
        gmmu_hexline(alloc, 0, 8, hex, sizeof(hex));
        snprintf(line, sizeof(line),
                 "[gmmu1i] Alloc(0xc0200104)=0x%08x status=0x%x", rc, status);
        probe_log_line(f, line);
        snprintf(line, sizeof(line), "[gmmu1i] alloc record (post): %s", hex);
        probe_log_line(f, line);
    }

    if (R_SUCCEEDED(rc) && status == 0) {
        if (as_fd < 0) {
            probe_log_line(f, "[gmmu1i] no nvhost-as-gpu fd; skipping as-gpu steps");
        } else {
            // AllocAsEx = 0x40284109 (40B).  nvn2 RE: record+4 = GPU AS
            // handle 0x2000000; E2 report: big_page_size = 0 on the real
            // AS creation.  Try bps 0 first, then 0x20000.
            probe_log_line(f, "[gmmu1i] step 8: AllocAsEx (40B: flags|ashandle|bps)");
            static const u32 kBps[2] = { 0x0u, 0x20000u };
            bool as_init = false;
            for (u32 i = 0; i < 2 && !as_init; i++) {
                u32 irec[10] = {}; // 40 bytes
                irec[0] = 0;       // flags
                irec[1] = 0x2000000u; // record+4 = GPU AS handle (nvn2 constant)
                *(u32*)(void*)(irec + 2) = kBps[i]; // byte 8 = big_page_size
                u32 ist = 0xffffffffu;
                rc = gmmu_ioctl1(&drv, as_fd, 0x40284109u /* InitializeEx */,
                                 irec, sizeof(irec), &ist);
                snprintf(line, sizeof(line),
                         "[gmmu1i] InitializeEx(0x40284109 bps=0x%x)=0x%08x "
                         "status=0x%x", kBps[i], rc, ist);
                probe_log_line(f, line);
                if (R_SUCCEEDED(rc) && ist == 0)
                    as_init = true;
            }

            // AllocSpace = 0xc0184102 (24B: pages@0, page_size@4, flags@8,
            // pad, u64 offset_out@16) — the SDK reserves fixed VA ranges
            // with this right after AS creation; also a control: if it
            // succeeds while AllocAsEx fails, the gate is AS-constructor-
            // specific.  flags=0 = any offset.
            probe_log_line(f, "[gmmu1i] step 8b: AllocSpace (0xc0184102, 16 pages)");
            {
                u32 srec[6] = {};
                srec[0] = 0x10;    // pages
                srec[1] = 0x1000;  // page_size
                srec[2] = 0;       // flags (0 = any offset)
                u32 sst = 0xffffffffu;
                const Result src2 = gmmu_ioctl1(&drv, as_fd, 0xc0184102u,
                                                srec, sizeof(srec), &sst);
                const u64 soff = *(u64*)(void*)(srec + 4);
                snprintf(line, sizeof(line),
                         "[gmmu1i] AllocSpace(0xc0184102)=0x%08x st=0x%x "
                         "offset=0x%016llx", src2, sst,
                         (unsigned long long)soff);
                probe_log_line(f, line);
            }

            // GetVARegions = 0xc0404108 (64B; capacity at record+8 per RE
            // doc: 24- or 48-byte entries written from record+16).
            probe_log_line(f, "[gmmu1i] step 9: GetVARegions (capacity=0x30) + aux");
            {
                u32 varecs[16] = {}; // 64 bytes
                varecs[2] = 0x30u;   // byte capacity 48
                u32 vst = 0xffffffffu;
                const Result vrc = gmmu_ioctl1(&drv, as_fd, 0xc0404108u,
                                               varecs, sizeof(varecs), &vst);
                snprintf(line, sizeof(line),
                         "[gmmu1i] GetVARegions(0xc0404108)=0x%08x st=0x%x",
                         vrc, vst);
                probe_log_line(f, line);
                gmmu_hexline(varecs, 0, 16, hex, sizeof(hex));
                snprintf(line, sizeof(line), "[gmmu1i] va[0..7]:  %s", hex);
                probe_log_line(f, line);
                gmmu_hexline(varecs, 8, 16, hex, sizeof(hex));
                snprintf(line, sizeof(line), "[gmmu1i] va[8..15]: %s", hex);
                probe_log_line(f, line);
            }

            // GetVaRegionsAux = 0x8010410b (16B, from nvn2 fd-route RE).
            {
                u32 aux[4] = {};
                u32 ast = 0xffffffffu;
                const Result arc = gmmu_ioctl1(&drv, as_fd, 0x8010410bu, aux,
                                               sizeof(aux), &ast);
                gmmu_hexline(aux, 0, 4, hex, sizeof(hex));
                snprintf(line, sizeof(line),
                         "[gmmu1i] GetVaRegionsAux(0x8010410b)=0x%08x st=0x%x "
                         "rec: %s", arc, ast, hex);
                probe_log_line(f, line);
            }

            // MapBufferEx: nvn2 fd-route uses 0xc0284106 (nvkernel-selected);
            // libounce says 0xc0284109.  Try SDK value first, libounce
            // fallback second.  40B record; IOVA at bytes 32-39.
            probe_log_line(f, "[gmmu1i] step 10: MapBufferEx (0xc0284106/0xc0284109)");
            u32 mrec[10] = {};
            mrec[0] = 1;       // flags: read+write
            mrec[1] = 0x00060006u; // kind: two u16 (nvn2 kind0=kind1=6)
            mrec[2] = nvmap_handle;
            mrec[3] = (u32)GMMU_BUF_ALIGN; // page_size
            *(u64*)(void*)(mrec + 4) = 0;              // buffer_offset
            *(u64*)(void*)(mrec + 6) = created_size;   // mapping_size
            *(u64*)(void*)(mrec + 8) = 0;              // input_offset / out: iova
            static const u32 kMapReq[2] = { 0xc0284106u, 0xc0284109u };
            u32 map_st = 0xffffffffu;
            for (u32 i = 0; i < 2 && map_st != 0; i++) {
                rc = gmmu_ioctl1(&drv, as_fd, kMapReq[i], mrec, sizeof(mrec),
                                 &map_st);
                snprintf(line, sizeof(line),
                         "[gmmu1i] MapBufferEx(0x%08x)=0x%08x status=0x%x "
                         "iova_out=0x%016llx", kMapReq[i], rc, map_st,
                         (unsigned long long) * (u64*)(void*)(mrec + 8));
                probe_log_line(f, line);
            }
            status = map_st;
            const u64 iova = *(u64*)(void*)(mrec + 8);
            if (R_SUCCEEDED(rc) && status == 0 && iova != 0) {
                snprintf(line, sizeof(line),
                         "[gmmu1i] GMMU MAP PROOF: heap %p (%u bytes) -> "
                         "iova=0x%016llx", src, created_size,
                         (unsigned long long)iova);
                probe_log_line(f, line);

                // UnmapBuffer = 0xc0084105 (8B {offset u64}).
                u64 uoff = iova;
                u32 ust = 0xffffffffu;
                const Result urc = gmmu_ioctl1(&drv, as_fd, 0xc0084105u,
                                               &uoff, sizeof(uoff), &ust);
                snprintf(line, sizeof(line),
                         "[gmmu1i] UnmapBuffer(0xc0084105)=0x%08x status=0x%x",
                         urc, ust);
                probe_log_line(f, line);
            }
        }
    }

    // Free (24B record, proven shape).
    probe_log_line(f, "[gmmu1i] step 11: NVMAP Free (0xc0180105, 24B)");
    {
        u32 frec[6] = { nvmap_handle, 0, 0, 0, 0, 0 };
        u32 fst = 0;
        const Result frc = gmmu_ioctl1(&drv, nvmap_fd, 0xc0180105u /* Free */,
                                       frec, sizeof(frec), &fst);
        snprintf(line, sizeof(line),
                 "[gmmu1i] Free(0xc0180105)=0x%08x status=0x%x", frc, fst);
        probe_log_line(f, line);
    }

    gmmu_cleanup_session(&drv, &tmem, f);
    free(src_small);
    free(src_big);
    probe_log_line(f, "[gmmu1i] done");
}
