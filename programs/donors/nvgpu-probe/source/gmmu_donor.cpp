// SPDX-License-Identifier: GPL-2.0-only
// Donor-side GMMU chain (mode 21): the exact launcher-side v1i sequence, run
// INSIDE the nvservices-KAC donor process.  Isolates the one variable the
// launcher-side chain could not: the OWNER PROCESS identity.  The launcher
// passes its own process handle as the session owner; if nvkernel's address-
// space constructor validates the owner's GPU permission, only a GPU-permitted
// process (nvservices' donor) can pass.  A donor-side success relocates the
// whole GMMU/DMA path into the donor, which is our standard pattern anyway.
//
// Same selectors as launcher v1i (all launcher-proven):
//   session nvdrv:t -> cmd 3 Initialize -> nodes -> GetChar3 0xc0104705 (cmd12)
//   -> nvmap Create 0xc0080101 -> Param 0xc00c0109 -> Alloc 0xc0200104 (id-first)
//   -> AllocAsEx 0x40284109 {flags, as_handle 0x2000000@+4, bps 0|0x20000}
//   -> AllocSpace 0xc0184102 -> GetVARegions 0xc0404108 + aux 0x8010410b
//   -> MapBufferEx 0xc0284106 / 0xc0284109 -> Free 0xc0180105.
// No FECS registers are touched; the chain cannot wedge the GPU.
#include "gmmu_donor.hpp"

#include <switch.h>

#include <malloc.h>
#include <stdio.h>
#include <string.h>

namespace nvgpu_audit {
namespace {

constexpr u64 kBufAlign = 0x1000ULL;
constexpr u32 kAsHandle = 0x2000000u;

struct NodeFd {
    const char* path;
    s32 fd;
    u32 status;
};

Result gmmu_open_dev(Service* drv, const char* path, s32* out_fd,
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

Result gmmu_ioctl1(Service* drv, s32 fd, u32 request, void* buf, size_t sz,
                   u32* out_status) {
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

Result gmmu_ioctl3(Service* drv, s32 fd, u32 req, void* hdr, size_t hdr_sz,
                   void* extra_out, size_t extra_sz, u32* out_status) {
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

Result gmmu_init_session(Service* drv, TransferMemory* tmem, u32* out_st) {
    Result rc = tmemCreate(tmem, 0x10000, Perm_None);
    if (R_FAILED(rc))
        return rc;
    const u32 tmem_sz = 0x10000;
    *out_st = 0xffffffffu;
    rc = serviceDispatchInOut(drv, 3 /* Initialize */, tmem_sz, *out_st,
        .in_num_handles = 2,
        .in_handles = { CUR_PROCESS_HANDLE, tmem->handle });
    tmemCloseHandle(tmem);
    return rc;
}

} // namespace

void probeGmmuDonorChain(void (*append)(const char*)) {
    char line[256];
    char hex[128];
    const auto put = [&](const char* s) { append(s); };

    u8* src = static_cast<u8*>(memalign(static_cast<size_t>(kBufAlign), 0x1000));
    if (!src) {
        append("[gmmu21] heap alloc failed\n  FECS RESULT: NOT OK (heap)\n");
        return;
    }
    for (u32 i = 0; i < 0x1000 / 4; i++)
        reinterpret_cast<u32*>(src)[i] = 0x5a5aa5a5u ^ i;

    put("[gmmu21] donor-side GMMU chain (owner = donor process under nvservices)\n");

    Service drv = {};
    Result rc = smGetService(&drv, "nvdrv:t");
    snprintf(line, sizeof(line), "[gmmu21] open('nvdrv:t')=0x%08x\n", rc);
    put(line);
    if (R_FAILED(rc)) {
        rc = smGetService(&drv, "nvdrv:s");
        snprintf(line, sizeof(line), "[gmmu21] open('nvdrv:s')=0x%08x\n", rc);
        put(line);
    }
    if (R_FAILED(rc)) {
        free(src);
        append("  FECS RESULT: NOT OK (no session)\n");
        return;
    }

    TransferMemory tmem = {};
    u32 init_st = 0xffffffffu;
    rc = gmmu_init_session(&drv, &tmem, &init_st);
    snprintf(line, sizeof(line),
                  "[gmmu21] Initialize=0x%08x status=0x%x\n", rc, init_st);
    put(line);
    if (R_FAILED(rc)) {
        serviceClose(&drv);
        tmemClose(&tmem);
        free(src);
        append("  FECS RESULT: NOT OK (init)\n");
        return;
    }

    static const char* kNodes[] = {
        "/dev/nvmap", "/dev/nvhost-as-gpu", "/dev/nvhost-ctrl-gpu",
        "/dev/nvhost-gpu",
    };
    NodeFd nodes[4] = {};
    for (u32 i = 0; i < 4; i++) {
        nodes[i].path = kNodes[i];
        const Result orc =
            gmmu_open_dev(&drv, kNodes[i], &nodes[i].fd, &nodes[i].status);
        snprintf(line, sizeof(line),
                      "[gmmu21] open_dev('%s')=0x%08x st=0x%x fd=%d\n",
                      kNodes[i], orc, nodes[i].status, nodes[i].fd);
        put(line);
    }

    s32 nvmap_fd = nodes[0].fd;
    s32 as_fd = nodes[1].fd;
    s32 ctrl_fd = nodes[2].fd;

    // GetChar3 — verifies ctrl-gpu ioctls work donor-side too.
    if (ctrl_fd >= 0) {
        struct { u64 buf_size; u64 buf_addr; } ghdr = { 0xd8, 0 };
        u8 graw[0xd8] = {};
        u32 gst = 0xffffffffu;
        const Result grc = gmmu_ioctl3(&drv, ctrl_fd, 0xc0104705u, &ghdr,
                                       sizeof(ghdr), graw, sizeof(graw), &gst);
        snprintf(line, sizeof(line),
                      "[gmmu21] GetChar3(0xc0104705)=0x%08x st=0x%x chip=%s\n",
                      grc, gst, R_SUCCEEDED(grc) && gst == 0
                                    ? (const char*)(graw + 0xa4)
                                    : "n/a");
        put(line);
    }

    if (nvmap_fd < 0) {
        put("[gmmu21] no nvmap fd; stopping\n");
        serviceClose(&drv);
        free(src);
        append("  FECS RESULT: NOT OK (no nvmap)\n");
        return;
    }

    // nvmap Create + Param + Alloc (launcher-proven shapes).
    u32 nvmap_handle = 0;
    u32 status = 0xffffffffu;
    {
        u32 req[2] = { 0x1000u, 0 };
        rc = gmmu_ioctl1(&drv, nvmap_fd, 0xc0080101u, req, sizeof(req), &status);
        nvmap_handle = req[1];
        snprintf(line, sizeof(line),
                      "[gmmu21] Create(0xc0080101)=0x%08x st=0x%x w0=0x%x w1=0x%x\n",
                      rc, status, req[0], req[1]);
        put(line);
    }
    if (R_SUCCEEDED(rc) && status == 0 && nvmap_handle != 0) {
        u32 pm[3] = { nvmap_handle, 1, 0 };
        u32 pst = 0;
        gmmu_ioctl1(&drv, nvmap_fd, 0xc00c0109u, pm, sizeof(pm), &pst);
        snprintf(line, sizeof(line),
                      "[gmmu21] Param sel=1 st=0x%x val=0x%x (want 0x1000)\n",
                      pst, pm[2]);
        put(line);

        u32 alloc[8] = {};
        alloc[0] = nvmap_handle;
        alloc[2] = 1;                          // flags
        alloc[3] = (u32)kBufAlign;             // align
        *reinterpret_cast<u64*>(alloc + 6) = reinterpret_cast<u64>(src);
        rc = gmmu_ioctl1(&drv, nvmap_fd, 0xc0200104u, alloc, sizeof(alloc),
                         &status);
        snprintf(line, sizeof(line),
                      "[gmmu21] Alloc(0xc0200104)=0x%08x st=0x%x addr=%p\n",
                      rc, status, static_cast<void*>(src));
        put(line);
    }

    bool as_ok = false;
    if (as_fd >= 0) {
        // AllocAsEx (bps 0 first, per the E2 observation).
        static const u32 kBps[2] = { 0x0u, 0x20000u };
        for (u32 i = 0; i < 2 && !as_ok; i++) {
            u32 irec[10] = {};
            irec[1] = kAsHandle;
            *reinterpret_cast<u32*>(irec + 2) = kBps[i];
            u32 ist = 0xffffffffu;
            rc = gmmu_ioctl1(&drv, as_fd, 0x40284109u, irec, sizeof(irec), &ist);
            snprintf(line, sizeof(line),
                          "[gmmu21] AllocAsEx(0x40284109 bps=0x%x)=0x%08x st=0x%x\n",
                          kBps[i], rc, ist);
            put(line);
            as_ok = R_SUCCEEDED(rc) && ist == 0;
        }

        u32 srec[6] = {};
        srec[0] = 0x10;
        srec[1] = 0x1000;
        u32 sst = 0xffffffffu;
        rc = gmmu_ioctl1(&drv, as_fd, 0xc0184102u, srec, sizeof(srec), &sst);
        snprintf(line, sizeof(line),
                      "[gmmu21] AllocSpace(0xc0184102)=0x%08x st=0x%x off=0x%016llx\n",
                      rc, sst,
                      static_cast<unsigned long long>(
                          *reinterpret_cast<u64*>(srec + 4)));
        put(line);

        u32 varecs[16] = {};
        varecs[2] = 0x30u;
        u32 vst = 0xffffffffu;
        rc = gmmu_ioctl1(&drv, as_fd, 0xc0404108u, varecs, sizeof(varecs), &vst);
        snprintf(line, sizeof(line),
                      "[gmmu21] GetVARegions(0xc0404108)=0x%08x st=0x%x\n", rc, vst);
        put(line);

        if (as_ok && nvmap_handle != 0) {
            u32 mrec[10] = {};
            mrec[0] = 1;
            mrec[1] = 0x00060006u;
            mrec[2] = nvmap_handle;
            mrec[3] = (u32)kBufAlign;
            *reinterpret_cast<u64*>(mrec + 6) = 0x1000ULL;
            static const u32 kMapReq[2] = { 0xc0284106u, 0xc0284109u };
            u32 map_st = 0xffffffffu;
            for (u32 i = 0; i < 2 && map_st != 0; i++) {
                rc = gmmu_ioctl1(&drv, as_fd, kMapReq[i], mrec, sizeof(mrec),
                                 &map_st);
                snprintf(line, sizeof(line),
                              "[gmmu21] MapBufferEx(0x%08x)=0x%08x st=0x%x iova=0x%016llx\n",
                              kMapReq[i], rc, map_st,
                              static_cast<unsigned long long>(
                                  *reinterpret_cast<u64*>(mrec + 8)));
                put(line);
            }
            if (map_st == 0) {
                const u64 iova = *reinterpret_cast<u64*>(mrec + 8);
                snprintf(line, sizeof(line),
                              "[gmmu21] GMMU MAP PROOF (donor): heap %p -> iova=0x%016llx\n",
                              static_cast<void*>(src),
                              static_cast<unsigned long long>(iova));
                put(line);
                u64 uoff = iova;
                u32 ust = 0xffffffffu;
                gmmu_ioctl1(&drv, as_fd, 0xc0084105u, &uoff, sizeof(uoff), &ust);
            }
        }
    }

    if (nvmap_handle != 0) {
        u32 frec[6] = { nvmap_handle, 0, 0, 0, 0, 0 };
        u32 fst = 0;
        gmmu_ioctl1(&drv, nvmap_fd, 0xc0180105u, frec, sizeof(frec), &fst);
        snprintf(line, sizeof(line),
                      "[gmmu21] Free(0xc0180105)=0x%08x st=0x%x\n", rc, fst);
        put(line);
    }

    serviceClose(&drv);
    // S2 releases the TransferMemory asynchronously; wait for perm restore.
    if (tmem.src_addr) {
        for (u32 i = 0; i < 200; i++) {
            MemoryInfo mi = {};
            u32 pi = 0;
            if (R_SUCCEEDED(svcQueryMemory(&mi, &pi,
                                           reinterpret_cast<u64>(tmem.src_addr))) &&
                (mi.perm & Perm_Rw) == Perm_Rw) {
                tmemClose(&tmem);
                break;
            }
            svcSleepThread(10000000ULL);
        }
    }
    free(src);

    snprintf(line, sizeof(line),
                  "[gmmu21] chain complete: as_init=%u (0 = as-gpu still refused)\n",
                  as_ok ? 1u : 0u);
    put(line);
    // A completed chain is a clean diagnostic result even when as-gpu refuses;
    // only a hang would have killed us before this line.
    append("  FECS RESULT: OK\n");
    (void)hex;
}

} // namespace nvgpu_audit
