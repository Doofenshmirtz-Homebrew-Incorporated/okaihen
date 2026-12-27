// SPDX-License-Identifier: MIT
// Shared helpers for kaiHEN Step 4 surface probe (nvdrvdbg, nvdrv:t, nvgem,
// gpuk:drv, gpuk:gsv, tsec:m, and nvservices KAC-donor relay).
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <switch.h>

#include "../../../common/nvkernel_dump_protocol.h"

#define PROBE_LOG_PATH           "sdmc:/kaihen/logs/gpu-cmpt-probe.txt"
#define PROBE_DONOR_LOG_PATH     "sdmc:/kaihen/logs/nvgpu-probe.txt"
#define PROBE_FECS_LOG_PATH      "sdmc:/kaihen/logs/fecs-probe.txt"
#define PROBE_FECS_ISO_LOG_PATH  "sdmc:/kaihen/logs/fecs-iso.txt"
#define PROBE_DONOR_NSO_PATH     "/kaihen/bin/donors/nvgpu-probe.nso"
#define PROBE_NVKERNEL_LOG_PATH  "sdmc:/kaihen/logs/nvkernel-probe.txt"
#define PROBE_FECS_PIN_NVK_LOG_PATH "sdmc:/kaihen/logs/fecs-pin-nvkernel.txt"
#define PROBE_NVKERNEL_NSO_PATH  "/kaihen/bin/donors/nvkernel-probe.nso"
#define PROBE_BUS_LOG_PATH       "sdmc:/kaihen/logs/bus-probe.txt"
#define PROBE_BUS_NSO_PATH       "/kaihen/bin/donors/bus-probe.nso"
#define PROBE_FUSE_LOG_PATH      "sdmc:/kaihen/logs/fuse-dump.txt"
#define PROBE_CARVEOUT_DUMP_PATH "sdmc:/kaihen/dumps/gpu_carveout_082000000_083400000.bin"
#define PROBE_CARVEOUT_SIZE      0x01400000u
#define PID_NVSERVICES           0x0400000000000019ULL
#define PID_NVKERNEL             0x040000000000004fULL
#define PID_BUS                  0x040000000000000aULL
#define PID_VI2                  0x0400000000000063ULL
#define PID_TSEC                 0x040000000000008dULL
#define PROBE_TSEC_DONOR_LOG_PATH "sdmc:/kaihen/logs/tsec-probe.txt"
#define PROBE_TSEC_DONOR_NSO_PATH "/kaihen/bin/donors/tsec-probe.nso"
#define PID_HOST1X               0x0400000000000065ULL
#define PROBE_HOST1X_LOG_PATH    "sdmc:/kaihen/logs/host1x-probe.txt"
#define PROBE_HOST1X_NSO_PATH    "/kaihen/bin/donors/host1x-probe.nso"
#define PID_PTM                  0x0400000000000010ULL
#define PROBE_PTM_LOG_PATH       "sdmc:/kaihen/logs/ptm-probe.txt"
#define PROBE_PTM_NSO_PATH       "/kaihen/bin/donors/ptm-probe.nso"
#define PID_PCIE                 0x040000000000001dULL
#define PROBE_PCIE_LOG_PATH      "sdmc:/kaihen/logs/pcie-probe.txt"
#define PROBE_PCIE_NSO_PATH      "/kaihen/bin/donors/pcie-probe.nso"
#define PROBE_PCIE_IPC_LOG_PATH  "sdmc:/kaihen/logs/pcie-ipc.txt"
#define PID_AM                   0x0400000000000023ULL
#define PROBE_AM_LOG_PATH        "sdmc:/kaihen/logs/am-helper.txt"
#define PROBE_AM_RESIDENT_LOG_PATH "sdmc:/kaihen/logs/am-resident.txt"
#define PROBE_AM_NSO_PATH        "/kaihen/bin/donors/am-helper.nso"
#define PID_CREPORT              0x0400000000000036ULL
#define PROBE_CREPORT_LOG_PATH   "sdmc:/kaihen/logs/creport-dump.txt"
#define PROBE_KIP_LOG_PATH       "sdmc:/kaihen/logs/kip-probe.txt"
#define PROBE_KIP_WATCH_LOG_PATH "sdmc:/kaihen/logs/kip-watch.txt"
#define PROBE_CREPORT_NSO_PATH   "/kaihen/bin/donors/creport-dump.nso"
#define PROBE_ACTMON_CAR_LOG_PATH "sdmc:/kaihen/logs/actmon-car.txt"
#define PID_GSV1                 0x0400000000000081ULL
#define PROBE_GSV1_LOG_PATH      "sdmc:/kaihen/logs/gsv1-probe.txt"
#define PROBE_GSV1_NSO_PATH      "/kaihen/bin/donors/gsv1-probe.nso"

#define PROBE_SVC_LIFETIME_NSO_PATH "/kaihen/bin/donors/svc-lifetime.nso"
#define PROBE_SVC_PIN_LOG_PATH    "sdmc:/kaihen/logs/svc-pin.txt"
#define PROBE_SVC_SECURE_LOG_PATH "sdmc:/kaihen/logs/svc-secure.txt"

static inline Result probe_open_via_proxy(Service* sm_proxy, const char* name, Handle* out_h) {
    const SmServiceName enc = smEncodeName(name);
    return serviceDispatchIn(
        sm_proxy, 1 /* GetServiceHandle */, enc,
        .out_handle_attrs = { SfOutHandleAttr_HipcMove },
        .out_handles = out_h);
}

static inline Result probe_open_service(Service* sm_proxy, const char* name, Service* out) {
    Handle h = INVALID_HANDLE;
    const Result rc = probe_open_via_proxy(sm_proxy, name, &h);
    if (R_SUCCEEDED(rc))
        serviceCreate(out, h);
    return rc;
}

static inline void probe_log_line(FILE* f, const char* s) {
    printf("%s\n", s);
    if (f) {
        fputs(s, f);
        fputc('\n', f);
        fflush(f);
    }
}

void probe_sm_sweep(Service* sm_proxy, FILE* log);
void probe_nvdrvdbg_all(Service* sm_proxy, FILE* log);
void probe_nvgem_status(Service* sm_proxy, FILE* log);
void probe_nvdrv_privileged(Service* sm_proxy, FILE* log);

void probe_gsp_sync_ids(Service* sm_proxy, FILE* log);

void probe_gmmu_dma(Service* hen, Service* sm_proxy, FILE* log);
void probe_gmmu_gsv(Service* hen, Service* sm_proxy, FILE* log);
void probe_sass_poc(Service* hen, Service* sm_proxy, FILE* log);
void probe_cubin_run(Service* hen, Service* sm_proxy, FILE* log);
void probe_sass_gsv(Service* hen, Service* sm_proxy, FILE* log);
void probe_erpt_drain(Service* sm_proxy, FILE* log);

void probe_gpuk_surfaces(Service* sm_proxy, FILE* log);
void probe_gpuk_fuzz(Service* sm_proxy, FILE* log);
void probe_gpuk_slicemap(Service* sm_proxy, FILE* log);
void probe_tsec_surface(Service* sm_proxy, FILE* log);

void probe_run_nvgpu_donor(Service* hen, Service* sm_proxy, bool read_bar0, FILE* log);
void probe_run_nvgpu_donor_fecs(Service* hen, Service* sm_proxy, u32 fecs_mode, FILE* log);
void probe_run_nvgpu_donor_fecs20_cursor(Service* hen, Service* sm_proxy,
                                         u32 dense_cursor, FILE* log);
void probe_run_nvgpu_donor_fecs23_cursor(Service* hen, Service* sm_proxy,
                                         u32 dense_cursor, FILE* log);
void probe_run_nvgpu_donor_fecs_custom(Service* hen, Service* sm_proxy, u64 pin_pa,
                                       u32 pin_expected, FILE* log);
void probe_run_nvgpu_donor_fecs13(Service* hen, Service* sm_proxy, u64 pin_pa,
                                  u32 pin_expected, FILE* log);
void probe_run_fecs_isolation(Service* hen, Service* sm_proxy, FILE* log);
void probe_run_fecs_d13(Service* hen, Service* sm_proxy, FILE* log);
void probe_run_nvkernel_donor(Service* hen, Service* sm_proxy, FILE* log);
void probe_run_tsec_donor(Service* hen, Service* sm_proxy, FILE* log);
void probe_run_host1x_donor(Service* hen, Service* sm_proxy, FILE* log);
void probe_run_ptm_donor(Service* hen, Service* sm_proxy, FILE* log);
void probe_pcie_live_ipc(Service* sm_proxy, FILE* log);
void probe_run_pcie_donor(Service* hen, Service* sm_proxy, FILE* log);
void probe_run_bus_donor(Service* hen, Service* sm_proxy, FILE* log);
void probe_run_am_helper(Service* hen, Service* sm_proxy, FILE* log);
void probe_run_am_resident(Service* hen, Service* sm_proxy, FILE* log);
void probe_run_creport_donor(Service* hen, Service* sm_proxy, FILE* log);
void probe_run_creport_kip_sweep(Service* hen, Service* sm_proxy, FILE* log);
void probe_kip_watch_start(Service* hen, Service* sm_proxy, FILE* log);
void probe_kip_watch_get(Service* hen, Service* sm_proxy, FILE* log);
void probe_gpu_unmap(Service* hen, Service* sm_proxy, FILE* log);
void probe_gpu_free(Service* hen, Service* sm_proxy, FILE* log);
void probe_gpu_race(Service* hen, Service* sm_proxy, FILE* log);
void probe_svc_lifetime(Service* hen, Service* sm_proxy, u64 program_id, const char* path, FILE* log);
void probe_fuse_dump(Service* hen, Service* sm_proxy, FILE* log);
void probe_run_gsv1_donor(Service* hen, Service* sm_proxy, FILE* log);
void probe_actmon_car(Service* hen, Service* sm_proxy, FILE* log);

// Live srepo:u cmd 13005 logger shared-memory pool, shared by the srepo-backed
// KAC donors (nvkernel-probe, tsec-probe). RAM-only; no NAND writes.
typedef struct {
    Service srepo;
    Service logger;
    Handle sh_h;
    SharedMemory sh;
    u8* base;
    u32 pool_size;
    u32 stride;
    bool mapped;
    bool writable;
} SrepoPool;

Result srepo_open_pool(Service* sm_proxy, SrepoPool* pool, FILE* log);
void srepo_close_pool(SrepoPool* pool);
Result write_text_report_from_pool(SrepoPool* pool, u32 tag, const char* out_path,
                                   size_t* out_bytes, FILE* log);
u32 find_relay_control(SrepoPool* pool, u32 tag, NvKernelRelayControl** out_ctrl);
