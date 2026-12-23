// SPDX-License-Identifier: MIT
// Launches host1x-probe.nso under host1x (0400000000000065) via
// HenHomebrewCommand_LaunchDonorProgram and reads its read-only recon report
// strictly from RAM via the srepo:u cmd 13005 shared memory (zero NAND writes).
#include "probe_common.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <kaihen.h>
#include <switch/arm/counter.h>

static Result set_host1x_args(Service* sm_proxy, u32 tag) {
    Service ldr = {};
    Result rc = probe_open_service(sm_proxy, "ldr:shel", &ldr);
    if (R_FAILED(rc))
        return rc;

    char arg_str[48];
    const int len = snprintf(arg_str, sizeof(arg_str), "KHH1 %x", tag & 0xffffu);
    const u64 program_id = PID_HOST1X;
    rc = serviceDispatchIn(&ldr, 0 /* SetProgramArgument */, program_id,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = {{ arg_str, (size_t)len + 1 }});
    serviceClose(&ldr);
    return rc;
}

static void collect_host1x_report(SrepoPool* pool, u32 tag, FILE* log) {
    char line[256];
    NvKernelRelayControl* ctrl = NULL;
    const u64 deadline = armGetSystemTick() + armNsToTicks(10000000000ULL);
    while (armGetSystemTick() < deadline) {
        if (find_relay_control(pool, tag, &ctrl) != UINT32_MAX && ctrl)
            break;
        svcSleepThread(1000000ULL);
    }

    if (!ctrl) {
        probe_log_line(log, "[host1x-donor] no KHNC2 control; text-only fallback");
        svcSleepThread(500000000ULL);
        size_t got = 0;
        Result frc = write_text_report_from_pool(pool, tag, PROBE_HOST1X_LOG_PATH, &got, log);
        snprintf(line, sizeof(line), "[host1x-donor] srepo_fetch(tag=%04x)=0x%08x bytes=%zu -> %s",
                 tag, frc, got, PROBE_HOST1X_LOG_PATH);
        probe_log_line(log, line);
        return;
    }

    const u64 text_deadline = armGetSystemTick() + armNsToTicks(15000000000ULL);
    u32 phase = ctrl->phase;
    while (phase == NvKernelRelayPhase_Init) {
        if (armGetSystemTick() >= text_deadline) {
            probe_log_line(log, "[host1x-donor] timeout waiting for text report");
            return;
        }
        svcSleepThread(1000000ULL);
        phase = ctrl->phase;
    }
    if (phase == NvKernelRelayPhase_Error) {
        snprintf(line, sizeof(line), "[host1x-donor] donor error=0x%08x", ctrl->error);
        probe_log_line(log, line);
        return;
    }

    size_t got = 0;
    Result trc = write_text_report_from_pool(pool, tag, PROBE_HOST1X_LOG_PATH, &got, log);
    snprintf(line, sizeof(line), "[host1x-donor] text report=0x%08x bytes=%zu -> %s",
             trc, got, PROBE_HOST1X_LOG_PATH);
    probe_log_line(log, line);
    __sync_synchronize();
    ctrl->ack = 1;
    __sync_synchronize();
}

void probe_run_host1x_donor(Service* hen, Service* sm_proxy, FILE* log) {
    char line[256];
    struct stat st = {};
    if (stat("sdmc:" PROBE_HOST1X_NSO_PATH, &st) != 0) {
        snprintf(line, sizeof(line), "[host1x-donor] missing sdmc:%s (stage NSO first)",
                 PROBE_HOST1X_NSO_PATH);
        probe_log_line(log, line);
        return;
    }

    const u32 tag = (u32)(armGetSystemTick() & 0xffffu) | 0x4000u;
    Result arc = set_host1x_args(sm_proxy, tag);
    snprintf(line, sizeof(line), "[host1x-donor] set_args(tag=%04x)=0x%08x", tag, arc);
    probe_log_line(log, line);
    if (R_FAILED(arc))
        return;

    HenDonorLaunchRequest req = {};
    req.program_id = PID_HOST1X;
    snprintf(req.executable_path, sizeof(req.executable_path), "%s", PROBE_HOST1X_NSO_PATH);

    Result lrc = henLaunchDonorProgram(hen, &req);
    HenDonorLaunchStatus dst = {};
    if (R_SUCCEEDED(lrc)) {
        for (u32 i = 0; i < 150; i++) {
            svcSleepThread(100000000ULL);
            lrc = henGetDonorLaunchStatus(hen, &dst);
            if (R_FAILED(lrc) || !dst.busy)
                break;
        }
    }
    snprintf(line, sizeof(line), "[host1x-donor] launch=0x%08x res=0x%08x pid=%" PRIu64,
             lrc, dst.result, dst.process_id);
    probe_log_line(log, line);
    if (R_FAILED(lrc) || R_FAILED(dst.result))
        return;

    SrepoPool pool;
    Result prc = srepo_open_pool(sm_proxy, &pool, log);
    if (R_SUCCEEDED(prc)) {
        collect_host1x_report(&pool, tag, log);
        srepo_close_pool(&pool);
    }

    Service pm = {};
    if (R_SUCCEEDED(probe_open_service(sm_proxy, "pm:dmnt", &pm))) {
        u64 prog = 0;
        Result stat_rc = serviceDispatchInOut(&pm, 7, dst.process_id, prog);
        snprintf(line, sizeof(line), "[host1x-donor] pm_check(pid=%" PRIu64 ")=0x%08x prog=%016" PRIx64,
                 dst.process_id, stat_rc, prog);
        probe_log_line(log, line);
        serviceClose(&pm);
    }
}
