// SPDX-License-Identifier: MIT
// FECS-D11/D13: donor-pinned CPU DRAM page flow.
// 1. nvkernel-probe pins a donor-owned CPU DRAM page (SVC 0x80/0x81) and
//    publishes {PA, sentinel} in the srepo:u KHNC2 control block.
// 2. nvgpu-probe mode 11 reads that PA through FECS method 0x67 (xdld only);
//    mode 13 performs the controlled physical store at that PA (v9) — the
//    donor re-reads the page on ack and names the CPU verdict.
// 3. The launcher acknowledges the donor so it unpins and exits cleanly.
#include "probe_common.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <kaihen.h>
#include <switch/arm/counter.h>
#include "../../../common/nvkernel_dump_protocol.h"

static Result set_nvkernel_pin_args(Service* sm_proxy, u32 tag, u32 hold_ms) {
    Service ldr = {};
    Result rc = probe_open_service(sm_proxy, "ldr:shel", &ldr);
    if (R_FAILED(rc))
        return rc;

    char arg_str[64];
    const int len = snprintf(arg_str, sizeof(arg_str), "KHNK1 %x 0 0 0 %u",
                             tag & 0xffffu, hold_ms);
    const u64 program_id = PID_NVKERNEL;
    rc = serviceDispatchIn(&ldr, 0 /* SetProgramArgument */, program_id,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = {{ arg_str, (size_t)len + 1 }});
    serviceClose(&ldr);
    return rc;
}

static Result launch_donor(Service* hen, u64 program_id, const char* path,
                           const char* tag, HenDonorLaunchStatus* dst) {
    HenDonorLaunchRequest req = {};
    req.program_id = program_id;
    snprintf(req.executable_path, sizeof(req.executable_path), "%s", path);

    Result rc = henLaunchDonorProgram(hen, &req);
    memset(dst, 0, sizeof(*dst));
    if (R_SUCCEEDED(rc)) {
        for (u32 i = 0; i < 150; i++) {
            svcSleepThread(100000000ULL);
            rc = henGetDonorLaunchStatus(hen, dst);
            if (R_FAILED(rc) || !dst->busy)
                break;
        }
    }
    (void)tag;
    return rc;
}

static void run_fecs_pin_flow(Service* hen, Service* sm_proxy, u32 fecs_mode,
                              FILE* log) {
    char line[256];
    char pfx[16];
    char full_path[160];
    struct stat st = {};
    snprintf(pfx, sizeof(pfx), "[fecs-d%02u]", fecs_mode);
    snprintf(full_path, sizeof(full_path), "sdmc:%s", PROBE_NVKERNEL_NSO_PATH);
    if (stat(full_path, &st) != 0) {
        snprintf(line, sizeof(line), "%s missing sdmc:%s", pfx, PROBE_NVKERNEL_NSO_PATH);
        probe_log_line(log, line);
        return;
    }
    snprintf(full_path, sizeof(full_path), "sdmc:%s", PROBE_DONOR_NSO_PATH);
    if (stat(full_path, &st) != 0) {
        snprintf(line, sizeof(line), "%s missing sdmc:%s", pfx, PROBE_DONOR_NSO_PATH);
        probe_log_line(log, line);
        return;
    }

    const u32 tag = (u32)(armGetSystemTick() & 0xffffu) | 0x3000u;
    const u32 hold_ms = 20000u;
    Result arc = set_nvkernel_pin_args(sm_proxy, tag, hold_ms);
    snprintf(line, sizeof(line), "%s set_nvkernel_args(tag=%04x hold_ms=%u)=0x%08x",
             pfx, tag, hold_ms, arc);
    probe_log_line(log, line);
    if (R_FAILED(arc))
        return;

    HenDonorLaunchStatus dst = {};
    Result lrc = launch_donor(hen, PID_NVKERNEL, PROBE_NVKERNEL_NSO_PATH, "nvk", &dst);
    snprintf(line, sizeof(line),
             "%s launch(nvkernel)=0x%08x res=0x%08x pid=%" PRIu64,
             pfx, lrc, dst.result, dst.process_id);
    probe_log_line(log, line);
    if (R_FAILED(lrc) || R_FAILED(dst.result))
        return;

    SrepoPool pool;
    Result prc = srepo_open_pool(sm_proxy, &pool, log);
    if (R_FAILED(prc))
        return;
    if (!pool.writable) {
        snprintf(line, sizeof(line),
                 "%s srepo pool not writable; cannot acknowledge donor", pfx);
        probe_log_line(log, line);
        srepo_close_pool(&pool);
        return;
    }

    NvKernelRelayControl* ctrl = NULL;
    const u64 ctrl_deadline = armGetSystemTick() + armNsToTicks(5000000000ULL);
    while (!ctrl && armGetSystemTick() < ctrl_deadline) {
        find_relay_control(&pool, tag, &ctrl);
        if (!ctrl)
            svcSleepThread(1000000ULL);
    }
    if (!ctrl) {
        snprintf(line, sizeof(line), "%s KHNC2 control block not found", pfx);
        probe_log_line(log, line);
        srepo_close_pool(&pool);
        return;
    }

    const u64 pin_deadline = armGetSystemTick() + armNsToTicks(5000000000ULL);
    while (ctrl->phase == NvKernelRelayPhase_Init && armGetSystemTick() < pin_deadline)
        svcSleepThread(1000000ULL);

    const u32 phase = ctrl->phase;
    const u64 pin_pa = ((u64)ctrl->pin_pa_hi << 32) | ctrl->pin_pa_lo;
    const u32 sentinel = ctrl->pin_sentinel;
    const u32 readback = ctrl->pin_readback;
    const u32 pin_status = ctrl->pin_status;
    snprintf(line, sizeof(line),
             "%s pinhold phase=%u pa=0x%010" PRIx64
             " sentinel=0x%08x readback=0x%08x status=0x%08x",
             pfx, phase, pin_pa, sentinel, readback, pin_status);
    probe_log_line(log, line);

    if (phase == NvKernelRelayPhase_PinReady && pin_status == 0u && pin_pa != 0u) {
        if (fecs_mode == 11)
            probe_run_nvgpu_donor_fecs_custom(hen, sm_proxy, pin_pa, sentinel, log);
        else
            probe_run_nvgpu_donor_fecs13(hen, sm_proxy, pin_pa, sentinel, log);
    } else {
        snprintf(line, sizeof(line), "%s skipped nvgpu-probe: donor pin not ready", pfx);
        probe_log_line(log, line);
    }

    __sync_synchronize();
    ctrl->ack = 1u;
    __sync_synchronize();
    const u64 done_deadline = armGetSystemTick() + armNsToTicks(2000000000ULL);
    while (ctrl->phase != NvKernelRelayPhase_Done &&
           ctrl->phase != NvKernelRelayPhase_Error &&
           armGetSystemTick() < done_deadline) {
        svcSleepThread(1000000ULL);
    }
    snprintf(line, sizeof(line),
             "%s donor release ack=1 phase=%u error=0x%08x",
             pfx, ctrl->phase, ctrl->error);
    probe_log_line(log, line);

    // D13 CPU verdict straight from the relay control block (the donor wrote
    // it after its ack-wait re-read of the pinned page).
    if (fecs_mode == 13) {
        const u32 vf_page0 = ctrl->post_fecs_page0;
        const u32 vf_state = ctrl->post_fecs_state;
        snprintf(line, sizeof(line),
                 "%s CPU VERDICT: post_fecs_state=%u page0=0x%08x sentinel=0x%08x %s",
                 pfx, vf_state, vf_page0, sentinel,
                 vf_state == 2u ? "MARKER-WRITTEN — FECS DMA store hit Application DRAM" :
                 vf_state == 1u ? "UNCHANGED — no FECS store landed" :
                 vf_state == 3u ? "CHANGED-OTHER — investigate" : "UNKNOWN (donor did not report)");
        probe_log_line(log, line);
    }

    // Best-effort: also fetch the donor's full text report (may exceed the
    // chunk cap for long reports; the control-block verdict above is
    // authoritative).
    size_t rep_bytes = 0;
    Result trc = write_text_report_from_pool(&pool, tag, PROBE_FECS_PIN_NVK_LOG_PATH,
                                             &rep_bytes, log);
    snprintf(line, sizeof(line),
             "%s nvkernel text report=0x%08x bytes=%zu -> %s",
             pfx, trc, rep_bytes, PROBE_FECS_PIN_NVK_LOG_PATH);
    probe_log_line(log, line);

    srepo_close_pool(&pool);
}

void probe_run_fecs_isolation(Service* hen, Service* sm_proxy, FILE* log) {
    run_fecs_pin_flow(hen, sm_proxy, 11, log);
}

void probe_run_fecs_d13(Service* hen, Service* sm_proxy, FILE* log) {
    run_fecs_pin_flow(hen, sm_proxy, 13, log);
}
