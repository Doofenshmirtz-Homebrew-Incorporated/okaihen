// SPDX-License-Identifier: MIT
// Launches am-helper.nso (0400000000000023) via srepo:u one-shot recon mode
// and creport-dump.nso (0400000000000036) via erpt:c -> erpt:r relay.
#include "probe_common.h"
#include "../../../common/am_helper_protocol.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <kaihen.h>
#include <switch/arm/counter.h>

static Result set_program_args(Service* sm_proxy, u64 program_id, const char* arg_str) {
    Service ldr = {};
    Result rc = probe_open_service(sm_proxy, "ldr:shel", &ldr);
    if (R_FAILED(rc))
        return rc;
    rc = serviceDispatchIn(&ldr, 0 /* SetProgramArgument */, program_id,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = {{ arg_str, strlen(arg_str) + 1 }});
    serviceClose(&ldr);
    return rc;
}

static Result launch_donor_wait(Service* hen, u64 program_id, const char* nso_path,
                                HenDonorLaunchStatus* out_st) {
    HenDonorLaunchRequest req = {};
    req.program_id = program_id;
    snprintf(req.executable_path, sizeof(req.executable_path), "%s", nso_path);
    Result lrc = henLaunchDonorProgram(hen, &req);
    if (R_FAILED(lrc))
        return lrc;
    for (u32 i = 0; i < 150; i++) {
        svcSleepThread(100000000ULL);
        lrc = henGetDonorLaunchStatus(hen, out_st);
        if (R_FAILED(lrc) || !out_st->busy)
            return lrc;
    }
    return KERNELRESULT(TimedOut);
}

static void collect_srepo_text(SrepoPool* pool, u32 tag, const char* out_path,
                               const char* prefix, FILE* log) {
    char line[256];
    NvKernelRelayControl* ctrl = NULL;
    const u64 deadline = armGetSystemTick() + armNsToTicks(10000000000ULL);
    while (armGetSystemTick() < deadline) {
        if (find_relay_control(pool, tag, &ctrl) != UINT32_MAX && ctrl)
            break;
        svcSleepThread(1000000ULL);
    }

    if (!ctrl) {
        snprintf(line, sizeof(line), "[%s] no KHNC2 control; text-only fallback", prefix);
        probe_log_line(log, line);
        svcSleepThread(500000000ULL);
        size_t got = 0;
        Result frc = write_text_report_from_pool(pool, tag, out_path, &got, log);
        snprintf(line, sizeof(line), "[%s] srepo_fetch(tag=%04x)=0x%08x bytes=%zu -> %s",
                 prefix, tag, frc, got, out_path);
        probe_log_line(log, line);
        return;
    }

    const u64 text_deadline = armGetSystemTick() + armNsToTicks(15000000000ULL);
    u32 phase = ctrl->phase;
    while (phase == NvKernelRelayPhase_Init) {
        if (armGetSystemTick() >= text_deadline) {
            snprintf(line, sizeof(line), "[%s] timeout waiting for text report", prefix);
            probe_log_line(log, line);
            return;
        }
        svcSleepThread(1000000ULL);
        phase = ctrl->phase;
    }
    if (phase == NvKernelRelayPhase_Error) {
        snprintf(line, sizeof(line), "[%s] donor error=0x%08x", prefix, ctrl->error);
        probe_log_line(log, line);
        return;
    }

    size_t got = 0;
    Result trc = write_text_report_from_pool(pool, tag, out_path, &got, log);
    snprintf(line, sizeof(line), "[%s] text report=0x%08x bytes=%zu -> %s",
             prefix, trc, got, out_path);
    probe_log_line(log, line);
    __sync_synchronize();
    ctrl->ack = 1;
    __sync_synchronize();
}

void probe_run_am_helper(Service* hen, Service* sm_proxy, FILE* log) {
    char line[256];
    struct stat st = {};
    if (stat("sdmc:" PROBE_AM_NSO_PATH, &st) != 0) {
        snprintf(line, sizeof(line), "[am-helper] missing sdmc:%s (stage NSO first)",
                 PROBE_AM_NSO_PATH);
        probe_log_line(log, line);
        return;
    }

    const u32 tag = (u32)(armGetSystemTick() & 0xffffu) | 0x6000u;
    char arg_str[48];
    snprintf(arg_str, sizeof(arg_str), "KHAM1 %x 0", tag & 0xffffu);
    Result arc = set_program_args(sm_proxy, PID_AM, arg_str);
    snprintf(line, sizeof(line), "[am-helper] set_args(tag=%04x)=0x%08x", tag, arc);
    probe_log_line(log, line);
    if (R_FAILED(arc))
        return;

    HenDonorLaunchStatus dst = {};
    Result lrc = launch_donor_wait(hen, PID_AM, PROBE_AM_NSO_PATH, &dst);
    snprintf(line, sizeof(line), "[am-helper] launch=0x%08x res=0x%08x pid=%" PRIu64,
             lrc, dst.result, dst.process_id);
    probe_log_line(log, line);
    if (R_FAILED(lrc) || R_FAILED(dst.result))
        return;

    SrepoPool pool;
    Result prc = srepo_open_pool(sm_proxy, &pool, log);
    if (R_SUCCEEDED(prc)) {
        collect_srepo_text(&pool, tag, PROBE_AM_LOG_PATH, "am-helper", log);
        srepo_close_pool(&pool);
    }

    Service pm = {};
    if (R_SUCCEEDED(probe_open_service(sm_proxy, "pm:dmnt", &pm))) {
        u64 prog = 0;
        Result stat_rc = serviceDispatchInOut(&pm, 7, dst.process_id, prog);
        snprintf(line, sizeof(line), "[am-helper] pm_check(pid=%" PRIu64 ")=0x%08x prog=%016" PRIx64,
                 dst.process_id, stat_rc, prog);
        probe_log_line(log, line);
        serviceClose(&pm);
    }
}

// Read-only preflight: verify Switch 2 SM accepts a 12-byte TIPC
// GetServiceHandle {u32 space_set, SmServiceName name} on a FRESH, disposable
// svcConnectToNamedPort("sm:") session (testing "ldr:ro", which RO registers
// in spaces 1 and 2). Nothing here touches FS's master_ SM session, so a
// rejection cannot kill SM for other homebrew. Returns true only if the
// space-2 lookup wire format is accepted (rc success, or a name-resolution
// error that still proves SM parsed the 12-byte layout).
static bool preflight_disposable_sm_space2(FILE* rf) {
    struct SpaceGet {
        u32 space_set;
        SmServiceName name;
    } in = { AM_HELPER_SPACE, smEncodeName("ldr:ro") };
    char line[160];

    Handle sm_h = INVALID_HANDLE;
    Result crc = svcConnectToNamedPort(&sm_h, "sm:");
    if (R_FAILED(crc) || sm_h == INVALID_HANDLE) {
        snprintf(line, sizeof(line), "[preflight] connect sm:=0x%08x (cannot verify; skipping sm_proxy space-2)", crc);
        probe_log_line(rf, line);
        return false;
    }

    TipcService sm;
    tipcCreate(&sm, sm_h);
    Result rrc = tipcDispatch(&sm, 0 /* RegisterClient */, .in_send_pid = true);
    snprintf(line, sizeof(line), "[preflight] disposable sm: RegisterClient=0x%08x", rrc);
    probe_log_line(rf, line);

    Handle out = INVALID_HANDLE;
    Result grc = tipcDispatchIn(&sm, 1 /* GetServiceHandle */, in,
        .out_handle_attrs = { SfOutHandleAttr_HipcMove },
        .out_handles = &out);
    snprintf(line, sizeof(line),
             "[preflight] 12B TIPC GetServiceHandle(space=2,\"ldr:ro\")=0x%08x handle=0x%x", grc, out);
    probe_log_line(rf, line);
    if (R_SUCCEEDED(grc) && out != INVALID_HANDLE)
        svcCloseHandle(out);

    tipcClose(&sm);

    // SM accepting the wire layout (success) is the green light. Any failure
    // keeps us off the master_ 12-byte path, since we cannot prove it is safe.
    const bool ok = R_SUCCEEDED(grc);
    snprintf(line, sizeof(line), "[preflight] space-2 wire layout %s",
             ok ? "ACCEPTED -> sm_proxy space-2 enabled" : "NOT confirmed -> sm_proxy space-2 SKIPPED");
    probe_log_line(rf, line);
    return ok;
}

void probe_run_am_resident(Service* hen, Service* sm_proxy, FILE* log) {
    (void)log;
    char line[256];
    mkdir("sdmc:/kaihen", 0777);
    mkdir("sdmc:/kaihen/logs", 0777);
    FILE* rf = fopen(PROBE_AM_RESIDENT_LOG_PATH, "w");

    probe_log_line(rf, "=== am-helper resident space-2 appletAE end-to-end ===");

    struct stat st = {};
    if (stat("sdmc:" PROBE_AM_NSO_PATH, &st) != 0) {
        snprintf(line, sizeof(line), "[am-resident] missing sdmc:%s (stage NSO first)", PROBE_AM_NSO_PATH);
        probe_log_line(rf, line);
        if (rf) fclose(rf);
        return;
    }

    // Stage 1: disposable-sm: preflight (never touches master_).
    const bool space2_ok = preflight_disposable_sm_space2(rf);

    // Launch am-helper in resident mode (KHAM1 <tag> 1): recon via srepo:u,
    // then stays resident serving space-2 appletAE.
    const u32 tag = (u32)(armGetSystemTick() & 0xffffu) | 0x6000u;
    char arg_str[48];
    snprintf(arg_str, sizeof(arg_str), "KHAM1 %x 1", tag & 0xffffu);
    Result arc = set_program_args(sm_proxy, PID_AM, arg_str);
    snprintf(line, sizeof(line), "[am-resident] set_args(tag=%04x,resident)=0x%08x", tag, arc);
    probe_log_line(rf, line);
    if (R_FAILED(arc)) {
        if (rf) fclose(rf);
        return;
    }

    HenDonorLaunchStatus dst = {};
    Result lrc = launch_donor_wait(hen, PID_AM, PROBE_AM_NSO_PATH, &dst);
    snprintf(line, sizeof(line), "[am-resident] launch=0x%08x res=0x%08x pid=%" PRIu64,
             lrc, dst.result, dst.process_id);
    probe_log_line(rf, line);
    if (R_FAILED(lrc) || R_FAILED(dst.result)) {
        if (rf) fclose(rf);
        return;
    }

    // Collect the donor's one-shot recon text (includes its own disposable-sm
    // space-2 check) to the am-helper log; the donor stays resident after.
    SrepoPool pool;
    if (R_SUCCEEDED(srepo_open_pool(sm_proxy, &pool, rf))) {
        collect_srepo_text(&pool, tag, PROBE_AM_LOG_PATH, "am-resident-recon", rf);
        srepo_close_pool(&pool);
    }

    if (!space2_ok) {
        probe_log_line(rf, "[am-resident] skipping sm_proxy space-2 round-trip (preflight did not confirm 12B TIPC)");
    } else {
        // Open space-2 "appletAE" through HEN's sm_proxy using the 12-byte TIPC
        // GetServiceHandle form (now that the preflight proved SM accepts it).
        struct SpaceGet {
            u32 space_set;
            SmServiceName name;
        } in = { AM_HELPER_SPACE, smEncodeName(AM_HELPER_SERVICE_NAME) };

        TipcService tsm;
        tipcCreate(&tsm, sm_proxy->session);
        Handle amh = INVALID_HANDLE;
        Result orc = tipcDispatchIn(&tsm, 1 /* GetServiceHandle */, in,
            .out_handle_attrs = { SfOutHandleAttr_HipcMove },
            .out_handles = &amh);
        snprintf(line, sizeof(line),
                 "[am-resident] sm_proxy 12B TIPC GetServiceHandle(space=2,\"appletAE\")=0x%08x handle=0x%x",
                 orc, amh);
        probe_log_line(rf, line);

        if (R_SUCCEEDED(orc) && amh != INVALID_HANDLE) {
            Service amsvc;
            serviceCreate(&amsvc, amh);

            // 1. Ping.
            AmHelperPingReply ping = {};
            Result prc = serviceDispatchOut(&amsvc, AmHelperCmd_Ping, ping);
            snprintf(line, sizeof(line),
                     "[am-resident] Ping=0x%08x magic=0x%08x (want 0x%08x) donor_pid=%" PRIu64,
                     prc, ping.magic, (u32)AM_HELPER_MAGIC, ping.process_id);
            probe_log_line(rf, line);

            // Our own process handle (a copy from HEN) is the freeze target.
            Handle self_proc = INVALID_HANDLE;
            Result hrc = henGetProcessHandle(hen, &self_proc);
            snprintf(line, sizeof(line), "[am-resident] henGetProcessHandle=0x%08x handle=0x%x",
                     hrc, self_proc);
            probe_log_line(rf, line);

            if (R_SUCCEEDED(hrc) && self_proc != INVALID_HANDLE) {
                // 2. SetProcessActivity(self, Runnable=0): proves the real
                // KProcess handle reaches svcSetProcessActivity in am-helper.
                u32 paused = 0;
                Result src = serviceDispatchIn(&amsvc, AmHelperCmd_SetProcessActivity, paused,
                    .in_num_handles = 1,
                    .in_handles = { self_proc });
                snprintf(line, sizeof(line), "[am-resident] SetProcessActivity(Runnable)=0x%08x", src);
                probe_log_line(rf, line);

                // 3. PulseProcessActivity(self, 50 ms): am-helper pauses us,
                // sleeps, then resumes us from its own process. We cannot time
                // the frozen span ourselves, so trust am-helper's measurement.
                u32 duration_ms = 50;
                AmHelperPulseReply pulse = {};
                Result purc = serviceDispatchInOut(&amsvc, AmHelperCmd_PulseProcessActivity,
                    duration_ms, pulse,
                    .in_num_handles = 1,
                    .in_handles = { self_proc });
                snprintf(line, sizeof(line),
                         "[am-resident] Pulse(50ms)=0x%08x pause_rc=0x%08x resume_rc=0x%08x elapsed_ms=%" PRIu64,
                         purc, pulse.pause_rc, pulse.resume_rc, (u64)(pulse.elapsed_ns / 1000000ULL));
                probe_log_line(rf, line);

                svcCloseHandle(self_proc);
            }

            // 4. Exit: am-helper unregisters space-2 appletAE and exits.
            Result erc = serviceDispatch(&amsvc, AmHelperCmd_Exit);
            snprintf(line, sizeof(line), "[am-resident] Exit=0x%08x", erc);
            probe_log_line(rf, line);
            serviceClose(&amsvc);
        }
    }

    // Confirm the donor process is gone (either via Exit, or the 60 s idle
    // timeout if the space-2 round-trip was skipped).
    Service pm = {};
    if (R_SUCCEEDED(probe_open_service(sm_proxy, "pm:dmnt", &pm))) {
        svcSleepThread(500000000ULL);
        u64 prog = 0;
        Result stat_rc = serviceDispatchInOut(&pm, 7, dst.process_id, prog);
        snprintf(line, sizeof(line), "[am-resident] pm_check(pid=%" PRIu64 ")=0x%08x prog=%016" PRIx64
                 " (NotFound => donor exited cleanly)", dst.process_id, stat_rc, prog);
        probe_log_line(rf, line);
        serviceClose(&pm);
    }

    probe_log_line(rf, "=== am-resident DONE ===");
    if (rf) fclose(rf);
}

static Result fetch_creport_attachment(Service* sm_proxy, const char* needle,
                                       const char* out_path, size_t* out_bytes) {
    *out_bytes = 0;
    Service erpt_r = {}, mgr = {}, ardr = {};
    Result rc = probe_open_service(sm_proxy, "erpt:r", &erpt_r);
    if (R_FAILED(rc))
        return rc;

    rc = serviceDispatch(&erpt_r, 1, .out_num_objects = 1, .out_objects = &mgr);
    if (R_FAILED(rc)) {
        serviceClose(&erpt_r);
        return rc;
    }

    static u8 list_buf[0x15e8];
    const u32 filter_all = 2;
    rc = serviceDispatchIn(&mgr, 0, filter_all,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
        .buffers = {{ list_buf, sizeof(list_buf) }});

    u32 count = 0;
    if (R_SUCCEEDED(rc))
        memcpy(&count, list_buf, sizeof(count));
    if (count > 50)
        count = 50;

    bool found = false;
    u8 attach_id[20] = {};
    const size_t nlen = strlen(needle);
    for (u32 i = 0; R_SUCCEEDED(rc) && i < count && !found; i++) {
        const u8* rec = list_buf + 8 + i * 0x70;
        u8 rep_id[20];
        memcpy(rep_id, rec + 4, 20);

        u8 att_recs[10][60] = {};
        u32 att_count = 0;
        Result arc = serviceDispatchInOut(&mgr, 6, rep_id, att_count,
            .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
            .buffers = {{ att_recs, sizeof(att_recs) }});
        if (R_FAILED(arc))
            continue;
        if (att_count > 10)
            att_count = 10;
        for (u32 j = 0; j < att_count; j++) {
            if (memmem(att_recs[j], 60, needle, nlen) != NULL) {
                memcpy(attach_id, att_recs[j], 20);
                found = true;
                break;
            }
        }
    }
    serviceClose(&mgr);

    if (!found) {
        serviceClose(&erpt_r);
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    rc = serviceDispatch(&erpt_r, 2, .out_num_objects = 1, .out_objects = &ardr);
    if (R_SUCCEEDED(rc)) {
        rc = serviceDispatchIn(&ardr, 0, attach_id);
        if (R_SUCCEEDED(rc)) {
            static u8 payload[128 * 1024];
            size_t total = 0;
            while (total < sizeof(payload)) {
                u32 actual = 0;
                const size_t chunk = (sizeof(payload) - total > 0x10000)
                                         ? 0x10000
                                         : (sizeof(payload) - total);
                rc = serviceDispatchOut(&ardr, 1, actual,
                    .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
                    .buffers = {{ payload + total, chunk }});
                if (R_FAILED(rc) || actual == 0)
                    break;
                total += actual;
            }
            serviceDispatch(&ardr, 4);
            mkdir("sdmc:/kaihen", 0777);
            mkdir("sdmc:/kaihen/logs", 0777);
            FILE* f = fopen(out_path, "wb");
            if (f) {
                fwrite(payload, 1, total, f);
                fclose(f);
            }
            *out_bytes = total;
        }
        serviceClose(&ardr);
    }
    serviceClose(&erpt_r);
    return rc;
}

void probe_run_creport_donor(Service* hen, Service* sm_proxy, FILE* log) {
    char line[256];
    struct stat st = {};
    if (stat("sdmc:" PROBE_CREPORT_NSO_PATH, &st) != 0) {
        snprintf(line, sizeof(line), "[creport] missing sdmc:%s (stage NSO first)",
                 PROBE_CREPORT_NSO_PATH);
        probe_log_line(log, line);
        return;
    }

    u64 own_pid = 0;
    svcGetProcessId(&own_pid, CUR_PROCESS_HANDLE);
    const u32 tag = ((u32)(armGetSystemTick() & 0xffffu) | 0x7000u) & 0xffffu;

    char arg_str[96];
    snprintf(arg_str, sizeof(arg_str), "KHCR1 %" PRIu64 " 2 1 0 0 %x", own_pid, tag);
    Result arc = set_program_args(sm_proxy, PID_CREPORT, arg_str);
    snprintf(line, sizeof(line), "[creport] set_args(pid=%" PRIu64 " tag=%04x)=0x%08x",
             own_pid, tag, arc);
    probe_log_line(log, line);
    if (R_FAILED(arc))
        return;

    HenDonorLaunchStatus dst = {};
    Result lrc = launch_donor_wait(hen, PID_CREPORT, PROBE_CREPORT_NSO_PATH, &dst);
    snprintf(line, sizeof(line), "[creport] launch=0x%08x res=0x%08x pid=%" PRIu64,
             lrc, dst.result, dst.process_id);
    probe_log_line(log, line);
    if (R_FAILED(lrc) || R_FAILED(dst.result))
        return;

    char needle[32];
    snprintf(needle, sizeof(needle), "khcr-%04x.bin", tag);
    size_t got = 0;
    Result frc = MAKERESULT(Module_Libnx, LibnxError_NotFound);
    for (u32 attempt = 0; attempt < 8; attempt++) {
        svcSleepThread(500000000ULL);
        frc = fetch_creport_attachment(sm_proxy, needle, PROBE_CREPORT_LOG_PATH, &got);
        if (R_SUCCEEDED(frc))
            break;
    }
    snprintf(line, sizeof(line), "[creport] erpt_fetch(%s)=0x%08x bytes=%zu -> %s",
             needle, frc, got, PROBE_CREPORT_LOG_PATH);
    probe_log_line(log, line);
}

void probe_run_creport_kip_sweep(Service* hen, Service* sm_proxy, FILE* log) {
    char line[256];
    struct stat st = {};
    if (stat("sdmc:" PROBE_CREPORT_NSO_PATH, &st) != 0) {
        snprintf(line, sizeof(line), "[kip-sweep] missing sdmc:%s (stage NSO first)",
                 PROBE_CREPORT_NSO_PATH);
        probe_log_line(log, line);
        return;
    }

    const u32 tag = ((u32)(armGetSystemTick() & 0xffffu) | 0x7800u) & 0xffffu;
    char arg_str[96];
    snprintf(arg_str, sizeof(arg_str), "KHCR1 1 3 1 50 0 %x", tag);
    Result arc = set_program_args(sm_proxy, PID_CREPORT, arg_str);
    snprintf(line, sizeof(line), "[kip-sweep] set_args(pid=1..80 tag=%04x)=0x%08x",
             tag, arc);
    probe_log_line(log, line);
    if (R_FAILED(arc))
        return;

    HenDonorLaunchStatus dst = {};
    Result lrc = launch_donor_wait(hen, PID_CREPORT, PROBE_CREPORT_NSO_PATH, &dst);
    snprintf(line, sizeof(line), "[kip-sweep] launch=0x%08x res=0x%08x pid=%" PRIu64,
             lrc, dst.result, dst.process_id);
    probe_log_line(log, line);
    if (R_FAILED(lrc) || R_FAILED(dst.result))
        return;

    char needle[32];
    snprintf(needle, sizeof(needle), "khcr-%04x.bin", tag);
    size_t got = 0;
    Result frc = MAKERESULT(Module_Libnx, LibnxError_NotFound);
    for (u32 attempt = 0; attempt < 10; attempt++) {
        svcSleepThread(500000000ULL);
        frc = fetch_creport_attachment(sm_proxy, needle, PROBE_KIP_LOG_PATH, &got);
        if (R_SUCCEEDED(frc))
            break;
    }
    snprintf(line, sizeof(line), "[kip-sweep] erpt_fetch(%s)=0x%08x bytes=%zu -> %s",
             needle, frc, got, PROBE_KIP_LOG_PATH);
    probe_log_line(log, line);
}

// Boot process watch. The donor must be running before anything crashes: with
// Loader gone, no process can be launched, HEN's donors included. Its reports
// go through erpt, so they survive a crash and a reboot.
#define WATCH_STATE_PATH "sdmc:/kaihen/logs/kip-watch-tag.txt"
#define WATCH_SECONDS    900u
#define WATCH_REPORTS    40u

static Result watch_fetch(Service* sm_proxy, u32 tag, const char* path, size_t* got) {
    char needle[32];
    snprintf(needle, sizeof(needle), "khcr-%04x.bin", tag);
    return fetch_creport_attachment(sm_proxy, needle, path, got);
}

void probe_kip_watch_start(Service* hen, Service* sm_proxy, FILE* log) {
    char line[256];
    struct stat st = {};
    if (stat("sdmc:" PROBE_CREPORT_NSO_PATH, &st) != 0) {
        probe_log_line(log, "[kip-watch] missing sdmc:" PROBE_CREPORT_NSO_PATH);
        return;
    }
    // Each report needs its own tag, so leave room for a full run.
    const u32 tag = ((u32)armGetSystemTick() & 0x0fc0u) | 0x8000u;
    char args[96];
    snprintf(args, sizeof(args), "KHCR1 1 4 1 9 %x %x", WATCH_SECONDS, tag);
    Result rc = set_program_args(sm_proxy, PID_CREPORT, args);
    HenDonorLaunchStatus dst = {};
    if (R_SUCCEEDED(rc))
        rc = launch_donor_wait(hen, PID_CREPORT, PROBE_CREPORT_NSO_PATH, &dst);
    snprintf(line, sizeof(line), "[kip-watch] launch=0x%08x res=0x%08x pid=%" PRIu64 " tag=%04x",
             rc, dst.result, dst.process_id, tag);
    probe_log_line(log, line);
    if (R_FAILED(rc) || R_FAILED(dst.result))
        return;

    FILE* f = fopen(WATCH_STATE_PATH, "wb");
    const bool saved = f && fprintf(f, "%x", tag) > 0;
    if ((f && fclose(f) != 0) || !saved)
        probe_log_line(log, "[kip-watch] could not save the tag; note it from the line above");

    size_t got = 0;
    rc = MAKERESULT(Module_Libnx, LibnxError_NotFound);
    for (u32 i = 0; i < 10 && R_FAILED(rc); i++) {
        svcSleepThread(500000000ULL);
        rc = watch_fetch(sm_proxy, tag, PROBE_KIP_WATCH_LOG_PATH, &got);
    }
    snprintf(line, sizeof(line), "[kip-watch] starting state=0x%08x bytes=%zu -> %s", rc, got,
             PROBE_KIP_WATCH_LOG_PATH);
    probe_log_line(log, line);
    probe_log_line(log, R_SUCCEEDED(rc)
        ? "[kip-watch] WATCHING for 15 minutes. Run KIP-WATCH-GET afterwards, also after a reboot."
        : "[kip-watch] the watcher did not report; treat it as not running");
}

void probe_kip_watch_get(Service* hen, Service* sm_proxy, FILE* log) {
    (void)hen;
    char line[256], path[128];
    u32 tag = 0;
    FILE* f = fopen(WATCH_STATE_PATH, "rb");
    if (f) {
        if (fscanf(f, "%x", &tag) != 1)
            tag = 0;
        fclose(f);
    }
    if (!tag) {
        probe_log_line(log, "[kip-watch] no watch was started");
        return;
    }
    mkdir("sdmc:/kaihen/dumps", 0777);
    static char head[4096];
    u32 found = 0, memory = 0;
    for (u32 i = 0; i < WATCH_REPORTS; i++) {
        size_t got = 0;
        snprintf(path, sizeof(path), "sdmc:/kaihen/dumps/kip-watch-%04x-%02u.bin", tag, i);
        if (R_FAILED(watch_fetch(sm_proxy, tag + i, path, &got)) || got == 0)
            continue;               // one lost report must not hide later ones
        found++;
        f = fopen(path, "rb");
        const size_t n = f ? fread(head, 1, sizeof(head) - 1, f) : 0;
        if (f)
            fclose(f);
        head[n] = 0;
        if (memcmp(head, "KHCWMEM", 8) == 0) {
            memory++;
            continue;
        }
        // Later text reports repeat the earlier lines, so the last one wins.
        if (strncmp(head, "=== boot process watch", 22) == 0) {
            f = fopen(PROBE_KIP_WATCH_LOG_PATH, "wb");
            if (f) {
                fwrite(head, 1, n, f);
                fclose(f);
            }
        }
    }
    snprintf(line, sizeof(line), "[kip-watch] tag=%04x: %u reports, %u with process memory -> %s",
             tag, found, memory, PROBE_KIP_WATCH_LOG_PATH);
    probe_log_line(log, line);
    probe_log_line(log, memory ? "[kip-watch] VERDICT: a boot process was ATTACHED and dumped"
                       : found ? "[kip-watch] VERDICT: nothing was attached; see the log for exits"
                               : "[kip-watch] VERDICT: no reports found");
}
