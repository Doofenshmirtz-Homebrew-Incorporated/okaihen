// SPDX-License-Identifier: MIT
// donor-ctl: tests kaiHEN's HenHomebrewCommand_LaunchDonorProgram (35/36)
// for am-helper (0400000000000023) and creport-dump (0400000000000036).
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <switch.h>
#include <kaihen.h>

#define PID_AM      0x0400000000000023ULL
#define PID_CREPORT 0x0400000000000036ULL
#define LOG_PATH    "sdmc:/kaihen/logs/donor-ctl.txt"

static void append_log(const char* line) {
    mkdir("sdmc:/kaihen", 0777);
    mkdir("sdmc:/kaihen/logs", 0777);
    FILE* f = fopen(LOG_PATH, "a");
    if (!f) return;
    fputs(line, f);
    fputc('\n', f);
    fclose(f);
}

typedef struct {
    char magic[8];    // "KHCRARG1"
    u64 target_pid;
    u32 op;
    u32 submit_erpt;
    u64 addr;
    u64 size;
    u32 tag;
    u32 reserved;
} CreportDumpArgs;

static Result open_via_proxy(Service* sm_proxy, const char* name, Service* out) {
    const SmServiceName enc = smEncodeName(name);
    Handle h = INVALID_HANDLE;
    const Result rc = serviceDispatchIn(
        sm_proxy, 1, enc,
        .out_handle_attrs = { SfOutHandleAttr_HipcMove },
        .out_handles = &h);
    if (R_SUCCEEDED(rc))
        serviceCreate(out, h);
    return rc;
}

static Result set_creport_args(Service* sm_proxy, u64 target_pid,
                               u32 op, u32 submit_erpt, u64 addr, u64 size) {
    Service ldr = {};
    Result rc = open_via_proxy(sm_proxy, "ldr:shel", &ldr);
    if (R_FAILED(rc)) return rc;

    // Pure ASCII argument string (no embedded NULs, matching stock pgl/Loader).
    char arg_str[128];
    const int len = snprintf(arg_str, sizeof(arg_str),
                             "KHCR1 %" PRIu64 " %u %u %" PRIx64 " %" PRIx64,
                             target_pid, op, submit_erpt, addr, size);

    // Switch 2 ldr:shel cmd 0 (verified from pgl 0xa160): CMIF cmd 0,
    // 8 bytes inline (u64 program_id), 1 HipcMapAlias | In (0x5) A-buffer.
    const u64 program_id = PID_CREPORT;
    rc = serviceDispatchIn(&ldr, 0 /* SetProgramArgument */, program_id,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = {{ arg_str, (size_t)len + 1 }});
    serviceClose(&ldr);
    return rc;
}

static Result query_pid_program(Service* sm_proxy, u64 pid, u64* out_prog) {
    *out_prog = 0;
    Service pm = {};
    Result rc = open_via_proxy(sm_proxy, "pm:dmnt", &pm);
    if (R_FAILED(rc)) return rc;
    // pm:dmnt cmd 7 = GetProgramId(u64 pid) -> u64 program_id (verified in libounce).
    rc = serviceDispatchInOut(&pm, 7, pid, *out_prog);
    serviceClose(&pm);
    return rc;
}

static Result launch_and_wait(Service* hen, u64 program_id, const char* path,
                              HenDonorLaunchStatus* out_status) {
    HenDonorLaunchRequest req = {};
    req.program_id = program_id;
    snprintf(req.executable_path, sizeof(req.executable_path), "%s", path);

    Result rc = henLaunchDonorProgram(hen, &req);
    if (R_FAILED(rc)) return rc;

    for (u32 i = 0; i < 150; i++) {
        svcSleepThread(100000000ULL); // 100 ms
        rc = henGetDonorLaunchStatus(hen, out_status);
        if (R_FAILED(rc) || !out_status->busy)
            return rc;
    }
    return KERNELRESULT(TimedOut);
}

static Result fetch_latest_creport_attachment(Service* sm_proxy, const char* out_path,
                                              size_t* out_bytes) {
    *out_bytes = 0;
    Service erpt_r = {}, mgr = {}, ardr = {};
    Result rc = open_via_proxy(sm_proxy, "erpt:r", &erpt_r);
    if (R_FAILED(rc)) return rc;

    rc = serviceDispatch(&erpt_r, 1, .out_num_objects = 1, .out_objects = &mgr);
    if (R_FAILED(rc)) { serviceClose(&erpt_r); return rc; }

    static u8 list_buf[0x15e8];
    const u32 filter_all = 2;
    rc = serviceDispatchIn(&mgr, 0, filter_all,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
        .buffers = {{ list_buf, sizeof(list_buf) }});

    u32 count = 0;
    if (R_SUCCEEDED(rc)) memcpy(&count, list_buf, sizeof(count));
    if (count > 50) count = 50;

    bool found = false;
    u8 attach_id[20] = {};
    for (u32 i = 0; R_SUCCEEDED(rc) && i < count && !found; i++) {
        const u8* rec = list_buf + 8 + i * 0x70;
        u8 rep_id[20];
        memcpy(rep_id, rec + 4, 20);

        u8 att_recs[10][60] = {};
        u32 att_count = 0;
        Result arc = serviceDispatchInOut(&mgr, 6, rep_id, att_count,
            .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
            .buffers = {{ att_recs, sizeof(att_recs) }});
        if (R_FAILED(arc)) continue;
        if (att_count > 10) att_count = 10;
        for (u32 j = 0; j < att_count; j++) {
            // AttachmentInfo: +0x00 id[20], name follows inside the 60B record.
            if (memmem(att_recs[j], 60, "kaihen-creport", 14) != NULL) {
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
                const size_t chunk = (sizeof(payload) - total > 0x10000) ? 0x10000 : (sizeof(payload) - total);
                rc = serviceDispatchOut(&ardr, 1, actual,
                    .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
                    .buffers = {{ payload + total, chunk }});
                if (R_FAILED(rc) || actual == 0) break;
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

static Result probe_code_fs(Service* hen, u64 program_id, u8 attr, s64* out_npdm_sz) {
    *out_npdm_sz = -1;
    Handle ldr_h = INVALID_HANDLE;
    Result rc = henGetLoaderRoot(hen, &ldr_h);
    if (R_FAILED(rc)) return rc;

    Service ldr = {};
    serviceCreate(&ldr, ldr_h);
    const struct {
        u8 attributes;
        u8 storage_id;
        u64 program_id;
    } req = { attr, NcmStorageId_BuiltInSystem, program_id };
    u8 code_info[0x1a4] = {};
    FsFileSystem cfs = {};
    rc = serviceDispatchIn(&ldr, 0, req,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
        .buffers = {{ code_info, sizeof(code_info) }},
        .out_num_objects = 1,
        .out_objects = &cfs.s);
    if (R_SUCCEEDED(rc)) {
        FsFile f = {};
        rc = fsFsOpenFile(&cfs, "/main.npdm", FsOpenMode_Read, &f);
        if (R_SUCCEEDED(rc)) {
            fsFileGetSize(&f, out_npdm_sz);
            fsFileClose(&f);
        }
        fsFsClose(&cfs);
    }
    serviceClose(&ldr);
    return rc;
}

int main(void) {
    consoleInit(NULL);
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);

    Service ro = {}, hen = {}, sm_proxy = {};
    Handle sm_h = INVALID_HANDLE;
    bool ready = false;
    u64 own_pid = 0;
    svcGetProcessId(&own_pid, CUR_PROCESS_HANDLE);

    Result rc = kaihenGetRoSession(&ro);
    if (R_SUCCEEDED(rc)) rc = kaihenOpenHomebrewSession(&ro, &hen);
    if (R_SUCCEEDED(rc)) rc = henGetServiceManager(&hen, &sm_h);
    if (R_SUCCEEDED(rc) && sm_h != INVALID_HANDLE) {
        serviceCreate(&sm_proxy, sm_h);
        ready = true;
    }

    char status[256] = "Press L to diagnose SD paths + fsp-ldr policy reads (finds 0x202 cause).";
    bool dirty = true;

    while (appletMainLoop()) {
        padUpdate(&pad);
        const u64 down = padGetButtonsDown(&pad);
        if (down & (HidNpadButton_Plus | HidNpadButton_B))
            break;

        if (ready && (down & HidNpadButton_L)) {
            struct stat st_am = {}, st_cr = {};
            const int ok_am = stat("sdmc:/kaihen/bin/donors/am-helper.nso", &st_am);
            const int ok_cr = stat("sdmc:/kaihen/bin/donors/creport-dump.nso", &st_cr);
            s64 sz_a1 = -1, sz_c1 = -1;
            const Result ra1 = probe_code_fs(&hen, PID_AM, 1, &sz_a1);
            const Result rc1 = probe_code_fs(&hen, PID_CREPORT, 1, &sz_c1);
            snprintf(status, sizeof(status),
                     "DIAG sd(am=%d/%lld cr=%d/%lld) fsp-ldr(am1=0x%x/%lld cr1=0x%x/%lld)",
                     ok_am, ok_am == 0 ? (long long)st_am.st_size : -1LL,
                     ok_cr, ok_cr == 0 ? (long long)st_cr.st_size : -1LL,
                     ra1, (long long)sz_a1, rc1, (long long)sz_c1);
            // Also list all live PIDs matching am (0400000000000023).
            {
                Service pm = {};
                if (R_SUCCEEDED(open_via_proxy(&sm_proxy, "pm:dmnt", &pm))) {
                    char pids[96] = " am_pids=";
                    size_t plen = strlen(pids);
                    for (u64 pid = 1; pid < 400; pid++) {
                        u64 prog = 0;
                        if (R_SUCCEEDED(serviceDispatchInOut(&pm, 7, pid, prog)) && prog == PID_AM) {
                            plen += snprintf(pids + plen, sizeof(pids) - plen, "%" PRIu64 ",", pid);
                            if (plen + 16 >= sizeof(pids)) break;
                        }
                    }
                    serviceClose(&pm);
                    strncat(status, pids, sizeof(status) - strlen(status) - 1);
                }
            }
            append_log(status);
            dirty = true;
        } else if (ready && (down & HidNpadButton_A)) {
            HenDonorLaunchStatus st = {};
            Result lrc = launch_and_wait(&hen, PID_AM, "/kaihen/bin/donors/am-helper.nso", &st);
            u64 live_prog = 0;
            Result prc = (R_SUCCEEDED(lrc) && R_SUCCEEDED(st.result) && st.process_id)
                ? (svcSleepThread(200000000ULL), query_pid_program(&sm_proxy, st.process_id, &live_prog))
                : MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
            snprintf(status, sizeof(status),
                     "am-helper: call=0x%x res=0x%x pid=%" PRIu64 " alive=0x%x prog=%016" PRIx64,
                     lrc, st.result, st.process_id, prc, live_prog);
            append_log(status);
            dirty = true;
        } else if (ready && (down & HidNpadButton_X)) {
            Result arc = set_creport_args(&sm_proxy, own_pid, 0, 0, 0, 0);
            HenDonorLaunchStatus st = {};
            Result lrc = R_SUCCEEDED(arc)
                ? launch_and_wait(&hen, PID_CREPORT, "/kaihen/bin/donors/creport-dump.nso", &st)
                : arc;
            snprintf(status, sizeof(status),
                     "creport dry-run (pid %" PRIu64 "): args=0x%x launch=0x%x res=0x%x donor_pid=%" PRIu64,
                     own_pid, arc, lrc, st.result, st.process_id);
            append_log(status);
            dirty = true;
        } else if (ready && (down & HidNpadButton_Y)) {
            Result arc = set_creport_args(&sm_proxy, own_pid, 0, 1, 0, 0);
            HenDonorLaunchStatus st = {};
            Result lrc = R_SUCCEEDED(arc)
                ? launch_and_wait(&hen, PID_CREPORT, "/kaihen/bin/donors/creport-dump.nso", &st)
                : arc;
            size_t got = 0;
            Result frc = 0;
            if (R_SUCCEEDED(lrc) && R_SUCCEEDED(st.result)) {
                svcSleepThread(1000000000ULL);
                frc = fetch_latest_creport_attachment(&sm_proxy,
                                                      "sdmc:/kaihen/logs/creport-dump.txt", &got);
            }
            snprintf(status, sizeof(status),
                     "creport dump: args=0x%x launch=0x%x res=0x%x fetch=0x%x (%zu bytes)",
                     arc, lrc, st.result, frc, got);
            append_log(status);
            dirty = true;
        }

        if (dirty) {
            consoleClear();
            printf("kaiHEN KAC-Donor Controller (own pid=%" PRIu64 ")\n", own_pid);
            printf("=========================================\n");
            if (!ready) {
                printf("HEN unavailable: 0x%08x\n", rc);
            } else {
                printf("Stage NSOs to SD first:\n");
                printf("  /kaihen/bin/donors/am-helper.nso\n");
                printf("  /kaihen/bin/donors/creport-dump.nso\n\n");
                printf("L: Diagnose SD files + fsp-ldr policy reads\n");
                printf("A: Launch am-helper   (0400000000000023, space-2 appletAE + SetProcessActivity)\n");
                printf("X: Launch creport-dump dry-run (0400000000000036, no erpt submit)\n");
                printf("Y: Launch creport-dump + fetch attachment via erpt:r -> /kaihen/logs/creport-dump.txt\n");
                printf("B/+: Exit\n\n");
            }
            printf("Status: %s\n", status);
            consoleUpdate(NULL);
            dirty = false;
        }
    }

    if (ready) {
        serviceClose(&sm_proxy);
        serviceClose(&hen);
    }
    consoleExit(NULL);
    return 0;
}
