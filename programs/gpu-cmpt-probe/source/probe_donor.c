// SPDX-License-Identifier: MIT
// Launches nvgpu-probe.nso under nvservices (0400000000000019) via
// HenHomebrewCommand_LaunchDonorProgram, passes ASCII args via ldr:shel cmd 0,
// and fetches the "kaihen-nvgpu" attachment back over erpt:r.
#define _GNU_SOURCE
#include "probe_common.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <kaihen.h>

static Result set_nvgpu_donor_args(Service* sm_proxy, bool read_bar0, u32 tag,
                                   u32 fecs_mode) {
    Service ldr = {};
    Result rc = probe_open_service(sm_proxy, "ldr:shel", &ldr);
    if (R_FAILED(rc))
        return rc;

    char arg_str[64];
    const int len = snprintf(arg_str, sizeof(arg_str), "KHNV1 %u 1 %x %u",
                             read_bar0 ? 1u : 0u, tag, fecs_mode);
    const u64 program_id = PID_NVSERVICES;
    rc = serviceDispatchIn(&ldr, 0 /* SetProgramArgument */, program_id,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = {{ arg_str, (size_t)len + 1 }});
    serviceClose(&ldr);
    return rc;
}

static Result fetch_nvgpu_attachment(Service* sm_proxy, const char* needle,
                                     const char* out_path, bool append,
                                     u32 fecs_mode, u32 tag,
                                     size_t* out_bytes, FILE* log) {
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
    char recent_atts[192] = "";
    for (u32 i = 0; R_SUCCEEDED(rc) && i < count; i++) {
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
            }
            // Record any khnv-/kaihen-nvgpu attachment names for diagnostics.
            const char* hit = (const char*)memmem(att_recs[j], 60, "khnv-", 5);
            if (!hit)
                hit = (const char*)memmem(att_recs[j], 60, "kaihen-nvgpu", 12);
            if (hit) {
                size_t cur_len = strlen(recent_atts);
                if (cur_len + 32 < sizeof(recent_atts)) {
                    snprintf(recent_atts + cur_len, sizeof(recent_atts) - cur_len,
                             "[%u:%.16s]", i, hit);
                }
            }
        }
    }
    serviceClose(&mgr);

    if (!found) {
        char dline[256];
        snprintf(dline, sizeof(dline),
                 "[nvgpu-donor] '%s' missing (erpt count=%u seen=%s)",
                 needle, count, recent_atts[0] ? recent_atts : "none");
        probe_log_line(log, dline);
        serviceClose(&erpt_r);
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    rc = serviceDispatch(&erpt_r, 2, .out_num_objects = 1, .out_objects = &ardr);
    if (R_SUCCEEDED(rc)) {
        rc = serviceDispatchIn(&ardr, 0, attach_id);
        if (R_SUCCEEDED(rc)) {
            static u8 payload[64 * 1024];
            size_t total = 0;
            while (total < sizeof(payload)) {
                u32 actual = 0;
                const size_t rem = sizeof(payload) - total;
                const size_t chunk = rem > 0x10000 ? 0x10000 : rem;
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
            FILE* f = fopen(out_path, append ? "ab" : "wb");
            if (f) {
                if (append) {
                    char hdr[160];
                    const int hn = snprintf(hdr, sizeof(hdr),
                                            "\n=== [FECS run] mode=%u tag=%04x ===\n",
                                            fecs_mode, tag);
                    if (hn > 0)
                        fwrite(hdr, 1, (size_t)hn, f);
                }
                fwrite(payload, 1, total, f);
                fclose(f);
            }
            *out_bytes = total;

            // Surface the one-line FECS verdict in the console/main log as well.
            if (total > 0) {
                const char* begin = (const char*)payload;
                const char* finish = begin + total;
                const char* scan = begin;
                const char* last = NULL;
                while (scan < finish) {
                    const char* hit = (const char*)memmem(scan, (size_t)(finish - scan),
                                                          "FECS RESULT:", 12);
                    if (!hit || hit >= finish)
                        break;
                    last = hit;
                    scan = hit + 12;
                }
                if (last) {
                    const char* nl = (const char*)memchr(last, '\n', (size_t)(finish - last));
                    const size_t vlen = nl ? (size_t)(nl - last) : (size_t)(finish - last);
                    char verdict[160];
                    const size_t copy = vlen < sizeof(verdict) - 1 ? vlen : sizeof(verdict) - 1;
                    memcpy(verdict, last, copy);
                    verdict[copy] = '\0';
                    probe_log_line(log, verdict);
                }
            }
        }
        serviceClose(&ardr);
    }
    serviceClose(&erpt_r);
    return rc;
}

static void keep_gpu_awake_begin(Service* sm_proxy, Service* drv, TransferMemory* tmem,
                                 s32* out_fd, bool* out_active, FILE* log) {
    *out_fd = -1;
    *out_active = false;
    if (R_FAILED(probe_open_service(sm_proxy, "nvdrv:t", drv)))
        return;
    if (R_FAILED(tmemCreate(tmem, 0x10000, Perm_None))) {
        serviceClose(drv);
        return;
    }
    const u32 sz = 0x10000;
    u32 ist = 0xffffffffu;
    Result rc = serviceDispatchInOut(drv, 3, sz, ist,
        .in_num_handles = 2,
        .in_handles = { CUR_PROCESS_HANDLE, tmem->handle });
    tmemCloseHandle(tmem);
    if (R_FAILED(rc) || ist != 0) {
        serviceClose(drv);
        return;
    }
    *out_active = true;
    const char* path = "/dev/nvhost-ctrl-gpu";
    struct { s32 fd; u32 st; } o = { -1, 0xffffffffu };
    if (R_SUCCEEDED(serviceDispatchOut(drv, 0, o,
            .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
            .buffers = {{ path, strlen(path) }})) && o.st == 0 && o.fd >= 0) {
        *out_fd = o.fd;
        // Poke GetGpuTime (0xc010471c) to ensure GPU rail is powered before BAR0 read.
        nvioctl_gpu_time gt = {};
        const struct { u32 fd; u32 req; } in = { (u32)o.fd, 0xc010471cu };
        u32 gst = 0;
        Result grc = serviceDispatchInOut(drv, 1, in, gst,
            .buffer_attrs = {
                SfBufferAttr_HipcAutoSelect | SfBufferAttr_In,
                SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out,
            },
            .buffers = {{ &gt, sizeof(gt) }, { &gt, sizeof(gt) }});
        char line[160];
        snprintf(line, sizeof(line), "[nvgpu-donor] gpu_wake(GetGpuTime)=0x%08x st=0x%x t=%" PRIu64,
                 grc, gst, gt.timestamp);
        probe_log_line(log, line);
    }
}

static void keep_gpu_awake_end(Service* drv, TransferMemory* tmem, s32 fd, bool active) {
    if (!active)
        return;
    if (fd >= 0) {
        u32 cst = 0;
        const u32 ufd = (u32)fd;
        serviceDispatchInOut(drv, 2, ufd, cst);
    }
    serviceClose(drv);
    if (tmem->src_addr) {
        for (u32 i = 0; i < 200; i++) {
            MemoryInfo mi = {};
            u32 pi = 0;
            if (R_SUCCEEDED(svcQueryMemory(&mi, &pi, (u64)tmem->src_addr)) &&
                (mi.perm & Perm_Rw) == Perm_Rw) {
                tmemClose(tmem);
                return;
            }
            svcSleepThread(10000000ULL);
        }
    }
}

static void run_nvgpu_donor_mode(Service* hen, Service* sm_proxy, bool read_bar0,
                                 u32 fecs_mode, FILE* log) {
    char line[256];
    struct stat st = {};
    if (stat("sdmc:" PROBE_DONOR_NSO_PATH, &st) != 0) {
        snprintf(line, sizeof(line), "[nvgpu-donor] missing sdmc:%s (stage NSO first)",
                 PROBE_DONOR_NSO_PATH);
        probe_log_line(log, line);
        return;
    }

    Service wake_drv = {};
    TransferMemory wake_tmem = {};
    s32 wake_fd = -1;
    bool wake_active = false;
    if (read_bar0)
        keep_gpu_awake_begin(sm_proxy, &wake_drv, &wake_tmem, &wake_fd, &wake_active, log);

    const u32 tag = (u32)(armGetSystemTick() & 0xffffu) | 0x1000u;
    Result arc = set_nvgpu_donor_args(sm_proxy, read_bar0, tag, fecs_mode);
    snprintf(line, sizeof(line),
             "[nvgpu-donor] set_args(read_bar0=%u tag=%04x fecs_mode=%u)=0x%08x",
             read_bar0 ? 1u : 0u, tag, fecs_mode, arc);
    probe_log_line(log, line);
    if (R_FAILED(arc)) {
        keep_gpu_awake_end(&wake_drv, &wake_tmem, wake_fd, wake_active);
        return;
    }

    HenDonorLaunchRequest req = {};
    req.program_id = PID_NVSERVICES;
    snprintf(req.executable_path, sizeof(req.executable_path), "%s", PROBE_DONOR_NSO_PATH);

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

    snprintf(line, sizeof(line), "[nvgpu-donor] launch=0x%08x res=0x%08x pid=%" PRIu64,
             lrc, dst.result, dst.process_id);
    probe_log_line(log, line);

    if (R_SUCCEEDED(lrc) && R_SUCCEEDED(dst.result)) {
        svcSleepThread(1500000000ULL);
        char needle[32];
        snprintf(needle, sizeof(needle), "khnv-%04x", tag);
        const bool fecs_run = (fecs_mode != 0);
        const char* out_path = fecs_run ? PROBE_FECS_LOG_PATH : PROBE_DONOR_LOG_PATH;
        size_t got = 0;
        Result frc = fetch_nvgpu_attachment(sm_proxy, needle, out_path, fecs_run,
                                            fecs_mode, tag, &got, log);
        snprintf(line, sizeof(line), "[nvgpu-donor] erpt_fetch('%s')=0x%08x bytes=%zu -> %s",
                 needle, frc, got, out_path);
        probe_log_line(log, line);
    }

    keep_gpu_awake_end(&wake_drv, &wake_tmem, wake_fd, wake_active);
}

void probe_run_nvgpu_donor(Service* hen, Service* sm_proxy, bool read_bar0, FILE* log) {
    run_nvgpu_donor_mode(hen, sm_proxy, read_bar0, 0, log);
}

void probe_run_nvgpu_donor_fecs(Service* hen, Service* sm_proxy, u32 fecs_mode, FILE* log) {
    run_nvgpu_donor_mode(hen, sm_proxy, true, fecs_mode, log);
}
