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
                                   u32 fecs_mode, u64 pin_pa, u32 pin_expected,
                                   u32 dense_cursor) {
    Service ldr = {};
    Result rc = probe_open_service(sm_proxy, "ldr:shel", &ldr);
    if (R_FAILED(rc))
        return rc;

    char arg_str[96];
    int len;
    if (fecs_mode == 11 || fecs_mode == 13) {
        len = snprintf(arg_str, sizeof(arg_str), "KHNV1 %u 1 %x %u %llx %x",
                       read_bar0 ? 1u : 0u, tag, fecs_mode,
                       (unsigned long long)pin_pa, pin_expected);
    } else if ((fecs_mode == 20 || fecs_mode == 23) && dense_cursor != 0u) {
        // v49 dense-cursor / v52 carveout-dense: donor parses tokens
        // [6]=pin_pa [7]=expected [8]=cursor; a nonzero cursor switches the
        // mode to the cursor sweep. pin args stay 0 (unused).
        len = snprintf(arg_str, sizeof(arg_str), "KHNV1 %u 1 %x %u 0 0 %x",
                       read_bar0 ? 1u : 0u, tag, fecs_mode, dense_cursor);
    } else {
        len = snprintf(arg_str, sizeof(arg_str), "KHNV1 %u 1 %x %u",
                       read_bar0 ? 1u : 0u, tag, fecs_mode);
    }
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
                                     size_t* out_bytes, FILE* log,
                                     bool collect_all, bool quiet,
                                     const char* collect_text_path);

static Result read_attachment_payload(Service* erpt_r, const u8* attach_id,
                                      size_t* out_total, u8** out_buf) {
    static u8 payload_buf[256 * 1024];
    Service ardr = {};
    u8 aid[20];
    memcpy(aid, attach_id, sizeof(aid));
    Result rc = serviceDispatch(erpt_r, 2, .out_num_objects = 1,
                                .out_objects = &ardr);
    if (R_FAILED(rc))
        return rc;
    rc = serviceDispatchIn(&ardr, 0, aid);
    if (R_FAILED(rc)) {
        serviceClose(&ardr);
        return rc;
    }
    size_t total = 0;
    while (total < sizeof(payload_buf)) {
        u32 actual = 0;
        const size_t rem = sizeof(payload_buf) - total;
        const size_t chunk = rem > 0x10000 ? 0x10000 : rem;
        rc = serviceDispatchOut(&ardr, 1, actual,
            .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
            .buffers = {{ payload_buf + total, chunk }});
        if (R_FAILED(rc) || actual == 0)
            break;
        total += actual;
    }
    serviceDispatch(&ardr, 4);
    serviceClose(&ardr);
    *out_total = total;
    if (out_buf)
        *out_buf = payload_buf;
    return rc;
}

static Result fetch_nvgpu_attachment(Service* sm_proxy, const char* needle,
                                     const char* out_path, bool append,
                                     u32 fecs_mode, u32 tag,
                                     size_t* out_bytes, FILE* log,
                                     bool collect_all, bool quiet,
                                     const char* collect_text_path) {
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
    // Collect-all mode (FECS-D20 full dump): gather EVERY report carrying the
    // run tag, newest-first; the read phase walks them oldest->newest.
    u8 found_ids[50][20] = {};
    u32 found_count = 0;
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
            const bool hit_needle =
                (memmem(att_recs[j], 60, needle, nlen) != NULL);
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
            // Single mode: keep only the FIRST (newest) matching attachment so
            // chunked snapshot publishes resolve to the donor's latest/most
            // complete report.
            if (hit_needle && !found) {
                memcpy(attach_id, att_recs[j], 20);
                found = true;
            }
            if (hit_needle && collect_all && found_count < 50) {
                memcpy(found_ids[found_count], att_recs[j], 20);
                found_count++;
            }
        }
        if (found && !collect_all)
            break;
    }
    serviceClose(&mgr);
    if (collect_all && found_count > 0)
        found = true;

    if (!found) {
        if (!quiet) {
            char dline[256];
            snprintf(dline, sizeof(dline),
                     "[nvgpu-donor] '%s' missing (erpt count=%u seen=%s)",
                     needle, count, recent_atts[0] ? recent_atts : "none");
            probe_log_line(log, dline);
        }
        serviceClose(&erpt_r);
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    if (collect_all) {
        // Reassemble: the list is newest-first, so write ids in REVERSE order
        // (oldest chunk first).  Binary segment payloads (magic 0x5a000000)
        // go to out_path (the .bin); the final text summary goes to
        // collect_text_path (the log), so the dump file stays pure binary.
        mkdir("sdmc:/kaihen", 0777);
        mkdir("sdmc:/kaihen/dumps", 0777);
        mkdir("sdmc:/kaihen/logs", 0777);
        FILE* f = fopen(out_path, "wb");
        FILE* ftxt =
            collect_text_path ? fopen(collect_text_path, "ab") : NULL;
        size_t total_all = 0;
        char verdict[160] = "";
        if (f) {
            // Track the newest (smallest k, since found_ids is newest-first)
            // text report so fecs-probe.txt receives only the final cumulative
            // summary instead of duplicated mid-run snapshots.
            u32 newest_text_k = found_count;
            for (u32 k = found_count; k-- > 0;) {
                size_t got = 0;
                u8* pl = NULL;
                const Result rrc = read_attachment_payload(
                    &erpt_r, found_ids[k], &got, &pl);
                if (R_FAILED(rrc) || got == 0) {
                    char dline[192];
                    snprintf(dline, sizeof(dline),
                             "[nvgpu-donor] collect: chunk %u/%u read rc=0x%08x got=%zu",
                             found_count - k, found_count, rrc, got);
                    probe_log_line(log, dline);
                    if (R_FAILED(rrc))
                        break;
                    continue;
                }
                // Classify by the first word: binary segment vs text summary.
                const u32 magic = got >= 4 ? *(const u32*)(const void*)pl : 0u;
                if ((magic & 0xff000000u) == 0x5a000000u) {
                    fwrite(pl, 1, got, f);
                    total_all += got;
                } else {
                    newest_text_k = k;
                    // Surface the FECS verdict line from the text summary.
                    const char* hit =
                        memmem(pl, got, "FECS RESULT:", 12);
                    if (hit) {
                        const size_t avail =
                            (size_t)(got - (size_t)(hit - (const char*)pl));
                        const char* nl = memchr(hit, '\n', avail);
                        const size_t vlen =
                            nl ? (size_t)(nl - hit) : avail;
                        const size_t copy =
                            vlen < sizeof(verdict) - 1 ? vlen
                                                       : sizeof(verdict) - 1;
                        memcpy(verdict, hit, copy);
                        verdict[copy] = '\0';
                    }
                }
            }
            if (ftxt && newest_text_k < found_count) {
                size_t got = 0;
                u8* pl = NULL;
                if (R_SUCCEEDED(read_attachment_payload(
                        &erpt_r, found_ids[newest_text_k], &got, &pl)) &&
                    got > 0) {
                    char hdr[160];
                    const int hn = snprintf(
                        hdr, sizeof(hdr),
                        "\n=== [FECS run] mode=%u tag=%04x ===\n",
                        fecs_mode, tag);
                    if (hn > 0)
                        fwrite(hdr, 1, (size_t)hn, ftxt);
                    fwrite(pl, 1, got, ftxt);
                }
            }
            fclose(f);
        }
        if (ftxt)
            fclose(ftxt);
        *out_bytes = total_all;
        char summary_line[320];
        snprintf(summary_line, sizeof(summary_line),
                 "[nvgpu-donor] collect-all: %u reports, %zu bytes -> %s %s",
                 found_count, total_all, out_path,
                 verdict[0] ? verdict : "(no FECS RESULT found)");
        probe_log_line(log, summary_line);
        serviceClose(&erpt_r);
        return R_SUCCEEDED(rc) || total_all > 0
                   ? 0
                   : MAKERESULT(Module_Libnx, LibnxError_NotFound);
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

typedef struct {
    Service drv;
    TransferMemory tmem;
    s32 ctrl_fd;
    bool active;
} GpuWakeState;

static Result gpu_wake_open_dev(Service* drv, const char* path, s32* out_fd, u32* out_status) {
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

static void keep_gpu_awake_begin(Service* sm_proxy, GpuWakeState* st, FILE* log) {
    st->ctrl_fd = -1;
    st->active = false;
    if (R_FAILED(probe_open_service(sm_proxy, "nvdrv:t", &st->drv)))
        return;
    if (R_FAILED(tmemCreate(&st->tmem, 0x10000, Perm_None))) {
        serviceClose(&st->drv);
        return;
    }
    const u32 sz = 0x10000;
    u32 ist = 0xffffffffu;
    Result rc = serviceDispatchInOut(&st->drv, 3, sz, ist,
        .in_num_handles = 2,
        .in_handles = { CUR_PROCESS_HANDLE, st->tmem.handle });
    tmemCloseHandle(&st->tmem);
    if (R_FAILED(rc) || ist != 0) {
        serviceClose(&st->drv);
        return;
    }
    st->active = true;
    const char* path = "/dev/nvhost-ctrl-gpu";
    s32 fd = -1;
    u32 ost = 0;
    if (R_SUCCEEDED(gpu_wake_open_dev(&st->drv, path, &fd, &ost)) &&
        ost == 0 && fd >= 0) {
        st->ctrl_fd = fd;
        // Poke GetGpuTime (0xc010471c) to ensure GPU rail is powered before BAR0 read.
        nvioctl_gpu_time gt = {};
        const struct { u32 fd; u32 req; } in = { (u32)fd, 0xc010471cu };
        u32 gst = 0;
        Result grc = serviceDispatchInOut(&st->drv, 1, in, gst,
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

static void keep_gpu_awake_end(GpuWakeState* st) {
    if (!st->active)
        return;
    if (st->ctrl_fd >= 0) {
        u32 cst = 0;
        const u32 ufd = (u32)st->ctrl_fd;
        serviceDispatchInOut(&st->drv, 2 /* Close */, ufd, cst);
        st->ctrl_fd = -1;
    }
    serviceClose(&st->drv);
    if (st->tmem.src_addr) {
        for (u32 i = 0; i < 200; i++) {
            MemoryInfo mi = {};
            u32 pi = 0;
            if (R_SUCCEEDED(svcQueryMemory(&mi, &pi, (u64)st->tmem.src_addr)) &&
                (mi.perm & Perm_Rw) == Perm_Rw) {
                tmemClose(&st->tmem);
                return;
            }
            svcSleepThread(10000000ULL);
        }
    }
}

static void run_nvgpu_donor_mode(Service* hen, Service* sm_proxy, bool read_bar0,
                                 u32 fecs_mode, u64 pin_pa, u32 pin_expected,
                                 FILE* log, u32 dense_cursor) {
    char line[256];
    struct stat st = {};
    if (stat("sdmc:" PROBE_DONOR_NSO_PATH, &st) != 0) {
        snprintf(line, sizeof(line), "[nvgpu-donor] missing sdmc:%s (stage NSO first)",
                 PROBE_DONOR_NSO_PATH);
        probe_log_line(log, line);
        return;
    }

    GpuWakeState wake = { .ctrl_fd = -1 };
    if (read_bar0)
        keep_gpu_awake_begin(sm_proxy, &wake, log);

    const u32 tag = (u32)(armGetSystemTick() & 0xffffu) | 0x1000u;
    Result arc = set_nvgpu_donor_args(sm_proxy, read_bar0, tag, fecs_mode,
                                      pin_pa, pin_expected, dense_cursor);
    snprintf(line, sizeof(line),
             "[nvgpu-donor] set_args(read_bar0=%u tag=%04x fecs_mode=%u cursor=%06x)=0x%08x",
             read_bar0 ? 1u : 0u, tag, fecs_mode, dense_cursor, arc);
    probe_log_line(log, line);
    if (R_FAILED(arc)) {
        keep_gpu_awake_end(&wake);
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
        if (fecs_run) {
            // Long donor modes (D18 pool dump, D17 part B) publish mid-run
            // chunk snapshots and finish with a final publish containing
            // "FECS RESULT:".  A fixed sleep fetched too early; poll the
            // newest report (scratch file) until the completion marker
            // appears, so the menu action blocks until the dump is complete.
            static const char* kPollPath = "sdmc:/kaihen/logs/.donor-poll.tmp";
            // Mode 20 (full dump) polls every 3 s instead of 1 s to avoid
            // saturating erpt:r IPC while the donor writes packed segments.
            const u32 poll_step_s = (fecs_mode == 20u) ? 3u : 1u;
            const u32 kMaxElapsedS = (fecs_mode == 20u) ? 7200u : 180u;
            const u32 ui_period_s = (fecs_mode == 20u) ? 6u : 5u;
            u32 polls = 0;
            u32 elapsed_s = 0;
            bool done = false;
            while (elapsed_s < kMaxElapsedS && !done) {
                svcSleepThread((u64)poll_step_s * 1000000000ULL);
                polls++;
                elapsed_s += poll_step_s;
                size_t pgot = 0;
                const Result pfrc = fetch_nvgpu_attachment(
                    sm_proxy, needle, kPollPath, false, fecs_mode, tag, &pgot,
                    log, false, (elapsed_s % 30u) != 0u, NULL);
                bool has_payload = false;
                static char pbuf[64 * 1024];
                if (R_SUCCEEDED(pfrc) && pgot > 0) {
                    FILE* pf = fopen(kPollPath, "rb");
                    if (pf) {
                        const size_t rn = fread(pbuf, 1, sizeof(pbuf) - 1, pf);
                        fclose(pf);
                        pbuf[rn] = '\0';
                        has_payload = rn > 0;
                        if (memmem(pbuf, rn, "FECS RESULT:", 12) != NULL)
                            done = true;
                    }
                }
                // Live progress on the console: one line every 5–6 s showing
                // the newest report's state (text tail or binary segment pfn),
                // so the menu visibly tracks a long donor run.
                if ((elapsed_s % ui_period_s) == 0u || done) {
                    char ui[192];
                    if (!has_payload) {
                        snprintf(ui, sizeof(ui),
                                 "[poll %04us/%us] no report yet (tag=%04x) — donor running",
                                 elapsed_s, kMaxElapsedS, tag);
                    } else {
                        const u32 magic =
                            pgot >= 4 ? *(const u32*)(const void*)pbuf : 0u;
                        if ((magic & 0xff000000u) == 0x5a000000u) {
                            snprintf(ui, sizeof(ui),
                                     "[poll %04us/%us] newest: binary pfn=0x%06x (%zu B) — sweep running",
                                     elapsed_s, kMaxElapsedS, magic & 0x00ffffffu, pgot);
                        } else {
                            size_t rn2 = strlen(pbuf);
                            while (rn2 > 0 && (pbuf[rn2 - 1] == '\n'))
                                rn2--;
                            const char* nl = rn2 ? memrchr(pbuf, '\n', rn2) : NULL;
                            const char* last = nl ? nl + 1 : pbuf;
                            snprintf(ui, sizeof(ui),
                                     "[poll %04us/%us] newest text (%zu B): %.72s",
                                     elapsed_s, kMaxElapsedS, pgot, last);
                        }
                    }
                    printf("%s\n", ui);
                    consoleUpdate(NULL);
                }
            }
            snprintf(line, sizeof(line),
                     "[nvgpu-donor] completion poll: %u polls (%us), marker=%s", polls,
                     elapsed_s, done ? "found" : "TIMEOUT (partial report)");
            probe_log_line(log, line);
            remove(kPollPath);
        }
        size_t got = 0;
        const char* bin_path = out_path;
        char bin_buf[128];
        if (fecs_mode == 20u || fecs_mode == 23u) {
            mkdir("sdmc:/kaihen/dumps", 0777);
            snprintf(bin_buf, sizeof(bin_buf),
                     "sdmc:/kaihen/dumps/gpupool-full-%04x.bin", tag);
            bin_path = bin_buf;
        }
        Result frc = fetch_nvgpu_attachment(
            sm_proxy, needle, bin_path, fecs_run, fecs_mode, tag, &got, log,
            fecs_mode == 20u || fecs_mode == 23u, false, out_path);
        snprintf(line, sizeof(line), "[nvgpu-donor] erpt_fetch('%s')=0x%08x bytes=%zu -> %s",
                 needle, frc, got, out_path);
        probe_log_line(log, line);
    }

    keep_gpu_awake_end(&wake);
}

void probe_run_nvgpu_donor(Service* hen, Service* sm_proxy, bool read_bar0, FILE* log) {
    run_nvgpu_donor_mode(hen, sm_proxy, read_bar0, 0, 0, 0, log, 0u);
}

// ERPT-DRAIN: erpt:r -> report-manager cmd 2 — the service's own cleanup:
// waits for the writer queue, deletes ALL report + attachment records/files,
// and rewrites the erpt journal (NAND write to erpt's own save area).
// Menu-gated: only run on explicit user action.
void probe_erpt_drain(Service* sm_proxy, FILE* f) {
    char line[192];
    Service erpt_r = {}, mgr = {};
    Result rc = probe_open_service(sm_proxy, "erpt:r", &erpt_r);
    snprintf(line, sizeof(line), "[erpt] open('erpt:r')=0x%08x", rc);
    probe_log_line(f, line);
    if (R_FAILED(rc))
        return;
    rc = serviceDispatch(&erpt_r, 1, .out_num_objects = 1, .out_objects = &mgr);
    snprintf(line, sizeof(line), "[erpt] root cmd1 (manager)=0x%08x", rc);
    probe_log_line(f, line);
    if (R_FAILED(rc)) {
        serviceClose(&erpt_r);
        return;
    }
    rc = serviceDispatch(&mgr, 2);
    snprintf(line, sizeof(line), "[erpt] drain(manager cmd2)=0x%08x", rc);
    probe_log_line(f, line);
    // Verify: the report list should now be empty.
    static u8 list_buf[0x15e8];
    const u32 filter_all = 2;
    rc = serviceDispatchIn(&mgr, 0, filter_all,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
        .buffers = {{ list_buf, sizeof(list_buf) }});
    u32 count = 0;
    if (R_SUCCEEDED(rc))
        memcpy(&count, list_buf, sizeof(count));
    snprintf(line, sizeof(line), "[erpt] post-drain report count=%u", count);
    probe_log_line(f, line);
    serviceClose(&mgr);
    serviceClose(&erpt_r);
}

void probe_run_nvgpu_donor_fecs(Service* hen, Service* sm_proxy, u32 fecs_mode, FILE* log) {
    run_nvgpu_donor_mode(hen, sm_proxy, true, fecs_mode, 0, 0, log, 0u);
}

void probe_run_nvgpu_donor_fecs20_cursor(Service* hen, Service* sm_proxy,
                                         u32 dense_cursor, FILE* log) {
    run_nvgpu_donor_mode(hen, sm_proxy, true, 20, 0, 0, log, dense_cursor);
}

void probe_run_nvgpu_donor_fecs23_cursor(Service* hen, Service* sm_proxy,
                                         u32 dense_cursor, FILE* log) {
    run_nvgpu_donor_mode(hen, sm_proxy, true, 23, 0, 0, log, dense_cursor);
}

void probe_run_nvgpu_donor_fecs_custom(Service* hen, Service* sm_proxy, u64 pin_pa,
                                       u32 pin_expected, FILE* log) {
    run_nvgpu_donor_mode(hen, sm_proxy, true, 11, pin_pa, pin_expected, log, 0u);
}

void probe_run_nvgpu_donor_fecs13(Service* hen, Service* sm_proxy, u64 pin_pa,
                                  u32 pin_expected, FILE* log) {
    run_nvgpu_donor_mode(hen, sm_proxy, true, 13, pin_pa, pin_expected, log, 0u);
}
