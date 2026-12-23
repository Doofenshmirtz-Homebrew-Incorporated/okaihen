// SPDX-License-Identifier: MIT
// erpt-decoder: read-only Switch 2 ERPT crash report browser and decoder.
// Uses erpt:r through kaiHEN's FS SM proxy; writes decoded reports and raw
// binaries only to sdmc:/kaihen/logs/erpt/ and sdmc:/kaihen/logs/last_crash.txt.
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include <switch.h>
#include "erpt_client.h"
#include "msgpack_erpt.h"

#define OUT_DIR        "sdmc:/kaihen/logs/erpt"
#define LAST_CRASH_TXT "sdmc:/kaihen/logs/last_crash.txt"
#define MAX_REPORT_BUF (256 * 1024)

typedef struct {
    size_t raw_idx;
    u64 timestamp;
    char error_code[32];
    char program_id[32];
    size_t report_bytes;
} ErptSortedEntry;

static ErptReportList g_list = {};
static ErptSortedEntry g_sorted[ERPT_MAX_REPORTS] = {};
static size_t g_sorted_count = 0;
static u8 g_report_buf[MAX_REPORT_BUF];

static void format_utc_time(u64 ts, char out[24]) {
    if (ts == 0) {
        snprintf(out, 24, "---- -- -- --:--:--");
        return;
    }
    const time_t t = (time_t)ts;
    struct tm tm_buf = {};
    if (!gmtime_r(&t, &tm_buf)) {
        snprintf(out, 24, "%" PRIu64, ts);
        return;
    }
    if (strftime(out, 24, "%Y-%m-%d %H:%M:%S", &tm_buf) == 0)
        snprintf(out, 24, "%" PRIu64, ts);
}

static int cmp_entry_newest_first(const void* a, const void* b) {
    const ErptSortedEntry* ea = (const ErptSortedEntry*)a;
    const ErptSortedEntry* eb = (const ErptSortedEntry*)b;
    if (ea->timestamp != eb->timestamp)
        return (ea->timestamp > eb->timestamp) ? -1 : 1;
    if (ea->raw_idx != eb->raw_idx)
        return (ea->raw_idx > eb->raw_idx) ? -1 : 1;
    return 0;
}

static void build_sorted_index(ErptClient* client) {
    g_sorted_count = g_list.count;
    for (size_t i = 0; i < g_sorted_count; i++) {
        ErptSortedEntry* e = &g_sorted[i];
        memset(e, 0, sizeof(*e));
        e->raw_idx = i;

        size_t sz = 0;
        if (R_SUCCEEDED(erptClientReadReport(client, &g_list.records[i].id,
                                             g_report_buf, sizeof(g_report_buf), &sz))) {
            e->report_bytes = sz;
            ErptCrashSummary sum = {};
            erptDecodeMsgpackReport(g_report_buf, sz, NULL, &sum);
            e->timestamp = sum.timestamp_net ? sum.timestamp_net : sum.timestamp_user;
            snprintf(e->error_code, sizeof(e->error_code), "%s", sum.error_code);
            snprintf(e->program_id, sizeof(e->program_id), "%s", sum.program_id);
        }
    }
    if (g_sorted_count > 1)
        qsort(g_sorted, g_sorted_count, sizeof(g_sorted[0]), cmp_entry_newest_first);
}

static void ensure_dirs(void) {
    mkdir("sdmc:/kaihen", 0777);
    mkdir("sdmc:/kaihen/logs", 0777);
    mkdir(OUT_DIR, 0777);
}

static void sanitize_filename_slug(const char* name, char out[40]) {
    size_t j = 0;
    for (size_t i = 0; name[i] && j + 1 < 40; i++) {
        const unsigned char c = (unsigned char)name[i];
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        out[j++] = ok ? (char)c : '_';
    }
    out[j] = '\0';
}

static Result decode_and_save_one(ErptClient* client, size_t sorted_idx,
                                  ErptCrashSummary* out_sum, size_t* out_bytes,
                                  u32* out_att_count, u32* out_att_ok,
                                  bool write_last_crash) {
    ensure_dirs();
    if (out_att_count) *out_att_count = 0;
    if (out_att_ok) *out_att_ok = 0;

    const size_t raw_idx = g_sorted[sorted_idx].raw_idx;
    const ErptReportRecord* rec = &g_list.records[raw_idx];
    char id_str[48];
    erptFormatId(&rec->id, id_str);

    size_t sz = 0;
    Result rc = erptClientReadReport(client, &rec->id, g_report_buf, sizeof(g_report_buf), &sz);
    if (out_bytes) *out_bytes = sz;
    if (R_FAILED(rc)) return rc;

    char bin_path[160], txt_path[160];
    snprintf(bin_path, sizeof(bin_path), "%s/report_%02zu_%s.bin", OUT_DIR, sorted_idx, id_str);
    snprintf(txt_path, sizeof(txt_path), "%s/report_%02zu_%s.txt", OUT_DIR, sorted_idx, id_str);

    FILE* fb = fopen(bin_path, "wb");
    if (fb) {
        fwrite(g_report_buf, 1, sz, fb);
        fclose(fb);
    }

    u8 attach[ERPT_MAX_ATTACHMENTS][ERPT_ATTACHMENT_SIZE];
    u32 attach_count = 0;
    erptClientListAttachments(client, &rec->id, attach, &attach_count);
    if (out_att_count) *out_att_count = attach_count;

    char ts_str[24];
    format_utc_time(g_sorted[sorted_idx].timestamp, ts_str);

    FILE* ft = fopen(txt_path, "w");
    if (ft) {
        fprintf(ft, "=== ERPT Report #%02zu (journal #%02zu, %s UTC) ===\n",
                sorted_idx, raw_idx, ts_str);
        fprintf(ft, "ID: %s  type=%u  flags=0x%x  bytes=%zu  attachments=%u\n",
                id_str, rec->type, rec->flags, sz, attach_count);
    }

    u32 att_ok = 0;
    for (u32 j = 0; j < attach_count; j++) {
        ErptId att_id = {};
        memcpy(att_id.bytes, attach[j], ERPT_ID_SIZE);
        char att_id_str[48];
        erptFormatId(&att_id, att_id_str);

        char att_name[40], att_slug[40];
        erptAttachmentExtractName(attach[j], att_name);
        sanitize_filename_slug(att_name, att_slug);

        char att_path[224];
        if (att_slug[0]) {
            snprintf(att_path, sizeof(att_path), "%s/report_%02zu_%s_att_%02u_%s.bin",
                     OUT_DIR, sorted_idx, id_str, j, att_slug);
        } else {
            snprintf(att_path, sizeof(att_path), "%s/report_%02zu_%s_att_%02u.bin",
                     OUT_DIR, sorted_idx, id_str, j);
        }

        s64 reported_sz = 0;
        size_t written_sz = 0;
        Result arc = MAKERESULT(Module_Libnx, LibnxError_IoError);
        FILE* fa = fopen(att_path, "wb");
        if (fa) {
            arc = erptClientDumpAttachment(client, &att_id, fa, &reported_sz, &written_sz);
            fclose(fa);
            if (R_SUCCEEDED(arc))
                att_ok++;
        }

        if (ft) {
            fprintf(ft, "  Attachment #%02u: id=%s name=\"%s\" size=%" PRId64 " written=%zu rc=0x%08x file=%s\n",
                    j, att_id_str, att_name, reported_sz, written_sz, (unsigned)arc, att_path);
            fprintf(ft, "    meta[20..59]:");
            for (size_t k = ERPT_ID_SIZE; k < ERPT_ATTACHMENT_SIZE; k++)
                fprintf(ft, " %02x", attach[j][k]);
            fprintf(ft, "\n");
        }
    }
    if (out_att_ok) *out_att_ok = att_ok;

    if (ft) fprintf(ft, "\n");
    erptDecodeMsgpackReport(g_report_buf, sz, ft, out_sum);
    if (ft) fclose(ft);

    if (write_last_crash) {
        FILE* fl = fopen(LAST_CRASH_TXT, "w");
        if (fl) {
            fprintf(fl, "Report #%02zu (journal #%02zu, %s UTC, %s)  bytes=%zu\n",
                    sorted_idx, raw_idx, ts_str, id_str, sz);
            fprintf(fl, "ProgramId: %s  ErrorCode: %s  Thread: %s\n",
                    out_sum->program_id[0] ? out_sum->program_id : "?",
                    out_sum->error_code[0] ? out_sum->error_code : "?",
                    out_sum->thread_name[0] ? out_sum->thread_name : "?");
            if (out_sum->has_mapped_base)
                fprintf(fl, "Base: 0x%016" PRIx64 "\n", out_sum->mapped_base);
            if (out_sum->reg_count > 32)
                fprintf(fl, "PC:   0x%016" PRIx64 "  LR: 0x%016" PRIx64 "  SP: 0x%016" PRIx64 "\n",
                        out_sum->regs[32], out_sum->regs[30], out_sum->regs[31]);
            if (out_sum->reg_count > 37)
                fprintf(fl, "ESR:  0x%016" PRIx64 "  FAR: 0x%016" PRIx64 "\n",
                        out_sum->regs[36], out_sum->regs[37]);
            fclose(fl);
        }
    }
    return 0;
}

static void draw(size_t sel, const ErptCrashSummary* sum, bool has_sum,
                 const char* status) {
    consoleClear();
    printf("kaiHEN Switch 2 ERPT Crash Report Decoder (Newest First, UTC)\n");
    printf("=============================================================\n");
    printf("A: decode selected   X: dump all (%zu)   Up/Down: select   B/+: exit\n", g_sorted_count);
    printf("Output: %s  and  %s\n", OUT_DIR, LAST_CRASH_TXT);
    if (status && status[0])
        printf("Status: %s\n", status);
    printf("\nReports (%zu found, newest first):\n", g_sorted_count);

    const size_t max_rows = 16;
    size_t start = (sel >= max_rows) ? (sel - max_rows + 1) : 0;
    for (size_t i = start; i < g_sorted_count && i < start + max_rows; i++) {
        const ErptSortedEntry* e = &g_sorted[i];
        char ts_str[24];
        format_utc_time(e->timestamp, ts_str);
        printf("%s #%02zu %s  %-10s %-18s %5zuB\n",
               i == sel ? ">" : " ", i, ts_str,
               e->error_code[0] ? e->error_code : "-",
               e->program_id[0] ? e->program_id : "-",
               e->report_bytes);
    }

    if (has_sum) {
        char ts_str[24];
        const u64 ts = sum->timestamp_net ? sum->timestamp_net : sum->timestamp_user;
        format_utc_time(ts, ts_str);
        printf("\n--- Decoded Preview (%s UTC) ---\n", ts_str);
        printf("  ProgramId: %-18s ErrorCode: %s\n",
               sum->program_id[0] ? sum->program_id : "?",
               sum->error_code[0] ? sum->error_code : "?");
        printf("  Thread: %-20s Abort=%d Crash=%d\n",
               sum->thread_name[0] ? sum->thread_name : "?",
               sum->abort_flag, sum->crash_flag);
        if (sum->reg_count > 32) {
            printf("  PC=0x%016" PRIx64 "  LR=0x%016" PRIx64 "  SP=0x%016" PRIx64 "\n",
                   sum->regs[32], sum->regs[30], sum->regs[31]);
            if (sum->has_mapped_base && sum->regs[32] >= sum->mapped_base)
                printf("  PC-base=+0x%" PRIx64 "  Base=0x%016" PRIx64 "\n",
                       sum->regs[32] - sum->mapped_base, sum->mapped_base);
        }
        if (sum->reg_count > 37)
            printf("  ESR=0x%016" PRIx64 "  FAR=0x%016" PRIx64 "\n",
                   sum->regs[36], sum->regs[37]);
        if (sum->has_gpu_fault)
            printf("  GpuFaultAddr=0x%016" PRIx64 "\n", sum->gpu_fault_addr);
    }
    consoleUpdate(NULL);
}

int main(void) {
    consoleInit(NULL);
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);

    ErptClient client = {};
    Result rc = erptClientInit(&client);
    if (R_SUCCEEDED(rc))
        rc = erptClientListReports(&client, 2 /* all */, &g_list);

    if (R_FAILED(rc)) {
        printf("erpt:r init/list failed: 0x%08x\nPress + or B to exit.\n", rc);
        consoleUpdate(NULL);
        while (appletMainLoop()) {
            padUpdate(&pad);
            if (padGetButtonsDown(&pad) & (HidNpadButton_Plus | HidNpadButton_B))
                break;
        }
        erptClientExit(&client);
        consoleExit(NULL);
        return 0;
    }

    printf("Scanning %u ERPT reports for timestamps...\n", g_list.count);
    consoleUpdate(NULL);
    build_sorted_index(&client);

    size_t sel = 0;
    ErptCrashSummary summary = {};
    bool has_sum = false;
    char status[128] = "Sorted newest-first (UTC). Press A to decode or X to dump all.";
    bool dirty = true;

    while (appletMainLoop()) {
        padUpdate(&pad);
        const u64 down = padGetButtonsDown(&pad);
        if (down & (HidNpadButton_Plus | HidNpadButton_B))
            break;

        if ((down & HidNpadButton_AnyDown) && sel + 1 < g_sorted_count) {
            sel++;
            dirty = true;
        } else if ((down & HidNpadButton_AnyUp) && sel > 0) {
            sel--;
            dirty = true;
        } else if ((down & HidNpadButton_A) && g_sorted_count > 0) {
            size_t bytes = 0;
            u32 att_count = 0, att_ok = 0;
            Result drc = decode_and_save_one(&client, sel, &summary, &bytes,
                                             &att_count, &att_ok, true);
            has_sum = R_SUCCEEDED(drc);
            if (R_SUCCEEDED(drc)) {
                snprintf(status, sizeof(status), "Decoded #%02zu (%zuB, %u/%u att) -> %s",
                         sel, bytes, att_ok, att_count, LAST_CRASH_TXT);
            } else {
                snprintf(status, sizeof(status), "Read #%02zu failed: 0x%08x", sel, drc);
            }
            dirty = true;
        } else if ((down & HidNpadButton_X) && g_sorted_count > 0) {
            size_t ok = 0;
            u32 total_att = 0, total_att_ok = 0;
            for (size_t i = 0; i < g_sorted_count; i++) {
                ErptCrashSummary tmp = {};
                u32 ac = 0, ao = 0;
                if (R_SUCCEEDED(decode_and_save_one(&client, i, &tmp, NULL, &ac, &ao, i == 0))) {
                    ok++;
                    total_att += ac;
                    total_att_ok += ao;
                    if (i == sel) { summary = tmp; has_sum = true; }
                }
            }
            snprintf(status, sizeof(status), "Dumped %zu/%zu reports (%u/%u att) to %s",
                     ok, g_sorted_count, total_att_ok, total_att, OUT_DIR);
            dirty = true;
        }

        if (dirty) {
            draw(sel, &summary, has_sum, status);
            dirty = false;
        }
    }

    erptClientExit(&client);
    consoleExit(NULL);
    return 0;
}
