// SPDX-License-Identifier: MIT
// Read-only live pcie / pcie:log surface probe (via FS SM proxy) and
// pcie-probe.nso KAC donor (040000000000001d) launcher. Zero NAND writes.
#include "probe_common.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <kaihen.h>
#include "../../../common/pcie_probe_protocol.h"

static void dump_pcie_records(const u8* buf, u32 count, const char* prefix, FILE* out, FILE* log) {
    char line[256];
    for (u32 i = 0; i < count; i++) {
        const u8* r = buf + i * 0x2cu;
        u32 w[11] = {};
        memcpy(w, r, sizeof(w));
        snprintf(line, sizeof(line),
                 "%s[%u] %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x",
                 prefix, i,
                 w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10]);
        probe_log_line(log, line);
        if (out) {
            fputs(line, out);
            fputc('\n', out);
        }
    }
}

void probe_pcie_live_ipc(Service* sm_proxy, FILE* log) {
    char line[256];
    mkdir("sdmc:/kaihen", 0777);
    mkdir("sdmc:/kaihen/logs", 0777);
    FILE* out = fopen(PROBE_PCIE_IPC_LOG_PATH, "wb");

    Service pcie = {};
    Result rc = probe_open_service(sm_proxy, "pcie", &pcie);
    snprintf(line, sizeof(line), "[pcie-ipc] open('pcie')=0x%08x", rc);
    probe_log_line(log, line);
    if (out) fprintf(out, "%s\n", line);

    if (R_SUCCEEDED(rc)) {
        // Cmd 4: LookupController (exact bytes, no NUL per pcie.md).
        static const char* const kNames[] = { "wlan", "hb", "eth", "microsdexpress" };
        for (size_t i = 0; i < sizeof(kNames) / sizeof(kNames[0]); i++) {
            u8 ctrl = 0xffu;
            Result lrc = serviceDispatchOut(&pcie, 4, ctrl,
                .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
                .buffers = {{ kNames[i], strlen(kNames[i]) }});
            snprintf(line, sizeof(line), "[pcie-ipc] cmd4('%s')=0x%08x ctrl=%u",
                     kNames[i], lrc, ctrl);
            probe_log_line(log, line);
            if (out) fprintf(out, "%s\n", line);
        }

        // Cmd 1: ListDevices (0x2c-byte records).
        static u8 dev_buf[8 * 0x2cu];
        memset(dev_buf, 0, sizeof(dev_buf));
        u32 dev_cnt = 0;
        Result drc = serviceDispatchOut(&pcie, 1, dev_cnt,
            .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
            .buffers = {{ dev_buf, sizeof(dev_buf) }});
        snprintf(line, sizeof(line), "[pcie-ipc] cmd1(ListDevices)=0x%08x count=%u",
                 drc, dev_cnt);
        probe_log_line(log, line);
        if (out) fprintf(out, "%s\n", line);
        if (R_SUCCEEDED(drc)) {
            if (dev_cnt > 8) dev_cnt = 8;
            dump_pcie_records(dev_buf, dev_cnt, "  dev", out, log);
        }
        serviceClose(&pcie);
    }

    // pcie:log cmd 0 (reset=false -> strictly read-only, 0x4f4 bytes).
    Service plog = {};
    Result lrc = probe_open_service(sm_proxy, "pcie:log", &plog);
    snprintf(line, sizeof(line), "[pcie-ipc] open('pcie:log')=0x%08x", lrc);
    probe_log_line(log, line);
    if (out) fprintf(out, "%s\n", line);
    if (R_SUCCEEDED(lrc)) {
        static u8 diag_buf[0x4f4u];
        memset(diag_buf, 0, sizeof(diag_buf));
        const u8 reset_false = 0;
        u8 changed = 0;
        Result crc = serviceDispatchInOut(&plog, 0, reset_false, changed,
            .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
            .buffers = {{ diag_buf, sizeof(diag_buf) }});
        snprintf(line, sizeof(line), "[pcie-ipc] pcie:log cmd0(reset=0)=0x%08x changed=%u",
                 crc, changed);
        probe_log_line(log, line);
        if (out) fprintf(out, "%s\n", line);
        if (R_SUCCEEDED(crc)) {
            for (u32 c = 0; c < 3; c++) {
                const u8* blk = diag_buf + 0x108u + c * 0x114u;
                u32 w[8] = {};
                memcpy(w, blk, sizeof(w));
                snprintf(line, sizeof(line),
                         "  ctrl%u[+0x%x]: %08x %08x %08x %08x %08x %08x %08x %08x",
                         c + 1, 0x108u + c * 0x114u,
                         w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
                probe_log_line(log, line);
                if (out) fprintf(out, "%s\n", line);
            }
            dump_pcie_records(diag_buf + 0x444u, 4, "  logdev", out, log);
        }
        serviceClose(&plog);
    }

    if (out) fclose(out);
}

void probe_run_pcie_donor(Service* hen, Service* sm_proxy, FILE* log) {
    char line[256];
    struct stat st = {};
    if (stat("sdmc:" PROBE_PCIE_NSO_PATH, &st) != 0) {
        snprintf(line, sizeof(line), "[pcie-donor] missing sdmc:%s (stage NSO first)",
                 PROBE_PCIE_NSO_PATH);
        probe_log_line(log, line);
        return;
    }

    HenDonorLaunchRequest req = {};
    req.program_id = PID_PCIE;
    snprintf(req.executable_path, sizeof(req.executable_path), "%s", PROBE_PCIE_NSO_PATH);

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
    snprintf(line, sizeof(line), "[pcie-donor] launch=0x%08x res=0x%08x pid=%" PRIu64,
             lrc, dst.result, dst.process_id);
    probe_log_line(log, line);
    if (R_FAILED(lrc) || R_FAILED(dst.result))
        return;

    svcSleepThread(1500000000ULL);

    // Check whether donor stayed alive (registered space 1 or space 2 pcie:log).
    Service pm = {};
    if (R_SUCCEEDED(probe_open_service(sm_proxy, "pm:dmnt", &pm))) {
        u64 prog = 0;
        Result stat_rc = serviceDispatchInOut(&pm, 7, dst.process_id, prog);
        snprintf(line, sizeof(line), "[pcie-donor] pm_check(pid=%" PRIu64 ")=0x%08x prog=%016" PRIx64,
                 dst.process_id, stat_rc, prog);
        probe_log_line(log, line);
        serviceClose(&pm);
    }

    // If stock pcie did not register pcie:log in space 1, our donor owns it!
    Service plog = {};
    const Result orc = probe_open_service(sm_proxy, PCIE_PROBE_SERVICE_NAME, &plog);
    snprintf(line, sizeof(line), "[pcie-donor] open('%s')=0x%08x",
             PCIE_PROBE_SERVICE_NAME, orc);
    probe_log_line(log, line);
    if (R_FAILED(orc))
        return;

    PcieProbePing ping = {};
    const Result prc = serviceDispatchOut(&plog, PcieProbeCmd_Ping, ping);
    snprintf(line, sizeof(line),
             "[pcie-donor] ping=0x%08x magic=0x%08x ver=%u pid=%" PRIu64 " lines=%u space=%u",
             prc, ping.magic, ping.version, ping.process_id,
             ping.line_count, ping.registered_space);
    probe_log_line(log, line);

    if (R_SUCCEEDED(prc) && ping.magic == PCIE_PROBE_MAGIC) {
        mkdir("sdmc:/kaihen", 0777);
        mkdir("sdmc:/kaihen/logs", 0777);
        FILE* out = fopen(PROBE_PCIE_LOG_PATH, "wb");
        const u32 total = ping.line_count > PCIE_PROBE_MAX_LINES
                              ? PCIE_PROBE_MAX_LINES
                              : ping.line_count;
        u32 got = 0;
        for (u32 i = 0; i < total; i++) {
            PcieProbeLine pl = {};
            const Result grc = serviceDispatchInOut(&plog, PcieProbeCmd_GetLine, i, pl);
            if (R_FAILED(grc))
                break;
            pl.text[sizeof(pl.text) - 1] = '\0';
            if (out) {
                fputs(pl.text, out);
                fputc('\n', out);
                fflush(out);
            }
            got++;
        }
        if (out) fclose(out);
        snprintf(line, sizeof(line), "[pcie-donor] report lines=%u/%u -> %s",
                 got, total, PROBE_PCIE_LOG_PATH);
        probe_log_line(log, line);
        (void)serviceDispatch(&plog, PcieProbeCmd_Exit);
    } else {
        probe_log_line(log, "[pcie-donor] space-1 pcie:log belongs to stock pcie (donor served space 2 for 15s)");
    }
    serviceClose(&plog);
}
