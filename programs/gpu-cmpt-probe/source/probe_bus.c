// SPDX-License-Identifier: MIT
// Launches bus-probe.nso under Bus (040000000000000a) via
// HenHomebrewCommand_LaunchDonorProgram and reads its text report from the
// unused "led" service (registered by the donor in native service space 1)
// through the FS-backed SM proxy. Zero NAND writes.
#include "probe_common.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <kaihen.h>
#include <switch/arm/counter.h>
#include "../../../common/bus_probe_protocol.h"

void probe_run_bus_donor(Service* hen, Service* sm_proxy, FILE* log) {
    char line[256];
    struct stat st = {};
    if (stat("sdmc:" PROBE_BUS_NSO_PATH, &st) != 0) {
        snprintf(line, sizeof(line), "[bus-donor] missing sdmc:%s (stage NSO first)",
                 PROBE_BUS_NSO_PATH);
        probe_log_line(log, line);
        return;
    }

    HenDonorLaunchRequest req = {};
    req.program_id = PID_BUS;
    snprintf(req.executable_path, sizeof(req.executable_path), "%s", PROBE_BUS_NSO_PATH);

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

    snprintf(line, sizeof(line), "[bus-donor] launch=0x%08x res=0x%08x pid=%" PRIu64,
             lrc, dst.result, dst.process_id);
    probe_log_line(log, line);
    if (R_FAILED(lrc) || R_FAILED(dst.result))
        return;

    // Let bus-probe finish its MMIO probes and register its "led" port.
    svcSleepThread(1500000000ULL);

    Service led = {};
    const Result orc = probe_open_service(sm_proxy, BUS_PROBE_SERVICE_NAME, &led);
    snprintf(line, sizeof(line), "[bus-donor] open('%s')=0x%08x",
             BUS_PROBE_SERVICE_NAME, orc);
    probe_log_line(log, line);
    if (R_FAILED(orc))
        return;

    BusProbePing ping = {};
    const Result prc = serviceDispatchOut(&led, BusProbeCmd_Ping, ping);
    snprintf(line, sizeof(line),
             "[bus-donor] ping=0x%08x magic=0x%08x ver=%u donor_pid=%" PRIu64
             " lines=%u",
             prc, ping.magic, ping.version, ping.process_id, ping.line_count);
    probe_log_line(log, line);

    if (R_SUCCEEDED(prc) && ping.magic == BUS_PROBE_MAGIC) {
        mkdir("sdmc:/kaihen", 0777);
        mkdir("sdmc:/kaihen/logs", 0777);
        FILE* out = fopen(PROBE_BUS_LOG_PATH, "wb");
        if (!out) {
            probe_log_line(log, "[bus-donor] cannot open bus-probe.txt");
        }

        const u32 total = ping.line_count > BUS_PROBE_MAX_LINES
                              ? BUS_PROBE_MAX_LINES
                              : ping.line_count;
        u32 got = 0;
        for (u32 i = 0; i < total; i++) {
            BusProbeLine bl = {};
            const Result grc = serviceDispatchInOut(&led, BusProbeCmd_GetLine, i, bl);
            if (R_FAILED(grc))
                break;
            bl.text[sizeof(bl.text) - 1] = '\0';
            if (out) {
                fputs(bl.text, out);
                fputc('\n', out);
                fflush(out);
            }
            got++;
        }
        if (out)
            fclose(out);
        snprintf(line, sizeof(line), "[bus-donor] report lines=%u/%u -> %s",
                 got, total, PROBE_BUS_LOG_PATH);
        probe_log_line(log, line);
    }

    (void)serviceDispatch(&led, BusProbeCmd_Exit);
    serviceClose(&led);
}
