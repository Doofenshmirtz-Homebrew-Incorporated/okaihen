// SPDX-License-Identifier: MIT
// Read-only Switch 2 ACTMON, CAR, clkrst, Device Tree, and low-PID Package2
// KIP architecture & capability probe. Streams directly to SD; zero NAND or
// hardware register writes.
#include "probe_common.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <kaihen.h>

static void log_both(FILE* main_log, FILE* out, const char* s) {
    probe_log_line(main_log, s);
    if (out && out != main_log) {
        fputs(s, out);
        fputc('\n', out);
        fflush(out);
    }
}

static const char* known_clkrst_label(u32 code) {
    switch (code) {
    case 0x40000001u: return "CPU";
    case 0x40000002u: return "GPU";
    case 0x40000003u: return "ISP/Sys03?";
    case 0x40000008u: return "Disp/Ovl08?";
    case 0x4000001eu: return "S1_ACTMON";
    case 0x40000038u: return "Compat38";
    case 0x40000039u: return "EMC";
    case 0x40000080u: return "SDMMC_Legacy";
    case 0x4000008fu: return "Host1x_Legacy";
    case 0x40000401u: return "ACTMON";
    case 0x40000402u: return "ADSP";
    case 0x40000403u: return "ADSPNEON";
    case 0x40000406u: return "APE";
    case 0x40000428u: return "FUSE";
    case 0x40000429u: return "GPC0CLK";
    case 0x4000042au: return "GPU_PWR";
    case 0x4000042eu: return "HOST1X";
    case 0x40000438u: return "I2S1";
    case 0x40000453u: return "NVDEC";
    case 0x40000455u: return "DISP";
    case 0x40000459u: return "NVENC";
    case 0x40000466u: return "PLLP_OUT0";
    case 0x40000478u: return "SDMMC1";
    case 0x40000498u: return "TACH0";
    case 0x40000499u: return "TSEC";
    case 0x4000049au: return "TSEC_PKA";
    case 0x400004a5u: return "USB2_TRK";
    case 0x400004a7u: return "VIC";
    case 0x400004d7u: return "LA";
    case 0x400004dcu: return "PEX0_C0_CORE";
    case 0x400004edu: return "PLLC4";
    case 0x40000510u: return "XUSB_FS";
    case 0x40000547u: return "PLLREFE_VCOOUT_GATED";
    case 0x40001441u: return "RST_HWPM";
    case 0x40001443u: return "RST_CEC";
    case 0x40001472u: return "RST_XUSB_PADCTL";
    case 0x40001474u: return "RST_PEX0_CORE_0";
    case 0x40001479u: return "RST_PEX0_CORE_0_APB";
    case 0x400014afu: return "RST_USB_14AF";
    case 0x400014b4u: return "RST_APE_14B4";
    default:          return "-";
    }
}

static void probe_service_matrix(Service* sm_proxy, FILE* main_log, FILE* out) {
    static const char* const kServices[] = {
        "clkrst", "dt", "bpmpmr:i", "bpmpmr:m", "bpmpmr:u",
        "pm:dmnt", "pm:info", "ldr:dmnt", "psc:m", "bpc",
        "rgltr", "ts", "tc", "fan",
    };
    char line[160];
    log_both(main_log, out, "[1. Service reachability via sm_proxy]");
    for (size_t i = 0; i < sizeof(kServices) / sizeof(kServices[0]); i++) {
        Handle h = INVALID_HANDLE;
        const Result rc = probe_open_via_proxy(sm_proxy, kServices[i], &h);
        snprintf(line, sizeof(line), "  %-10s open=0x%08x", kServices[i], rc);
        log_both(main_log, out, line);
        if (R_SUCCEEDED(rc) && h != INVALID_HANDLE)
            svcCloseHandle(h);
    }
}

static Result clkrst_open(Service* clkrst, u32 code, u32 access, Service* child) {
    const struct {
        u32 code;
        u32 access;
    } in = { code, access };
    return serviceDispatchIn(clkrst, 0, in,
        .out_num_objects = 1,
        .out_objects = child);
}

static void sweep_clkrst_range(Service* clkrst, u32 start, u32 end,
                               FILE* main_log, FILE* out, u32* total_hits) {
    char line[256];
    for (u32 code = start; code <= end; code++) {
        Service child = {};
        u32 granted_acc = 3;
        Result orc = clkrst_open(clkrst, code, 3, &child);
        if (R_FAILED(orc)) {
            granted_acc = 1;
            orc = clkrst_open(clkrst, code, 1, &child);
        }
        if (R_FAILED(orc)) {
            granted_acc = 0;
            orc = clkrst_open(clkrst, code, 0, &child);
        }
        if (R_FAILED(orc)) {
            if (code == 0x4000001eu) {
                snprintf(line, sizeof(line),
                         "  0x%08x %-20s OPEN_DENIED_OR_ABSENT rc=0x%08x",
                         code, known_clkrst_label(code), orc);
                log_both(main_log, out, line);
            }
            continue;
        }

        (*total_hits)++;
        u32 rate_hz = 0;
        const Result r8 = serviceDispatchOut(&child, 8, rate_hz);

        struct {
            u64 w0;
            u32 w2;
        } st6 = { 0, 0 };
        const Result r6 = serviceDispatchOut(&child, 6, st6);

        u32 rates[32];
        memset(rates, 0, sizeof(rates));
        struct {
            u32 type;
            s32 count;
        } pos10 = { 0, 0 };
        const s32 max_r = 32;
        const Result r10 = serviceDispatchInOut(&child, 10, max_r, pos10,
            .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out },
            .buffers = {{ rates, sizeof(rates) }});

        u32 q12 = 0;
        const u32 idx0 = 0;
        const Result r12 = serviceDispatchInOut(&child, 12, idx0, q12);

        u32 min_hz = 0, max_hz = 0;
        if (R_SUCCEEDED(r10) && pos10.count > 0) {
            const s32 n = pos10.count > 32 ? 32 : pos10.count;
            min_hz = rates[0];
            max_hz = rates[n - 1];
        }

        snprintf(line, sizeof(line),
                 "  0x%08x %-20s acc=%u hz=%10u(rc=%x) st6=[%016" PRIx64 ",%08x](rc=%x)"
                 " tbl=[t=%u n=%d %u..%u](rc=%x) c12=%08x(rc=%x)",
                 code, known_clkrst_label(code), granted_acc,
                 rate_hz, r8, st6.w0, st6.w2, r6,
                 pos10.type, pos10.count, min_hz, max_hz, r10,
                 q12, r12);
        log_both(main_log, out, line);
        serviceClose(&child);
    }
}

static void probe_clkrst_all(Service* sm_proxy, FILE* main_log, FILE* out) {
    char line[160];
    log_both(main_log, out, "");
    log_both(main_log, out, "[2. Read-only clkrst CAR clock & reset device-code sweep]");

    Service clkrst = {};
    const Result orc = probe_open_service(sm_proxy, "clkrst", &clkrst);
    if (R_FAILED(orc)) {
        snprintf(line, sizeof(line), "  clkrst open failed: 0x%08x", orc);
        log_both(main_log, out, line);
        return;
    }

    static const struct {
        u32 start;
        u32 end;
        const char* title;
    } kRanges[] = {
        { 0x40000000u, 0x400000ffu, "Legacy/logical PCV IDs (0x40000000..00ff, incl. 0x1e S1_ACTMON)" },
        { 0x40000400u, 0x400006ffu, "Tegra239 native CAR clock/module IDs (0x40000400..06ff)" },
        { 0x40000800u, 0x4000083fu, "Extended 0x40000800..083f" },
        { 0x40000c00u, 0x40000c3fu, "Extended 0x40000c00..0c3f" },
        { 0x40001400u, 0x400015ffu, "Tegra239 native CAR reset-only IDs (0x40001400..15ff)" },
    };

    u32 hits = 0;
    for (size_t i = 0; i < sizeof(kRanges) / sizeof(kRanges[0]); i++) {
        snprintf(line, sizeof(line), "--- %s ---", kRanges[i].title);
        log_both(main_log, out, line);
        sweep_clkrst_range(&clkrst, kRanges[i].start, kRanges[i].end, main_log, out, &hits);
    }

    snprintf(line, sizeof(line), "  total valid clkrst device codes: %u", hits);
    log_both(main_log, out, line);
    serviceClose(&clkrst);
}

void probe_actmon_car(Service* hen, Service* sm_proxy, FILE* log) {
    mkdir("sdmc:/kaihen", 0777);
    mkdir("sdmc:/kaihen/logs", 0777);
    FILE* out = fopen(PROBE_ACTMON_CAR_LOG_PATH, "w");

    log_both(log, out, "=== kaiHEN Switch 2 ACTMON & CAR Architecture / Surface Probe (Read-Only) ===");
    probe_service_matrix(sm_proxy, log, out);
    probe_clkrst_all(sm_proxy, log, out);

    struct stat st = {};
    if (stat("sdmc:" PROBE_BUS_NSO_PATH, &st) == 0) {
        log_both(log, out, "");
        log_both(log, out, "[3. Launching bus-probe.nso for Bus DT + SVC 0x4e CAR/ACTMON check -> bus-probe.txt]");
        probe_run_bus_donor(hen, sm_proxy, log);
    } else {
        log_both(log, out, "[3. bus-probe.nso not staged on SD; skipping Bus DT donor]");
    }

    if (stat("sdmc:" PROBE_CREPORT_NSO_PATH, &st) == 0) {
        log_both(log, out, "");
        log_both(log, out, "[4. Launching creport-dump.nso OpPidSweep (pid=1..80) -> kip-probe.txt]");
        probe_run_creport_kip_sweep(hen, sm_proxy, log);
    } else {
        log_both(log, out, "[4. creport-dump.nso not staged on SD; skipping KIP debug sweep]");
    }

    log_both(log, out, "=== ACTMON-CAR PROBE COMPLETE ===");
    if (out)
        fclose(out);
}
