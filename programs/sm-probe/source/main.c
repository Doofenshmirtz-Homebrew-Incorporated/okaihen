// SPDX-License-Identifier: MIT
// sm-probe: probes which Horizon SM services are reachable through kaiHEN's
// FS-backed SM proxy (HenHomebrewCommand_GetServiceManager). Read-only on NAND;
// writes results only to sdmc:/kaihen/logs/sm-probe.txt.
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <switch.h>
#include <kaihen.h>

#define LOG_DIR  "sdmc:/kaihen/logs"
#define LOG_PATH "sdmc:/kaihen/logs/sm-probe.txt"

typedef struct {
    const char* name;
    const char* group;
} ProbeEntry;

typedef struct {
    const char* name;
    const char* group;
    Result rc;
    bool probed;
} ProbeResult;

static const ProbeEntry kCoreProbes[] = {
    // Power, clocks, thermal, bus
    {"clkrst",   "clk/pwr"},
    {"fan",      "clk/pwr"},
    {"bpc",      "clk/pwr"},
    {"tc",       "clk/pwr"},
    {"ts",       "clk/pwr"},
    {"powctl",   "clk/pwr"},
    {"psm",      "clk/pwr"},
    {"i2c",      "bus"},
    {"gpio",     "bus"},
    {"pwm",      "bus"},
    {"pinmux",   "bus"},
    // Process, loader, content, crypto
    {"pm:shell", "pm/ldr"},
    {"pm:dmnt",  "pm/ldr"},
    {"pm:bm",    "pm/ldr"},
    {"pm:info",  "pm/ldr"},
    {"ldr:shel", "pm/ldr"},
    {"es",       "content"},
    {"ncm",      "content"},
    {"lr",       "content"},
    {"avm",      "content"},
    {"nim",      "content"},
    {"pgl",      "pm/ldr"},
    {"spl:",     "crypto"},
    // Display, crash, overlay, system
    {"vi2:m1",   "disp"},
    {"vi2:m2",   "disp"},
    {"adraw:m",  "disp"},
    {"adraw:a",  "disp"},
    {"erpt:r",   "crash"},
    {"erpt:c",   "crash"},
    {"fatal:p",  "crash"},
    {"fatal:u",  "crash"},
    {"ovln:snd", "system"},
    {"ns:su",    "system"},
    {"spsm",     "system"},
};

static const ProbeEntry kExtendedProbes[] = {
    {"bpmpmr:m", "clk/pwr"},
    {"spl:es",   "crypto"},
    {"spl:nv",   "crypto"},
    {"spl:mig",  "crypto"},
    {"ldr:cmpt", "pm/ldr"},
    {"nvdrv:s",  "gpu"},
    {"nvdrvdbg", "gpu"},
    {"gpuk:drv", "gpu"},
    {"tsec:m",   "gpu"},
    {"host1x",   "gpu"},
    {"pcie",     "bus"},
    {"ns:dev",   "system"},
    {"caps2:s",  "capture"},
    {"caps2:r",  "capture"},
    {"gsv:m",    "gpu"},
};

#define MAX_RESULTS 64
static ProbeResult g_results[MAX_RESULTS];
static size_t g_result_count = 0;

static void append_log(const char* line) {
    mkdir("sdmc:/kaihen", 0777);
    mkdir(LOG_DIR, 0777);
    FILE* f = fopen(LOG_PATH, "a");
    if (!f)
        return;
    fputs(line, f);
    fputc('\n', f);
    fclose(f);
}

static const char* classify_rc(Result rc, char* buf, size_t buf_sz) {
    if (R_SUCCEEDED(rc))
        return "OK";
    const u32 mod = R_MODULE(rc);
    const u32 desc = R_DESCRIPTION(rc);
    if (mod == 21 && desc == 2)
        return "DENIED (sm:NotAllowed)";
    if (mod == 21 && desc == 3)
        return "MAX_SESSIONS (sm:OutOfSessions)";
    if (mod == 21 && desc == 7)
        return "INVALID_NAME";
    snprintf(buf, buf_sz, "ERR 0x%08x (m=%u d=%u)", rc, mod, desc);
    return buf;
}

static Result probe_one(Service* sm_proxy, const char* name) {
    const SmServiceName enc = smEncodeName(name);
    Handle h = INVALID_HANDLE;
    const Result rc = serviceDispatchIn(
        sm_proxy, 1 /* GetServiceHandle */, enc,
        .out_handle_attrs = { SfOutHandleAttr_HipcMove },
        .out_handles = &h);
    if (R_SUCCEEDED(rc) && h != INVALID_HANDLE)
        svcCloseHandle(h);
    return rc;
}

static void run_suite(Service* sm_proxy, const char* label,
                      const ProbeEntry* entries, size_t count) {
    char line[160];
    snprintf(line, sizeof(line), "=== %s (%zu services) ===", label, count);
    append_log(line);

    g_result_count = 0;
    size_t ok = 0, denied = 0, other = 0;

    for (size_t i = 0; i < count && i < MAX_RESULTS; i++) {
        // Persist the target name before the IPC call in case SM defers an
        // unregistered service name.
        snprintf(line, sizeof(line), "PROBE  %-10s [%s]", entries[i].name, entries[i].group);
        append_log(line);

        consoleClear();
        printf("kaiHEN SM Proxy Probe - running %s (%zu/%zu)\n", label, i + 1, count);
        printf("Probing: %-10s [%s] ...\n", entries[i].name, entries[i].group);
        consoleUpdate(NULL);

        const Result rc = probe_one(sm_proxy, entries[i].name);
        g_results[g_result_count++] = (ProbeResult){
            .name = entries[i].name,
            .group = entries[i].group,
            .rc = rc,
            .probed = true,
        };

        if (R_SUCCEEDED(rc))
            ok++;
        else if (R_MODULE(rc) == 21 && R_DESCRIPTION(rc) == 2)
            denied++;
        else
            other++;

        char status[64];
        snprintf(line, sizeof(line), "RESULT %-10s %-8s %s",
                 entries[i].name, entries[i].group,
                 classify_rc(rc, status, sizeof(status)));
        append_log(line);
    }

    snprintf(line, sizeof(line), "SUMMARY %s: OK=%zu DENIED=%zu OTHER=%zu",
             label, ok, denied, other);
    append_log(line);
}

static void draw_screen(bool hen_ready, Result init_rc, const char* last_suite,
                        size_t scroll) {
    consoleClear();
    printf("kaiHEN SM Proxy Probe (FS SM session)\n");
    printf("=====================================\n");
    if (!hen_ready) {
        printf("\nHEN / SM proxy unavailable: 0x%08x\n", init_rc);
        printf("Press + or B to exit.\n");
        consoleUpdate(NULL);
        return;
    }

    printf("A: Core (%zu)   X: Extended (%zu)   Up/Down: scroll   B/+: exit\n",
           sizeof(kCoreProbes) / sizeof(kCoreProbes[0]),
           sizeof(kExtendedProbes) / sizeof(kExtendedProbes[0]));
    printf("Log: %s\n\n", LOG_PATH);

    if (g_result_count == 0) {
        printf("Ready. Press A to probe core boot2-verified services.\n");
        printf("Warning: SM GetServiceHandle blocks if a service is unregistered.\n");
        consoleUpdate(NULL);
        return;
    }

    size_t ok = 0, denied = 0, other = 0;
    for (size_t i = 0; i < g_result_count; i++) {
        if (R_SUCCEEDED(g_results[i].rc))
            ok++;
        else if (R_MODULE(g_results[i].rc) == 21 && R_DESCRIPTION(g_results[i].rc) == 2)
            denied++;
        else
            other++;
    }
    printf("[%s] OK=%zu  DENIED=%zu  OTHER=%zu  (showing %zu..%zu of %zu)\n\n",
           last_suite, ok, denied, other,
           scroll + 1,
           (scroll + 30 < g_result_count) ? (scroll + 30) : g_result_count,
           g_result_count);

    char status[64];
    const size_t max_rows = 30;
    for (size_t i = scroll; i < g_result_count && i < scroll + max_rows; i++) {
        printf("  %-10s %-8s %s\n",
               g_results[i].name,
               g_results[i].group,
               classify_rc(g_results[i].rc, status, sizeof(status)));
    }
    consoleUpdate(NULL);
}

int main(void) {
    consoleInit(NULL);
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);

    Service ro = {};
    Service hen = {};
    Service sm_proxy = {};
    Handle sm_handle = INVALID_HANDLE;
    bool hen_ready = false;

    Result init_rc = kaihenGetRoSession(&ro);
    if (R_SUCCEEDED(init_rc))
        init_rc = kaihenOpenHomebrewSession(&ro, &hen);
    if (R_SUCCEEDED(init_rc))
        init_rc = henGetServiceManager(&hen, &sm_handle);
    if (R_SUCCEEDED(init_rc) && sm_handle != INVALID_HANDLE) {
        serviceCreate(&sm_proxy, sm_handle);
        hen_ready = true;
    }

    const char* last_suite = "";
    size_t scroll = 0;
    bool dirty = true;

    while (appletMainLoop()) {
        padUpdate(&pad);
        const u64 down = padGetButtonsDown(&pad);
        if (down & (HidNpadButton_Plus | HidNpadButton_B))
            break;

        if (hen_ready && (down & HidNpadButton_A)) {
            run_suite(&sm_proxy, "CORE", kCoreProbes,
                      sizeof(kCoreProbes) / sizeof(kCoreProbes[0]));
            last_suite = "CORE";
            scroll = 0;
            dirty = true;
        } else if (hen_ready && (down & HidNpadButton_X)) {
            run_suite(&sm_proxy, "EXTENDED", kExtendedProbes,
                      sizeof(kExtendedProbes) / sizeof(kExtendedProbes[0]));
            last_suite = "EXTENDED";
            scroll = 0;
            dirty = true;
        } else if ((down & HidNpadButton_AnyDown) && scroll + 1 < g_result_count) {
            scroll++;
            dirty = true;
        } else if ((down & HidNpadButton_AnyUp) && scroll > 0) {
            scroll--;
            dirty = true;
        }

        if (dirty) {
            draw_screen(hen_ready, init_rc, last_suite, scroll);
            dirty = false;
        }
    }

    if (hen_ready) {
        serviceClose(&sm_proxy);
        serviceClose(&hen);
    }
    consoleExit(NULL);
    return 0;
}
