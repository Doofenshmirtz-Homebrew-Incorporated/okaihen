// SPDX-License-Identifier: MIT
// gpu-cmpt-probe: scrollable list GUI for Switch 2 Step 4 surface probes and
// KAC-donor NSOs (nvdrvdbg, nvdrv:t, nvgem, gpuk:drv/gsv, pcie/pcie:log,
// nvservices, nvkernel, Bus+DT, tsec, host1x, ptm.prod, pcie).
#include "probe_common.h"

#include <stdio.h>
#include <sys/stat.h>

#include <kaihen.h>

static FILE* open_log_append(void) {
    mkdir("sdmc:/kaihen", 0777);
    mkdir("sdmc:/kaihen/logs", 0777);
    return fopen(PROBE_LOG_PATH, "a");
}

static void run_sm_nv_tsec(Service* hen, Service* sm_proxy, FILE* f) {
    (void)hen;
    probe_log_line(f, "=== [SM+NV] SM SWEEP + NVDRVDBG + NVGEM + TSEC ===");
    probe_sm_sweep(sm_proxy, f);
    probe_nvdrvdbg_all(sm_proxy, f);
    probe_nvgem_status(sm_proxy, f);
    probe_tsec_surface(sm_proxy, f);
}

static void run_nvdrv_priv(Service* hen, Service* sm_proxy, FILE* f) {
    (void)hen;
    probe_log_line(f, "=== [NVDRV:T] PRIVILEGED DEVICE & IOCTL PROBE ===");
    probe_nvdrv_privileged(sm_proxy, f);
}

static void run_gpuk(Service* hen, Service* sm_proxy, FILE* f) {
    (void)hen;
    probe_log_line(f, "=== [GPUK] GPUK:DRV & GPUK:GSV TIPC PROBE ===");
    probe_gpuk_surfaces(sm_proxy, f);
}

static void run_pcie_ipc(Service* hen, Service* sm_proxy, FILE* f) {
    (void)hen;
    probe_log_line(f, "=== [PCIE-IPC] LIVE PCIE + PCIE:LOG PROBE ===");
    probe_pcie_live_ipc(sm_proxy, f);
}

static void run_nvgpu_safe(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [NVGPU] NVSERVICES KAC-DONOR PROBE (SAFE MODE) ===");
    probe_run_nvgpu_donor(hen, sm_proxy, false, f);
}

static void run_nvgpu_bar0(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [NVGPU+BAR0] NVSERVICES KAC-DONOR PROBE (+GPU BAR0) ===");
    probe_run_nvgpu_donor(hen, sm_proxy, true, f);
}

static void run_nvgpu_fecs1(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D1] GATED FECS PREFLIGHT (HWCFG + DMEM STAMP) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 1, f);
}

static void run_nvgpu_fecs2(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D2] GATED FECS DIRECT DMEMD SCRATCH WRITE/RESTORE ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 2, f);
}

static void run_nvgpu_fecs3(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D3] GATED FECS METHOD 0x2f SCRATCH WRITE/RESTORE ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 3, f);
}

static void run_nvgpu_fecs4(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D4] SAFE FECS METHOD-QUEUE PING (0x15 -> MAILBOX0) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 4, f);
}

static void run_nvgpu_fecs5(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D5] CONTROLLED METHOD 0x2e ERROR-PATH TEST ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 5, f);
}

static void run_nvgpu_fecs6(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D6] METHOD 0x2f ARBITRARY-DMEM-WRITE ORACLE ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 6, f);
}

static void run_nvgpu_fecs7(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D7] RETURN-ADDRESS HIJACK TEST (REBOOT AFTER) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 7, f);
}

static void run_nvgpu_fecs8(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D8] DMATRF EXTERNAL DATA-LOAD TEST (PORT0) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 8, f);
}

static void run_nvgpu_fecs9(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D9] DMATRF MEM_TARGET + SEC EXTERNAL LOAD TEST ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 9, f);
}

static void run_nvgpu_fecs10(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D10] METHOD 0x67 EXTERNAL READ (HELPER 0x509 XDLD) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 10, f);
}

static void run_nvkernel(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [NVKERNEL] NVKERNEL KAC-DONOR + 20 MiB CARVEOUT DUMP ===");
    probe_run_nvkernel_donor(hen, sm_proxy, f);
}

static void run_bus(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [BUS+DT] BUS KAC-DONOR + RECURSIVE DT WALK ===");
    probe_run_bus_donor(hen, sm_proxy, f);
}

static void run_tsec(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [TSEC] TSEC KAC-DONOR PROBE (SAFE METADATA) ===");
    probe_run_tsec_donor(hen, sm_proxy, f);
}

static void run_host1x(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [HOST1X] HOST1X KAC-DONOR PROBE ===");
    probe_run_host1x_donor(hen, sm_proxy, f);
}

static void run_ptm(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [PTM] PTM.PROD KAC-DONOR PROBE ===");
    probe_run_ptm_donor(hen, sm_proxy, f);
}

static void run_pcie_donor(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [PCIE-KAC] PCIE KAC-DONOR PROBE ===");
    probe_run_pcie_donor(hen, sm_proxy, f);
}

static void run_am_helper(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [AM-HELPER] AM KAC-DONOR RECON (SPACE-2 + SAC + SPL) ===");
    probe_run_am_helper(hen, sm_proxy, f);
}

static void run_creport(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [CREPORT] CREPORT KAC-DONOR PROBE (SAC + CSRNG + DBG) ===");
    probe_run_creport_donor(hen, sm_proxy, f);
}

static void run_gsv1(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [GSV1] GSV1 KAC-DONOR SVC 0x87/0x88 PROBE ===");
    probe_run_gsv1_donor(hen, sm_proxy, f);
}

static void run_am_resident(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [AM-RESIDENT] RESIDENT SPACE-2 appletAE PING/ACTIVITY/PULSE/EXIT ===");
    probe_run_am_resident(hen, sm_proxy, f);
}

typedef struct {
    const char* tag;
    const char* label;
    const char* out_path;
    const char* donor_nso;
    void (*run)(Service* hen, Service* sm_proxy, FILE* f);
} ProbeItem;

static const ProbeItem kProbes[] = {
    { "SM+NV",      "SM sweep + nvdrvdbg + nvgem + tsec:m",          PROBE_LOG_PATH,            NULL,                     run_sm_nv_tsec },
    { "NVDRV:T",    "nvdrv:t (0xffffffff) + GPU IOCTLs + nvdrv:s",   PROBE_LOG_PATH,            NULL,                     run_nvdrv_priv },
    { "GPUK",       "gpuk:drv + gpuk:gsv read-only TIPC",            PROBE_LOG_PATH,            NULL,                     run_gpuk },
    { "PCIE-IPC",   "pcie + pcie:log live ListDevices/Lookup/Diag",  PROBE_PCIE_IPC_LOG_PATH,   NULL,                     run_pcie_ipc },
    { "NVGPU",      "nvservices donor: 25 MMIO + SVC 0x90 (safe)",   PROBE_DONOR_LOG_PATH,      PROBE_DONOR_NSO_PATH,     run_nvgpu_safe },
    { "NVGPU+BAR0", "nvservices donor: +GPU BAR0 PMC_BOOT read",     PROBE_DONOR_LOG_PATH,      PROBE_DONOR_NSO_PATH,     run_nvgpu_bar0 },
    { "FECS-D1",    "FECS preflight: HWCFG + DMEM build stamp",      PROBE_FECS_LOG_PATH,       PROBE_DONOR_NSO_PATH,     run_nvgpu_fecs1 },
    { "FECS-D2",    "FECS: direct DMEMD scratch write/restore",      PROBE_FECS_LOG_PATH,       PROBE_DONOR_NSO_PATH,     run_nvgpu_fecs2 },
    { "FECS-D3",    "FECS: method 0x2f scratch write/restore",       PROBE_FECS_LOG_PATH,       PROBE_DONOR_NSO_PATH,     run_nvgpu_fecs3 },
    { "FECS-D4",    "FECS: safe method-queue ping (0x15 -> mailbox0)", PROBE_FECS_LOG_PATH,      PROBE_DONOR_NSO_PATH,     run_nvgpu_fecs4 },
    { "FECS-D5",    "FECS: masked 0x2e error-path test",              PROBE_FECS_LOG_PATH,      PROBE_DONOR_NSO_PATH,     run_nvgpu_fecs5 },
    { "FECS-D6",    "FECS: method 0x2f DMEM-write oracle",            PROBE_FECS_LOG_PATH,      PROBE_DONOR_NSO_PATH,     run_nvgpu_fecs6 },
    { "FECS-D7",    "FECS: return-address hijack (REBOOT AFTER)",     PROBE_FECS_LOG_PATH,      PROBE_DONOR_NSO_PATH,     run_nvgpu_fecs7 },
    { "FECS-D8",    "FECS: DMATRF external load test (port0)",         PROBE_FECS_LOG_PATH,      PROBE_DONOR_NSO_PATH,     run_nvgpu_fecs8 },
    { "FECS-D9",    "FECS: DMATRF MEM_TARGET + SEC load test",         PROBE_FECS_LOG_PATH,      PROBE_DONOR_NSO_PATH,     run_nvgpu_fecs9 },
    { "FECS-D10",   "FECS: method 0x67 external read (xdld)",          PROBE_FECS_LOG_PATH,      PROBE_DONOR_NSO_PATH,     run_nvgpu_fecs10 },
    { "NVKERNEL",   "nvkernel donor: SVC 0x81 + 20 MiB carveout",    PROBE_NVKERNEL_LOG_PATH,   PROBE_NVKERNEL_NSO_PATH,  run_nvkernel },
    { "BUS+DT",     "Bus donor: 27 MMIO + pinmux + 313-node DT",     PROBE_BUS_LOG_PATH,        PROBE_BUS_NSO_PATH,       run_bus },
    { "TSEC",       "tsec donor: 2 ranges metadata + SAC",           PROBE_TSEC_DONOR_LOG_PATH, PROBE_TSEC_DONOR_NSO_PATH,run_tsec },
    { "HOST1X",     "host1x donor: 5 ranges + 7 clk + spl:nv sweep", PROBE_HOST1X_LOG_PATH,     PROBE_HOST1X_NSO_PATH,    run_host1x },
    { "PTM",        "ptm.prod: set:cal + soctherm + i2c + psm",      PROBE_PTM_LOG_PATH,        PROBE_PTM_NSO_PATH,       run_ptm },
    { "PCIE-KAC",   "pcie donor: 17 MMIO metadata + 8 SAC",          PROBE_PCIE_LOG_PATH,       PROBE_PCIE_NSO_PATH,      run_pcie_donor },
    { "AM-HELPER",  "am donor: space-2 appletAE + 26 SAC + spl:",    PROBE_AM_LOG_PATH,         PROBE_AM_NSO_PATH,        run_am_helper },
    { "CREPORT",    "creport donor: 5 SAC + csrng + ForceDebugProd", PROBE_CREPORT_LOG_PATH,    PROBE_CREPORT_NSO_PATH,   run_creport },
    { "GSV1",       "gsv1 donor: raw SVC 0x87/0x88 audit",           PROBE_GSV1_LOG_PATH,       PROBE_GSV1_NSO_PATH,      run_gsv1 },
    { "AM-RESIDENT","am resident: space-2 appletAE Ping/Activity/Pulse/Exit", PROBE_AM_RESIDENT_LOG_PATH, PROBE_AM_NSO_PATH,  run_am_resident },
};

static const size_t kProbeCount = sizeof(kProbes) / sizeof(kProbes[0]);

static bool donor_present(const char* rel_path) {
    if (!rel_path)
        return true;
    char full[160];
    snprintf(full, sizeof(full), "sdmc:%s", rel_path);
    struct stat st = {};
    return stat(full, &st) == 0;
}

static void draw_menu(bool ready, Result init_rc, size_t sel, const char* status) {
    consoleClear();
    printf("kaiHEN Step 4 Surface & KAC-Donor Probe v0.4\n");
    printf("============================================\n");
    if (!ready) {
        printf("HEN / SM proxy unavailable: 0x%08x\nPress B/+ to exit.\n", init_rc);
        consoleUpdate(NULL);
        return;
    }

    printf("Up/Down: select   A: run   B/+: exit\n");
    printf("Status: %s\n\n", status && status[0] ? status : "Ready.");

    const size_t max_rows = 16;
    size_t start = (sel >= max_rows) ? (sel - max_rows + 1) : 0;
    for (size_t i = start; i < kProbeCount && i < start + max_rows; i++) {
        const ProbeItem* it = &kProbes[i];
        const char* badge = it->donor_nso ? (donor_present(it->donor_nso) ? "[OK] " : "[---]") : "[IPC]";
        printf("%s %2zu. %s %-10s %s\n",
               (i == sel) ? ">" : " ",
               i + 1, badge, it->tag, it->label);
    }

    const ProbeItem* cur = &kProbes[sel];
    printf("\nOutput: %s\n", cur->out_path);
    if (cur->donor_nso)
        printf("Donor:  sdmc:%s (%s)\n", cur->donor_nso,
               donor_present(cur->donor_nso) ? "staged" : "MISSING");
    printf("Main log: %s\n", PROBE_LOG_PATH);
    consoleUpdate(NULL);
}

int main(void) {
    consoleInit(NULL);
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);

    Service ro = {}, hen = {}, sm_proxy = {};
    Handle sm_h = INVALID_HANDLE;
    bool ready = false;

    Result rc = kaihenGetRoSession(&ro);
    if (R_SUCCEEDED(rc)) rc = kaihenOpenHomebrewSession(&ro, &hen);
    if (R_SUCCEEDED(rc)) rc = henGetServiceManager(&hen, &sm_h);
    if (R_SUCCEEDED(rc) && sm_h != INVALID_HANDLE) {
        serviceCreate(&sm_proxy, sm_h);
        ready = true;
    }

    size_t sel = 0;
    char status[160] = "Select a probe and press A.";
    bool dirty = true;

    while (appletMainLoop()) {
        if (dirty) {
            draw_menu(ready, rc, sel, status);
            dirty = false;
        }

        padUpdate(&pad);
        const u64 down = padGetButtonsDown(&pad);
        if (down & (HidNpadButton_Plus | HidNpadButton_B))
            break;
        if (!ready)
            continue;

        if (down & HidNpadButton_AnyDown) {
            sel = (sel + 1) % kProbeCount;
            dirty = true;
        } else if (down & HidNpadButton_AnyUp) {
            sel = (sel == 0) ? (kProbeCount - 1) : (sel - 1);
            dirty = true;
        } else if (down & HidNpadButton_A) {
            const ProbeItem* it = &kProbes[sel];
            consoleClear();
            printf("Running [%s] %s...\n\n", it->tag, it->label);
            consoleUpdate(NULL);

            FILE* f = open_log_append();
            it->run(&hen, &sm_proxy, f);
            if (f) fclose(f);

            printf("\nDone -> %s\nPress any button to return to menu...\n", it->out_path);
            consoleUpdate(NULL);

            while (appletMainLoop()) {
                padUpdate(&pad);
                if (padGetButtonsDown(&pad))
                    break;
            }
            snprintf(status, sizeof(status), "Last: [%s] -> %s", it->tag, it->out_path);
            dirty = true;
        }
    }

    if (ready) {
        serviceClose(&sm_proxy);
        serviceClose(&hen);
    }
    consoleExit(NULL);
    return 0;
}
