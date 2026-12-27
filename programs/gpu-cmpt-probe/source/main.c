// SPDX-License-Identifier: MIT
// gpu-cmpt-probe: scrollable list GUI for Switch 2 Step 4 surface probes and
// KAC-donor NSOs (nvdrvdbg, nvdrv:t, nvgem, gpuk:drv/gsv, pcie/pcie:log,
// nvservices, nvkernel, Bus+DT, tsec, host1x, ptm.prod, pcie).
#include "probe_common.h"

#include <stdio.h>
#include <string.h>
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

static void run_gsp_sync(Service* hen, Service* sm_proxy, FILE* f) {
    (void)hen;
    probe_log_line(f, "=== [GSP-SYNC] READ THE TWO IDS BEHIND GSP COMMAND 0x10 ===");
    probe_gsp_sync_ids(sm_proxy, f);
}

static void run_gpuk(Service* hen, Service* sm_proxy, FILE* f) {
    (void)hen;
    probe_log_line(f, "=== [GPUK] GPUK:DRV & GPUK:GSV TIPC PROBE ===");
    probe_gpuk_surfaces(sm_proxy, f);
}

static void run_gpuk_fuzz(Service* hen, Service* sm_proxy, FILE* f) {
    (void)hen;
    probe_gpuk_fuzz(sm_proxy, f);
}

static void run_gpuk_slicemap(Service* hen, Service* sm_proxy, FILE* f) {
    (void)hen;
    probe_gpuk_slicemap(sm_proxy, f);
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

static void run_nvgpu_fecs28(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D28] DMATRF PORTS 5-7 x SEC x TARGET LOAD SWEEP ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 28, f);
}

static void run_nvgpu_fecs29(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D29] MEM_TARGET=0 LOAD HIJACK CONTROL (CARVEOUT ONLY) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 29, f);
}

static void run_nvgpu_fecs30(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D30] MEM_TARGET=0 LOAD HIJACK: CONTROL + WPR1 DUMP (MAY HARD-FREEZE) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 30, f);
}

static void run_nvgpu_fecs9(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D9] DMATRF MEM_TARGET + SEC EXTERNAL LOAD TEST ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 9, f);
}

static void run_nvgpu_fecs10(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D10] METHOD 0x67 EXTERNAL READ (HELPER 0x509 XDLD) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 10, f);
}

static void run_fecs_d11(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D11] READ-ONLY DONOR-PINNED DRAM ISOLATION CHECK ===");
    probe_run_fecs_isolation(hen, sm_proxy, f);
}

static void run_nvgpu_fecs12(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D12] CONTROLLED PHYSICAL XDST WRITE/RESTORE (HELPER 0x509) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 12, f);
}

static void run_fecs_d13(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D13] DONOR-PA PHYSICAL STORE (v9; CPU VERDICT VIA NVKERNEL RE-READ) ===");
    probe_run_fecs_d13(hen, sm_proxy, f);
}

static void run_nvgpu_fecs14(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D14] WINDOW #2 (ARB) STORE PROBE — IN-FECS VERIFY, FULL RESTORE CYCLE ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 14, f);
}

static void run_nvgpu_fecs15(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D15] TWO-PHASE (v14): PASS 1 UNBIND + PASS 2 SETTLED STORE ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 15, f);
    probe_log_line(f, "--- [FECS-D15] pass 2: settled unbound store ---");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 15, f);
}

static void run_nvgpu_fecs16(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D16] WINDOW #2 READABLE-EXTENT SWEEP (0xd6f00000..0xd9000000, 64K STEPS) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 16, f);
}

static void run_nvgpu_fecs17(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D17] DRAM CROSS-CHECK (FECS 0x67 vs CPU svc0x55 / PINNED-HEAP SENTINEL) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 17, f);
}

static void run_nvgpu_fecs18(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D18] GPU-POOL MINI-DUMP (7 RANGES x 64 WORDS, READ-ONLY) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 18, f);
}

static void run_nvgpu_fecs19(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D19] GPU-POOL DEEP DUMP (3 RANGES x 256 WORDS, READ-ONLY) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 19, f);
}

static void run_nvgpu_fecs20(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D20] GPU-POOL ADAPTIVE DUMP (16 MiB COARSE + 64 KiB SEGMENTS -> .bin, READ-ONLY) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 20, f);
}

static void run_nvgpu_fecs22(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D22] CARVEOUT COARSE MAP (4 KiB single-word, [0x0082000000..0x0083400000), RO) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 22, f);
}

static void run_nvgpu_fecs24(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D24] WPR2-HEAD SAMPLER (32 words/page @128 B stride, [0x0082000000..0x0082060000), RO) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 24, f);
}

static void run_nvgpu_fecs25(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [BAR0-FALCON] FALCON BASE SCAN (mode 25, pure BAR0 MMIO, RO) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 25, f);
}

static void run_nvgpu_fecs26(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [PMU-DEEP] PMU DEEP REGISTER MAP (mode 26, pure BAR0 MMIO, RO) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 26, f);
}

static void run_nvgpu_gsp_mem(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [GSP-MEM] GSP MAILBOX + IMEM/DMEM READ TEST (mode 31) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 31, f);
}

static void run_nvgpu_gsp_sched(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [GSP-SCHED] GSP SCHEDULER STATUS (mode 32, pure BAR0 MMIO, RO) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 32, f);
}

static void run_nvgpu_gsp_emem(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [GSP-EMEM] GSP QUEUE MEMORY DUMP (mode 33) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 33, f);
}

static void run_nvgpu_fecs27(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [PMU-AXI] PMU AXI-ALIAS TEST (mode 27, PA 0x0010a000 vs BAR0 alias, RO) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 27, f);
}

// [FECS-D20C] v50 dense-cursor full-surface sweep: launches the donor with an
// argv cursor, then auto-advances it from the donor's reported
// "[dense-cursor] start=.. dumped=.. next=.. remaining=.." line at the TAIL
// of the fecs log until remaining==0.
static bool parse_dense_cursor_state(const char* path, u32 expected_start,
                                     u32* out_next, u32* out_remaining) {
    FILE* pf = fopen(path, "rb");
    if (!pf)
        return false;
    static char buf[65536];
    if (fseek(pf, 0, SEEK_END) == 0) {
        const long sz = ftell(pf);
        const long keep = (long)(sizeof(buf) - 1);
        if (sz > keep)
            fseek(pf, sz - keep, SEEK_SET);
        else
            fseek(pf, 0, SEEK_SET);
    }
    const size_t rn = fread(buf, 1, sizeof(buf) - 1, pf);
    fclose(pf);
    if (rn == 0)
        return false;
    buf[rn] = '\0';
    // The log appends per run; the LAST [dense-cursor] line is the newest.
    const char* last = NULL;
    const char* p = buf;
    while ((p = strstr(p, "[dense-cursor]")) != NULL) {
        last = p;
        p += 14;
    }
    if (!last)
        return false;
    u32 start = 0, dumped = 0, next = 0, remaining = 0;
    if (sscanf(last, "[dense-cursor] start=%x dumped=%u next=%x remaining=%u",
               &start, &dumped, &next, &remaining) != 4)
        return false;
    // Guard against re-reading a stale line from an earlier run if this run
    // failed or timed out before emitting its [dense-cursor] summary.
    if (start != expected_start)
        return false;
    *out_next = next;
    *out_remaining = remaining;
    return true;
}

static void run_nvgpu_fecs20c(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D20C] DENSE-CURSOR SWEEP (v50 fast, auto-ERPT-DRAIN, resumable) ===");
    // Start at 0x008200 (0x0082000000, skipping the 28 MiB constant-fill 0x60000000
    // RO aperture + WPR1). v50b: ERPT-DRAIN runs automatically BEFORE every
    // donor launch (user-approved for this sweep; previous run's reports are
    // always fully fetched by the time the drain fires), so accumulated-report
    // pressure is one run (~16 reports) instead of a batch — the old 3-run
    // cap is raised to 200 (one click = full sweep, ~90 runs x ~40 s).
    // v50d: cursor/state persists to SD (sdmc:/kaihen/logs/d20c-state.txt) so
    // re-entering the menu or rebooting RESUMES the sweep where it stopped;
    // a completed pass resets the state file for the next full pass.
    static u32 d20c_cursor = 0x008200u;
    static u32 d20c_avg_visited = 150u; // EMA of blocks scanned per run
    static u32 d20c_prev_remaining = 0u;
    static u32 d20c_runs_total = 0u;
    const u32 kRunsPerBatch = 200u;
    const char* kStatePath = "sdmc:/kaihen/logs/d20c-state.txt";
    char line[256];
    {
        FILE* ps = fopen(kStatePath, "rb");
        if (ps) {
            u32 c = 0, av = 0, pr = 0, rt = 0;
            if (fscanf(ps, "cursor=%x avg=%u prev_remaining=%u runs_total=%u",
                       &c, &av, &pr, &rt) == 4 && c != 0u) {
                d20c_cursor = c;
                d20c_avg_visited = av ? av : 150u;
                d20c_prev_remaining = pr;
                d20c_runs_total = rt;
                snprintf(line, sizeof(line),
                         "[FECS-D20C] resumed state: cursor=0x%06x avg=%u prev_remaining=%u runs_total=%u",
                         c, d20c_avg_visited, pr, rt);
                probe_log_line(f, line);
                printf("%s\n", line);
            }
            fclose(ps);
        }
    }
    for (u32 run = 1; run <= kRunsPerBatch; run++) {
        snprintf(line, sizeof(line), "[FECS-D20C] batch run %u/%u cursor=0x%06x",
                 run, kRunsPerBatch, d20c_cursor);
        probe_log_line(f, line);
        printf("%s\n", line);
        consoleUpdate(NULL);
        probe_erpt_drain(sm_proxy, f);
        probe_run_nvgpu_donor_fecs20_cursor(hen, sm_proxy, d20c_cursor, f);
        u32 next = d20c_cursor, remaining = 0;
        const bool have = parse_dense_cursor_state(PROBE_FECS_LOG_PATH, d20c_cursor,
                                                   &next, &remaining);
        // Runs-left estimate: remaining blocks / EMA of blocks scanned per run.
        u32 runs_left = 0;
        if (have && remaining > 0u) {
            u32 scanned_this_run = 0;
            if (d20c_prev_remaining > remaining)
                scanned_this_run = d20c_prev_remaining - remaining;
            if (scanned_this_run > 0u)
                d20c_avg_visited = (d20c_avg_visited * 3u + scanned_this_run) / 4u;
            if (d20c_avg_visited == 0u)
                d20c_avg_visited = 1u;
            runs_left = (remaining + d20c_avg_visited - 1u) / d20c_avg_visited;
        }
        d20c_prev_remaining = remaining;
        d20c_runs_total++;
        {
            FILE* ps = fopen(kStatePath, "wb");
            if (ps) {
                fprintf(ps, "cursor=%x avg=%u prev_remaining=%u runs_total=%u",
                        next, d20c_avg_visited, remaining, d20c_runs_total);
                fclose(ps);
            }
        }
        snprintf(line, sizeof(line),
                 "[FECS-D20C] batch run %u/%u done: cursor=0x%06x next=0x%06x "
                 "remaining=%u runs_left~%u avg_visited=%u runs_total=%u (%s)",
                 run, kRunsPerBatch, d20c_cursor, next, remaining, runs_left,
                 d20c_avg_visited, d20c_runs_total,
                 have ? "parsed" : "no matching [dense-cursor] line — stopping");
        probe_log_line(f, line);
        printf("%s\n", line);
        consoleUpdate(NULL);
        if (!have || remaining == 0u || next <= d20c_cursor) {
            if (have && remaining == 0u) {
                d20c_cursor = 0x008200u;
                // Completed pass: reset the state file so the next click
                // starts a fresh full pass from 0x008200.
                FILE* ps = fopen(kStatePath, "wb");
                if (ps) {
                    fprintf(ps, "cursor=%x avg=%u prev_remaining=%u runs_total=%u",
                            d20c_cursor, d20c_avg_visited, 0u, d20c_runs_total);
                    fclose(ps);
                }
            }
            break;
        }
        d20c_cursor = next;
    }
    snprintf(line, sizeof(line),
             "[FECS-D20C] sweep stopped at cursor=0x%06x (auto-drain on every run)",
             d20c_cursor);
    probe_log_line(f, line);
    printf("%s\n", line);
    consoleUpdate(NULL);
}

// [CUBIN-TAIL] one targeted FECS-D23 block dump at PFN 0x00dc5b — the missing
// pwgen cubin #2 tail block. The ResizeVectorizedH2x4BilinearKernel image at
// 0x00dc5ae800 runs 0x630 bytes into this block (image [0x1800..0x1e30) =
// block [0x0000..0x0630): .text tail, .nv.global.init, section + program
// headers). None of the 95 campaign sweeps ever selected this block, so the
// true tail bytes are the one thing missing from the offline stitch.
// Output: standard 0x5a-segment -> sdmc:/kaihen/dumps/gpupool-full-<tag>.bin.
static void run_fecs_cubin_tail(Service* hen, Service* sm_proxy, FILE* f) {
    char line[256];
    // Target PFN: default 0x00dc5b (pwgen cubin #2 tail block); overridable via
    // sdmc:/kaihen/logs/cubin-tail.txt containing "pfn=0xXXXXXX" for follow-up
    // targets (plan-blob hunt) without rebuilding.
    u32 kTailPfn = 0x00dc5bu;
    {
        FILE* ps = fopen("sdmc:/kaihen/logs/cubin-tail.txt", "rb");
        if (ps) {
            u32 c = 0;
            if (fscanf(ps, "pfn=%x", &c) == 1 && c != 0u)
                kTailPfn = c;
            fclose(ps);
        }
    }
    snprintf(line, sizeof(line),
             "=== [CUBIN-TAIL] FECS-D23 dense dump PFN 0x%06x (RO; pwgen cubin #2 tail / plan-blob hunt) ===",
             kTailPfn);
    probe_log_line(f, line);
    probe_erpt_drain(sm_proxy, f);
    probe_run_nvgpu_donor_fecs23_cursor(hen, sm_proxy, kTailPfn, f);
    // Report the donor's [carveout-dense] summary line if present.
    {
        FILE* pf = fopen(PROBE_FECS_LOG_PATH, "rb");
        if (pf) {
            static char buf[16384];
            fseek(pf, 0, SEEK_END);
            const long sz = ftell(pf);
            const long keep = (long)sizeof(buf) - 1;
            fseek(pf, sz > keep ? sz - keep : 0, SEEK_SET);
            const size_t rn = fread(buf, 1, sizeof(buf) - 1, pf);
            fclose(pf);
            buf[rn] = '\0';
            const char* last = NULL;
            const char* p = buf;
            while ((p = strstr(p, "[carveout-dense]")) != NULL) {
                last = p;
                p += 16;
            }
            u32 start = 0, nx = 0, nz = 0, bl = 0;
            if (last && sscanf(last, "[carveout-dense] pfn=%x next=%x nz=%u blind=%u",
                               &start, &nx, &nz, &bl) == 4 && start == kTailPfn) {
                snprintf(line, sizeof(line),
                         "[CUBIN-TAIL] block 0x%06x dumped: nz=%u blind=%u "
                         "-> sdmc:/kaihen/dumps/gpupool-full-<tag>.bin",
                         start, nz, bl);
            } else {
                snprintf(line, sizeof(line),
                         "[CUBIN-TAIL] no [carveout-dense] pfn=%06x line — donor hung or refused; REBOOT before any further FECS run",
                         kTailPfn);
            }
            probe_log_line(f, line);
            printf("%s\n", line);
            consoleUpdate(NULL);
        }
    }
    probe_log_line(f, "=== [CUBIN-TAIL] done — re-run: python3 re/stitch_cubin2.py <sweep dirs...> out.cubin ===");
}

// [FECS-D23] v52 carveout dense block sweep: one 64 KiB block per donor run,
// cursor = 64 KiB PFN, range [0x00830a..0x00833f] (the owned-slices region;
// the WPR head [0x008200..0x008206) is REFUSED by the donor for dense reads).
// Each run publishes one standard 0x5a-segment -> carveout-d23-<pfn>.bin.
static void run_nvgpu_fecs23c(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FECS-D23] CARVEOUT DENSE BLOCK SWEEP (v52, auto-ERPT-DRAIN, resumable) ===");
    static u32 d23_cursor = 0x00830au;
    static u32 d23_runs_total = 0u;
    const u32 kRunsPerBatch = 100u;
    const u32 kEndPfn = 0x008340u;
    const char* kStatePath = "sdmc:/kaihen/logs/d23-state.txt";
    char line[256];
    {
        FILE* ps = fopen(kStatePath, "rb");
        if (ps) {
            u32 c = 0, rt = 0;
            if (fscanf(ps, "cursor=%x runs_total=%u", &c, &rt) == 2 && c != 0u) {
                d23_cursor = c;
                d23_runs_total = rt;
                snprintf(line, sizeof(line),
                         "[FECS-D23] resumed state: cursor=0x%06x runs_total=%u", c, rt);
                probe_log_line(f, line);
                printf("%s\n", line);
            }
            fclose(ps);
        }
    }
    for (u32 run = 1; run <= kRunsPerBatch; run++) {
        if (d23_cursor < 0x00830au || d23_cursor >= kEndPfn) {
            // completed or out of range: reset for the next pass
            d23_cursor = 0x00830au;
            FILE* ps = fopen(kStatePath, "wb");
            if (ps) {
                fprintf(ps, "cursor=%x runs_total=%u", d23_cursor, d23_runs_total);
                fclose(ps);
            }
            snprintf(line, sizeof(line), "[FECS-D23] range complete, state reset");
            probe_log_line(f, line);
            break;
        }
        snprintf(line, sizeof(line), "[FECS-D23] batch run %u/%u pfn=0x%06x",
                 run, kRunsPerBatch, d23_cursor);
        probe_log_line(f, line);
        printf("%s\n", line);
        consoleUpdate(NULL);
        probe_erpt_drain(sm_proxy, f);
        probe_run_nvgpu_donor_fecs23_cursor(hen, sm_proxy, d23_cursor, f);
        // Parse the donor's [carveout-dense] line from the tail of fecs-probe.txt.
        u32 next = d23_cursor;
        bool have = false;
        {
            FILE* pf = fopen(PROBE_FECS_LOG_PATH, "rb");
            if (pf) {
                static char buf[16384];
                fseek(pf, 0, SEEK_END);
                const long sz = ftell(pf);
                const long keep = (long)sizeof(buf) - 1;
                fseek(pf, sz > keep ? sz - keep : 0, SEEK_SET);
                const size_t rn = fread(buf, 1, sizeof(buf) - 1, pf);
                fclose(pf);
                buf[rn] = '\0';
                const char* last = NULL;
                const char* p = buf;
                while ((p = strstr(p, "[carveout-dense]")) != NULL) {
                    last = p;
                    p += 16;
                }
                if (last) {
                    u32 start = 0, nx = 0, nz = 0, bl = 0;
                    if (sscanf(last, "[carveout-dense] pfn=%x next=%x nz=%u blind=%u",
                               &start, &nx, &nz, &bl) >= 2 && start == d23_cursor) {
                        next = nx;
                        have = true;
                        snprintf(line, sizeof(line),
                                 "[FECS-D23] run %u done: pfn=0x%06x next=0x%06x nz=%u blind=%u",
                                 run, start, nx, nz, bl);
                        probe_log_line(f, line);
                        printf("%s\n", line);
                    }
                }
            }
        }
        d23_runs_total++;
        {
            FILE* ps = fopen(kStatePath, "wb");
            if (ps) {
                fprintf(ps, "cursor=%x runs_total=%u", have ? next : d23_cursor,
                        d23_runs_total);
                fclose(ps);
            }
        }
        consoleUpdate(NULL);
        if (!have) {
            snprintf(line, sizeof(line),
                     "[FECS-D23] no [carveout-dense] line this run — stopping (state kept)");
            probe_log_line(f, line);
            break;
        }
        if (next <= d23_cursor)
            next = d23_cursor + 1u;
        d23_cursor = next;
    }
    snprintf(line, sizeof(line),
             "[FECS-D23] sweep stopped at pfn=0x%06x runs_total=%u (state on SD)",
             d23_cursor, d23_runs_total);
    probe_log_line(f, line);
    printf("%s\n", line);
    consoleUpdate(NULL);
}

static void run_gmmu_donor(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [GMMU-DONOR] GMMU CHAIN INSIDE NVSERVICES DONOR (mode 21, owner-identity test) ===");
    probe_run_nvgpu_donor_fecs(hen, sm_proxy, 21, f);
}

static void run_erpt_drain(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [ERPT-DRAIN] DELETE ALL ERPT REPORTS + ATTACHMENTS (journal rewrite = NAND write) ===");
    probe_erpt_drain(sm_proxy, f);
}

static void run_gmmu_gsv(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [GMMU-GSV] S2-NATIVE AS PATH (gpuk:gsv -> Main33 -> AllocAsEx) ===");
    probe_gmmu_gsv(hen, sm_proxy, f);
}

static void run_sass_gsv(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [SASS-GSV] COMPUTE LAUNCH ON GPUK:GSV KGSV LADDER (launcher-side) ===");
    probe_sass_gsv(hen, sm_proxy, f);
}

static void run_sass_poc(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [SASS-POC] BARE-METAL GA10F SM 8.6 COMPUTE SHADER (0xC7C0 QMD v3.0) ===");
    probe_sass_poc(hen, sm_proxy, f);
}

static void run_cubin_run(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [CUBIN-RUN] CUDA KERNELS FROM sdmc:/kaihen/gpu/*.job ===");
    probe_cubin_run(hen, sm_proxy, f);
}

static void run_gmmu_dma(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [GMMU-DMA] NV-API GMMU MAP + CHANNEL PROBE (v1, NO KICKOFF) ===");
    probe_gmmu_dma(hen, sm_proxy, f);
}

static void run_nvkernel(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [NVKERNEL] NVKERNEL KAC-DONOR + 20 MiB CARVEOUT DUMP ===");
    probe_run_nvkernel_donor(hen, sm_proxy, f);
}

static void run_bus(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [BUS+DT] BUS KAC-DONOR + RECURSIVE DT WALK ===");
    probe_run_bus_donor(hen, sm_proxy, f);
}

static void run_fuse_dump(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [FUSE-DUMP] READ THE FUSE PAGE 0x03810000 AS vi2 ===");
    probe_fuse_dump(hen, sm_proxy, f);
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

static void run_actmon_car(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [ACTMON-CAR] FULL CLKRST + DT + LOW-PID KIP PROBE (RO) ===");
    probe_actmon_car(hen, sm_proxy, f);
}

static void run_gpu_unmap(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [GPU-UNMAP] CAN THE GPU READ OUR PAGE AFTER UNMAP? ===");
    probe_gpu_unmap(hen, sm_proxy, f);
}

static void run_gpu_free(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [GPU-FREE] CAN THE GPU READ OUR PAGE AFTER A FULL RELEASE? ===");
    probe_gpu_free(hen, sm_proxy, f);
}

static void run_gpu_race(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [GPU-RACE] UNMAP OUR PAGE WHILE THE GPU IS READING IT ===");
    probe_gpu_race(hen, sm_proxy, f);
}

static void run_svc_pin(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [SVC-PIN] MISMATCHED SVC 0x81/0x82 + 0x84/0x85 (MAY CRASH) ===");
    probe_svc_lifetime(hen, sm_proxy, PID_NVKERNEL, PROBE_SVC_PIN_LOG_PATH, f);
}

static void run_svc_secure(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [SVC-SECURE] MISMATCHED SVC 0x87/0x88 (MAY CRASH) ===");
    probe_svc_lifetime(hen, sm_proxy, PID_GSV1, PROBE_SVC_SECURE_LOG_PATH, f);
}

static void run_kip_watch(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [KIP-WATCH] START THE BOOT PROCESS WATCHER ===");
    probe_kip_watch_start(hen, sm_proxy, f);
}

static void run_kip_watch_get(Service* hen, Service* sm_proxy, FILE* f) {
    probe_log_line(f, "=== [KIP-WATCH-GET] COLLECT THE WATCHER'S REPORTS ===");
    probe_kip_watch_get(hen, sm_proxy, f);
}

typedef struct {
    const char* tag;
    const char* label;
    const char* out_path;
    const char* donor_nso;
    void (*run)(Service* hen, Service* sm_proxy, FILE* f);
} ProbeItem;

static const ProbeItem kProbes[] = {
    { "KIP-WATCH",  "watch boot processes for 15 min (start before crash tests)", PROBE_KIP_WATCH_LOG_PATH, PROBE_CREPORT_NSO_PATH, run_kip_watch },
    { "KIP-WATCH-GET", "collect the watcher's reports",              PROBE_KIP_WATCH_LOG_PATH,  NULL,                     run_kip_watch_get },
    { "GPU-UNMAP",  "GPU reads our page after unmap (REBOOT AFTER)", PROBE_LOG_PATH,            NULL,                     run_gpu_unmap },
    { "GPU-FREE",   "GPU reads our page after release (REBOOT AFTER)", PROBE_LOG_PATH,          NULL,                     run_gpu_free },
    { "GPU-RACE",   "unmap while the GPU is reading (REBOOT AFTER)", PROBE_LOG_PATH,            NULL,                     run_gpu_race },
    { "SVC-SECURE", "bad 0x87/0x88 releases (MAY CRASH)",            PROBE_SVC_SECURE_LOG_PATH, PROBE_SVC_LIFETIME_NSO_PATH, run_svc_secure },
    { "SVC-PIN",    "bad 0x81-0x85 releases (MAY CRASH)",            PROBE_SVC_PIN_LOG_PATH,    PROBE_SVC_LIFETIME_NSO_PATH, run_svc_pin },
    { "SM+NV",      "SM sweep + nvdrvdbg + nvgem + tsec:m",          PROBE_LOG_PATH,            NULL,                     run_sm_nv_tsec },
    { "NVDRV:T",    "nvdrv:t (0xffffffff) + GPU IOCTLs + nvdrv:s",   PROBE_LOG_PATH,            NULL,                     run_nvdrv_priv },
    { "GPUK",       "gpuk:drv + gpuk:gsv read-only TIPC",            PROBE_LOG_PATH,            NULL,                     run_gpuk },
    { "GPUK-FUZZ",  "KDriverSession kernel GMMU fuzzer (read-only, resumable)", PROBE_LOG_PATH,  NULL,                     run_gpuk_fuzz },
    { "GPUK-SLICEMAP", "slice backing-allocation edge probe (read-only)", PROBE_LOG_PATH,       NULL,                     run_gpuk_slicemap },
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
    { "FECS-D28",   "FECS: DMA ports 5-7 x SEC x target load sweep (RO, reboot after)", PROBE_FECS_LOG_PATH, PROBE_DONOR_NSO_PATH, run_nvgpu_fecs28 },
    { "FECS-D29",   "FECS: MEM_TARGET=0 load hijack control (carveout, reboot after)", PROBE_FECS_LOG_PATH, PROBE_DONOR_NSO_PATH, run_nvgpu_fecs29 },
    { "FECS-D30",   "FECS: load hijack WPR1 dump (needs D29 OK; may freeze)", PROBE_FECS_LOG_PATH, PROBE_DONOR_NSO_PATH, run_nvgpu_fecs30 },
    { "FECS-D10",   "FECS: method 0x67 external read (xdld)",          PROBE_FECS_LOG_PATH,      PROBE_DONOR_NSO_PATH,     run_nvgpu_fecs10 },
    { "FECS-D11",   "FECS: read-only donor-pinned DRAM isolation",      PROBE_FECS_ISO_LOG_PATH,   PROBE_DONOR_NSO_PATH,     run_fecs_d11 },
    { "FECS-D12",   "FECS: controlled physical xdst write/restore (REBOOT IF FAIL)", PROBE_FECS_LOG_PATH, PROBE_DONOR_NSO_PATH, run_nvgpu_fecs12 },
    { "FECS-D13",   "FECS: donor-PA physical store, CPU verdict (REBOOT IF FAIL)",   PROBE_FECS_ISO_LOG_PATH, PROBE_DONOR_NSO_PATH, run_fecs_d13 },
    { "FECS-D14",   "FECS: GPU-pool store probe @0xd7800000 (run D15 first; REBOOT IF FAIL)",   PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_fecs14 },
    { "FECS-D15",   "FECS: two-phase unbind+store (pass1 unbind, pass2 store)",   PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_fecs15 },
    { "FECS-D16",   "FECS: Window#2 readable-extent sweep (read-only)",              PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_fecs16 },
    { "FECS-D17",   "FECS: DRAM cross-check FECS-vs-CPU (read-only)",                PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_fecs17 },
    { "FECS-D18",   "FECS: GPU-pool mini-dump (7x64 words, read-only)",              PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_fecs18 },
    { "FECS-D19",   "FECS: GPU-pool deep dump (3x256 words, read-only)",             PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_fecs19 },
    { "FECS-D20",   "FECS: GPU-pool adaptive dump (64 KiB raw segs -> .bin, RO)",     PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_fecs20 },
    { "FECS-D22",   "FECS: carveout coarse map 4 KiB (RO, no dense reads)",           PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_fecs22 },
    { "FECS-D23",   "FECS: carveout dense block sweep -> carveout-d23-*.bin",         PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_fecs23c },
    { "CUBIN-TAIL", "FECS: targeted dense dump, pfn= in logs/cubin-tail.txt (def 0xdc5b)", PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_fecs_cubin_tail },
    { "FECS-D24",   "FECS: WPR2-head sampler 32w/page @128 B (RO)",                   PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_fecs24 },
    { "BAR0-FALCON","BAR0 falcon/RISC-V status: FECS/GPCCS/PMU/GSP/SEC2 (RO)",       PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_fecs25 },
    { "PMU-DEEP",   "PMU block deep register map 0x10a000/0x503000 (RO)",           PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_fecs26 },
    { "GSP-MEM",    "GSP: read mailboxes + 1 word IMEM/DMEM (MAY CRASH, reboot after)", PROBE_FECS_LOG_PATH, PROBE_DONOR_NSO_PATH, run_nvgpu_gsp_mem },
    { "GSP-SCHED",  "GSP: scheduler counter + queue registers (RO)",               PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_gsp_sched },
    { "GSP-EMEM",   "GSP: dump scheduler queue memory (MAY CRASH, reboot after)", PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_gsp_emem },
    { "GSP-SYNC",   "nvservices: read the 2 IDs behind GSP command 0x10",       PROBE_LOG_PATH,          NULL,                 run_gsp_sync },
    { "PMU-AXI",    "PMU AXI-alias compare PA 0x0010a000 vs BAR0 (RO)",            PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_fecs27 },
    { "FECS-D20C",  "FECS: dense-cursor full-surface sweep (auto-loop)",             PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_nvgpu_fecs20c },
    { "GMMU-DONOR", "GMMU: chain inside nvservices donor (owner-identity test)",     PROBE_FECS_LOG_PATH,     PROBE_DONOR_NSO_PATH, run_gmmu_donor },
    { "GMMU-GSV",   "GMMU: S2-native AS path (gpuk:gsv -> Main33, RE'd)",            PROBE_LOG_PATH,          NULL,                 run_gmmu_gsv },
    { "SASS-POC",   "BARE-METAL SM 8.6 compute shader POC (0xC7C0 QMD v3.0)",        PROBE_LOG_PATH,          NULL,                 run_sass_poc },
    { "CUBIN-RUN",  "run CUDA kernels from sdmc:/kaihen/gpu/*.job",                 PROBE_LOG_PATH,          NULL,                 run_cubin_run },
    { "SASS-GSV",   "compute launch on gpuk:gsv KGsv ladder (launcher-side)",        PROBE_LOG_PATH,          NULL,                 run_sass_gsv },
    { "ERPT-DRAIN", "erpt: delete ALL reports/attachments (NAND journal rewrite!)",  PROBE_LOG_PATH,          NULL,                 run_erpt_drain },
    { "GMMU-DMA",   "GMMU: nv-map + AS map + channel probe (v1, no kickoff)",        PROBE_LOG_PATH,          NULL,                 run_gmmu_dma },
    { "NVKERNEL",   "nvkernel donor: SVC 0x81 + 20 MiB carveout",    PROBE_NVKERNEL_LOG_PATH,   PROBE_NVKERNEL_NSO_PATH,  run_nvkernel },
    { "BUS+DT",     "Bus donor: 27 MMIO + pinmux + 313-node DT",     PROBE_BUS_LOG_PATH,        PROBE_BUS_NSO_PATH,       run_bus },
    { "FUSE-DUMP",  "read the fuse page as vi2 (read-only, MAY CRASH)", PROBE_FUSE_LOG_PATH,       PROBE_SVC_LIFETIME_NSO_PATH, run_fuse_dump },
    { "TSEC",       "tsec donor: 2 ranges metadata + SAC",           PROBE_TSEC_DONOR_LOG_PATH, PROBE_TSEC_DONOR_NSO_PATH,run_tsec },
    { "HOST1X",     "host1x donor: 5 ranges + 7 clk + spl:nv sweep", PROBE_HOST1X_LOG_PATH,     PROBE_HOST1X_NSO_PATH,    run_host1x },
    { "PTM",        "ptm.prod: set:cal + soctherm + i2c + psm",      PROBE_PTM_LOG_PATH,        PROBE_PTM_NSO_PATH,       run_ptm },
    { "PCIE-KAC",   "pcie donor: 17 MMIO metadata + 8 SAC",          PROBE_PCIE_LOG_PATH,       PROBE_PCIE_NSO_PATH,      run_pcie_donor },
    { "AM-HELPER",  "am donor: space-2 appletAE + 26 SAC + spl:",    PROBE_AM_LOG_PATH,         PROBE_AM_NSO_PATH,        run_am_helper },
    { "CREPORT",     "creport donor: 5 SAC + csrng + ForceDebugProd", PROBE_CREPORT_LOG_PATH,    PROBE_CREPORT_NSO_PATH,   run_creport },
    { "GSV1",       "gsv1 donor: raw SVC 0x87/0x88 audit",           PROBE_GSV1_LOG_PATH,       PROBE_GSV1_NSO_PATH,      run_gsv1 },
    { "AM-RESIDENT","am resident: space-2 appletAE Ping/Activity/Pulse/Exit", PROBE_AM_RESIDENT_LOG_PATH, PROBE_AM_NSO_PATH,  run_am_resident },
    { "ACTMON-CAR", "ACTMON/CAR: clkrst 0x4000xxxx + Bus DT + KIP map (RO)", PROBE_ACTMON_CAR_LOG_PATH, NULL,             run_actmon_car },
};

static const size_t kProbeCount = sizeof(kProbes) / sizeof(kProbes[0]);

// Visible subset (v0.5): the one-off validation probes (FECS-D1..D20, D24) and
// completed one-shot diagnostics are hidden from the menu; their code paths
// remain in kProbes for future re-use. Re-show an entry by adding its tag here.
static const char* kVisibleTags[] = {
    "FECS-D28", "FECS-D29", "FECS-D30", "KIP-WATCH", "KIP-WATCH-GET", "GPU-UNMAP", "GPU-FREE", "GPU-RACE", "FUSE-DUMP", "SVC-SECURE", "SVC-PIN",
    "ACTMON-CAR", "BUS+DT", "ERPT-DRAIN", "FECS-D20C", "FECS-D22", "FECS-D23", "CUBIN-TAIL", "BAR0-FALCON",
    "PMU-DEEP", "GSP-MEM", "GSP-SCHED", "GSP-EMEM", "GSP-SYNC", "PMU-AXI", "NVKERNEL", "HOST1X", "TSEC", "GPUK", "GPUK-FUZZ", "GPUK-SLICEMAP", "NVGPU", "GMMU-GSV", "GMMU-DONOR", "AM-RESIDENT", "CREPORT", "SASS-POC", "CUBIN-RUN", "SASS-GSV",
};
static const ProbeItem* kProbesVis[sizeof(kVisibleTags) / sizeof(kVisibleTags[0])];
static size_t kVisCount = sizeof(kVisibleTags) / sizeof(kVisibleTags[0]);

static void build_visible_menu(void) {
    size_t n = 0;
    for (size_t i = 0; i < kProbeCount && n < kVisCount; i++) {
        for (size_t k = 0; k < kVisCount; k++) {
            if (kVisibleTags[k] && strcmp(kProbes[i].tag, kVisibleTags[k]) == 0) {
                kProbesVis[n++] = &kProbes[i];
                kVisibleTags[k] = NULL;
                break;
            }
        }
    }
    kVisCount = n;
}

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
    for (size_t i = start; i < kVisCount && i < start + max_rows; i++) {
        const ProbeItem* it = kProbesVis[i];
        const char* badge = it->donor_nso ? (donor_present(it->donor_nso) ? "[OK] " : "[---]") : "[IPC]";
        printf("%s %2zu. %s %-10s %s\n",
               (i == sel) ? ">" : " ",
               i + 1, badge, it->tag, it->label);
    }

    const ProbeItem* cur = kProbesVis[sel];
    printf("\nOutput: %s\n", cur->out_path);
    if (cur->donor_nso)
        printf("Donor:  sdmc:%s (%s)\n", cur->donor_nso,
               donor_present(cur->donor_nso) ? "staged" : "MISSING");
    printf("Main log: %s\n", PROBE_LOG_PATH);
    consoleUpdate(NULL);
}

int main(void) {
    build_visible_menu();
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
            sel = (sel + 1) % kVisCount;
            dirty = true;
        } else if (down & HidNpadButton_AnyUp) {
            sel = (sel == 0) ? (kVisCount - 1) : (sel - 1);
            dirty = true;
        } else if (down & HidNpadButton_A) {
            const ProbeItem* it = kProbesVis[sel];
            consoleClear();
            printf("Running [%s] %s...\n\n", it->tag, it->label);
            consoleUpdate(NULL);

            FILE* f = open_log_append();
            if (it->run)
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
