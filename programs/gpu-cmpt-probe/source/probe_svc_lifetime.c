// SPDX-License-Identifier: MIT
// SVC-PIN / SVC-SECURE / FUSE-DUMP: runs svc-lifetime.nso as nvkernel, gsv1 or vi2. Before each
// risky step the donor waits until this side has written the report to SD, so
// the log still names the call after a console crash.
#include "probe_common.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <kaihen.h>
#include <switch/arm/counter.h>
#include "../../../common/svc_lifetime_protocol.h"

// Writes the donor's report and makes sure that it is on the card.
static bool save_report(SrepoPool* pool, u32 tag, const char* path, FILE* log) {
    size_t got = 0;
    if (R_FAILED(write_text_report_from_pool(pool, tag, path, &got, log)) || got == 0)
        return false;
    FILE* f = fopen(path, "ab");
    if (!f)
        return false;
    const bool ok = fsync(fileno(f)) == 0;
    return fclose(f) == 0 && ok;
}

static Result launch(Service* hen, Service* sm_proxy, u64 program_id, u32 tag, const char* extra,
                     HenDonorLaunchStatus* st) {
    Service ldr = {};
    Result rc = probe_open_service(sm_proxy, "ldr:shel", &ldr);
    if (R_FAILED(rc))
        return rc;
    char args[128];
    snprintf(args, sizeof(args), SVC_LIFETIME_ARG_PREFIX "%x%s", tag, extra);
    rc = serviceDispatchIn(&ldr, 0 /* SetProgramArgument */, program_id,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = {{ args, strlen(args) + 1 }});
    serviceClose(&ldr);
    if (R_FAILED(rc))
        return rc;
    HenDonorLaunchRequest req = { .program_id = program_id };
    snprintf(req.executable_path, sizeof(req.executable_path), "%s", PROBE_SVC_LIFETIME_NSO_PATH);
    rc = henLaunchDonorProgram(hen, &req);
    st->busy = true;
    for (u32 i = 0; R_SUCCEEDED(rc) && st->busy && i < 150; i++) {
        svcSleepThread(100000000ULL);
        rc = henGetDonorLaunchStatus(hen, st);
    }
    if (R_SUCCEEDED(rc) && st->busy)
        return KERNELRESULT(TimedOut);
    return R_SUCCEEDED(rc) ? st->result : rc;
}

static void run_donor(Service* hen, Service* sm_proxy, u64 program_id, const char* extra,
                      const char* path, const char* copy, FILE* log) {
    char line[256];
    struct stat file;
    if (stat("sdmc:" PROBE_SVC_LIFETIME_NSO_PATH, &file) != 0) {
        probe_log_line(log, "[svc-life] missing sdmc:" PROBE_SVC_LIFETIME_NSO_PATH);
        return;
    }

    const u32 tag = ((u32)armGetSystemTick() & 0xfffu) | 0x5000u;
    HenDonorLaunchStatus st = {};
    Result rc = launch(hen, sm_proxy, program_id, tag, extra, &st);
    snprintf(line, sizeof(line), "[svc-life] launch=0x%08x pid=%" PRIu64 " tag=%04x", rc,
             st.process_id, tag);
    probe_log_line(log, line);

    SrepoPool pool;
    NvKernelRelayControl* c = NULL;
    if (R_SUCCEEDED(rc) && R_SUCCEEDED(srepo_open_pool(sm_proxy, &pool, log))) {
        u64 last = armGetSystemTick();
        const char* end = "donor stopped answering; the log's last line is the call that ended it";
        u32 seen = 0, verdict = SvcLifetimeVerdict_Unknown;
        while (armTicksToNs(armGetSystemTick() - last) < 20000000000ULL) {
            if (!c && find_relay_control(&pool, tag, &c) == UINT32_MAX) {
                svcSleepThread(1000000ULL);
                continue;
            }
            if (!pool.writable) {
                end = "report memory is read-only; nothing was run";
                break;
            }
            __sync_synchronize();
            const u32 seq = c->seq;
            if (seq != seen) {
                __sync_synchronize();
                if (!save_report(&pool, tag, path, log) ||
                    (copy && !save_report(&pool, tag, copy, log))) {
                    end = "could not save the report to SD; donor left waiting, so it stops";
                    break;
                }
                verdict = c->post_fecs_state;
                seen = seq;
                last = armGetSystemTick();
                c->ack = seq;
                __sync_synchronize();
            }
            if (c->phase == NvKernelRelayPhase_Done) {
                end = verdict == SvcLifetimeVerdict_Clean ? "finished, no anomaly; see the log for results and skipped parts"
                    : verdict == SvcLifetimeVerdict_Anomaly ? "*** ANOMALY *** reboot before anything else"
                                                            : "stopped early";
                break;
            }
            if (c->phase == NvKernelRelayPhase_Error) {
                end = "donor gave up waiting for a save";
                break;
            }
            svcSleepThread(500000ULL);
        }
        srepo_close_pool(&pool);
        snprintf(line, sizeof(line), "[svc-life] VERDICT: %s (%u saved steps)", end, seen);
        probe_log_line(log, line);
        // The nvkernel run exits with a page still pinned.
        svcSleepThread(3000000000ULL);
        probe_log_line(log, "[svc-life] console still running 3 s after the donor finished");
    }
}

void probe_svc_lifetime(Service* hen, Service* sm_proxy, u64 program_id, const char* path,
                        FILE* log) {
    run_donor(hen, sm_proxy, program_id, "", path, NULL, log);
}

// Offsets whose read crashed, as " 1a0 2c4". 16 fit in the donor's arguments.
#define FUSE_SKIP_PATH "sdmc:/kaihen/logs/fuse-skip.txt"
#define FUSE_SKIP_MAX  (16u * 4u)
// The launcher's own copy of the dump, in case the user moves the other one.
#define FUSE_LAST_PATH "sdmc:/kaihen/logs/fuse-last.txt"

// The donor writes "1a0: " before each read and the value after it, so a dump
// that ends in "1a0: " names the read that crashed.
static bool crashed_offset(const char* path, u32* off, FILE* log) {
    char line[128], last[128] = "", msg[256];
    FILE* f = fopen(path, "rb");
    if (f) {
        while (fgets(line, sizeof(line), f))
            snprintf(last, sizeof(last), "%s", line);
        fclose(f);
    }
    last[strcspn(last, "\r\n")] = 0;
    snprintf(msg, sizeof(msg), "[fuse-dump] %s: %s\"%s\"", path, f ? "ends with " : "missing ", last);
    probe_log_line(log, msg);
    char* end = last;
    *off = (u32)strtoul(last, &end, 16);
    return end == last + 3 && end[0] == ':' && end[1 + strspn(end + 1, " ")] == 0;
}

void probe_fuse_dump(Service* hen, Service* sm_proxy, FILE* log) {
    char skip[FUSE_SKIP_MAX + 1] = "", line[192];
    FILE* f = fopen(FUSE_SKIP_PATH, "rb");
    if (f) {
        skip[fread(skip, 1, FUSE_SKIP_MAX, f)] = 0;
        fclose(f);
    }
    u32 off = 0;
    const bool crashed = crashed_offset(FUSE_LAST_PATH, &off, log) ||
                         crashed_offset(PROBE_FUSE_LOG_PATH, &off, log);
    char entry[8];
    snprintf(entry, sizeof(entry), " %03x", off & 0xfffu);
    if (crashed && !strstr(skip, entry)) {
        const size_t len = strlen(skip);
        if (len + 4u > FUSE_SKIP_MAX) {
            probe_log_line(log, "[fuse-dump] 16 offsets crashed already; not trying more");
            return;
        }
        snprintf(skip + len, sizeof(skip) - len, "%s", entry);
        f = fopen(FUSE_SKIP_PATH, "wb");
        const bool saved = f && fputs(skip, f) >= 0 && fflush(f) == 0 && fsync(fileno(f)) == 0;
        if ((f && fclose(f) != 0) || !saved) {
            probe_log_line(log, "[fuse-dump] could not save the skip list; nothing was run");
            return;
        }
    }
    snprintf(line, sizeof(line), "[fuse-dump] skipping after earlier crashes:%s", skip[0] ? skip : " none");
    probe_log_line(log, line);
    run_donor(hen, sm_proxy, PID_VI2, skip, PROBE_FUSE_LOG_PATH, FUSE_LAST_PATH, log);
}
