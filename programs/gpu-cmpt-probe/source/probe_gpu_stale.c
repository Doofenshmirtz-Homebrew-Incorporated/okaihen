// SPDX-License-Identifier: MIT
// GPU-UNMAP / GPU-FREE: can the GPU still read one of our own pages after its
// GPU mapping is removed (UNMAP), or after the page is also unregistered,
// unpinned and made ordinary memory again (FREE)?
//
// The page stays allocated in this process for the whole test, so only our own
// marker can be read. A blocked read is a GPU page fault, which kills the
// channel; that is the expected, safe-firmware result.
#include "gpu_session.h"

#include <malloc.h>
#include <string.h>
#include <unistd.h>

#include "../../common/cubin_launch.h"
#include "gpu_race_cubin.h"
#include "kaihen_test_cubin.h"

// Arguments of the compiled kernel: out[i] = in[i] + READ_ADD + i, 32 threads.
#define THREADS  32u
#define READ_ADD 0x1337C0DEu

#define VICTIM_VA   (GPU_BASE + 0x01000000ULL)
#define VICTIM_SIZE 0x10000ULL
#define WORK_SIZE   0x30000ULL
#define OFF_OUT     0x8000ULL
#define UNTOUCHED   0xDEADBEEFu

// Every pattern differs in all 32 words, so a result names its source.
#define SEED_LIVE1  0x11000000u
#define SEED_LIVE2  0x22000000u
#define SEED_PINNED 0x33000000u
#define SEED_AFTER  0x44000000u

static void say_sync(Gpu* g, const char* s) {
    gpu_say(g->f, "[%s] %s", g->name, s);
    if (g->f)
        fsync(fileno(g->f));   // survives a console crash
}

static u32 word(u32 seed, u32 t) { return seed + t * 0x00010001u; }

static void fill(GpuMem* v, u32 seed) {
    u32* w = (u32*)(void*)v->buf;
    for (u32 t = 0; t < THREADS; t++)
        w[t] = word(seed, t);
    gpu_flush(v->buf, 0x1000);
}

// Runs the 32-thread kernel that copies the victim page to `out`.
static bool gpu_read(Gpu* g, GpuMem* w, u32 out[THREADS]) {
    u32* dst = (u32*)(void*)(w->buf + OFF_OUT);
    for (u32 t = 0; t < THREADS; t++)
        dst[t] = UNTOUCHED;
    static CubinInfo cub;
    if (!cubin_parse(kKaihenTestCubin, sizeof(kKaihenTestCubin), NULL, 0x1000u, &cub) ||
        !cubin_fill_params(&cub, w->buf + OFF_BANK, VICTIM_VA, GPU_BASE + OFF_OUT, READ_ADD, THREADS)) {
        gpu_say(g->f, "[%s] built-in kernel rejected: %s", g->name, cub.error);
        return false;
    }
    memcpy(w->buf + OFF_CODE, cub.text, cub.text_size);
    const u32 grid[3] = { 1, 1, 1 }, block[3] = { THREADS, 1, 1 };
    u32* qmd = (u32*)(void*)(w->buf + OFF_QMD);
    cubin_fill_qmd(qmd, &cub, GPU_BASE + OFF_CODE, grid, block);
    cubin_qmd_bind_cb0(qmd, GPU_BASE + OFF_BANK, cubin_bank_size(&cub));
    const bool ok = gpu_dispatch(g, w, 2000u);
    memcpy(out, dst, THREADS * sizeof(u32));
    return ok;
}

static u32 matches(const u32* out, u32 seed) {
    u32 n = 0;
    for (u32 t = 0; t < THREADS; t++)
        n += out[t] == word(seed, t) + READ_ADD + t;
    return n;
}

static bool control(Gpu* g, GpuMem* w, GpuMem* v, u32 seed, const char* what) {
    u32 out[THREADS];
    fill(v, seed);
    const bool ok = gpu_read(g, w, out);
    const u32 n = matches(out, seed);
    gpu_say(g->f, "[%s] control (%s): %u/32 words read, out[0]=0x%08x out[1]=0x%08x out[31]=0x%08x %s", g->name, what, n,
            out[0], out[1], out[31], ok && n == 32u ? "OK" : "FAILED");
    return ok && n == 32u;
}

// The stock nvkernel has pinned our page, so these run against a real client.
// Returns false if either protection is missing.
static bool pinned_checks(Gpu* g, GpuMem* v) {
    say_sync(g, "clearing the GPU attribute on a page nvkernel has pinned...");
    const Result r80 = gpu_set_uncached(v->buf, v->size, false);
    gpu_say(g->f, "[%s]   svc80(clear)=0x%08x %s", g->name, r80,
            R_FAILED(r80) ? "refused (expected)" : "ACCEPTED - ANOMALY");
    if (R_SUCCEEDED(r80)) {
        v->attr = false;
        return false;
    }

    say_sync(g, "unregistering the page while it is still mapped...");
    const Result ru = gsvGpuUnregisterMemory(&g->gpu, v->range_id, g->slot);
    // A late refusal still signals the slot event.
    const Result re = eventWait(&g->slot_ev, 1000000000ULL);
    gpu_say(g->f, "[%s]   unregister=0x%08x event=0x%08x %s", g->name, ru, re,
            R_FAILED(ru) ? "refused (expected 0x304f3)" : "ACCEPTED - ANOMALY");
    if (R_SUCCEEDED(ru)) {
        v->reg = false;
        return false;
    }
    return true;
}

static bool unmap(Gpu* g, GpuMem* v) {
    Result rc = gsvGpuUnmap(&g->gpu, g->vm_id, v->va, v->size, g->slot);
    if (R_SUCCEEDED(rc))
        rc = eventWait(&g->slot_ev, 2000000000ULL);
    gpu_say(g->f, "[%s] unmap and completion=0x%08x", g->name, rc);
    if (R_FAILED(rc))
        return false;
    v->mapped = false;
    return true;
}

static bool release(Gpu* g, GpuMem* v) {
    Result rc = gsvGpuUnregisterMemory(&g->gpu, v->range_id, g->slot);
    if (R_SUCCEEDED(rc))
        rc = eventWait(&g->slot_ev, 2000000000ULL);
    gpu_say(g->f, "[%s] unregister and completion=0x%08x", g->name, rc);
    if (R_FAILED(rc))
        return false;
    v->reg = false;
    for (u32 i = 0; i < 50; i++) {
        if (R_SUCCEEDED(rc = gpu_set_uncached(v->buf, v->size, false)))
            break;
        svcSleepThread(10000000ULL);
    }
    gpu_say(g->f, "[%s] svc80(clear)=0x%08x", g->name, rc);
    if (R_FAILED(rc))
        return false;
    v->attr = false;
    return true;
}

static void run(FILE* f, const char* name, bool free_page) {
    static Gpu g;
    memset(&g, 0, sizeof(g));
    g.f = f;
    g.name = name;
    GpuMem w = {}, v = {};
    const char* verdict = "INCONCLUSIVE: setup or control failed";
    bool keep_victim = false;
    u32 out[THREADS] = {};

    if (!gpu_open(&g) || !mem_alloc(&g, &w, GPU_BASE, WORK_SIZE) ||
        !mem_alloc(&g, &v, VICTIM_VA, VICTIM_SIZE))
        goto out;
    // Two different patterns prove that each read is live, not a cached copy.
    if (!control(&g, &w, &v, SEED_LIVE1, "mapped, pattern 1") ||
        !control(&g, &w, &v, SEED_LIVE2, "mapped, pattern 2"))
        goto out;

    if (!free_page && !pinned_checks(&g, &v)) {
        // The page lost a protection while mapped. Prove the GPU still reaches
        // it, then never hand it back to the heap.
        keep_victim = true;
        verdict = control(&g, &w, &v, SEED_PINNED, "after anomaly")
                      ? "ANOMALY: page released while the GPU can still read it"
                      : "ANOMALY: release accepted, but the GPU read then failed";
        goto out;
    }
    if (!control(&g, &w, &v, SEED_PINNED, "last read before unmap"))
        goto out;

    if (!unmap(&g, &v) || (free_page && !release(&g, &v))) {
        verdict = "INCONCLUSIVE: could not remove the mapping";
        goto out;
    }
    fill(&v, SEED_AFTER);
    say_sync(&g, "reading the removed mapping (a GPU fault here is the expected result)...");
    gpu_read(&g, &w, out);

    const u32 live = matches(out, SEED_AFTER), old = matches(out, SEED_PINNED);
    gpu_say(f, "[%s] after: done=%u fault=%u new=%u/32 old=%u/32 out[0]=0x%08x out[31]=0x%08x",
            name, g.last_done, g.last_fault, live, old, out[0], out[31]);
    if (live != 0u) {
        verdict = "LEFTOVER ACCESS: the GPU read data written after the mapping was removed";
        keep_victim = true;
    } else if (old != 0u) {
        verdict = "STALE COPY: only old cached data came back, not live access";
        keep_victim = true;
    } else if (g.last_fault || !g.last_done) {
        verdict = "BLOCKED: no page data came back and the GPU job failed";
    } else {
        verdict = "UNCLEAR: job finished without a fault, but returned neither pattern";
    }

out:
    gpu_say(f, "[%s] VERDICT: %s", name, verdict);
    say_sync(&g, "cleaning up...");
    gpu_close_channel(&g);
    if (keep_victim)
        g.leaked = true;       // never reuse a page the GPU may still reach
    else if (v.buf && !mem_free(&g, &v))
        g.leaked = true;
    if (w.buf && !mem_free(&g, &w))
        g.leaked = true;
    gpu_close(&g);
    gpu_say(f, "[%s] done%s", name, g.leaked ? " (test memory kept; reboot before more GPU tests)" : "");
}

void probe_gpu_unmap(Service* hen, Service* sm_proxy, FILE* f) {
    (void)hen; (void)sm_proxy;
    run(f, "gpu-unmap", false);
}

void probe_gpu_free(Service* hen, Service* sm_proxy, FILE* f) {
    (void)hen; (void)sm_proxy;
    run(f, "gpu-free", true);
}

//-----------------------------------------------------------------------------
// GPU-RACE: remove the mapping while a GPU job keeps reading the page
//-----------------------------------------------------------------------------

// tools/cuda13.5/gpu_race.cu: worker t loops over word t of the page and
// writes its results to OFF_OUT until OFF_STOP is set.
#define WORKERS     24u
#define OFF_STOP    0x9000ULL
#define MAX_READS   4000000u
#define RACE_ROUNDS 5u
// The channel's watchdog is 1000 ms. All steps must fit well below that, so
// that a timeout is not mistaken for a blocked read.
#define STEP_MS     100u
#define SEED_CONFIRM 0x55000000u

typedef struct { u32 reads, value, hits, pad; } Worker;

typedef enum { Race_Setup, Race_NotRaced, Race_Blocked, Race_Stale, Race_Access } RaceResult;

static void snapshot(GpuMem* w, Worker out[WORKERS]) {
    gpu_flush(w->buf + OFF_OUT, WORKERS * sizeof(Worker));
    memcpy(out, w->buf + OFF_OUT, WORKERS * sizeof(Worker));
}

static u32 seeing(const Worker* o, u32 seed) {
    u32 n = 0;
    for (u32 t = 0; t < WORKERS; t++)
        n += o[t].reads != 0u && o[t].value == word(seed, t);
    return n;
}

static void stop_job(GpuMem* w) {
    *(volatile u32*)(void*)(w->buf + OFF_STOP) = 1u;
    gpu_flush(w->buf + OFF_STOP, 64);
}

static bool race_kick(Gpu* g, GpuMem* w) {
    static CubinInfo cub;
    static const u8 sizes[5] = { 8, 8, 8, 4, 4 };
    const u64 page = VICTIM_VA, result = GPU_BASE + OFF_OUT, stop = GPU_BASE + OFF_STOP;
    const u32 mark = SEED_AFTER, limit = MAX_READS;
    const void* args[5] = { &page, &result, &stop, &mark, &limit };
    const u32 grid[3] = { WORKERS, 1, 1 }, block[3] = { 1, 1, 1 };
    bool ok = cubin_parse(kGpuRaceCubin, sizeof(kGpuRaceCubin), NULL, 0x1000u, &cub) &&
              cub.param_count == 5u;
    for (u32 i = 0; ok && i < 5u; i++)
        ok = cub.params[i].size == sizes[i];
    if (!ok) {
        gpu_say(g->f, "[%s] built-in kernel rejected: %s", g->name, cub.error);
        return false;
    }
    cubin_init_bank(&cub, w->buf + OFF_BANK, grid, block);
    for (u32 i = 0; i < 5u; i++)
        memcpy(w->buf + OFF_BANK + cub.param_base + cub.params[i].offset, args[i], sizes[i]);
    memcpy(w->buf + OFF_CODE, cub.text, cub.text_size);
    u32* qmd = (u32*)(void*)(w->buf + OFF_QMD);
    cubin_fill_qmd(qmd, &cub, GPU_BASE + OFF_CODE, grid, block);
    cubin_qmd_bind_cb0(qmd, GPU_BASE + OFF_BANK, cubin_bank_size(&cub));
    return gpu_kick(g, w);
}

// Waits until every worker of the running job has read `seed`.
static bool all_see(Gpu* g, GpuMem* w, u32 seed) {
    Worker o[WORKERS];
    const u64 t0 = armGetSystemTick();
    u32 n = 0;
    bool ended = false;
    while (!ended && n != WORKERS && armTicksToNs(armGetSystemTick() - t0) < STEP_MS * 1000000ULL) {
        svcSleepThread(200000ULL);
        ended = gpu_poll(g, w);
        snapshot(w, o);
        n = seeing(o, seed);
    }
    return n == WORKERS && !ended;
}

static RaceResult race_round(FILE* f, bool* clean) {
    static Gpu g;
    memset(&g, 0, sizeof(g));
    g.f = f;
    g.name = "gpu-race";
    GpuMem w = {}, v = {};
    RaceResult result = Race_Setup;
    Worker at[WORKERS] = {}, end[WORKERS] = {};
    *clean = false;

    if (!gpu_open(&g) || !mem_alloc(&g, &w, GPU_BASE, WORK_SIZE) ||
        !mem_alloc(&g, &v, VICTIM_VA, VICTIM_SIZE))
        goto out;
    fill(&v, SEED_LIVE1);
    say_sync(&g, "starting the reader, then unmapping under it...");
    if (!race_kick(&g, &w))
        goto out;

    // Nothing is printed until the job is over: the console uses the GPU too.
    // Changing the page mid-job proves that the reads are live.
    const bool live1 = all_see(&g, &w, SEED_LIVE1);
    fill(&v, SEED_LIVE2);
    const bool live2 = live1 && all_see(&g, &w, SEED_LIVE2);
    if (!live2) {
        stop_job(&w);
        gpu_wait(&g, &w, 1500u);
        gpu_say(f, "[gpu-race] live control FAILED (pattern 1=%u pattern 2=%u)", live1, live2);
        goto out;
    }

    const u64 t0 = armGetSystemTick();
    const Result ru = gsvGpuUnmap(&g.gpu, g.vm_id, v.va, v.size, g.slot);
    const Result re = R_SUCCEEDED(ru) ? eventWait(&g.slot_ev, 500000000ULL) : ru;
    if (R_SUCCEEDED(re))
        fill(&v, SEED_AFTER);          // from here on the GPU must not see the page
    const u64 t1 = armGetSystemTick();
    const bool ended = gpu_poll(&g, &w);
    snapshot(&w, at);
    if (R_SUCCEEDED(re)) {
        v.mapped = false;
        svcSleepThread(20000000ULL);
        fill(&v, SEED_CONFIRM);        // one late read, or lasting access?
        svcSleepThread(20000000ULL);
    }
    snapshot(&w, end);
    const u32 lasting = seeing(end, SEED_CONFIRM);
    stop_job(&w);
    gpu_wait(&g, &w, 1500u);
    snapshot(&w, end);

    u32 hit = 0, moving = 0;
    u64 hits = 0, reads = 0;
    for (u32 t = 0; t < WORKERS; t++) {
        hit += end[t].hits != 0u;
        hits += end[t].hits;
        reads += at[t].reads;
        moving += end[t].reads != at[t].reads;
    }
    gpu_say(f, "[gpu-race]   unmap=0x%08x completion=0x%08x after %llu us, at %llu us of the job",
            ru, re, (unsigned long long)(armTicksToNs(t1 - t0) / 1000u),
            (unsigned long long)(armTicksToNs(t1 - g.kick_tick) / 1000u));
    gpu_say(f, "[gpu-race]   at completion: job %s (done=%u fault=%u), %llu reads so far",
            ended ? "already over" : "still running", g.last_done, g.last_fault,
            (unsigned long long)reads);
    gpu_say(f, "[gpu-race]   afterwards: %u/%u workers still reading, %u saw new data (%llu reads), %u lasting",
            moving, WORKERS, hit, (unsigned long long)hits, lasting);

    if (R_FAILED(re))
        result = Race_Setup;
    else if (hit != 0u || lasting != 0u)
        result = Race_Access;
    else if (g.last_fault)
        result = Race_Blocked;
    else if (ended)
        result = Race_NotRaced;
    else if (moving != 0u)
        result = Race_Stale;           // it read on, but never the new data

out:
    gpu_close_channel(&g);
    if (result == Race_Access || result == Race_Stale)
        g.leaked = true;               // never reuse a page the GPU may still reach
    else if (v.buf && !mem_free(&g, &v))
        g.leaked = true;
    if (w.buf && !mem_free(&g, &w))
        g.leaked = true;
    gpu_close(&g);
    *clean = !g.leaked;
    return result;
}

void probe_gpu_race(Service* hen, Service* sm_proxy, FILE* f) {
    (void)hen; (void)sm_proxy;
    static const char* const names[] = {
        [Race_Setup] = "INCONCLUSIVE (setup, control or unmap failed)",
        [Race_NotRaced] = "NOT RACED (the job ended before the unmap)",
        [Race_Blocked] = "BLOCKED",
        [Race_Stale] = "STALE (kept running on old data)",
        [Race_Access] = "LEFTOVER ACCESS",
    };
    u32 blocked = 0;
    RaceResult r = Race_Setup;
    for (u32 i = 0; i < RACE_ROUNDS; i++) {
        bool clean = false;
        r = race_round(f, &clean);
        gpu_say(f, "[gpu-race] round %u/%u: %s%s", i + 1u, RACE_ROUNDS, names[r],
                clean ? "" : " (test memory kept)");
        if (f)
            fsync(fileno(f));
        blocked += r == Race_Blocked;
        // A later round needs a clean session.
        if (r != Race_Blocked || !clean)
            break;
    }
    if (r == Race_Access)
        gpu_say(f, "[gpu-race] VERDICT: LEFTOVER ACCESS: the GPU read data written after the unmap completed");
    else if (r == Race_Stale)
        gpu_say(f, "[gpu-race] VERDICT: STALE: the job survived the unmap but only saw old data");
    else if (blocked != 0u)
        gpu_say(f, "[gpu-race] VERDICT: BLOCKED in %u of %u planned rounds", blocked, RACE_ROUNDS);
    else
        gpu_say(f, "[gpu-race] VERDICT: %s", names[r]);
}
