// SPDX-License-Identifier: MIT
// CUBIN-RUN: run CUDA kernels described by job files on the console GPU.
// Every sdmc:/kaihen/gpu/*.job is run in name order; the first failure stops
// the list. Job format: tools/cuda13.5/jobs/README.md.
//
// The GPU session setup is the sequence proven by SASS-POC, which stays as it
// is so it can serve as the known-good control.
#include "gpu_session.h"

#include <switch.h>

#include <dirent.h>
#include <inttypes.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../common/cubin_job.h"

#define JOB_DIR      "sdmc:/kaihen/gpu"
#define MAX_JOBS     32
#define MAX_FILE     (4u * 1024u * 1024u)

static void sd_path(char* out, size_t size, const char* path) {
    snprintf(out, size, "%s%s", strchr(path, ':') ? "" : "sdmc:", path);
}

static u8* read_file(FILE* f, const char* path, size_t max, size_t* out_size) {
    char full[JOB_PATH_MAX + 8];
    sd_path(full, sizeof(full), path);
    FILE* in = fopen(full, "rb");
    if (!in) {
        gpu_say(f, "[cubin-run]   cannot open %s", full);
        return NULL;
    }
    fseek(in, 0, SEEK_END);
    const long size = ftell(in);
    fseek(in, 0, SEEK_SET);
    u8* data = (size > 0 && (size_t)size <= max) ? malloc((size_t)size + 1u) : NULL;
    if (data && fread(data, 1, (size_t)size, in) != (size_t)size) {
        free(data);
        data = NULL;
    }
    fclose(in);
    if (!data) {
        gpu_say(f, "[cubin-run]   cannot read %s (%ld bytes)", full, size);
        return NULL;
    }
    data[size] = 0;
    *out_size = (size_t)size;
    return data;
}

static bool fill_buffer(FILE* f, const JobBuf* b, u8* dst) {
    if (b->fill == JobFill_Seq) {
        u32* w = (u32*)(void*)dst;
        for (u64 i = 0; i < b->size / 4u; i++)
            w[i] = b->base + (u32)i * b->step;
    } else if (b->fill == JobFill_File) {
        size_t size = 0;
        u8* data = read_file(f, b->load, b->size, &size);
        if (!data)
            return false;
        memcpy(dst, data, size);
        free(data);
    }
    return true;
}

static bool finish_buffer(FILE* f, const JobBuf* b, const u8* src) {
    // Copy out first: the GPU buffer is uncached and slow to read bytewise.
    u8* copy = malloc(b->size);
    if (!copy) {
        gpu_say(f, "[cubin-run]   not enough memory to check '%s'", b->name);
        return false;
    }
    memcpy(copy, src, b->size);
    bool ok = true;
    if (b->has_crc) {
        const u32 crc = crc32Calculate(copy, b->size);
        ok = crc == b->crc;
        u32 head[4] = {};
        memcpy(head, copy, b->size < sizeof(head) ? b->size : sizeof(head));
        gpu_say(f, "[cubin-run]   %s: crc32=0x%08x want 0x%08x %s  first=%08x %08x %08x %08x",
            b->name, crc, b->crc, ok ? "MATCH" : "MISMATCH", head[0], head[1], head[2], head[3]);
    }
    if (b->save[0]) {
        char full[JOB_PATH_MAX + 8];
        sd_path(full, sizeof(full), b->save);
        FILE* out = fopen(full, "wb");
        const bool wrote = out && fwrite(copy, 1, b->size, out) == b->size;
        const bool closed = out && fclose(out) == 0;
        gpu_say(f, "[cubin-run]   %s: %s %s", b->name, wrote && closed ? "saved to" : "CANNOT WRITE", full);
        ok = ok && wrote && closed;
    }
    free(copy);
    return ok;
}

// *gpu_ok turns false when the GPU session must not be used again.
static bool run_job(Gpu* g, const char* path, bool* gpu_ok) {
    FILE* f = g->f;
    static CubinJob job;
    static CubinInfo cub;
    size_t size = 0;
    bool ok = false;
    GpuMem mem = {};
    u8* image = NULL;

    gpu_say(f, "[cubin-run] job %s", path);
    char* text = (char*)read_file(f, path, 64u * 1024u, &size);
    if (!text)
        return false;
    if (!cubin_job_parse(text, &job)) {
        gpu_say(f, "[cubin-run]   job file: %s", job.error);
        goto out;
    }
    image = read_file(f, job.cubin, MAX_FILE, &size);
    if (!image)
        goto out;
    if (!cubin_parse(image, size, job.kernel[0] ? job.kernel : NULL, MAX_CODE, &cub)) {
        gpu_say(f, "[cubin-run]   cubin: %s", cub.error);
        goto out;
    }

    u64 total = OFF_CODE + ((cub.text_size + CODE_PAD + 0xfffULL) & ~0xfffULL);
    for (u32 i = 0; i < job.buf_count; i++) {
        job.bufs[i].offset = total;
        total += (job.bufs[i].size + 0xfffULL) & ~0xfffULL;
    }
    if (total > GPU_MAX) {
        gpu_say(f, "[cubin-run]   needs %" PRIu64 " MiB, limit is 128 MiB", total >> 20);
        goto out;
    }
    gpu_say(f, "[cubin-run]   %s: %u B code, %u regs, %u B shared, %u barriers, %u args; "
           "grid %ux%ux%u block %ux%ux%u, %" PRIu64 " KiB",
        cub.name, cub.text_size, cub.reg_count, cub.shared_size, cub.barriers, cub.param_count,
        job.grid[0], job.grid[1], job.grid[2], job.block[0], job.block[1], job.block[2], total >> 10);

    // Reject a wrong argument list before touching the GPU.
    static u8 bank[CUBIN_CBANK_MAX];
    cubin_init_bank(&cub, bank, job.grid, job.block);
    if (!cubin_job_args(&job, &cub, GPU_BASE, bank)) {
        gpu_say(f, "[cubin-run]   arguments: %s", job.error);
        goto out;
    }

    if (!mem_alloc(g, &mem, GPU_BASE, total)) {
        *gpu_ok = false;
        goto out;
    }
    memcpy(mem.buf + OFF_BANK, bank, cubin_bank_size(&cub));
    memcpy(mem.buf + OFF_CODE, cub.text, cub.text_size);
    u32* qmd = (u32*)(void*)(mem.buf + OFF_QMD);
    cubin_fill_qmd(qmd, &cub, GPU_BASE + OFF_CODE, job.grid, job.block);
    cubin_qmd_bind_cb(qmd, 0, GPU_BASE + OFF_BANK, cubin_bank_size(&cub));
    if (cub.const3) {
        memcpy(mem.buf + OFF_CONST3, cub.const3, cub.const3_size);
        cubin_qmd_bind_cb(qmd, 3, GPU_BASE + OFF_CONST3, cub.const3_size);
    }
    for (u32 i = 0; i < job.buf_count; i++)
        if (!fill_buffer(f, &job.bufs[i], mem.buf + job.bufs[i].offset))
            goto out;

    if (!gpu_dispatch(g, &mem, job.timeout_ms)) {
        *gpu_ok = false;
        goto out;
    }
    ok = true;
    for (u32 i = 0; i < job.buf_count; i++)
        if (job.bufs[i].has_crc || job.bufs[i].save[0])
            ok = finish_buffer(f, &job.bufs[i], mem.buf + job.bufs[i].offset) && ok;

out:
    if (mem.buf) {
        // After a failure the GPU may still be running the kernel.
        if (!*gpu_ok)
            gpu_close_channel(g);
        if (!mem_free(g, &mem)) {
            g->leaked = true;
            *gpu_ok = false;
        }
    }
    free(image);
    free(text);
    gpu_say(f, "[cubin-run]   %s", ok ? "PASS" : "FAIL");
    return ok;
}

static int by_name(const void* a, const void* b) { return strcmp(a, b); }

void probe_cubin_run(Service* hen, Service* sm_proxy, FILE* f) {
    (void)hen;
    (void)sm_proxy;
    static char names[MAX_JOBS][128];
    int count = 0;
    DIR* d = opendir(JOB_DIR);
    for (struct dirent* e; d && count < MAX_JOBS && (e = readdir(d)) != NULL; ) {
        const size_t n = strlen(e->d_name);
        if (n > 4 && n < sizeof(names[0]) && strcmp(e->d_name + n - 4, ".job") == 0)
            strcpy(names[count++], e->d_name);
    }
    if (d) closedir(d);
    if (count == 0) {
        probe_log_line(f, "[cubin-run] no .job files in " JOB_DIR);
        return;
    }
    qsort(names, (size_t)count, sizeof(names[0]), by_name);

    static Gpu g;
    memset(&g, 0, sizeof(g));
    g.f = f;
    g.name = "cubin-run";
    int passed = 0, ran = 0;
    bool gpu_ok = gpu_open(&g);
    while (gpu_ok && ran < count) {
        char path[192];
        snprintf(path, sizeof(path), JOB_DIR "/%.127s", names[ran++]);
        if (!run_job(&g, path, &gpu_ok))
            break;
        passed++;
    }
    gpu_close(&g);
    gpu_say(f, "[cubin-run] VERDICT: %d of %d jobs passed%s", passed, count,
        passed == count ? "" : ran < count ? " (stopped at the first failure)" : "");
}
