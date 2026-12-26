// SPDX-License-Identifier: MIT
// Text job file for CUBIN-RUN: which kernel to launch, with what. Format and
// examples: tools/cuda13.5/jobs/README.md. Also tested on a PC.
#pragma once

#include <stdlib.h>
#include "cubin_launch.h"

#define JOB_MAX_BUFS 16u
#define JOB_PATH_MAX 192u

typedef enum { JobFill_Zero, JobFill_Seq, JobFill_File } JobFill;

typedef struct {
    char name[32];
    uint64_t size;
    JobFill fill;
    uint32_t base, step;          // JobFill_Seq: word[i] = base + i * step
    char load[JOB_PATH_MAX], save[JOB_PATH_MAX];
    bool has_crc;
    uint32_t crc;                 // expected CRC-32 after the run
    uint64_t offset;              // set by the launcher: place in the GPU buffer
} JobBuf;

typedef struct {
    char cubin[JOB_PATH_MAX], kernel[128];
    uint32_t grid[3], block[3], timeout_ms;
    uint32_t buf_count, arg_count;
    JobBuf bufs[JOB_MAX_BUFS];
    struct { uint8_t size; int8_t buf; uint64_t value; } args[CUBIN_MAX_PARAMS];
    char error[160];
} CubinJob;

#define JOB_FAIL(...) \
    do { snprintf(job->error, sizeof(job->error), __VA_ARGS__); return false; } while (0)

static inline bool job_u64(const char* s, uint64_t max, uint64_t* out) {
    char* end = NULL;
    if (!s || *s == '-' || *s == 0) return false;
    *out = strtoull(s, &end, 0);
    if (*end == 'K') { *out <<= 10; end++; } else if (*end == 'M') { *out <<= 20; end++; }
    return *end == 0 && *out <= max;
}

static inline JobBuf* job_find_buf(CubinJob* job, const char* name) {
    for (uint32_t i = 0; name && i < job->buf_count; i++)
        if (strcmp(job->bufs[i].name, name) == 0) return &job->bufs[i];
    return NULL;
}

static inline bool job_dims(char** w, int n, uint32_t max_x, uint32_t max_yz, uint32_t out[3]) {
    out[0] = out[1] = out[2] = 1;
    if (n < 1 || n > 3) return false;
    for (int i = 0; i < n; i++) {
        uint64_t v;
        if (!job_u64(w[i], i ? max_yz : max_x, &v) || v == 0) return false;
        out[i] = (uint32_t)v;
    }
    return true;
}

// Parses `text` in place.
static inline bool cubin_job_parse(char* text, CubinJob* job) {
    memset(job, 0, sizeof(*job));
    strcpy(job->cubin, "/kaihen/cubin.bin");
    job->grid[0] = job->grid[1] = job->grid[2] = 1;
    job->timeout_ms = 1000;
    bool have_block = false;
    int ln = 0;
    for (char* line = text; line; ) {
        char* next = strchr(line, '\n');
        if (next) *next++ = 0;
        ln++;
        char* hash = strchr(line, '#');
        if (hash) *hash = 0;
        char* w[6] = {}; int n = 0; char* save = NULL;
        for (char* t = strtok_r(line, " \t\r", &save); t; t = strtok_r(NULL, " \t\r", &save)) {
            if (n == 6) JOB_FAIL("line %d: too many words", ln);
            w[n++] = t;
        }
        line = next;
        if (n == 0) continue;
        uint64_t v = 0, v2 = 0;
        if (!strcmp(w[0], "cubin") && n == 2 && strlen(w[1]) < JOB_PATH_MAX) {
            strcpy(job->cubin, w[1]);
        } else if (!strcmp(w[0], "kernel") && n == 2 && strlen(w[1]) < sizeof(job->kernel)) {
            strcpy(job->kernel, w[1]);
        } else if (!strcmp(w[0], "grid")) {
            if (!job_dims(w + 1, n - 1, 0x7fffffffu, 0xffffu, job->grid))
                JOB_FAIL("line %d: grid X [Y [Z]], Y and Z up to 65535", ln);
        } else if (!strcmp(w[0], "block")) {
            if (!job_dims(w + 1, n - 1, 1024, 1024, job->block) || job->block[2] > 64 ||
                (uint64_t)job->block[0] * job->block[1] * job->block[2] > 1024)
                JOB_FAIL("line %d: block X [Y [Z]], at most 1024 threads", ln);
            have_block = true;
        } else if (!strcmp(w[0], "timeout") && n == 2 && job_u64(w[1], 60000, &v) && v) {
            job->timeout_ms = (uint32_t)v;
        } else if (!strcmp(w[0], "buf") && n >= 3) {
            if (job->buf_count == JOB_MAX_BUFS || strlen(w[1]) >= sizeof(job->bufs[0].name) ||
                job_find_buf(job, w[1]) || !job_u64(w[2], 1ull << 30, &v) || v == 0)
                JOB_FAIL("line %d: bad buffer name or size", ln);
            JobBuf* b = &job->bufs[job->buf_count++];
            strcpy(b->name, w[1]);
            b->size = v;
            if (n == 3 || (n == 4 && !strcmp(w[3], "zero"))) {
                b->fill = JobFill_Zero;
            } else if (n == 6 && !strcmp(w[3], "seq") && job_u64(w[4], UINT32_MAX, &v) &&
                       job_u64(w[5], UINT32_MAX, &v2)) {
                b->fill = JobFill_Seq; b->base = (uint32_t)v; b->step = (uint32_t)v2;
            } else if (n == 5 && !strcmp(w[3], "load") && strlen(w[4]) < JOB_PATH_MAX) {
                b->fill = JobFill_File; strcpy(b->load, w[4]);
            } else JOB_FAIL("line %d: buf NAME BYTES [zero | seq BASE STEP | load PATH]", ln);
        } else if (!strcmp(w[0], "save") && n == 3) {
            JobBuf* b = job_find_buf(job, w[1]);
            if (!b || strlen(w[2]) >= JOB_PATH_MAX) JOB_FAIL("line %d: save BUFFER PATH", ln);
            strcpy(b->save, w[2]);
        } else if (!strcmp(w[0], "crc32") && n == 3) {
            JobBuf* b = job_find_buf(job, w[1]);
            if (!b || !job_u64(w[2], UINT32_MAX, &v)) JOB_FAIL("line %d: crc32 BUFFER VALUE", ln);
            b->has_crc = true; b->crc = (uint32_t)v;
        } else if (!strcmp(w[0], "arg") && n == 3) {
            if (job->arg_count == CUBIN_MAX_PARAMS) JOB_FAIL("line %d: too many arguments", ln);
            static const struct { const char* t; uint8_t size; char kind; } types[] = {
                { "buf", 8, 'b' }, { "u8", 1, 'u' }, { "u16", 2, 'u' }, { "u32", 4, 'u' },
                { "u64", 8, 'u' }, { "i8", 1, 'i' }, { "i16", 2, 'i' }, { "i32", 4, 'i' },
                { "i64", 8, 'i' }, { "f32", 4, 'f' }, { "f64", 8, 'd' },
            };
            const uint32_t a = job->arg_count++;
            bool ok = false;
            job->args[a].buf = -1;
            for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
                if (strcmp(w[1], types[i].t)) continue;
                const uint8_t sz = types[i].size;
                char* end = NULL;
                job->args[a].size = sz;
                if (types[i].kind == 'b') {
                    JobBuf* b = job_find_buf(job, w[2]);
                    if ((ok = b != NULL)) job->args[a].buf = (int8_t)(b - job->bufs);
                } else if (types[i].kind == 'u') {
                    ok = job_u64(w[2], sz == 8 ? UINT64_MAX : (1ull << (sz * 8)) - 1, &v);
                } else if (types[i].kind == 'i') {
                    const long long x = strtoll(w[2], &end, 0), lim = sz == 8 ? 0 : 1ll << (sz * 8 - 1);
                    ok = *end == 0 && (sz == 8 || (x >= -lim && x < lim));
                    v = (uint64_t)x;
                } else if (types[i].kind == 'f') {
                    const float x = strtof(w[2], &end);
                    ok = *end == 0; memcpy(&v, &x, 4);
                } else {
                    const double x = strtod(w[2], &end);
                    ok = *end == 0; memcpy(&v, &x, 8);
                }
            }
            if (!ok) JOB_FAIL("line %d: bad argument '%s %s' (declare buffers first)", ln, w[1], w[2]);
            job->args[a].value = v;
        } else JOB_FAIL("line %d: cannot read '%s'", ln, w[0]);
    }
    if (!have_block) JOB_FAIL("no 'block' line");
    return true;
}

// Arguments into an initialised c[0x0]; buffer arguments become base_va + offset.
static inline bool cubin_job_args(CubinJob* job, const CubinInfo* cub, uint64_t base_va, uint8_t* bank) {
    if (job->arg_count != cub->param_count)
        JOB_FAIL("kernel takes %u arguments, job has %u", cub->param_count, job->arg_count);
    for (uint32_t i = 0; i < job->arg_count; i++) {
        if (job->args[i].size != cub->params[i].size)
            JOB_FAIL("argument %u is %u bytes in the kernel, %u in the job", i + 1u,
                     cub->params[i].size, job->args[i].size);
        const uint64_t v = job->args[i].buf >= 0
            ? base_va + job->bufs[job->args[i].buf].offset : job->args[i].value;
        memcpy(bank + cub->param_base + cub->params[i].offset, &v, job->args[i].size);
    }
    return true;
}
#undef JOB_FAIL
