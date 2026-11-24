// SPDX-License-Identifier: MIT
#include "log.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static FsFileSystem* g_log_sd = NULL;
static FsFile g_log_file = {};
static bool g_log_open = false;
static s64 g_log_pos = 0;
static Mutex g_log_lock;

void nupLogInit(FsFileSystem* sd, const char* path) {
    mutexInit(&g_log_lock);
    g_log_sd = sd;
    g_log_open = false;
    g_log_pos = 0;
    if (!sd || !path)
        return;
    fsFsCreateDirectory(sd, "/kaihen");
    fsFsDeleteFile(sd, path);
    if (R_FAILED(fsFsCreateFile(sd, path, 0, 0)))
        return;
    if (R_FAILED(fsFsOpenFile(sd, path, FsOpenMode_Write | FsOpenMode_Append, &g_log_file)))
        return;
    g_log_open = true;
    fsFsCommit(sd);
}

void nupLogf(const char* fmt, ...) {
    if (!g_log_open)
        return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0)
        return;
    const size_t len = (size_t)n < sizeof(buf) ? (size_t)n : (sizeof(buf) - 1);

    mutexLock(&g_log_lock);
    if (g_log_open) {
        if (R_SUCCEEDED(fsFileWrite(&g_log_file, g_log_pos, buf, len, FsWriteOption_Flush))) {
            g_log_pos += (s64)len;
            fsFsCommit(g_log_sd);
        }
    }
    mutexUnlock(&g_log_lock);
}

void nupLogClose(void) {
    mutexLock(&g_log_lock);
    if (g_log_open) {
        fsFileFlush(&g_log_file);
        fsFileClose(&g_log_file);
        fsFsCommit(g_log_sd);
        g_log_open = false;
    }
    mutexUnlock(&g_log_lock);
}
