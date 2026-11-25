// SPDX-License-Identifier: MIT
#include "hooks.h"
#include "log.h"

#include <string.h>

#define MAX_ROM_MOUNTS 4
#define MAX_OPEN_FILES 1024
#define MAX_OPEN_DIRS  256

#define NN_FS_PATH_NOT_FOUND MAKERESULT(2, 1)
#define NN_FS_INVALID_ARG    MAKERESULT(2, 6002)

typedef struct {
    void* handle;
} NnFileHandle;

typedef struct {
    void* handle;
} NnDirHandle;

typedef struct {
    char name[0x301];
    u8 pad0[3];
    u8 type;
    u8 pad1[3];
    s64 file_size;
} NnDirectoryEntry;

_Static_assert(sizeof(NnDirectoryEntry) == 0x310, "NnDirectoryEntry size");

typedef struct {
    bool in_use;
    bool is_raw;
    u32 file_idx;
    FsFile raw_file;
    s64 raw_size;
} OpenNupFile;

typedef struct {
    bool in_use;
    bool is_raw;
    u32 dir_idx;
    u32 cursor;
    int mode;
    FsDir raw_dir;
} OpenNupDir;

static NupArchive* g_nup = NULL;
static Handle g_hen_sm = INVALID_HANDLE;
static char g_mounts[MAX_ROM_MOUNTS][32] = {};
static OpenNupFile g_files[MAX_OPEN_FILES] = {};
static OpenNupDir g_dirs[MAX_OPEN_DIRS] = {};
static NupSpinLock g_handle_lock;

static u32 (*real_Unmount)(const char*) = NULL;
static u32 (*real_OpenFile)(NnFileHandle*, const char*, int) = NULL;
static u32 (*real_ReadFile4)(NnFileHandle, s64, void*, size_t) = NULL;
static u32 (*real_ReadFile5Opt)(NnFileHandle, s64, void*, size_t, const void*) = NULL;
static u32 (*real_ReadFile5Out)(size_t*, NnFileHandle, s64, void*, size_t) = NULL;
static u32 (*real_ReadFile6)(size_t*, NnFileHandle, s64, void*, size_t, const void*) = NULL;
static u32 (*real_ReadFileAtOnce)(const char*, void*, size_t) = NULL;
static u32 (*real_GetFileSize)(s64*, NnFileHandle) = NULL;
static void (*real_CloseFile)(NnFileHandle) = NULL;
static u32 (*real_GetEntryType)(u32*, const char*) = NULL;
static u32 (*real_OpenDirectory)(NnDirHandle*, const char*, int) = NULL;
static u32 (*real_ReadDirectory)(s64*, NnDirectoryEntry*, NnDirHandle, s64) = NULL;
static u32 (*real_GetDirEntryCount)(s64*, NnDirHandle) = NULL;
static void (*real_CloseDirectory)(NnDirHandle) = NULL;
static u32 (*real_MountSaveDataUid)(const char*, const void*) = NULL;
static u32 (*real_MountSaveDataAppUid)(const char*, u64, const void*) = NULL;
static u32 (*real_EnsureSaveData)(const void*) = NULL;
static u32 (*real_GetServiceHandle)(u32*, const char*, size_t) = NULL;
static u32 (*real_SetMemoryHeapSize)(size_t) = NULL;
static void (*real_QueryMemoryInfo)(void*) = NULL;
static bool (*real_IsVamEnabled)(void) = NULL;
static u32 (*real_AllocMemPages)(u64, size_t) = NULL;
static void (*real_AbortRes)(const u32*) = NULL;
static void (*real_AbortImplRes)(const u32*) = NULL;
static void (*real_AbortImplResEx)(const u32*, const void*) = NULL;
static void (*real_AbortImplLoc)(const char*, const char*, const char*, int) = NULL;
static void (*real_AbortImplVoid)(void) = NULL;
static void (*real_VAbortImpl)(const char*, const char*, const char*, int,
                               const u32*, const void*, const char*, void*) = NULL;
static void (*real_PrepareAbort)(void) = NULL;
static void (*real_DefaultAbortObserver)(const void*) = NULL;
static void (*real_abort)(void) = NULL;
static void (*real_SetUserExHandler)(void*, void*, size_t, void*) = NULL;
static u32 (*real_CreateThread6)(void*, void*, void*, void*, size_t, int) = NULL;
static u32 (*real_CreateThread7)(void*, void*, void*, void*, size_t, int, int) = NULL;
static void (*real_StdAllocFree)(void*, void*) = NULL;
static u64 (*real_HashMemory)(const void*, size_t) = NULL;
static void (*real_init_libc1)(void) = NULL;
static void (*real_init_sdk_mod)(void) = NULL;
static void (*real_nninitStartup)(void) = NULL;
static void (*real_nnMain)(void) = NULL;

volatile u32 g_open_file_count = 0;
static u32 g_open_dir_logs = 0;
static u32 g_entry_type_logs = 0;

static u64 g_libnx_heap_used = 0;
static u64 g_game_heap_base = 0;
static u64 g_game_heap_size = 0;
static u64 g_game_heap_cursor = 0;

void hooksInit(NupArchive* nup, Handle hen_sm_proxy) {
    g_nup = nup;
    g_hen_sm = hen_sm_proxy;
    memset(g_mounts, 0, sizeof(g_mounts));
    memset(g_files, 0, sizeof(g_files));
    memset(g_dirs, 0, sizeof(g_dirs));
    nupSpinInit(&g_handle_lock);
}

static bool is_our_file(void* h, OpenNupFile** out) {
    const uintptr_t p = (uintptr_t)h;
    const uintptr_t lo = (uintptr_t)&g_files[0];
    const uintptr_t hi = (uintptr_t)&g_files[MAX_OPEN_FILES];
    if (p >= lo && p < hi && ((p - lo) % sizeof(OpenNupFile)) == 0) {
        *out = (OpenNupFile*)h;
        return (*out)->in_use;
    }
    return false;
}

static bool is_our_dir(void* h, OpenNupDir** out) {
    const uintptr_t p = (uintptr_t)h;
    const uintptr_t lo = (uintptr_t)&g_dirs[0];
    const uintptr_t hi = (uintptr_t)&g_dirs[MAX_OPEN_DIRS];
    if (p >= lo && p < hi && ((p - lo) % sizeof(OpenNupDir)) == 0) {
        *out = (OpenNupDir*)h;
        return (*out)->in_use;
    }
    return false;
}

static const char* match_rom_mount(const char* path) {
    if (!path)
        return NULL;
    const char* colon = strchr(path, ':');
    if (!colon)
        return NULL;
    const size_t len = (size_t)(colon - path);
    if (len == 0 || len >= sizeof(g_mounts[0]))
        return NULL;
    for (int i = 0; i < MAX_ROM_MOUNTS; i++) {
        if (g_mounts[i][0] && strlen(g_mounts[i]) == len &&
            memcmp(g_mounts[i], path, len) == 0) {
            return colon + 1;
        }
    }
    return NULL;
}

static u32 register_mount(const char* name) {
    if (!name || !name[0] || strlen(name) >= sizeof(g_mounts[0]))
        return NN_FS_INVALID_ARG;
    nupSpinLock(&g_handle_lock);
    for (int i = 0; i < MAX_ROM_MOUNTS; i++) {
        if (strcmp(g_mounts[i], name) == 0) {
            nupSpinUnlock(&g_handle_lock);
            return 0;
        }
    }
    for (int i = 0; i < MAX_ROM_MOUNTS; i++) {
        if (!g_mounts[i][0]) {
            strncpy(g_mounts[i], name, sizeof(g_mounts[i]) - 1);
            nupSpinUnlock(&g_handle_lock);
            nupLogf("hook MountRom('%s') -> OK\n", name);
            return 0;
        }
    }
    nupSpinUnlock(&g_handle_lock);
    return NN_FS_INVALID_ARG;
}

static u32 hook_QueryMountRomCacheSize1(size_t* out) { if (out) *out = 0x1000; return 0; }
static u32 hook_QueryMountRomCacheSizeAppId(size_t* out, u64 a) { (void)a; if (out) *out = 0x1000; return 0; }
static u32 hook_QueryMountRomCacheSizeIdx(size_t* out, int i) { (void)i; if (out) *out = 0x1000; return 0; }
static u32 hook_MountRom1(const char* name) { return register_mount(name); }
static u32 hook_MountRom3(const char* name, void* b, size_t s) { (void)b; (void)s; return register_mount(name); }
static u32 hook_MountRomAppId(const char* name, u64 a, void* b, size_t s) { (void)a; (void)b; (void)s; return register_mount(name); }
static u32 hook_MountRomIdx(const char* name, int i, void* b, size_t s) { (void)i; (void)b; (void)s; return register_mount(name); }

static u32 hook_Unmount(const char* name) {
    if (name) {
        nupSpinLock(&g_handle_lock);
        for (int i = 0; i < MAX_ROM_MOUNTS; i++) {
            if (g_mounts[i][0] && strcmp(g_mounts[i], name) == 0) {
                g_mounts[i][0] = '\0';
                nupSpinUnlock(&g_handle_lock);
                return 0;
            }
        }
        nupSpinUnlock(&g_handle_lock);
    }
    return real_Unmount ? real_Unmount(name) : 0;
}

static bool ends_with_zst(const char* s) {
    const size_t n = s ? strlen(s) : 0;
    return n >= 4 && memcmp(s + n - 4, ".zst", 4) == 0;
}

static Result raw_file_read_loop(FsFile* f, s64 off, void* dst, size_t sz, size_t* out_read) {
    if (out_read) *out_read = 0;
    if (off < 0) return NN_FS_INVALID_ARG;
    u64 total = 0;
    Result rc = 0;
    while (total < sz) {
        u64 chunk = (sz - total) > 0x400000 ? 0x400000 : (sz - total);
        u64 got = 0;
        rc = nupRawFileRead(f, off + (s64)total, (u8*)dst + total, chunk, &got);
        if (R_FAILED(rc)) break;
        total += got;
        if (got < chunk) break;
    }
    if (out_read) *out_read = (size_t)total;
    return rc;
}

static u32 hook_GetEntryType(u32* out_type, const char* path) {
    const char* rel = match_rom_mount(path);
    if (!rel) {
        u32 rc = real_GetEntryType ? real_GetEntryType(out_type, path) : NN_FS_PATH_NOT_FOUND;
        if (g_entry_type_logs < 15) {
            g_entry_type_logs++;
            nupLogf("hook GetEntryType(real '%s') -> 0x%x\n", path ? path : "(null)", rc);
        }
        return rc;
    }
    if (g_nup->is_raw) {
        char raw_path[FS_MAX_PATH];
        nupFormatRawRomPath(g_nup, rel, raw_path, sizeof(raw_path));
        u32 et = 0;
        Result rc = nupRawFsGetEntryType(g_nup->raw_sd, raw_path, &et);
        if (R_FAILED(rc)) {
            if (g_open_file_count >= 30 && g_open_file_count <= 45)
                nupLogf("  [>=30] GetEntryType(raw '%s') -> NOT FOUND\n", path);
            return NN_FS_PATH_NOT_FOUND;
        }
        if (g_open_file_count >= 30 && g_open_file_count <= 45)
            nupLogf("  [>=30] GetEntryType(raw '%s') -> %s\n", path, et == 0 ? "DIR" : "FILE");
        if (out_type) *out_type = et;
        return 0;
    }
    bool is_dir = false;
    u32 idx = 0;
    if (!nupLookupRomfs(g_nup, rel, &is_dir, &idx)) {
        if (g_open_file_count >= 30 && g_open_file_count <= 45)
            nupLogf("  [>=30] GetEntryType('%s') -> NOT FOUND\n", path);
        return NN_FS_PATH_NOT_FOUND;
    }
    if (g_open_file_count >= 30 && g_open_file_count <= 45)
        nupLogf("  [>=30] GetEntryType('%s') -> %s\n", path, is_dir ? "DIR" : "FILE");
    if (out_type)
        *out_type = is_dir ? 0 : 1;
    return 0;
}

static u32 hook_OpenFile(NnFileHandle* out, const char* path, int mode) {
    const char* rel = match_rom_mount(path);
    if (!rel) {
        u32 rc = real_OpenFile ? real_OpenFile(out, path, mode) : NN_FS_PATH_NOT_FOUND;
        nupLogf("hook OpenFile(real '%s', mode=%d) -> 0x%x\n", path ? path : "(null)", mode, rc);
        return rc;
    }
    if (g_nup->is_raw) {
        char raw_path[FS_MAX_PATH];
        nupFormatRawRomPath(g_nup, rel, raw_path, sizeof(raw_path));
        FsFile rf = {};
        if (R_FAILED(nupRawFsOpenFile(g_nup->raw_sd, raw_path, FsOpenMode_Read, &rf))) {
            if (!ends_with_zst(path))
                nupLogf("hook OpenFile(raw '%s') -> NOT FOUND\n", path);
            return NN_FS_PATH_NOT_FOUND;
        }
        s64 rsz = 0;
        nupRawFileGetSize(&rf, &rsz);
        nupSpinLock(&g_handle_lock);
        for (int i = 0; i < MAX_OPEN_FILES; i++) {
            if (!g_files[i].in_use) {
                g_files[i].in_use = true;
                g_files[i].is_raw = true;
                g_files[i].raw_file = rf;
                g_files[i].raw_size = rsz;
                out->handle = &g_files[i];
                const u32 cnt = ++g_open_file_count;
                nupSpinUnlock(&g_handle_lock);
                if (cnt <= 5 || (cnt >= 25 && cnt <= 50) || (cnt % 25) == 0) {
                    nupLogf("hook OpenFile #%u(raw '%s') -> OK (size=%lld)\n",
                            cnt, path, (long long)rsz);
                }
                return 0;
            }
        }
        nupSpinUnlock(&g_handle_lock);
        serviceClose(&rf.s);
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }
    bool is_dir = false;
    u32 idx = 0;
    if (!nupLookupRomfs(g_nup, rel, &is_dir, &idx) || is_dir) {
        if (!ends_with_zst(path))
            nupLogf("hook OpenFile(rom '%s') -> NOT FOUND\n", path);
        return NN_FS_PATH_NOT_FOUND;
    }
    nupSpinLock(&g_handle_lock);
    for (int i = 0; i < MAX_OPEN_FILES; i++) {
        if (!g_files[i].in_use) {
            g_files[i].in_use = true;
            g_files[i].is_raw = false;
            g_files[i].file_idx = idx;
            out->handle = &g_files[i];
            const u32 cnt = ++g_open_file_count;
            nupSpinUnlock(&g_handle_lock);
            if (cnt <= 50 || (cnt % 25) == 0) {
                nupLogf("hook OpenFile #%u(rom '%s') -> OK (size=%llu)\n",
                        cnt, path, (unsigned long long)g_nup->files[idx].size);
            }
            return 0;
        }
    }
    nupSpinUnlock(&g_handle_lock);
    nupLogf("hook OpenFile(rom '%s') -> TOO MANY OPEN FILES\n", path);
    return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
}

static u32 hook_ReadFileAtOnce(const char* path, void* dst, size_t sz) {
    const char* rel = match_rom_mount(path);
    if (!rel)
        return real_ReadFileAtOnce ? real_ReadFileAtOnce(path, dst, sz) : NN_FS_PATH_NOT_FOUND;
    if (g_nup->is_raw) {
        char raw_path[FS_MAX_PATH];
        nupFormatRawRomPath(g_nup, rel, raw_path, sizeof(raw_path));
        FsFile rf = {};
        if (R_FAILED(nupRawFsOpenFile(g_nup->raw_sd, raw_path, FsOpenMode_Read, &rf)))
            return NN_FS_PATH_NOT_FOUND;
        size_t got = 0;
        u32 rc = raw_file_read_loop(&rf, 0, dst, sz, &got);
        serviceClose(&rf.s);
        return rc;
    }
    bool is_dir = false;
    u32 idx = 0;
    if (!nupLookupRomfs(g_nup, rel, &is_dir, &idx) || is_dir) {
        nupLogf("hook ReadFileAtOnce(rom '%s') -> NOT FOUND\n", path);
        return NN_FS_PATH_NOT_FOUND;
    }
    size_t got = 0;
    u32 rc = nupReadFile(g_nup, idx, 0, dst, sz, &got);
    if (R_FAILED(rc)) {
        nupLogf("hook ReadFileAtOnce(rom '%s', sz=0x%zx) -> 0x%x (got=0x%zx)\n", path, sz, rc, got);
    }
    return rc;
}

static u32 hook_ReadFile6(size_t* out_size, NnFileHandle h, s64 off, void* dst, size_t sz, const void* opt) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile6 ? real_ReadFile6(out_size, h, off, dst, sz, opt) : NN_FS_INVALID_ARG;
    if (f->is_raw) return raw_file_read_loop(&f->raw_file, off, dst, sz, out_size);
    return nupReadFile(g_nup, f->file_idx, off, dst, sz, out_size);
}

static u32 hook_ReadFile5Out(size_t* out_size, NnFileHandle h, s64 off, void* dst, size_t sz) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile5Out ? real_ReadFile5Out(out_size, h, off, dst, sz) : NN_FS_INVALID_ARG;
    if (f->is_raw) return raw_file_read_loop(&f->raw_file, off, dst, sz, out_size);
    return nupReadFile(g_nup, f->file_idx, off, dst, sz, out_size);
}

static u32 hook_ReadFile5Opt(NnFileHandle h, s64 off, void* dst, size_t sz, const void* opt) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile5Opt ? real_ReadFile5Opt(h, off, dst, sz, opt) : NN_FS_INVALID_ARG;
    size_t got = 0;
    if (f->is_raw) return raw_file_read_loop(&f->raw_file, off, dst, sz, &got);
    return nupReadFile(g_nup, f->file_idx, off, dst, sz, &got);
}

static u32 hook_ReadFile4(NnFileHandle h, s64 off, void* dst, size_t sz) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile4 ? real_ReadFile4(h, off, dst, sz) : NN_FS_INVALID_ARG;
    size_t got = 0;
    if (f->is_raw) return raw_file_read_loop(&f->raw_file, off, dst, sz, &got);
    return nupReadFile(g_nup, f->file_idx, off, dst, sz, &got);
}

static u32 hook_GetFileSize(s64* out_size, NnFileHandle h) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_GetFileSize ? real_GetFileSize(out_size, h) : NN_FS_INVALID_ARG;
    if (out_size)
        *out_size = f->is_raw ? f->raw_size : (s64)g_nup->files[f->file_idx].size;
    return 0;
}

static void hook_CloseFile(NnFileHandle h) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f)) {
        if (real_CloseFile) real_CloseFile(h);
        return;
    }
    FsFile to_close = {};
    bool do_close = false;
    nupSpinLock(&g_handle_lock);
    if (f->is_raw) {
        to_close = f->raw_file;
        do_close = true;
    }
    f->in_use = false;
    nupSpinUnlock(&g_handle_lock);
    if (g_open_file_count == 30)
        nupLogf("  [==30] CloseFile\n");
    if (do_close)
        serviceClose(&to_close.s);
}

static u32 hook_OpenDirectory(NnDirHandle* out, const char* path, int mode) {
    const char* rel = match_rom_mount(path);
    if (!rel) {
        u32 rc = real_OpenDirectory ? real_OpenDirectory(out, path, mode) : NN_FS_PATH_NOT_FOUND;
        nupLogf("hook OpenDirectory(real '%s') -> 0x%x\n", path ? path : "(null)", rc);
        return rc;
    }
    if (g_nup->is_raw) {
        char raw_path[FS_MAX_PATH];
        nupFormatRawRomPath(g_nup, rel, raw_path, sizeof(raw_path));
        FsDir rd = {};
        if (R_FAILED(nupRawFsOpenDir(g_nup->raw_sd, raw_path, (u32)mode, &rd))) {
            nupLogf("hook OpenDirectory(raw '%s') -> NOT FOUND\n", path);
            return NN_FS_PATH_NOT_FOUND;
        }
        nupSpinLock(&g_handle_lock);
        for (int i = 0; i < MAX_OPEN_DIRS; i++) {
            if (!g_dirs[i].in_use) {
                g_dirs[i].in_use = true;
                g_dirs[i].is_raw = true;
                g_dirs[i].raw_dir = rd;
                out->handle = &g_dirs[i];
                nupSpinUnlock(&g_handle_lock);
                if (g_open_dir_logs < 40) {
                    g_open_dir_logs++;
                    nupLogf("hook OpenDirectory(raw '%s') -> OK\n", path);
                }
                return 0;
            }
        }
        nupSpinUnlock(&g_handle_lock);
        serviceClose(&rd.s);
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }
    bool is_dir = false;
    u32 idx = 0;
    if (!nupLookupRomfs(g_nup, rel, &is_dir, &idx) || !is_dir) {
        nupLogf("hook OpenDirectory(rom '%s') -> NOT FOUND\n", path);
        return NN_FS_PATH_NOT_FOUND;
    }
    nupSpinLock(&g_handle_lock);
    for (int i = 0; i < MAX_OPEN_DIRS; i++) {
        if (!g_dirs[i].in_use) {
            g_dirs[i].in_use = true;
            g_dirs[i].is_raw = false;
            g_dirs[i].dir_idx = idx;
            g_dirs[i].cursor = 0;
            g_dirs[i].mode = mode;
            out->handle = &g_dirs[i];
            nupSpinUnlock(&g_handle_lock);
            if (g_open_dir_logs < 40) {
                g_open_dir_logs++;
                nupLogf("hook OpenDirectory(rom '%s') -> OK\n", path);
            }
            return 0;
        }
    }
    nupSpinUnlock(&g_handle_lock);
    return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
}

static u32 hook_ReadDirectory(s64* out_count, NnDirectoryEntry* out_buf, NnDirHandle h, s64 max_count) {
    OpenNupDir* dir = NULL;
    if (!is_our_dir(h.handle, &dir))
        return real_ReadDirectory ? real_ReadDirectory(out_count, out_buf, h, max_count) : NN_FS_INVALID_ARG;
    if (dir->is_raw) {
        s64 got = 0;
        Result rc = nupRawDirRead(&dir->raw_dir, &got, (FsDirectoryEntry*)out_buf, (u64)max_count);
        if (out_count) *out_count = R_SUCCEEDED(rc) ? got : 0;
        return rc;
    }
    const NupDirEntry* d = &g_nup->dirs[dir->dir_idx];
    s64 written = 0;
    while (written < max_count && dir->cursor < d->child_count) {
        const u32 node = g_nup->children[d->first_child + dir->cursor++];
        if (node < g_nup->dir_count) {
            if (!(dir->mode & 1)) continue;
            const NupDirEntry* cd = &g_nup->dirs[node];
            memset(&out_buf[written], 0, sizeof(out_buf[written]));
            const size_t n = cd->name_len < 0x300 ? cd->name_len : 0x300;
            memcpy(out_buf[written].name, g_nup->strings + cd->name_off, n);
            out_buf[written].type = 0;
            written++;
        } else if (node < g_nup->dir_count + g_nup->file_count) {
            if (!(dir->mode & 2)) continue;
            const NupFileEntry* cf = &g_nup->files[node - g_nup->dir_count];
            memset(&out_buf[written], 0, sizeof(out_buf[written]));
            const size_t n = cf->name_len < 0x300 ? cf->name_len : 0x300;
            memcpy(out_buf[written].name, g_nup->strings + cf->name_off, n);
            out_buf[written].type = 1;
            out_buf[written].file_size = (s64)cf->size;
            written++;
        }
    }
    if (out_count) *out_count = written;
    return 0;
}

static u32 hook_GetDirEntryCount(s64* out_count, NnDirHandle h) {
    OpenNupDir* dir = NULL;
    if (!is_our_dir(h.handle, &dir))
        return real_GetDirEntryCount ? real_GetDirEntryCount(out_count, h) : NN_FS_INVALID_ARG;
    if (dir->is_raw) {
        s64 cnt = 0;
        Result rc = nupRawDirGetEntryCount(&dir->raw_dir, &cnt);
        if (out_count) *out_count = R_SUCCEEDED(rc) ? cnt : 0;
        return rc;
    }
    const NupDirEntry* d = &g_nup->dirs[dir->dir_idx];
    s64 cnt = 0;
    for (u32 i = 0; i < d->child_count; i++) {
        const u32 node = g_nup->children[d->first_child + i];
        if (node < g_nup->dir_count) { if (dir->mode & 1) cnt++; }
        else if (node < g_nup->dir_count + g_nup->file_count) { if (dir->mode & 2) cnt++; }
    }
    if (out_count) *out_count = cnt;
    return 0;
}

static void hook_CloseDirectory(NnDirHandle h) {
    OpenNupDir* dir = NULL;
    if (!is_our_dir(h.handle, &dir)) {
        if (real_CloseDirectory) real_CloseDirectory(h);
        return;
    }
    FsDir to_close = {};
    bool do_close = false;
    nupSpinLock(&g_handle_lock);
    if (dir->is_raw) {
        to_close = dir->raw_dir;
        do_close = true;
    }
    dir->in_use = false;
    nupSpinUnlock(&g_handle_lock);
    if (g_open_file_count == 30)
        nupLogf("  [==30] CloseDirectory\n");
    if (do_close)
        serviceClose(&to_close.s);
}

static u32 hook_MountSaveDataUid(const char* name, const void* uid) {
    u32 rc = real_MountSaveDataUid ? real_MountSaveDataUid(name, uid) : MAKERESULT(2, 1);
    nupLogf("hook MountSaveData('%s') -> 0x%x\n", name ? name : "(null)", rc);
    return rc;
}

static u32 hook_MountSaveDataAppUid(const char* name, u64 app_id, const void* uid) {
    u32 rc = real_MountSaveDataAppUid ? real_MountSaveDataAppUid(name, app_id, uid) : MAKERESULT(2, 1);
    nupLogf("hook MountSaveData('%s', app=%016llx) -> 0x%x\n",
            name ? name : "(null)", (unsigned long long)app_id, rc);
    return rc;
}

static u32 hook_EnsureSaveData(const void* uid) {
    u32 rc = real_EnsureSaveData ? real_EnsureSaveData(uid) : MAKERESULT(2, 1);
    nupLogf("hook EnsureSaveData() -> 0x%x\n", rc);
    return rc;
}

static u32 hook_GetServiceHandle(u32* out_handle, const char* name, size_t name_len) {
    char buf[9] = {};
    if (name && name_len && name_len <= 8)
        memcpy(buf, name, name_len);
    u32 rc = real_GetServiceHandle ? real_GetServiceHandle(out_handle, name, name_len)
                                   : MAKERESULT(Module_Libnx, LibnxError_NotFound);
    if (R_SUCCEEDED(rc)) {
        nupLogf("hook GetServiceHandle('%s') -> OK\n", buf);
        return rc;
    }
    if (g_hen_sm == INVALID_HANDLE || !buf[0]) {
        nupLogf("hook GetServiceHandle('%s') -> FAILED real=0x%x\n", buf, rc);
        return rc;
    }
    const SmServiceName encoded = smEncodeName(buf);
    Service proxy = {};
    serviceCreate(&proxy, g_hen_sm);
    proxy.own_handle = 0;
    Handle h = INVALID_HANDLE;
    const Result proxy_rc = serviceDispatchIn(&proxy, 1, encoded,
        .out_handle_attrs = {SfOutHandleAttr_HipcMove},
        .out_handles = &h);
    if (R_SUCCEEDED(proxy_rc) && h != INVALID_HANDLE) {
        nupLogf("hook GetServiceHandle('%s') -> HEN proxy OK\n", buf);
        if (out_handle) *out_handle = h;
        return 0;
    }
    nupLogf("hook GetServiceHandle('%s') -> FAILED real=0x%x proxy=0x%x\n", buf, rc, proxy_rc);
    return rc;
}

static u32 hook_SetMemoryHeapSize(size_t size) {
    if (!g_libnx_heap_used) {
        u64 heap_region_base = 0;
        svcGetInfo(&heap_region_base, InfoType_HeapRegionAddress, CUR_PROCESS_HANDLE, 0);
        u64 reserved_end = heap_region_base;
        u64 addr = heap_region_base;
        for (int i = 0; i < 64; i++) {
            MemoryInfo mi = {};
            u32 pi = 0;
            if (R_FAILED(svcQueryMemory(&mi, &pi, addr)) || !mi.size)
                break;
            if (mi.type == MemType_Unmapped)
                break;
            reserved_end = mi.addr + mi.size;
            addr = reserved_end;
        }
        g_libnx_heap_used = (reserved_end > heap_region_base)
                                ? ((reserved_end - heap_region_base + 0x1fffffull) & ~0x1fffffull)
                                : 0x10000000ull;
    }

    u64 want_game = (size + 0x1fffffull) & ~0x1fffffull;
    if (want_game < g_game_heap_size) {
        nupLogf("hook SetMemoryHeapSize(req=0x%zx): keeping larger game=0x%llx\n",
                size, (unsigned long long)g_game_heap_size);
        return 0;
    }

    u64 total_mem = 0, used_mem = 0;
    svcGetInfo(&total_mem, InfoType_TotalMemorySize, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&used_mem, InfoType_UsedMemorySize, CUR_PROCESS_HANDLE, 0);
    if (total_mem > used_mem + 0x1000000ull) {
        const u64 max_add = (total_mem - used_mem - 0x400000ull) & ~0x1fffffull;
        if (want_game > g_game_heap_size + max_add)
            want_game = g_game_heap_size + max_add;
    }

    void* out_heap = NULL;
    Result rc = svcSetHeapSize(&out_heap, (size_t)(g_libnx_heap_used + want_game));
    nupLogf("hook SetMemoryHeapSize(req=0x%zx): libnx=0x%llx game=0x%llx base=%p rc=0x%x\n",
            size, (unsigned long long)g_libnx_heap_used,
            (unsigned long long)want_game, out_heap, rc);
    if (R_SUCCEEDED(rc)) {
        if (!g_game_heap_base) {
            g_game_heap_base = (u64)(uintptr_t)out_heap + g_libnx_heap_used;
            g_game_heap_cursor = 0;
        }
        g_game_heap_size = want_game;
    }
    (void)real_SetMemoryHeapSize;
    return rc;
}

static u32 hook_AllocateMemoryBlock(uintptr_t* out_addr, size_t size) {
    const u64 aligned = (size + 0x1fffffull) & ~0x1fffffull;
    if (!g_game_heap_base || g_game_heap_cursor + aligned > g_game_heap_size) {
        nupLogf("hook AllocateMemoryBlock(0x%zx) FAILED\n", size);
        return MAKERESULT(3, 102);
    }
    const u64 res = g_game_heap_base + g_game_heap_cursor;
    g_game_heap_cursor += aligned;
    if (out_addr) *out_addr = (uintptr_t)res;
    nupLogf("hook AllocateMemoryBlock(0x%zx) -> 0x%llx\n", size, (unsigned long long)res);
    return 0;
}

static void hook_FreeMemoryBlock(uintptr_t addr, size_t size) { (void)addr; (void)size; }

static void hook_QueryMemoryInfo(void* out) {
    if (real_QueryMemoryInfo) real_QueryMemoryInfo(out);
    if (out) {
        const u64* q = (const u64*)out;
        nupLogf("hook QueryMemoryInfo: avail=0x%llx used=0x%llx heap=0x%llx\n",
                (unsigned long long)q[0], (unsigned long long)q[1], (unsigned long long)q[2]);
    }
}

static bool hook_IsVamEnabled(void) {
    const bool r = real_IsVamEnabled ? real_IsVamEnabled() : false;
    nupLogf("hook IsVirtualAddressMemoryEnabled() -> %d\n", r ? 1 : 0);
    return r;
}

static u32 hook_AllocMemPages(u64 addr, size_t size) {
    const u32 rc = real_AllocMemPages ? real_AllocMemPages(addr, size) : MAKERESULT(3, 102);
    if (R_FAILED(rc))
        nupLogf("hook AllocateMemoryPages(addr=0x%llx, size=0x%zx) -> FAILED 0x%x\n",
                (unsigned long long)addr, size, rc);
    return rc;
}

static void log_ex_info(const void* ex) {
    if (!ex) return;
    const u32* u = (const u32*)ex;
    const u64* q = (const u64*)ex;
    nupLogf("  exInfo: err=0x%x pc=0x%llx lr=0x%llx sp=0x%llx far=0x%llx esr=0x%x\n",
            u[0],
            (unsigned long long)q[33], (unsigned long long)q[31],
            (unsigned long long)q[32], (unsigned long long)q[36],
            (unsigned)(q[37] & 0xffffffffu));
}

static void hook_AbortRes(const u32* res) {
    nupLogf("!!! ABORT(res=0x%x mod=%u desc=%u) lr=%p\n",
            res ? *res : 0, res ? R_MODULE(*res) : 0, res ? R_DESCRIPTION(*res) : 0,
            __builtin_return_address(0));
    if (real_AbortRes) real_AbortRes(res);
}

static void hook_AbortImplRes(const u32* res) {
    nupLogf("!!! AbortImpl(res=0x%x mod=%u desc=%u) lr=%p\n",
            res ? *res : 0, res ? R_MODULE(*res) : 0, res ? R_DESCRIPTION(*res) : 0,
            __builtin_return_address(0));
    if (real_AbortImplRes) real_AbortImplRes(res);
}

static void hook_AbortImplResEx(const u32* res, const void* ex) {
    nupLogf("!!! AbortImplEx(res=0x%x mod=%u desc=%u) lr=%p\n",
            res ? *res : 0, res ? R_MODULE(*res) : 0, res ? R_DESCRIPTION(*res) : 0,
            __builtin_return_address(0));
    log_ex_info(ex);
    if (real_AbortImplResEx) real_AbortImplResEx(res, ex);
}

static void hook_AbortImplLoc(const char* cond, const char* func, const char* file, int line) {
    nupLogf("!!! AbortImpl('%s') at %s:%d (%s) lr=%p\n",
            cond ? cond : "", file ? file : "", line, func ? func : "",
            __builtin_return_address(0));
    if (real_AbortImplLoc) real_AbortImplLoc(cond, func, file, line);
}

static void hook_AbortImplVoid(void) {
    nupLogf("!!! AbortImpl() lr=%p\n", __builtin_return_address(0));
    if (real_AbortImplVoid) real_AbortImplVoid();
}

static void hook_VAbortImpl(const char* cond, const char* func, const char* file, int line,
                            const u32* res, const void* ex, const char* fmt, void* args) {
    nupLogf("!!! VAbortImpl('%s') at %s:%d (%s) res=0x%x (mod=%u desc=%u) fmt='%s' lr=%p\n",
            cond ? cond : "", file ? file : "", line, func ? func : "",
            res ? *res : 0, res ? R_MODULE(*res) : 0, res ? R_DESCRIPTION(*res) : 0,
            fmt ? fmt : "", __builtin_return_address(0));
    log_ex_info(ex);
    if (real_VAbortImpl) real_VAbortImpl(cond, func, file, line, res, ex, fmt, args);
}

static void hook_AbortImplVarFmt(const char* cond, const char* func, const char* file, int line,
                                 const char* fmt, ...) {
    nupLogf("!!! AbortImplVarFmt('%s') at %s:%d (%s) fmt='%s' lr=%p\n",
            cond ? cond : "", file ? file : "", line, func ? func : "",
            fmt ? fmt : "", __builtin_return_address(0));
    svcBreak(0, 0, 0);
}

static void hook_AbortImplVarRes(const char* cond, const char* func, const char* file, int line,
                                 const u32* res, const char* fmt, ...) {
    nupLogf("!!! AbortImplVarRes('%s') at %s:%d (%s) res=0x%x (mod=%u desc=%u) fmt='%s' lr=%p\n",
            cond ? cond : "", file ? file : "", line, func ? func : "",
            res ? *res : 0, res ? R_MODULE(*res) : 0, res ? R_DESCRIPTION(*res) : 0,
            fmt ? fmt : "", __builtin_return_address(0));
    svcBreak(0, 0, 0);
}

static void hook_AbortImplVarResEx(const char* cond, const char* func, const char* file, int line,
                                   const u32* res, const void* ex, const char* fmt, ...) {
    nupLogf("!!! AbortImplVarResEx('%s') at %s:%d (%s) res=0x%x (mod=%u desc=%u) fmt='%s' lr=%p\n",
            cond ? cond : "", file ? file : "", line, func ? func : "",
            res ? *res : 0, res ? R_MODULE(*res) : 0, res ? R_DESCRIPTION(*res) : 0,
            fmt ? fmt : "", __builtin_return_address(0));
    log_ex_info(ex);
    svcBreak(0, 0, 0);
}

static void hook_PrepareAbort(void) {
    nupLogf("!!! PrepareAbort() lr=%p\n", __builtin_return_address(0));
    if (real_PrepareAbort) real_PrepareAbort();
}

static void hook_abort(void) {
    nupLogf("!!! abort() lr=%p\n", __builtin_return_address(0));
    if (real_abort) real_abort();
}

static void hook_DefaultAbortObserver(const void* info) {
    nupLogf("!!! DefaultAbortObserver(info=%p) lr=%p\n", info, __builtin_return_address(0));
    if (info) {
        const u64* q = (const u64*)info;
        nupLogf("  AbortInfo q0..q5: %016llx %016llx %016llx %016llx %016llx %016llx\n",
                (unsigned long long)q[0], (unsigned long long)q[1], (unsigned long long)q[2],
                (unsigned long long)q[3], (unsigned long long)q[4], (unsigned long long)q[5]);
    }
    if (real_DefaultAbortObserver) real_DefaultAbortObserver(info);
}

static void hook_SetUserExHandler(void* fn, void* stack, size_t sz, void* info) {
    nupLogf("hook SetUserExceptionHandler(fn=%p, stack=%p, sz=0x%zx) [kept loader handler]\n", fn, stack, sz);
    (void)info;
    (void)real_SetUserExHandler;
}

static u32 hook_CreateThread6(void* t, void* fn, void* arg, void* stk, size_t sz, int prio) {
    u32 rc = real_CreateThread6 ? real_CreateThread6(t, fn, arg, stk, sz, prio) : MAKERESULT(Module_Libnx, LibnxError_NotFound);
    nupLogf("hook CreateThread6(fn=%p, stk_sz=0x%zx, prio=%d) -> 0x%x\n", fn, sz, prio, rc);
    return rc;
}

static u32 hook_CreateThread7(void* t, void* fn, void* arg, void* stk, size_t sz, int prio, int core) {
    u32 rc = real_CreateThread7 ? real_CreateThread7(t, fn, arg, stk, sz, prio, core) : MAKERESULT(Module_Libnx, LibnxError_NotFound);
    nupLogf("hook CreateThread7(fn=%p, stk_sz=0x%zx, prio=%d, core=%d) -> 0x%x\n", fn, sz, prio, core, rc);
    return rc;
}

static u32 g_post30_hash_logs = 0;

static void hook_StdAllocFree(void* self, void* ptr) {
    if (real_StdAllocFree) real_StdAllocFree(self, ptr);
}

static u64 hook_HashMemory(const void* data, size_t len) {
    if (g_open_file_count == 30) {
        const u32 n = __atomic_add_fetch(&g_post30_hash_logs, 1, __ATOMIC_RELAXED);
        if (n <= 80)
            svcSleepThread(2000000ULL);
        if (n == 1 || n == 47 || (n >= 75 && n <= 120)) {
            char preview[48];
            size_t plen = len < 44 ? len : 44;
            for (size_t i = 0; i < plen; i++) {
                u8 c = ((const u8*)data)[i];
                preview[i] = (c >= 0x20 && c < 0x7f) ? (char)c : '.';
            }
            preview[plen] = '\0';
            nupLogf("  [==30] hash #%u len=%zu '%s' lr=%p\n",
                    n, len, preview, __builtin_return_address(0));
        }
    }
    return real_HashMemory ? real_HashMemory(data, len) : 0;
}

static void hook_init_libc1(void) {
    nupLogf("[6/6] entering _init_libc1 @ %p\n", (void*)real_init_libc1);
    if (real_init_libc1) real_init_libc1();
    nupLogf("[6/6] _init_libc1 returned\n");
}

static void hook_init_sdk_mod(void) {
    nupLogf("[6/6] entering nninitInitializeSdkModule @ %p\n", (void*)real_init_sdk_mod);
    if (real_init_sdk_mod) real_init_sdk_mod();
    nupLogf("[6/6] nninitInitializeSdkModule returned\n");
}

static void hook_nninitStartup(void) {
    nupLogf("[6/6] entering nninitStartup @ %p\n", (void*)real_nninitStartup);
    if (real_nninitStartup) real_nninitStartup();
    nupLogf("[6/6] nninitStartup returned!\n");
}

static void hook_nnMain(void) {
    nupLogf("[6/6] entering nnMain @ %p\n", (void*)real_nnMain);
    if (real_nnMain) real_nnMain();
    nupLogf("[6/6] nnMain returned!\n");
}

#define HOOK_SYM(sym_str, hook_fn, real_ptr) \
    if (strcmp(sym_name, sym_str) == 0) { \
        if (real_addr) *(void**)&(real_ptr) = (void*)(uintptr_t)real_addr; \
        return (u64)(uintptr_t)(hook_fn); \
    }

#define HOOK_ONLY(sym_str, hook_fn) \
    if (strcmp(sym_name, sym_str) == 0) { \
        return (u64)(uintptr_t)(hook_fn); \
    }

u64 hooksResolve(const char* sym_name, u64 real_addr) {
    HOOK_ONLY("_ZN2nn2fs22QueryMountRomCacheSizeEPm", hook_QueryMountRomCacheSize1);
    HOOK_ONLY("_ZN2nn2fs22QueryMountRomCacheSizeEPmNS_13ApplicationIdE", hook_QueryMountRomCacheSizeAppId);
    HOOK_ONLY("_ZN2nn2fs22QueryMountRomCacheSizeEPmi", hook_QueryMountRomCacheSizeIdx);
    HOOK_ONLY("_ZN2nn2fs8MountRomEPKc", hook_MountRom1);
    HOOK_ONLY("_ZN2nn2fs8MountRomEPKcPvm", hook_MountRom3);
    HOOK_ONLY("_ZN2nn2fs8MountRomEPKcNS_13ApplicationIdEPvm", hook_MountRomAppId);
    HOOK_ONLY("_ZN2nn2fs8MountRomEPKciPvm", hook_MountRomIdx);
    HOOK_SYM("_ZN2nn2fs7UnmountEPKc", hook_Unmount, real_Unmount);
    HOOK_SYM("_ZN2nn2fs12GetEntryTypeEPNS0_18DirectoryEntryTypeEPKc", hook_GetEntryType, real_GetEntryType);
    HOOK_SYM("_ZN2nn2fs8OpenFileEPNS0_10FileHandleEPKci", hook_OpenFile, real_OpenFile);
    HOOK_SYM("_ZN2nn2fs8ReadFileENS0_10FileHandleElPvm", hook_ReadFile4, real_ReadFile4);
    HOOK_SYM("_ZN2nn2fs8ReadFileENS0_10FileHandleElPvmRKNS0_10ReadOptionE", hook_ReadFile5Opt, real_ReadFile5Opt);
    HOOK_SYM("_ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvm", hook_ReadFile5Out, real_ReadFile5Out);
    HOOK_SYM("_ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvmRKNS0_10ReadOptionE", hook_ReadFile6, real_ReadFile6);
    HOOK_SYM("_ZN2nn2fs14ReadFileAtOnceEPKcPvm", hook_ReadFileAtOnce, real_ReadFileAtOnce);
    HOOK_SYM("_ZN2nn2fs11GetFileSizeEPlNS0_10FileHandleE", hook_GetFileSize, real_GetFileSize);
    HOOK_SYM("_ZN2nn2fs9CloseFileENS0_10FileHandleE", hook_CloseFile, real_CloseFile);
    HOOK_SYM("_ZN2nn2fs13OpenDirectoryEPNS0_15DirectoryHandleEPKci", hook_OpenDirectory, real_OpenDirectory);
    HOOK_SYM("_ZN2nn2fs13ReadDirectoryEPlPNS0_14DirectoryEntryENS0_15DirectoryHandleEl", hook_ReadDirectory, real_ReadDirectory);
    HOOK_SYM("_ZN2nn2fs22GetDirectoryEntryCountEPlNS0_15DirectoryHandleE", hook_GetDirEntryCount, real_GetDirEntryCount);
    HOOK_SYM("_ZN2nn2fs14CloseDirectoryENS0_15DirectoryHandleE", hook_CloseDirectory, real_CloseDirectory);
    HOOK_SYM("_ZN2nn2fs13MountSaveDataEPKcRKNS_7account3UidE", hook_MountSaveDataUid, real_MountSaveDataUid);
    HOOK_SYM("_ZN2nn2fs13MountSaveDataEPKcNS_13ApplicationIdERKNS_7account3UidE", hook_MountSaveDataAppUid, real_MountSaveDataAppUid);
    HOOK_SYM("_ZN2nn2fs14EnsureSaveDataERKNS_7account3UidE", hook_EnsureSaveData, real_EnsureSaveData);
    HOOK_SYM("_ZN2nn2sm16GetServiceHandleEPNS_3svc6HandleEPKcm", hook_GetServiceHandle, real_GetServiceHandle);
    HOOK_SYM("_ZN2nn2os17SetMemoryHeapSizeEm", hook_SetMemoryHeapSize, real_SetMemoryHeapSize);
    HOOK_SYM("_ZN2nn2os15QueryMemoryInfoEPNS0_10MemoryInfoE", hook_QueryMemoryInfo, real_QueryMemoryInfo);
    HOOK_SYM("_ZN2nn2os29IsVirtualAddressMemoryEnabledEv", hook_IsVamEnabled, real_IsVamEnabled);
    HOOK_SYM("_ZN2nn2os19AllocateMemoryPagesEmm", hook_AllocMemPages, real_AllocMemPages);
    HOOK_ONLY("_ZN2nn2os19AllocateMemoryBlockEPmm", hook_AllocateMemoryBlock);
    HOOK_ONLY("_ZN2nn2os15FreeMemoryBlockEmm", hook_FreeMemoryBlock);
    HOOK_SYM("_init_libc1", hook_init_libc1, real_init_libc1);
    HOOK_SYM("nninitInitializeSdkModule", hook_init_sdk_mod, real_init_sdk_mod);
    HOOK_SYM("nninitStartup", hook_nninitStartup, real_nninitStartup);
    HOOK_SYM("nnMain", hook_nnMain, real_nnMain);
    return 0;
}
