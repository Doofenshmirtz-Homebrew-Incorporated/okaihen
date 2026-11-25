// SPDX-License-Identifier: MIT
#include "hooks.h"
#include "log.h"

#include <string.h>

#define MAX_VFS_MOUNTS 32
#define MAX_OPEN_FILES 1024
#define MAX_OPEN_DIRS  256
#define MAX_DLC_ENTRIES 64

#define NN_FS_PATH_NOT_FOUND        MAKERESULT(2, 1)
#define NN_FS_PATH_ALREADY_EXISTS   MAKERESULT(2, 2)
#define NN_FS_INVALID_ARG           MAKERESULT(2, 6002)
#define NN_FS_UNSUPPORTED_OPERATION MAKERESULT(2, 6300)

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

typedef enum {
    MOUNT_NONE = 0,
    MOUNT_ROM_NUP,
    MOUNT_SD_RO,
    MOUNT_SD_RW,
} VfsMountKind;

typedef struct {
    VfsMountKind kind;
    char name[32];
    u32 nup_root_dir;
    char sd_root[0x300];
    bool has_overlay;
    char sd_overlay[0x300];
} VfsMount;

typedef struct {
    int index;
    bool is_nup;
    u32 nup_dir_idx;
    char sd_root[0x300];
} DlcEntry;

typedef struct {
    bool in_use;
    bool is_raw;
    bool is_rw;
    int open_mode;
    u32 file_idx;
    FsFile raw_file;
    s64 raw_size;
} OpenNupFile;

typedef struct {
    bool in_use;
    bool is_raw;
    bool eof_logged;
    u32 dir_idx;
    u32 cursor;
    int mode;
    FsDir raw_dir;
} OpenNupDir;

static NupArchive* g_nup = NULL;
static FsFileSystem* g_sd = NULL;
static u64 g_title_id = 0;
static Handle g_hen_sm = INVALID_HANDLE;
static Handle g_preopened_nv = INVALID_HANDLE;

static VfsMount g_mounts[MAX_VFS_MOUNTS] = {};
static OpenNupFile g_files[MAX_OPEN_FILES] = {};
static OpenNupDir g_dirs[MAX_OPEN_DIRS] = {};
static DlcEntry g_dlcs[MAX_DLC_ENTRIES] = {};
static int g_dlc_count = 0;
static bool g_has_rom_overlay = false;
static char g_rom_overlay_root[0x300] = {};
static NupSpinLock g_handle_lock;

static u32 (*real_Unmount)(const char*) = NULL;
static bool (*real_IsMounted)(const char*) = NULL;
static bool (*real_IsPathMounted)(const char*) = NULL;
static u32 (*real_OpenFile)(NnFileHandle*, const char*, int) = NULL;
static u32 (*real_ReadFile4)(NnFileHandle, s64, void*, size_t) = NULL;
static u32 (*real_ReadFile5Opt)(NnFileHandle, s64, void*, size_t, const void*) = NULL;
static u32 (*real_ReadFile5Out)(size_t*, NnFileHandle, s64, void*, size_t) = NULL;
static u32 (*real_ReadFile6)(size_t*, NnFileHandle, s64, void*, size_t, const void*) = NULL;
static u32 (*real_ReadFileAtOnce)(const char*, void*, size_t) = NULL;
static u32 (*real_WriteFile)(NnFileHandle, s64, const void*, size_t, const void*) = NULL;
static u32 (*real_FlushFile)(NnFileHandle) = NULL;
static u32 (*real_SetFileSize)(NnFileHandle, s64) = NULL;
static u32 (*real_GetFileSize)(s64*, NnFileHandle) = NULL;
static int (*real_GetFileOpenMode)(NnFileHandle) = NULL;
static void (*real_CloseFile)(NnFileHandle) = NULL;
static u32 (*real_CreateFile2)(const char*, s64) = NULL;
static u32 (*real_CreateFile3)(const char*, s64, int) = NULL;
static u32 (*real_CreateAndWriteFileAtOnce)(const char*, const void*, size_t) = NULL;
static u32 (*real_DeleteFile)(const char*) = NULL;
static u32 (*real_RenameFile)(const char*, const char*) = NULL;
static u32 (*real_CreateDirectory)(const char*) = NULL;
static u32 (*real_DeleteDirectory)(const char*) = NULL;
static u32 (*real_DeleteDirectoryRec)(const char*) = NULL;
static u32 (*real_CleanDirectoryRec)(const char*) = NULL;
static u32 (*real_RenameDirectory)(const char*, const char*) = NULL;
static u32 (*real_GetFreeSpaceSize)(s64*, const char*) = NULL;
static u32 (*real_GetTotalSpaceSize)(s64*, const char*) = NULL;
static u32 (*real_Commit1)(const char*) = NULL;
static u32 (*real_Commit2)(const char*, const void*) = NULL;
static u32 (*real_CommitMulti)(const char* const*, int) = NULL;
static u32 (*real_CommitSaveData)(const char*) = NULL;
static u32 (*real_GetEntryType)(u32*, const char*) = NULL;
static u32 (*real_OpenDirectory)(NnDirHandle*, const char*, int) = NULL;
static u32 (*real_ReadDirectory)(s64*, NnDirectoryEntry*, NnDirHandle, s64) = NULL;
static u32 (*real_GetDirEntryCount)(s64*, NnDirHandle) = NULL;
static void (*real_CloseDirectory)(NnDirHandle) = NULL;
static u32 (*real_GetServiceHandle)(u32*, const char*, size_t) = NULL;
static void (*real_ViInitialize)(void) = NULL;
static u32 (*real_ViOpenDefaultDisplay)(void**) = NULL;
static u32 (*real_ViCreateLayer)(void**, void*) = NULL;
static void* (*real_NvnBootstrapLoader)(const char*) = NULL;
static u32 (*real_SetMemoryHeapSize)(size_t) = NULL;
static void (*real_QueryMemoryInfo)(void*) = NULL;
static bool (*real_IsVamEnabled)(void) = NULL;
static u32 (*real_AllocAddrRegion)(u64*, size_t) = NULL;
static u32 (*real_AllocMemPages)(u64, size_t) = NULL;
static u32 (*real_FreeMemPages)(u64, size_t) = NULL;
static u32 (*real_CreateThread6)(void*, void (*)(void*), void*, void*, size_t, int) = NULL;
static u32 (*real_CreateThread7)(void*, void (*)(void*), void*, void*, size_t, int, int) = NULL;
static bool (*real_MapAliasStack)(const void*, void**, const void*, size_t) = NULL;
static void (*real_SetThreadName)(void*, const char*) = NULL;
static void (*real_SetThreadNamePtr)(void*, const char*) = NULL;
static void (*real_init_libc1)(void) = NULL;
static void (*real_init_sdk_mod)(void) = NULL;
static void (*real_nninitStartup)(void) = NULL;
static void (*real_nnMain)(void) = NULL;
static void (*real_AbortImpl0)(void) = NULL;
static void (*real_AbortImplRes)(const u32*) = NULL;
static void (*real_StdTerminate)(void) = NULL;
static void (*real_AssertFail)(const char*, const char*, int, const char*) = NULL;
static void (*real_LibcppVerboseAbort)(const char*, ...) = NULL;
static void (*real_ThrowSystemError)(int, const char*) = NULL;

extern void nupOnBeforeNninitStartup(void);
extern void nupOnBeforeNnMain(void);
extern void nupRecordWorkerThread(void* thread_type, void* fn);
extern void nupRecordWorkerThreadName(void* thread_type, const char* name);
extern void nupLogBacktrace(const char* tag, u64 caller, u64 arg0, u64 arg1);

volatile u32 g_open_file_count = 0;
volatile u32 g_post_aov_active = 0;
volatile u64 g_aov_tid = 0;
static volatile u32 g_post_aov_logs = 0;
static u32 g_read_file_logs = 0;
static u32 g_open_dir_logs = 0;
static u32 g_entry_type_logs = 0;
static u32 g_entry_type_fail_logs = 0;
static u32 g_create_thread_logs = 0;

static u64 g_libnx_heap_used = 0;
static u64 g_game_heap_base = 0;
static u64 g_game_heap_size = 0;
static u64 g_game_heap_cursor = 0;

// --- TLS-free path formatting helpers ---

static void append_str(char* dst, size_t dst_sz, size_t* pos, const char* s) {
    if (!s) return;
    while (*s && *pos + 1 < dst_sz)
        dst[(*pos)++] = *s++;
    dst[*pos] = '\0';
}

static void append_hex64(char* dst, size_t dst_sz, size_t* pos, u64 v) {
    static const char hex[] = "0123456789abcdef";
    for (int shift = 60; shift >= 0; shift -= 4) {
        if (*pos + 1 < dst_sz)
            dst[(*pos)++] = hex[(v >> shift) & 0xf];
    }
    dst[*pos] = '\0';
}

static void append_i32(char* dst, size_t dst_sz, size_t* pos, int v) {
    char tmp[16];
    int n = 0;
    unsigned int uv;
    if (v < 0) {
        if (*pos + 1 < dst_sz) dst[(*pos)++] = '-';
        uv = (unsigned int)(-(v + 1)) + 1u;
    } else {
        uv = (unsigned int)v;
    }
    do {
        tmp[n++] = (char)('0' + (uv % 10u));
        uv /= 10u;
    } while (uv && n < 15);
    while (n > 0 && *pos + 1 < dst_sz)
        dst[(*pos)++] = tmp[--n];
    dst[*pos] = '\0';
}

static void format_sd_subpath(const char* root, const char* rel, char* out, size_t out_sz) {
    size_t pos = 0;
    out[0] = '\0';
    append_str(out, out_sz, &pos, root);
    while (pos > 1 && out[pos - 1] == '/')
        out[--pos] = '\0';
    if (rel) {
        while (*rel == '/')
            rel++;
        if (*rel) {
            append_str(out, out_sz, &pos, "/");
            append_str(out, out_sz, &pos, rel);
        }
    }
    if (pos == 0)
        append_str(out, out_sz, &pos, "/");
}

static void format_save_root(u64 app_id, const char* kind_sub, int idx, char* out, size_t out_sz) {
    const u64 tid = app_id ? app_id : g_title_id;
    size_t pos = 0;
    out[0] = '\0';
    append_str(out, out_sz, &pos, "/kaihen/saves/");
    append_hex64(out, out_sz, &pos, tid);
    if (kind_sub && kind_sub[0]) {
        append_str(out, out_sz, &pos, "/");
        append_str(out, out_sz, &pos, kind_sub);
    }
    if (idx >= 0) {
        append_str(out, out_sz, &pos, "_");
        append_i32(out, out_sz, &pos, idx);
    }
}

static void ensure_sd_dir_recursive(const char* path) {
    if (!g_sd || !path || path[0] != '/')
        return;
    char tmp[FS_MAX_PATH];
    size_t len = strlen(path);
    if (len >= sizeof(tmp))
        len = sizeof(tmp) - 1;
    memcpy(tmp, path, len);
    tmp[len] = '\0';
    for (size_t i = 1; i <= len; i++) {
        if (tmp[i] == '/' || tmp[i] == '\0') {
            char saved = tmp[i];
            tmp[i] = '\0';
            if (tmp[1] != '\0')
                nupRawFsCreateDir(g_sd, tmp);
            tmp[i] = saved;
        }
    }
}

static bool sd_dir_exists(const char* path) {
    if (!g_sd || !path || !path[0])
        return false;
    u32 et = 0;
    return R_SUCCEEDED(nupRawFsGetEntryType(g_sd, path, &et)) && et == FsDirEntryType_Dir;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int parse_dlc_index(const char* name) {
    if (!name || !name[0])
        return -1;

    // 1. 0x<hex> index (e.g. "0x1", "0x001")
    if (name[0] == '0' && (name[1] == 'x' || name[1] == 'X')) {
        const char* p = name + 2;
        if (!*p) return -1;
        int val = 0;
        while (*p) {
            int d = hex_nibble(*p++);
            if (d < 0 || val > 0x100000) return -1;
            val = (val << 4) | d;
        }
        return val > 0 ? val : -1;
    }

    // 2. Pure decimal index (e.g. "1", "001", "12") — skip 16-digit IDs handled below
    const size_t len = strlen(name);
    if (len < 16) {
        bool all_dec = true;
        int val = 0;
        for (size_t i = 0; i < len; i++) {
            if (name[i] < '0' || name[i] > '9') { all_dec = false; break; }
            if (val > 1000000) { all_dec = false; break; }
            val = val * 10 + (name[i] - '0');
        }
        if (all_dec)
            return val > 0 ? val : -1;
    }

    // 3. 16-hex Title ID anywhere in name (e.g. "0100453019AA9001" or "Pack [0100453019AA9001]")
    for (size_t i = 0; i + 16 <= len; i++) {
        u64 tid = 0;
        bool ok = true;
        for (size_t j = 0; j < 16; j++) {
            int d = hex_nibble(name[i + j]);
            if (d < 0) { ok = false; break; }
            tid = (tid << 4) | (u64)d;
        }
        if (ok && (i == 0 || hex_nibble(name[i - 1]) < 0) &&
            (i + 16 == len || hex_nibble(name[i + 16]) < 0)) {
            int idx = (int)(tid & 0xFFFull);
            if (idx > 0)
                return idx;
        }
    }

    return -1;
}

static void add_dlc_entry(int idx, const char* root_path) {
    for (int i = 0; i < g_dlc_count; i++) {
        if (g_dlcs[i].index == idx)
            return;
    }
    if (g_dlc_count >= MAX_DLC_ENTRIES)
        return;
    g_dlcs[g_dlc_count].index = idx;
    g_dlcs[g_dlc_count].is_nup = false;
    g_dlcs[g_dlc_count].nup_dir_idx = 0;
    strncpy(g_dlcs[g_dlc_count].sd_root, root_path, sizeof(g_dlcs[g_dlc_count].sd_root) - 1);
    g_dlcs[g_dlc_count].sd_root[sizeof(g_dlcs[g_dlc_count].sd_root) - 1] = '\0';
    g_dlc_count++;
}

static void add_dlc_entry_nup(int idx, u32 dir_idx) {
    for (int i = 0; i < g_dlc_count; i++) {
        if (g_dlcs[i].index == idx)
            return;
    }
    if (g_dlc_count >= MAX_DLC_ENTRIES)
        return;
    g_dlcs[g_dlc_count].index = idx;
    g_dlcs[g_dlc_count].is_nup = true;
    g_dlcs[g_dlc_count].nup_dir_idx = dir_idx;
    g_dlcs[g_dlc_count].sd_root[0] = '\0';
    g_dlc_count++;
}

static u32 resolve_nup_dlc_dir(u32 sub_dir_idx) {
    bool is_dir = false;
    u32 idx = 0;
    if (nupLookupInDir(g_nup, sub_dir_idx, "romfs", &is_dir, &idx) && is_dir)
        return idx;
    if (nupLookupInDir(g_nup, sub_dir_idx, "0/romfs", &is_dir, &idx) && is_dir)
        return idx;
    const NupDirEntry* d = &g_nup->dirs[sub_dir_idx];
    for (u32 i = 0; i < d->child_count; i++) {
        const u32 node = g_nup->children[d->first_child + i];
        if (node < g_nup->dir_count) {
            if (nupLookupInDir(g_nup, node, "romfs", &is_dir, &idx) && is_dir)
                return idx;
        }
    }
    return sub_dir_idx;
}

static void scan_dlc_in_nup(void) {
    if (!g_nup || g_nup->is_raw || !g_nup->open)
        return;

    // 1. Native multi-partition NUP DLC entries (part->kind == 2 or no exefs + valid romfs)
    for (u32 pi = 0; pi < g_nup->part_count; pi++) {
        const NupPartEntry* pe = &g_nup->parts[pi];
        if ((pe->kind == 2 || pe->exefs_dir_idx >= g_nup->dir_count) &&
            pe->romfs_dir_idx < g_nup->dir_count) {
            const int idx = (int)(pe->title_id & 0xFFFull);
            if (idx > 0)
                add_dlc_entry_nup(idx, pe->romfs_dir_idx);
        }
    }

    // 2. Fallback: explicit dlc/ directory inside TOC
    if (!g_nup->has_dlc)
        return;
    bool is_dir = false;
    const u32 dlc_root = g_nup->dlc_dir_idx;
    u32 direct_romfs = 0;
    if (nupLookupInDir(g_nup, dlc_root, "romfs", &is_dir, &direct_romfs) && is_dir) {
        add_dlc_entry_nup(1, direct_romfs);
        return;
    }
    const NupDirEntry* d = &g_nup->dirs[dlc_root];
    for (u32 i = 0; i < d->child_count; i++) {
        const u32 node = g_nup->children[d->first_child + i];
        if (node >= g_nup->dir_count)
            continue;
        const NupDirEntry* cd = &g_nup->dirs[node];
        char name[128];
        const size_t n = cd->name_len < sizeof(name) - 1 ? cd->name_len : sizeof(name) - 1;
        memcpy(name, g_nup->strings + cd->name_off, n);
        name[n] = '\0';
        const int idx = parse_dlc_index(name);
        if (idx <= 0)
            continue;
        add_dlc_entry_nup(idx, resolve_nup_dlc_dir(node));
    }
}

static bool resolve_dlc_romfs_root(const char* sub, char* out, size_t out_sz) {
    char cand[0x300];
    format_sd_subpath(sub, "romfs", cand, sizeof(cand));
    if (sd_dir_exists(cand)) {
        strncpy(out, cand, out_sz - 1);
        out[out_sz - 1] = '\0';
        return true;
    }
    format_sd_subpath(sub, "0/romfs", cand, sizeof(cand));
    if (sd_dir_exists(cand)) {
        strncpy(out, cand, out_sz - 1);
        out[out_sz - 1] = '\0';
        return true;
    }
    // Check any one-level child folder containing romfs (e.g. <version>/romfs)
    FsDir d = {};
    if (R_SUCCEEDED(nupRawFsOpenDir(g_sd, sub, FsDirOpenMode_ReadDirs, &d))) {
        FsDirectoryEntry ents[16];
        s64 got = 0;
        bool found = false;
        while (!found && R_SUCCEEDED(nupRawDirRead(&d, &got, ents, 16)) && got > 0) {
            for (s64 i = 0; i < got; i++) {
                char mid[0x300];
                format_sd_subpath(sub, ents[i].name, mid, sizeof(mid));
                format_sd_subpath(mid, "romfs", cand, sizeof(cand));
                if (sd_dir_exists(cand)) {
                    strncpy(out, cand, out_sz - 1);
                    out[out_sz - 1] = '\0';
                    found = true;
                    break;
                }
            }
        }
        serviceClose(&d.s);
        if (found)
            return true;
    }
    strncpy(out, sub, out_sz - 1);
    out[out_sz - 1] = '\0';
    return true;
}

static void scan_dlc_parent(const char* parent) {
    if (!g_sd || !sd_dir_exists(parent))
        return;

    // Direct single-DLC layout: <App Name>/dlc/romfs/ -> DLC index 1
    char direct_romfs[0x300];
    format_sd_subpath(parent, "romfs", direct_romfs, sizeof(direct_romfs));
    if (sd_dir_exists(direct_romfs)) {
        add_dlc_entry(1, direct_romfs);
        return;
    }

    FsDir d = {};
    if (R_FAILED(nupRawFsOpenDir(g_sd, parent, FsDirOpenMode_ReadDirs, &d)))
        return;
    FsDirectoryEntry ents[16];
    s64 got = 0;
    while (R_SUCCEEDED(nupRawDirRead(&d, &got, ents, 16)) && got > 0) {
        for (s64 i = 0; i < got; i++) {
            const int idx = parse_dlc_index(ents[i].name);
            if (idx <= 0)
                continue;
            char sub[0x300];
            format_sd_subpath(parent, ents[i].name, sub, sizeof(sub));
            char romsub[0x300];
            resolve_dlc_romfs_root(sub, romsub, sizeof(romsub));
            add_dlc_entry(idx, romsub);
        }
    }
    serviceClose(&d.s);
}

static void sort_dlcs(void) {
    for (int i = 1; i < g_dlc_count; i++) {
        DlcEntry key = g_dlcs[i];
        int j = i - 1;
        while (j >= 0 && g_dlcs[j].index > key.index) {
            g_dlcs[j + 1] = g_dlcs[j];
            j--;
        }
        g_dlcs[j + 1] = key;
    }
}

void hooksSetNvHandle(Handle nv_session) {
    g_preopened_nv = nv_session;
}

void hooksInit(NupArchive* nup, FsFileSystem* sd, u64 title_id, Handle hen_sm_proxy) {
    g_nup = nup;
    g_sd = sd;
    g_title_id = title_id ? title_id : (nup ? nup->title_id : 0);
    g_hen_sm = hen_sm_proxy;
    g_preopened_nv = INVALID_HANDLE;
    memset(g_mounts, 0, sizeof(g_mounts));
    memset(g_files, 0, sizeof(g_files));
    memset(g_dirs, 0, sizeof(g_dirs));
    memset(g_dlcs, 0, sizeof(g_dlcs));
    g_dlc_count = 0;
    g_has_rom_overlay = false;
    g_rom_overlay_root[0] = '\0';
    g_post_aov_active = 0;
    g_aov_tid = 0;
    g_post_aov_logs = 0;
    nupSpinInit(&g_handle_lock);

    if (g_nup && g_nup->is_raw && g_nup->raw_root[0]) {
        const char* app_root = g_nup->raw_app_root[0] ? g_nup->raw_app_root : g_nup->raw_root;
        char ov[0x300];
        format_sd_subpath(app_root, "romfs_update", ov, sizeof(ov));
        if (!sd_dir_exists(ov))
            format_sd_subpath(g_nup->raw_root, "romfs_update", ov, sizeof(ov));
        if (sd_dir_exists(ov)) {
            g_has_rom_overlay = true;
            strncpy(g_rom_overlay_root, ov, sizeof(g_rom_overlay_root) - 1);
            nupLogf("[vfs] romfs_update overlay active: %s\n", g_rom_overlay_root);
        }
        char dlc_local[0x300];
        format_sd_subpath(app_root, "dlc", dlc_local, sizeof(dlc_local));
        scan_dlc_parent(dlc_local);
        format_sd_subpath(app_root, "aoc", dlc_local, sizeof(dlc_local));
        scan_dlc_parent(dlc_local);
        if (strcmp(app_root, g_nup->raw_root) != 0) {
            format_sd_subpath(g_nup->raw_root, "dlc", dlc_local, sizeof(dlc_local));
            scan_dlc_parent(dlc_local);
            format_sd_subpath(g_nup->raw_root, "aoc", dlc_local, sizeof(dlc_local));
            scan_dlc_parent(dlc_local);
        }
    } else if (g_nup && !g_nup->is_raw) {
        scan_dlc_in_nup();
    }

    if (g_title_id) {
        char dlc_global[0x300];
        size_t pos = 0;
        dlc_global[0] = '\0';
        append_str(dlc_global, sizeof(dlc_global), &pos, "/kaihen/dlc/");
        append_hex64(dlc_global, sizeof(dlc_global), &pos, g_title_id);
        scan_dlc_parent(dlc_global);
    }

    sort_dlcs();
    if (g_dlc_count > 0) {
        nupLogf("[vfs] discovered %d DLC(s) for tid=%016llx\n",
                g_dlc_count, (unsigned long long)g_title_id);
        for (int i = 0; i < g_dlc_count && i < 8; i++) {
            if (g_dlcs[i].is_nup)
                nupLogf("  dlc[%d] -> NUP dir_idx=%u\n", g_dlcs[i].index, g_dlcs[i].nup_dir_idx);
            else
                nupLogf("  dlc[%d] -> SD %s\n", g_dlcs[i].index, g_dlcs[i].sd_root);
        }
    }
}

// --- Handle & mount lookup ---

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

static const VfsMount* match_vfs_mount(const char* path, const char** out_rel) {
    if (!path)
        return NULL;
    const char* colon = strchr(path, ':');
    if (!colon)
        return NULL;
    const size_t len = (size_t)(colon - path);
    if (len == 0 || len >= sizeof(g_mounts[0].name))
        return NULL;
    for (int i = 0; i < MAX_VFS_MOUNTS; i++) {
        if (g_mounts[i].kind != MOUNT_NONE &&
            strlen(g_mounts[i].name) == len &&
            memcmp(g_mounts[i].name, path, len) == 0) {
            if (out_rel) *out_rel = colon + 1;
            return &g_mounts[i];
        }
    }
    return NULL;
}

static bool is_mount_name_ours(const char* name) {
    if (!name || !name[0])
        return false;
    for (int i = 0; i < MAX_VFS_MOUNTS; i++) {
        if (g_mounts[i].kind != MOUNT_NONE && strcmp(g_mounts[i].name, name) == 0)
            return true;
    }
    return false;
}

static u32 register_vfs_mount(const char* name, VfsMountKind kind,
                              const char* sd_root, const char* sd_overlay) {
    if (!name || !name[0] || strlen(name) >= sizeof(g_mounts[0].name))
        return NN_FS_INVALID_ARG;
    nupSpinLock(&g_handle_lock);
    int slot = -1;
    for (int i = 0; i < MAX_VFS_MOUNTS; i++) {
        if (g_mounts[i].kind != MOUNT_NONE && strcmp(g_mounts[i].name, name) == 0) {
            slot = i;
            break;
        }
        if (slot < 0 && g_mounts[i].kind == MOUNT_NONE)
            slot = i;
    }
    if (slot < 0) {
        nupSpinUnlock(&g_handle_lock);
        return NN_FS_INVALID_ARG;
    }
    memset(&g_mounts[slot], 0, sizeof(g_mounts[slot]));
    g_mounts[slot].kind = kind;
    strncpy(g_mounts[slot].name, name, sizeof(g_mounts[slot].name) - 1);
    if (sd_root)
        strncpy(g_mounts[slot].sd_root, sd_root, sizeof(g_mounts[slot].sd_root) - 1);
    if (sd_overlay && sd_overlay[0]) {
        g_mounts[slot].has_overlay = true;
        strncpy(g_mounts[slot].sd_overlay, sd_overlay, sizeof(g_mounts[slot].sd_overlay) - 1);
    }
    nupSpinUnlock(&g_handle_lock);
    return 0;
}

static void resolve_mount_sd_path_read(const VfsMount* m, const char* rel,
                                       char* out, size_t out_sz) {
    if (m->has_overlay) {
        format_sd_subpath(m->sd_overlay, rel, out, out_sz);
        u32 et = 0;
        if (R_SUCCEEDED(nupRawFsGetEntryType(g_sd, out, &et)))
            return;
    }
    format_sd_subpath(m->sd_root, rel, out, out_sz);
}

static u32 register_vfs_mount_nup(const char* name, u32 nup_root_dir) {
    if (!name || !name[0] || strlen(name) >= sizeof(g_mounts[0].name))
        return NN_FS_INVALID_ARG;
    nupSpinLock(&g_handle_lock);
    int slot = -1;
    for (int i = 0; i < MAX_VFS_MOUNTS; i++) {
        if (g_mounts[i].kind != MOUNT_NONE && strcmp(g_mounts[i].name, name) == 0) {
            slot = i;
            break;
        }
        if (slot < 0 && g_mounts[i].kind == MOUNT_NONE)
            slot = i;
    }
    if (slot < 0) {
        nupSpinUnlock(&g_handle_lock);
        return NN_FS_INVALID_ARG;
    }
    memset(&g_mounts[slot], 0, sizeof(g_mounts[slot]));
    g_mounts[slot].kind = MOUNT_ROM_NUP;
    g_mounts[slot].nup_root_dir = nup_root_dir;
    strncpy(g_mounts[slot].name, name, sizeof(g_mounts[slot].name) - 1);
    nupSpinUnlock(&g_handle_lock);
    return 0;
}

static u32 register_rom_mount(const char* name) {
    u32 rc;
    if (g_nup && g_nup->is_raw) {
        char rom_root[0x300];
        format_sd_subpath(g_nup->raw_root, "romfs", rom_root, sizeof(rom_root));
        rc = register_vfs_mount(name, MOUNT_SD_RO, rom_root,
                                g_has_rom_overlay ? g_rom_overlay_root : NULL);
    } else {
        rc = register_vfs_mount_nup(name, g_nup ? g_nup->romfs_dir_idx : 0);
    }
    nupLogf("hook MountRom('%s') -> 0x%x\n", name ? name : "(null)", rc);
    return rc;
}

static u32 register_sd_save_mount(const char* tag, const char* name, u64 app_id,
                                  const char* sub, int idx, bool read_only) {
    char root[0x300];
    format_save_root(app_id, sub, idx, root, sizeof(root));
    ensure_sd_dir_recursive(root);
    const u32 rc = register_vfs_mount(name, read_only ? MOUNT_SD_RO : MOUNT_SD_RW, root, NULL);
    nupLogf("hook %s('%s') -> SD '%s' (rc=0x%x)\n",
            tag, name ? name : "(null)", root, rc);
    return rc;
}

// --- Mount / Unmount / Query hooks ---

static u32 hook_QueryMountRomCacheSize1(size_t* out) { if (out) *out = 0x1000; return 0; }
static u32 hook_QueryMountRomCacheSizeAppId(size_t* out, u64 a) { (void)a; if (out) *out = 0x1000; return 0; }
static u32 hook_QueryMountRomCacheSizeIdx(size_t* out, int i) { (void)i; if (out) *out = 0x1000; return 0; }
static u32 hook_MountRom1(const char* name) { return register_rom_mount(name); }
static u32 hook_MountRom3(const char* name, void* b, size_t s) { (void)b; (void)s; return register_rom_mount(name); }
static u32 hook_MountRomAppId(const char* name, u64 a, void* b, size_t s) { (void)a; (void)b; (void)s; return register_rom_mount(name); }
static u32 hook_MountRomIdx(const char* name, int i, void* b, size_t s) { (void)i; (void)b; (void)s; return register_rom_mount(name); }
static bool hook_CanMountRom(u64 app_id) { (void)app_id; return true; }

static u32 hook_Unmount(const char* name) {
    if (name) {
        nupSpinLock(&g_handle_lock);
        for (int i = 0; i < MAX_VFS_MOUNTS; i++) {
            if (g_mounts[i].kind != MOUNT_NONE && strcmp(g_mounts[i].name, name) == 0) {
                g_mounts[i].kind = MOUNT_NONE;
                g_mounts[i].name[0] = '\0';
                nupSpinUnlock(&g_handle_lock);
                nupLogf("hook Unmount('%s') -> OK\n", name);
                return 0;
            }
        }
        nupSpinUnlock(&g_handle_lock);
    }
    return real_Unmount ? real_Unmount(name) : 0;
}

static bool hook_IsMounted(const char* name) {
    if (is_mount_name_ours(name))
        return true;
    return real_IsMounted ? real_IsMounted(name) : false;
}

static bool hook_IsPathMounted(const char* path) {
    if (match_vfs_mount(path, NULL))
        return true;
    return real_IsPathMounted ? real_IsPathMounted(path) : false;
}

// --- Save / Cache / Temp / BCAT SD redirection hooks ---

static u32 hook_MountSaveDataUid(const char* name, const void* uid) {
    (void)uid;
    return register_sd_save_mount("MountSaveData", name, 0, "user", -1, false);
}

static u32 hook_MountSaveDataUserId(const char* name, u64 u0, u64 u1) {
    (void)u0; (void)u1;
    return register_sd_save_mount("MountSaveData(UserId)", name, 0, "user", -1, false);
}

static u32 hook_MountSaveDataAppUid(const char* name, u64 app_id, const void* uid) {
    (void)uid;
    return register_sd_save_mount("MountSaveData(App)", name, app_id, "user", -1, false);
}

static u32 hook_MountSaveDataAppUserId(const char* name, u64 app_id, u64 u0, u64 u1) {
    (void)u0; (void)u1;
    return register_sd_save_mount("MountSaveData(AppUserId)", name, app_id, "user", -1, false);
}

static u32 hook_MountSaveDataReadOnlyUid(const char* name, u64 app_id, const void* uid) {
    (void)uid;
    return register_sd_save_mount("MountSaveDataReadOnly", name, app_id, "user", -1, true);
}

static u32 hook_MountSaveDataReadOnlyUserId(const char* name, u64 app_id, u64 u0, u64 u1) {
    (void)u0; (void)u1;
    return register_sd_save_mount("MountSaveDataReadOnly(UserId)", name, app_id, "user", -1, true);
}

static u32 hook_MountSaveDataForDebug(const char* name) {
    return register_sd_save_mount("MountSaveDataForDebug", name, 0, "user", -1, false);
}

static u32 hook_EnsureSaveData(const void* uid) {
    (void)uid;
    char root[0x300];
    format_save_root(0, "user", -1, root, sizeof(root));
    ensure_sd_dir_recursive(root);
    nupLogf("hook EnsureSaveData() -> SD '%s' OK\n", root);
    return 0;
}

static bool hook_IsSaveDataExistingUid(const void* uid) {
    (void)uid;
    char root[0x300];
    format_save_root(0, "user", -1, root, sizeof(root));
    ensure_sd_dir_recursive(root);
    return true;
}

static bool hook_IsSaveDataExistingAppUid(u64 app_id, const void* uid) {
    (void)uid;
    char root[0x300];
    format_save_root(app_id, "user", -1, root, sizeof(root));
    ensure_sd_dir_recursive(root);
    return true;
}

static u32 hook_IsSaveDataExistingOutUid(bool* out, const void* uid) {
    (void)uid;
    char root[0x300];
    format_save_root(0, "user", -1, root, sizeof(root));
    ensure_sd_dir_recursive(root);
    if (out) *out = true;
    return 0;
}

static u32 hook_IsSaveDataExistingOutAppUid(bool* out, u64 app_id, const void* uid) {
    (void)uid;
    char root[0x300];
    format_save_root(app_id, "user", -1, root, sizeof(root));
    ensure_sd_dir_recursive(root);
    if (out) *out = true;
    return 0;
}

static u32 hook_MountDeviceSaveData1(const char* name) {
    return register_sd_save_mount("MountDeviceSaveData", name, 0, "device", -1, false);
}

static u32 hook_MountDeviceSaveDataApp(const char* name, u64 app_id) {
    return register_sd_save_mount("MountDeviceSaveData(App)", name, app_id, "device", -1, false);
}

static bool hook_IsDeviceSaveDataExisting(u64 app_id) {
    char root[0x300];
    format_save_root(app_id, "device", -1, root, sizeof(root));
    ensure_sd_dir_recursive(root);
    return true;
}

static u32 hook_MountCacheStorage1(const char* name) {
    return register_sd_save_mount("MountCacheStorage", name, 0, "cache", -1, false);
}

static u32 hook_MountCacheStorageIdx(const char* name, int idx) {
    return register_sd_save_mount("MountCacheStorage(Idx)", name, 0, "cache", idx, false);
}

static u32 hook_MountCacheStorageApp(const char* name, u64 app_id) {
    return register_sd_save_mount("MountCacheStorage(App)", name, app_id, "cache", -1, false);
}

static u32 hook_MountCacheStorageAppIdx(const char* name, u64 app_id, int idx) {
    return register_sd_save_mount("MountCacheStorage(AppIdx)", name, app_id, "cache", idx, false);
}

static u32 hook_CreateCacheStorageIdx(int idx, s64 data_sz, s64 journal_sz) {
    (void)data_sz; (void)journal_sz;
    char root[0x300];
    format_save_root(0, "cache", idx, root, sizeof(root));
    ensure_sd_dir_recursive(root);
    nupLogf("hook CreateCacheStorage(idx=%d) -> SD '%s' OK\n", idx, root);
    return 0;
}

static u32 hook_DeleteCacheStorageIdx(int idx) {
    char root[0x300];
    format_save_root(0, "cache", idx, root, sizeof(root));
    if (g_sd) nupRawFsDeleteDirRec(g_sd, root);
    nupLogf("hook DeleteCacheStorage(idx=%d) -> OK\n", idx);
    return 0;
}

static u32 hook_MountTemporaryStorage(const char* name) {
    return register_sd_save_mount("MountTemporaryStorage", name, 0, "temp", -1, false);
}

static u32 hook_MountBcatSaveData(const char* name, u64 app_id) {
    return register_sd_save_mount("MountBcatSaveData", name, app_id, "bcat", -1, false);
}

static u32 hook_ExtendSaveData(const void* uid, s64 data_sz, s64 journal_sz) {
    (void)uid; (void)data_sz; (void)journal_sz;
    return 0;
}

static u32 hook_ExtendDeviceSaveData(s64 data_sz, s64 journal_sz) {
    (void)data_sz; (void)journal_sz;
    return 0;
}

static u32 hook_GetSaveDataSize(s64* out_data, s64* out_journal, const void* uid) {
    (void)uid;
    if (out_data) *out_data = 0x4000000;
    if (out_journal) *out_journal = 0x1000000;
    return 0;
}

static u32 hook_GetSaveDataSizeMax(s64* out_data, s64* out_journal) {
    if (out_data) *out_data = 0x10000000;
    if (out_journal) *out_journal = 0x4000000;
    return 0;
}

static u32 hook_GetDeviceSaveDataSize1(s64* out_data, s64* out_journal) {
    if (out_data) *out_data = 0x4000000;
    if (out_journal) *out_journal = 0x1000000;
    return 0;
}

static u32 hook_GetDeviceSaveDataSizeApp(s64* out_data, s64* out_journal, u64 app_id) {
    (void)app_id;
    if (out_data) *out_data = 0x4000000;
    if (out_journal) *out_journal = 0x1000000;
    return 0;
}

static u32 hook_GetCacheStorageSize(s64* out_data, s64* out_journal, int idx) {
    (void)idx;
    if (out_data) *out_data = 0x4000000;
    if (out_journal) *out_journal = 0x1000000;
    return 0;
}

static u32 hook_GetCacheStorageMax(int* out_idx_max, s64* out_sz_max) {
    if (out_idx_max) *out_idx_max = 16;
    if (out_sz_max) *out_sz_max = 0x10000000;
    return 0;
}

// --- DLC (nn::aoc + nn::fs::MountAddOnContent) SD redirection ---

static int hook_CountAddOnContent(void) {
    nupLogf("hook nn::aoc::CountAddOnContent() -> %d\n", g_dlc_count);
    return g_dlc_count;
}

static int hook_ListAddOnContent(int* out_indices, int offset, int count) {
    int written = 0;
    if (out_indices && offset >= 0 && count > 0) {
        for (int i = offset; i < g_dlc_count && written < count; i++)
            out_indices[written++] = g_dlcs[i].index;
    }
    nupLogf("hook nn::aoc::ListAddOnContent(off=%d, cnt=%d) -> %d\n", offset, count, written);
    return written;
}

static u64 hook_GetAddOnContentBaseId(void) {
    const u64 base_id = (g_title_id & ~0xFFFull) + 0x1000ull;
    nupLogf("hook nn::aoc::GetAddOnContentBaseId() -> %016llx\n", (unsigned long long)base_id);
    return base_id;
}

static void hook_AocNoopVoid(void) {}
static u32 hook_AocOkU32(void) { return 0; }
static void hook_PrepareAddOnContent(int idx) { (void)idx; }
static void hook_NotifyAocDataId(u64 data_id) { (void)data_id; }

static u32 hook_QueryMountAddOnContentCacheSize(size_t* out, int idx) {
    (void)idx;
    if (out) *out = 0x1000;
    return 0;
}

static u32 hook_MountAddOnContent(const char* name, int idx, void* cache, size_t cache_sz) {
    (void)cache; (void)cache_sz;
    for (int i = 0; i < g_dlc_count; i++) {
        if (g_dlcs[i].index == idx) {
            u32 rc;
            if (g_dlcs[i].is_nup) {
                rc = register_vfs_mount_nup(name, g_dlcs[i].nup_dir_idx);
                nupLogf("hook MountAddOnContent('%s', idx=%d) -> NUP dir=%u (rc=0x%x)\n",
                        name ? name : "(null)", idx, g_dlcs[i].nup_dir_idx, rc);
            } else {
                rc = register_vfs_mount(name, MOUNT_SD_RO, g_dlcs[i].sd_root, NULL);
                nupLogf("hook MountAddOnContent('%s', idx=%d) -> SD '%s' (rc=0x%x)\n",
                        name ? name : "(null)", idx, g_dlcs[i].sd_root, rc);
            }
            return rc;
        }
    }
    nupLogf("hook MountAddOnContent('%s', idx=%d) -> NOT FOUND\n", name ? name : "(null)", idx);
    return NN_FS_PATH_NOT_FOUND;
}

// --- File & Directory I/O hooks ---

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

static Result raw_file_write_loop(FsFile* f, s64 off, const void* src, size_t sz, u32 opt) {
    if (off < 0) return NN_FS_INVALID_ARG;
    if (sz == 0) {
        if (opt & FsWriteOption_Flush)
            return nupRawFileFlush(f);
        return 0;
    }
    u64 total = 0;
    while (total < sz) {
        u64 chunk = (sz - total) > 0x400000 ? 0x400000 : (sz - total);
        const u32 chunk_opt = (total + chunk >= sz) ? opt : FsWriteOption_None;
        Result rc = nupRawFileWrite(f, off + (s64)total, (const u8*)src + total, chunk, chunk_opt);
        if (R_FAILED(rc)) return rc;
        total += chunk;
    }
    return 0;
}

static u32 hook_GetEntryType(u32* out_type, const char* path) {
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m) {
        u32 rc = real_GetEntryType ? real_GetEntryType(out_type, path) : NN_FS_PATH_NOT_FOUND;
        if (g_entry_type_logs < 15) {
            g_entry_type_logs++;
            nupLogf("hook GetEntryType(real '%s') -> 0x%x\n", path ? path : "(null)", rc);
        }
        return rc;
    }
    if (m->kind == MOUNT_SD_RO || m->kind == MOUNT_SD_RW) {
        char sd_path[FS_MAX_PATH];
        resolve_mount_sd_path_read(m, rel, sd_path, sizeof(sd_path));
        u32 et = 0;
        Result rc = nupRawFsGetEntryType(g_sd, sd_path, &et);
        if (R_FAILED(rc)) {
            if (!ends_with_zst(path) && g_entry_type_fail_logs < 32) {
                g_entry_type_fail_logs++;
                nupLogf("hook GetEntryType(%s '%s' -> '%s') -> FAILED 0x%x\n",
                        m->kind == MOUNT_SD_RW ? "rw" : "raw",
                        path ? path : "(null)", sd_path, rc);
            }
            return rc;
        }
        if (out_type) *out_type = et;
        return 0;
    }
    bool is_dir = false;
    u32 idx = 0;
    if (!nupLookupInDir(g_nup, m->nup_root_dir, rel, &is_dir, &idx)) {
        if (!ends_with_zst(path) && g_entry_type_fail_logs < 32) {
            g_entry_type_fail_logs++;
            nupLogf("hook GetEntryType(rom '%s') -> NOT FOUND\n", path ? path : "(null)");
        }
        return NN_FS_PATH_NOT_FOUND;
    }
    if (out_type)
        *out_type = is_dir ? 0 : 1;
    if (g_post_aov_active && g_post_aov_logs < 40) {
        __atomic_fetch_add(&g_post_aov_logs, 1, __ATOMIC_RELAXED);
        u64 tid = 0;
        svcGetThreadId(&tid, CUR_THREAD_HANDLE);
        const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
        nupLogf("[post] GetEntryType tid=%llu caller=0x%llx '%s' -> %s\n",
                (unsigned long long)tid, (unsigned long long)caller,
                path ? path : "(null)", is_dir ? "dir" : "file");
    }
    return 0;
}

static u32 hook_OpenFile(NnFileHandle* out, const char* path, int mode) {
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m) {
        u32 rc = real_OpenFile ? real_OpenFile(out, path, mode) : NN_FS_PATH_NOT_FOUND;
        nupLogf("hook OpenFile(real '%s', mode=%d) -> 0x%x\n", path ? path : "(null)", mode, rc);
        return rc;
    }
    if (m->kind == MOUNT_SD_RO || m->kind == MOUNT_SD_RW) {
        if (m->kind == MOUNT_SD_RO && (mode & (FsOpenMode_Write | FsOpenMode_Append)))
            return NN_FS_UNSUPPORTED_OPERATION;
        char sd_path[FS_MAX_PATH];
        if (m->kind == MOUNT_SD_RO)
            resolve_mount_sd_path_read(m, rel, sd_path, sizeof(sd_path));
        else
            format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
        const u32 open_mode = (m->kind == MOUNT_SD_RW)
            ? ((u32)mode & (FsOpenMode_Read | FsOpenMode_Write | FsOpenMode_Append))
            : FsOpenMode_Read;
        FsFile rf = {};
        Result rc = nupRawFsOpenFile(g_sd, sd_path, open_mode ? open_mode : FsOpenMode_Read, &rf);
        if (R_FAILED(rc)) {
            if (!ends_with_zst(path))
                nupLogf("hook OpenFile(%s '%s', mode=%d) -> 0x%x\n",
                        m->kind == MOUNT_SD_RW ? "rw" : "raw", path, mode, rc);
            return rc;
        }
        s64 rsz = 0;
        nupRawFileGetSize(&rf, &rsz);
        nupSpinLock(&g_handle_lock);
        for (int i = 0; i < MAX_OPEN_FILES; i++) {
            if (!g_files[i].in_use) {
                g_files[i].in_use = true;
                g_files[i].is_raw = true;
                g_files[i].is_rw = (m->kind == MOUNT_SD_RW);
                g_files[i].open_mode = mode;
                g_files[i].raw_file = rf;
                g_files[i].raw_size = rsz;
                out->handle = &g_files[i];
                const u32 cnt = ++g_open_file_count;
                nupSpinUnlock(&g_handle_lock);
                if (m->kind == MOUNT_SD_RW || cnt <= 5 || (cnt >= 25 && cnt <= 50) || (cnt % 25) == 0) {
                    nupLogf("hook OpenFile #%u(%s '%s', mode=%d) -> OK (size=%lld)\n",
                            cnt, m->kind == MOUNT_SD_RW ? "rw" : "raw",
                            path, mode, (long long)rsz);
                }
                return 0;
            }
        }
        nupSpinUnlock(&g_handle_lock);
        serviceClose(&rf.s);
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }
    if (mode & (FsOpenMode_Write | FsOpenMode_Append))
        return NN_FS_UNSUPPORTED_OPERATION;
    bool is_dir = false;
    u32 idx = 0;
    if (!nupLookupInDir(g_nup, m->nup_root_dir, rel, &is_dir, &idx) || is_dir) {
        if (!ends_with_zst(path))
            nupLogf("hook OpenFile(rom '%s') -> NOT FOUND\n", path);
        return NN_FS_PATH_NOT_FOUND;
    }
    nupSpinLock(&g_handle_lock);
    for (int i = 0; i < MAX_OPEN_FILES; i++) {
        if (!g_files[i].in_use) {
            g_files[i].in_use = true;
            g_files[i].is_raw = false;
            g_files[i].is_rw = false;
            g_files[i].open_mode = mode;
            g_files[i].file_idx = idx;
            out->handle = &g_files[i];
            const u32 cnt = ++g_open_file_count;
            nupSpinUnlock(&g_handle_lock);
            if (g_post_aov_active && g_post_aov_logs < 40) {
                __atomic_fetch_add(&g_post_aov_logs, 1, __ATOMIC_RELAXED);
                u64 tid = 0;
                svcGetThreadId(&tid, CUR_THREAD_HANDLE);
                const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
                nupLogf("[post] OpenFile #%u tid=%llu caller=0x%llx '%s' sz=%llu\n",
                        cnt, (unsigned long long)tid, (unsigned long long)caller,
                        path, (unsigned long long)g_nup->files[idx].size);
            } else if (cnt <= 50 || (cnt % 25) == 0) {
                nupLogBufferedf("hook OpenFile #%u(rom '%s') -> OK (size=%llu)\n",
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
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m)
        return real_ReadFileAtOnce ? real_ReadFileAtOnce(path, dst, sz) : NN_FS_PATH_NOT_FOUND;
    if (m->kind == MOUNT_SD_RO || m->kind == MOUNT_SD_RW) {
        char sd_path[FS_MAX_PATH];
        resolve_mount_sd_path_read(m, rel, sd_path, sizeof(sd_path));
        FsFile rf = {};
        Result rc = nupRawFsOpenFile(g_sd, sd_path, FsOpenMode_Read, &rf);
        if (R_FAILED(rc))
            return rc;
        size_t got = 0;
        rc = raw_file_read_loop(&rf, 0, dst, sz, &got);
        serviceClose(&rf.s);
        return rc;
    }
    bool is_dir = false;
    u32 idx = 0;
    if (!nupLookupInDir(g_nup, m->nup_root_dir, rel, &is_dir, &idx) || is_dir)
        return NN_FS_PATH_NOT_FOUND;
    size_t got = 0;
    return nupReadFile(g_nup, idx, 0, dst, sz, &got);
}

static bool get_nup_filename(const OpenNupFile* f, char* out, size_t out_sz) {
    out[0] = '\0';
    if (!f || f->is_raw || !g_nup || f->file_idx >= g_nup->file_count)
        return false;
    const NupFileEntry* fe = &g_nup->files[f->file_idx];
    size_t n = fe->name_len < (out_sz - 1) ? fe->name_len : (out_sz - 1);
    memcpy(out, g_nup->strings + fe->name_off, n);
    out[n] = '\0';
    return true;
}

static bool ends_with_aov(const char* s) {
    const size_t n = s ? strlen(s) : 0;
    return n >= 4 && memcmp(s + n - 4, ".aov", 4) == 0;
}

static void trace_read_begin(const OpenNupFile* f, u64 tid, u64 caller, s64 off, size_t sz,
                             char* name_out, size_t name_sz, bool* is_aov_out) {
    *is_aov_out = false;
    const bool has_name = get_nup_filename(f, name_out, name_sz);
    if (has_name && ends_with_aov(name_out)) {
        *is_aov_out = true;
        g_aov_tid = tid;
        nupLogBufferedf("[io>] tid=%llu caller=0x%llx %s off=0x%llx sz=0x%zx\n",
                        (unsigned long long)tid, (unsigned long long)caller,
                        name_out, (unsigned long long)off, sz);
    } else if (g_post_aov_active && g_post_aov_logs < 128) {
        __atomic_fetch_add(&g_post_aov_logs, 1, __ATOMIC_RELAXED);
        *is_aov_out = true;
        nupLogBufferedf("[post-io>] tid=%llu caller=0x%llx %s off=0x%llx sz=0x%zx\n",
                        (unsigned long long)tid, (unsigned long long)caller,
                        has_name ? name_out : "(raw)", (unsigned long long)off, sz);
    }
}

static void trace_read_result(const char* tag, u64 tid, u64 caller, const char* name, bool is_aov,
                              s64 off, const void* dst, size_t sz, size_t got, u32 rc) {
    if (is_aov || R_FAILED(rc)) {
        nupLogBufferedf("[io<] tid=%llu caller=0x%llx %s rc=0x%x got=0x%zx\n",
                        (unsigned long long)tid, (unsigned long long)caller,
                        (name && name[0]) ? name : tag, rc, got);
    } else if (g_read_file_logs < 8) {
        g_read_file_logs++;
        u32 magic = 0;
        if (R_SUCCEEDED(rc) && dst && got >= 4)
            memcpy(&magic, dst, 4);
        nupLogBufferedf("hook %s(off=0x%llx, sz=0x%zx) -> rc=0x%x got=0x%zx magic=%08x\n",
                        tag, (unsigned long long)off, sz, rc, got, magic);
    }
}

static u32 hook_ReadFile6(size_t* out_size, NnFileHandle h, s64 off, void* dst, size_t sz, const void* opt) {
    (void)opt;
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile6 ? real_ReadFile6(out_size, h, off, dst, sz, opt) : NN_FS_INVALID_ARG;
    u64 tid = 0;
    svcGetThreadId(&tid, CUR_THREAD_HANDLE);
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    char fname[64];
    bool is_aov = false;
    trace_read_begin(f, tid, caller, off, sz, fname, sizeof(fname), &is_aov);
    size_t got = 0;
    u32 rc = f->is_raw ? raw_file_read_loop(&f->raw_file, off, dst, sz, &got)
                       : nupReadFile(g_nup, f->file_idx, off, dst, sz, &got);
    if (out_size) *out_size = got;
    trace_read_result("ReadFile6", tid, caller, fname, is_aov, off, dst, sz, got, rc);
    return rc;
}

static u32 hook_ReadFile5Out(size_t* out_size, NnFileHandle h, s64 off, void* dst, size_t sz) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile5Out ? real_ReadFile5Out(out_size, h, off, dst, sz) : NN_FS_INVALID_ARG;
    u64 tid = 0;
    svcGetThreadId(&tid, CUR_THREAD_HANDLE);
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    char fname[64];
    bool is_aov = false;
    trace_read_begin(f, tid, caller, off, sz, fname, sizeof(fname), &is_aov);
    size_t got = 0;
    u32 rc = f->is_raw ? raw_file_read_loop(&f->raw_file, off, dst, sz, &got)
                       : nupReadFile(g_nup, f->file_idx, off, dst, sz, &got);
    if (out_size) *out_size = got;
    trace_read_result("ReadFile5Out", tid, caller, fname, is_aov, off, dst, sz, got, rc);
    return rc;
}

static u32 hook_ReadFile5Opt(NnFileHandle h, s64 off, void* dst, size_t sz, const void* opt) {
    (void)opt;
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile5Opt ? real_ReadFile5Opt(h, off, dst, sz, opt) : NN_FS_INVALID_ARG;
    u64 tid = 0;
    svcGetThreadId(&tid, CUR_THREAD_HANDLE);
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    char fname[64];
    bool is_aov = false;
    trace_read_begin(f, tid, caller, off, sz, fname, sizeof(fname), &is_aov);
    size_t got = 0;
    u32 rc = f->is_raw ? raw_file_read_loop(&f->raw_file, off, dst, sz, &got)
                       : nupReadFile(g_nup, f->file_idx, off, dst, sz, &got);
    trace_read_result("ReadFile5Opt", tid, caller, fname, is_aov, off, dst, sz, got, rc);
    return rc;
}

static u32 hook_ReadFile4(NnFileHandle h, s64 off, void* dst, size_t sz) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile4 ? real_ReadFile4(h, off, dst, sz) : NN_FS_INVALID_ARG;
    u64 tid = 0;
    svcGetThreadId(&tid, CUR_THREAD_HANDLE);
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    char fname[64];
    bool is_aov = false;
    trace_read_begin(f, tid, caller, off, sz, fname, sizeof(fname), &is_aov);
    size_t got = 0;
    u32 rc = f->is_raw ? raw_file_read_loop(&f->raw_file, off, dst, sz, &got)
                       : nupReadFile(g_nup, f->file_idx, off, dst, sz, &got);
    trace_read_result("ReadFile4", tid, caller, fname, is_aov, off, dst, sz, got, rc);
    return rc;
}

static u32 hook_WriteFile(NnFileHandle h, s64 off, const void* src, size_t sz, const void* opt) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_WriteFile ? real_WriteFile(h, off, src, sz, opt) : NN_FS_INVALID_ARG;
    if (!f->is_raw || !f->is_rw)
        return NN_FS_UNSUPPORTED_OPERATION;
    const u32 wopt = opt ? (*(const u32*)opt) : FsWriteOption_None;
    return raw_file_write_loop(&f->raw_file, off, src, sz, wopt);
}

static u32 hook_FlushFile(NnFileHandle h) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_FlushFile ? real_FlushFile(h) : NN_FS_INVALID_ARG;
    if (!f->is_raw || !f->is_rw)
        return 0;
    return nupRawFileFlush(&f->raw_file);
}

static u32 hook_SetFileSize(NnFileHandle h, s64 size) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_SetFileSize ? real_SetFileSize(h, size) : NN_FS_INVALID_ARG;
    if (!f->is_raw || !f->is_rw)
        return NN_FS_UNSUPPORTED_OPERATION;
    Result rc = nupRawFileSetSize(&f->raw_file, size);
    if (R_SUCCEEDED(rc))
        f->raw_size = size;
    return rc;
}

static u32 hook_GetFileSize(s64* out_size, NnFileHandle h) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_GetFileSize ? real_GetFileSize(out_size, h) : NN_FS_INVALID_ARG;
    if (f->is_raw && f->is_rw) {
        s64 sz = 0;
        Result rc = nupRawFileGetSize(&f->raw_file, &sz);
        if (R_SUCCEEDED(rc) && out_size)
            *out_size = sz;
        return rc;
    }
    if (out_size)
        *out_size = f->is_raw ? f->raw_size : (s64)g_nup->files[f->file_idx].size;
    return 0;
}

static int hook_GetFileOpenMode(NnFileHandle h) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_GetFileOpenMode ? real_GetFileOpenMode(h) : 0;
    return f->open_mode;
}

static void hook_CloseFile(NnFileHandle h) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f)) {
        if (real_CloseFile) real_CloseFile(h);
        return;
    }
    char fname[64];
    const bool has_name = get_nup_filename(f, fname, sizeof(fname));
    const bool is_aov = has_name && ends_with_aov(fname);
    if (is_aov || (g_post_aov_active && g_post_aov_logs < 128)) {
        if (!is_aov) __atomic_fetch_add(&g_post_aov_logs, 1, __ATOMIC_RELAXED);
        u64 tid = 0;
        svcGetThreadId(&tid, CUR_THREAD_HANDLE);
        const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
        nupLogBufferedf("[close] tid=%llu caller=0x%llx %s\n",
                        (unsigned long long)tid, (unsigned long long)caller,
                        has_name ? fname : "(raw)");
        if (is_aov && strcmp(fname, "Worm.aov") == 0) {
            g_aov_tid = tid;
            __atomic_store_n(&g_post_aov_active, 1, __ATOMIC_RELEASE);
            nupLogFlush();
        }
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
    if (g_open_file_count > 0)
        __atomic_fetch_sub(&g_open_file_count, 1, __ATOMIC_RELAXED);
    if (do_close)
        serviceClose(&to_close.s);
}

static u32 hook_CreateFile3(const char* path, s64 size, int option) {
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m)
        return real_CreateFile3 ? real_CreateFile3(path, size, option) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW)
        return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    Result rc = nupRawFsCreateFile(g_sd, sd_path, size, (u32)option);
    nupLogf("hook CreateFile('%s', size=%lld) -> 0x%x\n", path, (long long)size, rc);
    return rc;
}

static u32 hook_CreateFile2(const char* path, s64 size) {
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m)
        return real_CreateFile2 ? real_CreateFile2(path, size) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW)
        return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    Result rc = nupRawFsCreateFile(g_sd, sd_path, size, 0);
    nupLogf("hook CreateFile('%s', size=%lld) -> 0x%x\n", path, (long long)size, rc);
    return rc;
}

static u32 hook_CreateAndWriteFileAtOnce(const char* path, const void* src, size_t sz) {
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m)
        return real_CreateAndWriteFileAtOnce ? real_CreateAndWriteFileAtOnce(path, src, sz) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW)
        return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    Result rc = nupRawFsCreateFile(g_sd, sd_path, (s64)sz, 0);
    if (R_FAILED(rc))
        return rc;
    FsFile rf = {};
    rc = nupRawFsOpenFile(g_sd, sd_path, FsOpenMode_Write, &rf);
    if (R_FAILED(rc))
        return rc;
    rc = raw_file_write_loop(&rf, 0, src, sz, FsWriteOption_Flush);
    serviceClose(&rf.s);
    return rc;
}

static u32 hook_DeleteFile(const char* path) {
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m)
        return real_DeleteFile ? real_DeleteFile(path) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW)
        return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    return nupRawFsDeleteFile(g_sd, sd_path);
}

static u32 hook_RenameFile(const char* cur_path, const char* new_path) {
    const char* rel1 = NULL;
    const char* rel2 = NULL;
    const VfsMount* m1 = match_vfs_mount(cur_path, &rel1);
    const VfsMount* m2 = match_vfs_mount(new_path, &rel2);
    if (!m1 && !m2)
        return real_RenameFile ? real_RenameFile(cur_path, new_path) : NN_FS_PATH_NOT_FOUND;
    if (!m1 || !m2 || m1->kind != MOUNT_SD_RW || m2->kind != MOUNT_SD_RW)
        return NN_FS_UNSUPPORTED_OPERATION;
    char p1[FS_MAX_PATH], p2[FS_MAX_PATH];
    format_sd_subpath(m1->sd_root, rel1, p1, sizeof(p1));
    format_sd_subpath(m2->sd_root, rel2, p2, sizeof(p2));
    return nupRawFsRenameFile(g_sd, p1, p2);
}

static u32 hook_CreateDirectory(const char* path) {
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m)
        return real_CreateDirectory ? real_CreateDirectory(path) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW)
        return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    return nupRawFsCreateDir(g_sd, sd_path);
}

static u32 hook_DeleteDirectory(const char* path) {
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m)
        return real_DeleteDirectory ? real_DeleteDirectory(path) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW)
        return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    return nupRawFsDeleteDir(g_sd, sd_path);
}

static u32 hook_DeleteDirectoryRec(const char* path) {
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m)
        return real_DeleteDirectoryRec ? real_DeleteDirectoryRec(path) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW)
        return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    return nupRawFsDeleteDirRec(g_sd, sd_path);
}

static u32 hook_CleanDirectoryRec(const char* path) {
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m)
        return real_CleanDirectoryRec ? real_CleanDirectoryRec(path) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW)
        return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    return nupRawFsCleanDirRec(g_sd, sd_path);
}

static u32 hook_RenameDirectory(const char* cur_path, const char* new_path) {
    const char* rel1 = NULL;
    const char* rel2 = NULL;
    const VfsMount* m1 = match_vfs_mount(cur_path, &rel1);
    const VfsMount* m2 = match_vfs_mount(new_path, &rel2);
    if (!m1 && !m2)
        return real_RenameDirectory ? real_RenameDirectory(cur_path, new_path) : NN_FS_PATH_NOT_FOUND;
    if (!m1 || !m2 || m1->kind != MOUNT_SD_RW || m2->kind != MOUNT_SD_RW)
        return NN_FS_UNSUPPORTED_OPERATION;
    char p1[FS_MAX_PATH], p2[FS_MAX_PATH];
    format_sd_subpath(m1->sd_root, rel1, p1, sizeof(p1));
    format_sd_subpath(m2->sd_root, rel2, p2, sizeof(p2));
    return nupRawFsRenameDir(g_sd, p1, p2);
}

static u32 hook_GetFreeSpaceSize(s64* out_size, const char* path) {
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m)
        return real_GetFreeSpaceSize ? real_GetFreeSpaceSize(out_size, path) : NN_FS_PATH_NOT_FOUND;
    if (m->kind == MOUNT_SD_RW) {
        char sd_path[FS_MAX_PATH];
        format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
        return nupRawFsGetFreeSpace(g_sd, sd_path, out_size);
    }
    if (out_size) *out_size = 0;
    return 0;
}

static u32 hook_GetTotalSpaceSize(s64* out_size, const char* path) {
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m)
        return real_GetTotalSpaceSize ? real_GetTotalSpaceSize(out_size, path) : NN_FS_PATH_NOT_FOUND;
    if (m->kind == MOUNT_SD_RW) {
        char sd_path[FS_MAX_PATH];
        format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
        return nupRawFsGetTotalSpace(g_sd, sd_path, out_size);
    }
    if (out_size) *out_size = 0;
    return 0;
}

static u32 hook_Commit1(const char* name) {
    if (is_mount_name_ours(name)) {
        if (g_sd) nupRawFsCommit(g_sd);
        nupLogf("hook Commit('%s') -> SD OK\n", name);
        return 0;
    }
    return real_Commit1 ? real_Commit1(name) : 0;
}

static u32 hook_Commit2(const char* name, const void* opt) {
    if (is_mount_name_ours(name)) {
        if (g_sd) nupRawFsCommit(g_sd);
        nupLogf("hook Commit('%s', opt) -> SD OK\n", name);
        return 0;
    }
    return real_Commit2 ? real_Commit2(name, opt) : 0;
}

static u32 hook_CommitMulti(const char* const* names, int count) {
    bool any_ours = false;
    bool any_real = false;
    for (int i = 0; i < count; i++) {
        if (names && is_mount_name_ours(names[i])) any_ours = true;
        else any_real = true;
    }
    if (any_ours && g_sd)
        nupRawFsCommit(g_sd);
    if (any_real && real_CommitMulti)
        return real_CommitMulti(names, count);
    return 0;
}

static u32 hook_CommitSaveData(const char* name) {
    if (is_mount_name_ours(name)) {
        if (g_sd) nupRawFsCommit(g_sd);
        nupLogf("hook CommitSaveData('%s') -> SD OK\n", name);
        return 0;
    }
    return real_CommitSaveData ? real_CommitSaveData(name) : 0;
}

static u32 hook_OpenDirectory(NnDirHandle* out, const char* path, int mode) {
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m) {
        u32 rc = real_OpenDirectory ? real_OpenDirectory(out, path, mode) : NN_FS_PATH_NOT_FOUND;
        nupLogf("hook OpenDirectory(real '%s') -> 0x%x\n", path ? path : "(null)", rc);
        return rc;
    }
    if (m->kind == MOUNT_SD_RO || m->kind == MOUNT_SD_RW) {
        char sd_path[FS_MAX_PATH];
        if (m->kind == MOUNT_SD_RO)
            resolve_mount_sd_path_read(m, rel, sd_path, sizeof(sd_path));
        else
            format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
        FsDir rd = {};
        Result rc = nupRawFsOpenDir(g_sd, sd_path, (u32)mode, &rd);
        if (R_FAILED(rc)) {
            nupLogf("hook OpenDirectory(sd '%s') -> 0x%x\n", path, rc);
            return rc;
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
                    nupLogf("hook OpenDirectory(sd '%s') -> OK\n", path);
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
    if (!nupLookupInDir(g_nup, m->nup_root_dir, rel, &is_dir, &idx) || !is_dir) {
        nupLogf("hook OpenDirectory(rom '%s') -> NOT FOUND\n", path);
        return NN_FS_PATH_NOT_FOUND;
    }
    nupSpinLock(&g_handle_lock);
    for (int i = 0; i < MAX_OPEN_DIRS; i++) {
        if (!g_dirs[i].in_use) {
            g_dirs[i].in_use = true;
            g_dirs[i].is_raw = false;
            g_dirs[i].eof_logged = false;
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
    if (dir->cursor >= d->child_count && !dir->eof_logged) {
        dir->eof_logged = true;
        u64 tid = 0;
        svcGetThreadId(&tid, CUR_THREAD_HANDLE);
        const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
        const char* dname = (d->name_len > 0 && d->name_off + d->name_len <= g_nup->str_size)
                            ? (g_nup->strings + d->name_off) : "";
        const int dlen = (int)(d->name_len < 64 ? d->name_len : 64);
        nupLogBufferedf("[dir-eof] tid=%llu caller=0x%llx dir='%.*s' children=%u written=%lld\n",
                        (unsigned long long)tid, (unsigned long long)caller,
                        dlen, dname, d->child_count, (long long)written);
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
    {
        u64 tid = 0;
        svcGetThreadId(&tid, CUR_THREAD_HANDLE);
        const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
        const char* dname = "";
        int dlen = 0;
        if (!dir->is_raw && g_nup && dir->dir_idx < g_nup->dir_count) {
            const NupDirEntry* d = &g_nup->dirs[dir->dir_idx];
            if (d->name_len > 0 && d->name_off + d->name_len <= g_nup->str_size) {
                dname = g_nup->strings + d->name_off;
                dlen = (int)(d->name_len < 64 ? d->name_len : 64);
            }
        }
        nupLogBufferedf("[dir-close] tid=%llu caller=0x%llx dir='%.*s' dir_idx=%u cursor=%u raw=%d\n",
                        (unsigned long long)tid, (unsigned long long)caller,
                        dlen, dname, dir->dir_idx, dir->cursor, dir->is_raw ? 1 : 0);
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
    if (do_close)
        serviceClose(&to_close.s);
}

// --- Service Manager & Memory hooks ---

static u32 hook_GetServiceHandle(u32* out_handle, const char* name, size_t name_len) {
    char buf[9] = {};
    if (name && name_len && name_len <= 8)
        memcpy(buf, name, name_len);
    if (strcmp(buf, "nvdrv") == 0 && g_preopened_nv != INVALID_HANDLE) {
        Handle h = g_preopened_nv;
        g_preopened_nv = INVALID_HANDLE;
        nupLogf("hook GetServiceHandle('nvdrv') -> GSV delegated nvservices OK (h=0x%x)\n", h);
        if (out_handle) *out_handle = h;
        return 0;
    }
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
    nupLogf("hook GetServiceHandle('%s') real=0x%x -> trying HEN proxy...\n", buf, rc);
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
        u64* q = (u64*)out;
        const u64 orig_avail = q[0];
        // Only clamp Switch 1 titles (01...) to 3 GiB; Switch 2 native titles (04...) need the full ~9 GiB!
        if ((g_title_id >> 56) == 0x01 && q[0] > 0xC0000000ULL)
            q[0] = 0xC0000000ULL;
        nupLogf("hook QueryMemoryInfo: avail=0x%llx (raw=0x%llx) used=0x%llx heap=0x%llx\n",
                (unsigned long long)q[0], (unsigned long long)orig_avail,
                (unsigned long long)q[1], (unsigned long long)q[2]);
    }
}

static bool hook_IsVamEnabled(void) {
    const bool r = real_IsVamEnabled ? real_IsVamEnabled() : false;
    nupLogf("hook IsVirtualAddressMemoryEnabled() -> %d\n", r ? 1 : 0);
    return r;
}

static u32 g_alloc_pages_logs = 0;
static u32 g_alloc_pages_count = 0;
static u32 g_post_cap_logs = 0;
static u32 g_free_pages_logs = 0;
static bool g_in_nninit_startup = false;
static bool g_probe_capped = false;

static u32 hook_AllocAddrRegion(u64* out_addr, size_t size) {
    u64 s0 = 0, st = 0, s1 = 0;
    svcGetInfo(&st, InfoType_SystemResourceSizeTotal, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&s0, InfoType_SystemResourceSizeUsed, CUR_PROCESS_HANDLE, 0);
    const u32 rc = real_AllocAddrRegion ? real_AllocAddrRegion(out_addr, size) : MAKERESULT(3, 102);
    svcGetInfo(&s1, InfoType_SystemResourceSizeUsed, CUR_PROCESS_HANDLE, 0);
    nupLogf("hook AllocateAddressRegion(size=0x%zx) -> 0x%x addr=0x%llx (sysres: 0x%llx -> 0x%llx / 0x%llx)\n",
            size, rc, (unsigned long long)(out_addr ? *out_addr : 0),
            (unsigned long long)s0, (unsigned long long)s1, (unsigned long long)st);
    return rc;
}

static u32 hook_AllocMemPages(u64 addr, size_t size) {
    // During nninitStartup, XCX probes RAM in 1 MiB steps until 0x1203 (OutOfResource).
    // Fail that probe ONCE at 3 GiB (3072 x 1 MiB, matching Switch 1 RAM) so ~9.75 MiB
    // of the host's 16 MiB SystemResourceSize remains free, then pass all follow-up calls through.
    if ((g_title_id >> 56) == 0x01 && g_in_nninit_startup && !g_probe_capped && size == 0x100000 && g_alloc_pages_count >= 3072) {
        g_probe_capped = true;
        u64 sys_tot = 0, sys_used = 0;
        svcGetInfo(&sys_tot, InfoType_SystemResourceSizeTotal, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&sys_used, InfoType_SystemResourceSizeUsed, CUR_PROCESS_HANDLE, 0);
        nupLogf("hook AllocateMemoryPages(addr=0x%llx, size=0x%zx) -> CAPPED ONCE 0x1203 (calls=%u sysres=0x%llx/0x%llx)\n",
                (unsigned long long)addr, size, g_alloc_pages_count,
                (unsigned long long)sys_used, (unsigned long long)sys_tot);
        return 0x1203;
    }

    const u32 rc = real_AllocMemPages ? real_AllocMemPages(addr, size) : MAKERESULT(3, 102);
    g_alloc_pages_count++;
    if (R_FAILED(rc)) {
        u64 sys_tot = 0, sys_used = 0;
        svcGetInfo(&sys_tot, InfoType_SystemResourceSizeTotal, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&sys_used, InfoType_SystemResourceSizeUsed, CUR_PROCESS_HANDLE, 0);
        nupLogf("hook AllocateMemoryPages(addr=0x%llx, size=0x%zx) -> FAILED 0x%x (calls=%u sysres=0x%llx/0x%llx)\n",
                (unsigned long long)addr, size, rc, g_alloc_pages_count,
                (unsigned long long)sys_used, (unsigned long long)sys_tot);
    } else if ((g_probe_capped && g_post_cap_logs < 16) ||
               size >= 0x1000000 || g_alloc_pages_logs < 6 || (g_alloc_pages_count % 512) == 0) {
        if (g_probe_capped) g_post_cap_logs++;
        else g_alloc_pages_logs++;
        u64 sys_tot = 0, sys_used = 0;
        svcGetInfo(&sys_tot, InfoType_SystemResourceSizeTotal, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&sys_used, InfoType_SystemResourceSizeUsed, CUR_PROCESS_HANDLE, 0);
        nupLogf("hook AllocateMemoryPages #%u(addr=0x%llx, size=0x%zx) -> 0x%x (sysres=0x%llx/0x%llx)\n",
                g_alloc_pages_count, (unsigned long long)addr, size, rc,
                (unsigned long long)sys_used, (unsigned long long)sys_tot);
    }
    return rc;
}

static u32 hook_FreeMemPages(u64 addr, size_t size) {
    const u32 rc = real_FreeMemPages ? real_FreeMemPages(addr, size) : MAKERESULT(3, 102);
    if (R_FAILED(rc) || size >= 0x1000000 || g_free_pages_logs < 8) {
        g_free_pages_logs++;
        u64 sys_tot = 0, sys_used = 0;
        svcGetInfo(&sys_tot, InfoType_SystemResourceSizeTotal, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&sys_used, InfoType_SystemResourceSizeUsed, CUR_PROCESS_HANDLE, 0);
        nupLogf("hook FreeMemoryPages(addr=0x%llx, size=0x%zx) -> 0x%x (sysres=0x%llx/0x%llx)\n",
                (unsigned long long)addr, size, rc,
                (unsigned long long)sys_used, (unsigned long long)sys_tot);
    }
    return rc;
}

static void hook_ViInitialize(void) {
    nupLogf("hook nn::vi::Initialize()\n");
    if (real_ViInitialize) real_ViInitialize();
    nupLogf("hook nn::vi::Initialize() -> returned\n");
}

static u32 hook_ViOpenDefaultDisplay(void** out) {
    u32 rc = real_ViOpenDefaultDisplay ? real_ViOpenDefaultDisplay(out) : MAKERESULT(Module_Libnx, LibnxError_NotFound);
    nupLogf("hook nn::vi::OpenDefaultDisplay() -> 0x%x\n", rc);
    return rc;
}

static u32 hook_ViCreateLayer(void** out, void* disp) {
    u32 rc = real_ViCreateLayer ? real_ViCreateLayer(out, disp) : MAKERESULT(Module_Libnx, LibnxError_NotFound);
    nupLogf("hook nn::vi::CreateLayer() -> 0x%x\n", rc);
    return rc;
}

static void* hook_NvnBootstrapLoader(const char* name) {
    void* r = real_NvnBootstrapLoader ? real_NvnBootstrapLoader(name) : NULL;
    nupLogf("hook nvnBootstrapLoader('%s') -> %p\n", name ? name : "", r);
    return r;
}

// --- Boot lifecycle trace hooks ---

static void log_used_mem(const char* tag) {
    u64 used = 0, sys_tot = 0, sys_used = 0;
    svcGetInfo(&used, InfoType_UsedMemorySize, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&sys_tot, InfoType_SystemResourceSizeTotal, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&sys_used, InfoType_SystemResourceSizeUsed, CUR_PROCESS_HANDLE, 0);
    nupLogf("[mem] %s: used=0x%llx sysres=0x%llx/0x%llx\n",
            tag, (unsigned long long)used,
            (unsigned long long)sys_used, (unsigned long long)sys_tot);
}

static void hook_init_libc1(void) {
    nupLogf("[6/6] entering _init_libc1 @ %p\n", (void*)real_init_libc1);
    if (real_init_libc1) real_init_libc1();
    nupLogf("[6/6] _init_libc1 returned\n");
    log_used_mem("after _init_libc1");
}

static void hook_init_sdk_mod(void) {
    nupLogf("[6/6] entering nninitInitializeSdkModule @ %p\n", (void*)real_init_sdk_mod);
    if (real_init_sdk_mod) real_init_sdk_mod();
    nupLogf("[6/6] nninitInitializeSdkModule returned\n");
    log_used_mem("after nninitInitializeSdkModule");
}

static void hook_nninitStartup(void) {
    nupOnBeforeNninitStartup();
    nupLogf("[6/6] entering nninitStartup @ %p\n", (void*)real_nninitStartup);
    g_in_nninit_startup = true;
    g_probe_capped = false;
    g_alloc_pages_count = 0;
    g_post_cap_logs = 0;
    if (real_nninitStartup) real_nninitStartup();
    g_in_nninit_startup = false;
    nupLogf("[6/6] nninitStartup returned!\n");
    log_used_mem("after nninitStartup");
}

static void log_stack_mem(const void* stack, size_t stack_sz) {
    MemoryInfo mi = {};
    u32 pi = 0;
    Result qrc = svcQueryMemory(&mi, &pi, (u64)(uintptr_t)stack);
    nupLogf("  stack=%p sz=0x%zx mem(rc=0x%x base=0x%llx sz=0x%llx type=%u attr=0x%x perm=0x%x)\n",
            stack, stack_sz, qrc, (unsigned long long)mi.addr, (unsigned long long)mi.size,
            mi.type, mi.attr, mi.perm);
}

static u32 hook_CreateThread6(void* thread, void (*fn)(void*), void* arg, void* stack, size_t stack_sz, int prio) {
    if (g_create_thread_logs < 32) {
        g_create_thread_logs++;
        nupLogf("hook CreateThread6(t=%p fn=%p prio=%d stack=%p sz=0x%zx)\n",
                thread, (void*)fn, prio, stack, stack_sz);
        log_stack_mem(stack, stack_sz);
    }
    const u32 rc = real_CreateThread6 ? real_CreateThread6(thread, fn, arg, stack, stack_sz, prio) : MAKERESULT(3, 102);
    if (R_SUCCEEDED(rc))
        nupRecordWorkerThread(thread, (void*)fn);
    else
        nupLogf("hook CreateThread6(t=%p) -> FAILED 0x%x\n", thread, rc);
    return rc;
}

static u32 hook_CreateThread7(void* thread, void (*fn)(void*), void* arg, void* stack, size_t stack_sz, int prio, int core) {
    if (g_create_thread_logs < 32) {
        g_create_thread_logs++;
        u64 sys_tot = 0, sys_used = 0;
        svcGetInfo(&sys_tot, InfoType_SystemResourceSizeTotal, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&sys_used, InfoType_SystemResourceSizeUsed, CUR_PROCESS_HANDLE, 0);
        nupLogf("hook CreateThread7(t=%p fn=%p prio=%d core=%d stack=%p sz=0x%zx sysres=0x%llx/0x%llx)\n",
                thread, (void*)fn, prio, core, stack, stack_sz,
                (unsigned long long)sys_used, (unsigned long long)sys_tot);
        log_stack_mem(stack, stack_sz);
    }
    const u32 rc = real_CreateThread7 ? real_CreateThread7(thread, fn, arg, stack, stack_sz, prio, core) : MAKERESULT(3, 102);
    if (R_SUCCEEDED(rc))
        nupRecordWorkerThread(thread, (void*)fn);
    else
        nupLogf("hook CreateThread7(t=%p) -> FAILED 0x%x\n", thread, rc);
    return rc;
}

static bool hook_MapAliasStack(const void* self, void** out_stack, const void* stack, size_t stack_sz) {
    const bool ok = real_MapAliasStack ? real_MapAliasStack(self, out_stack, stack, stack_sz) : false;
    if (!ok) {
        u64 sr_addr = 0, sr_sz = 0, used = 0, tot = 0, sys_tot = 0, sys_used = 0;
        svcGetInfo(&sr_addr, InfoType_StackRegionAddress, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&sr_sz, InfoType_StackRegionSize, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&used, InfoType_UsedMemorySize, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&tot, InfoType_TotalMemorySize, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&sys_tot, InfoType_SystemResourceSizeTotal, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&sys_used, InfoType_SystemResourceSizeUsed, CUR_PROCESS_HANDLE, 0);
        nupLogf("hook MapAliasStack(stack=%p sz=0x%zx) -> FAILED! sr=[0x%llx+0x%llx] used=0x%llx/0x%llx sysres=0x%llx/0x%llx\n",
                stack, stack_sz, (unsigned long long)sr_addr, (unsigned long long)sr_sz,
                (unsigned long long)used, (unsigned long long)tot,
                (unsigned long long)sys_used, (unsigned long long)sys_tot);
        log_stack_mem(stack, stack_sz);

        // Probe svcMapMemory strictly inside [sr_addr, sr_addr + sr_sz)
        u64 cur = sr_addr;
        const u64 end = sr_addr + sr_sz;
        for (int i = 0; i < 64 && cur < end; i++) {
            MemoryInfo mi = {};
            u32 pi = 0;
            if (R_FAILED(svcQueryMemory(&mi, &pi, cur)) || !mi.size)
                break;
            u64 lo = mi.addr < sr_addr ? sr_addr : mi.addr;
            u64 hi = (mi.addr + mi.size) > end ? end : (mi.addr + mi.size);
            if (mi.type == MemType_Unmapped && hi > lo && (hi - lo) >= stack_sz + 0x20000) {
                const u64 probe_dst = (lo + 0x10000ULL + 0xffffULL) & ~0xffffULL;
                if (probe_dst >= sr_addr && probe_dst + stack_sz <= end) {
                    const Result mrc = svcMapMemory((void*)(uintptr_t)probe_dst, (void*)(uintptr_t)stack, stack_sz);
                    nupLogf("  probe svcMapMemory(dst=0x%llx, src=%p, sz=0x%zx) -> rc=0x%x\n",
                            (unsigned long long)probe_dst, stack, stack_sz, mrc);
                    if (R_SUCCEEDED(mrc)) {
                        if (out_stack) *out_stack = (void*)(uintptr_t)probe_dst;
                        nupLogf("  -> recovered MapAliasStack with dst=0x%llx!\n", (unsigned long long)probe_dst);
                        return true;
                    }
                    break;
                }
            }
            cur = mi.addr + mi.size;
        }
    }
    return ok;
}

static u32 g_set_thread_name_logs = 0;

static void hook_SetThreadName(void* thread, const char* name) {
    nupRecordWorkerThreadName(thread, name);
    if (g_set_thread_name_logs < 48) {
        g_set_thread_name_logs++;
        nupLogf("hook SetThreadName(t=%p, '%s')\n", thread, name ? name : "(null)");
    }
    if (real_SetThreadName) real_SetThreadName(thread, name);
}

static void hook_SetThreadNamePtr(void* thread, const char* name) {
    nupRecordWorkerThreadName(thread, name);
    if (g_set_thread_name_logs < 48) {
        g_set_thread_name_logs++;
        nupLogf("hook SetThreadNamePointer(t=%p, '%s')\n", thread, name ? name : "(null)");
    }
    if (real_SetThreadNamePtr) real_SetThreadNamePtr(thread, name);
}

static void hook_nnMain(void) {
    log_used_mem("before nnMain");
    nupOnBeforeNnMain();
    nupLogf("[6/6] entering nnMain @ %p\n", (void*)real_nnMain);
    if (real_nnMain) real_nnMain();
    nupLogf("[6/6] nnMain returned!\n");
}

static void hook_AbortImpl0(void) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    nupLogBacktrace("nn::diag::detail::AbortImpl()", caller, 0, 0);
    if (real_AbortImpl0) real_AbortImpl0();
}

static void hook_AbortImplRes(const u32* res) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    const u32 val = res ? *res : 0;
    nupLogBacktrace("nn::diag::detail::AbortImpl(Result)", caller, val, (u64)(uintptr_t)res);
    if (real_AbortImplRes) real_AbortImplRes(res);
}

static void hook_StdTerminate(void) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    nupLogBacktrace("std::terminate()", caller, 0, 0);
    if (real_StdTerminate) real_StdTerminate();
}

static void hook_AssertFail(const char* expr, const char* file, int line, const char* func) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    nupLogf("!!! __assert_fail: expr='%s' file='%s':%d func='%s'\n",
            expr ? expr : "?", file ? file : "?", line, func ? func : "?");
    nupLogBacktrace("__assert_fail", caller, (u64)line, 0);
    if (real_AssertFail) real_AssertFail(expr, file, line, func);
}

static void hook_LibcppVerboseAbort(const char* fmt, ...) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    nupLogf("!!! __libcpp_verbose_abort: fmt='%s'\n", fmt ? fmt : "?");
    nupLogBacktrace("__libcpp_verbose_abort", caller, 0, 0);
    if (real_LibcppVerboseAbort) real_LibcppVerboseAbort(fmt);
}

static void hook_ThrowSystemError(int ev, const char* what) {
    const u64 caller = (u64)(uintptr_t)__builtin_return_address(0);
    nupLogf("!!! __throw_system_error: ev=%d what='%s'\n", ev, what ? what : "?");
    nupLogBacktrace("__throw_system_error", caller, (u64)ev, 0);
    if (real_ThrowSystemError) real_ThrowSystemError(ev, what);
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
    // RomFS mount / query
    HOOK_ONLY("_ZN2nn2fs22QueryMountRomCacheSizeEPm", hook_QueryMountRomCacheSize1);
    HOOK_ONLY("_ZN2nn2fs22QueryMountRomCacheSizeEPmNS_13ApplicationIdE", hook_QueryMountRomCacheSizeAppId);
    HOOK_ONLY("_ZN2nn2fs22QueryMountRomCacheSizeEPmi", hook_QueryMountRomCacheSizeIdx);
    HOOK_ONLY("_ZN2nn2fs8MountRomEPKc", hook_MountRom1);
    HOOK_ONLY("_ZN2nn2fs8MountRomEPKcPvm", hook_MountRom3);
    HOOK_ONLY("_ZN2nn2fs8MountRomEPKcNS_13ApplicationIdEPvm", hook_MountRomAppId);
    HOOK_ONLY("_ZN2nn2fs8MountRomEPKciPvm", hook_MountRomIdx);
    HOOK_ONLY("_ZN2nn2fs11CanMountRomENS_13ApplicationIdE", hook_CanMountRom);
    HOOK_SYM("_ZN2nn2fs7UnmountEPKc", hook_Unmount, real_Unmount);
    HOOK_SYM("_ZN2nn2fs9IsMountedEPKc", hook_IsMounted, real_IsMounted);
    HOOK_SYM("_ZN2nn2fs13IsPathMountedEPKc", hook_IsPathMounted, real_IsPathMounted);

    // Save / DeviceSave / Cache / Temp / BCAT -> SD card
    HOOK_ONLY("_ZN2nn2fs13MountSaveDataEPKcRKNS_7account3UidE", hook_MountSaveDataUid);
    HOOK_ONLY("_ZN2nn2fs13MountSaveDataEPKcNS0_6UserIdE", hook_MountSaveDataUserId);
    HOOK_ONLY("_ZN2nn2fs13MountSaveDataEPKcNS_13ApplicationIdERKNS_7account3UidE", hook_MountSaveDataAppUid);
    HOOK_ONLY("_ZN2nn2fs13MountSaveDataEPKcNS_3ncm13ApplicationIdENS0_6UserIdE", hook_MountSaveDataAppUserId);
    HOOK_ONLY("_ZN2nn2fs21MountSaveDataReadOnlyEPKcNS_13ApplicationIdERKNS_7account3UidE", hook_MountSaveDataReadOnlyUid);
    HOOK_ONLY("_ZN2nn2fs21MountSaveDataReadOnlyEPKcNS_3ncm13ApplicationIdENS0_6UserIdE", hook_MountSaveDataReadOnlyUserId);
    HOOK_ONLY("_ZN2nn2fs21MountSaveDataForDebugEPKc", hook_MountSaveDataForDebug);
    HOOK_ONLY("_ZN2nn2fs14EnsureSaveDataERKNS_7account3UidE", hook_EnsureSaveData);
    HOOK_ONLY("_ZN2nn2fs18IsSaveDataExistingERKNS_7account3UidE", hook_IsSaveDataExistingUid);
    HOOK_ONLY("_ZN2nn2fs18IsSaveDataExistingENS_13ApplicationIdERKNS_7account3UidE", hook_IsSaveDataExistingAppUid);
    HOOK_ONLY("_ZN2nn2fs18IsSaveDataExistingEPbRKNS_7account3UidE", hook_IsSaveDataExistingOutUid);
    HOOK_ONLY("_ZN2nn2fs18IsSaveDataExistingEPbNS_13ApplicationIdERKNS_7account3UidE", hook_IsSaveDataExistingOutAppUid);
    HOOK_ONLY("_ZN2nn2fs19MountDeviceSaveDataEPKc", hook_MountDeviceSaveData1);
    HOOK_ONLY("_ZN2nn2fs19MountDeviceSaveDataEPKcNS_13ApplicationIdE", hook_MountDeviceSaveDataApp);
    HOOK_ONLY("_ZN2nn2fs19MountDeviceSaveDataEPKcNS_3ncm13ApplicationIdE", hook_MountDeviceSaveDataApp);
    HOOK_ONLY("_ZN2nn2fs24IsDeviceSaveDataExistingENS_13ApplicationIdE", hook_IsDeviceSaveDataExisting);
    HOOK_ONLY("_ZN2nn2fs17MountCacheStorageEPKc", hook_MountCacheStorage1);
    HOOK_ONLY("_ZN2nn2fs17MountCacheStorageEPKci", hook_MountCacheStorageIdx);
    HOOK_ONLY("_ZN2nn2fs17MountCacheStorageEPKcNS_3ncm13ApplicationIdE", hook_MountCacheStorageApp);
    HOOK_ONLY("_ZN2nn2fs17MountCacheStorageEPKcNS_3ncm13ApplicationIdEi", hook_MountCacheStorageAppIdx);
    HOOK_ONLY("_ZN2nn2fs18CreateCacheStorageEill", hook_CreateCacheStorageIdx);
    HOOK_ONLY("_ZN2nn2fs18DeleteCacheStorageEi", hook_DeleteCacheStorageIdx);
    HOOK_ONLY("_ZN2nn2fs21MountTemporaryStorageEPKc", hook_MountTemporaryStorage);
    HOOK_ONLY("_ZN2nn2fs17MountBcatSaveDataEPKcNS_3ncm13ApplicationIdE", hook_MountBcatSaveData);
    HOOK_ONLY("_ZN2nn2fs14ExtendSaveDataERKNS_7account3UidEll", hook_ExtendSaveData);
    HOOK_ONLY("_ZN2nn2fs20ExtendDeviceSaveDataEll", hook_ExtendDeviceSaveData);
    HOOK_ONLY("_ZN2nn2fs15GetSaveDataSizeEPlS1_RKNS_7account3UidE", hook_GetSaveDataSize);
    HOOK_ONLY("_ZN2nn2fs18GetSaveDataSizeMaxEPlS1_", hook_GetSaveDataSizeMax);
    HOOK_ONLY("_ZN2nn2fs21GetDeviceSaveDataSizeEPlS1_", hook_GetDeviceSaveDataSize1);
    HOOK_ONLY("_ZN2nn2fs21GetDeviceSaveDataSizeEPlS1_NS_13ApplicationIdE", hook_GetDeviceSaveDataSizeApp);
    HOOK_ONLY("_ZN2nn2fs24GetDeviceSaveDataSizeMaxEPlS1_", hook_GetSaveDataSizeMax);
    HOOK_ONLY("_ZN2nn2fs19GetCacheStorageSizeEPlS1_i", hook_GetCacheStorageSize);
    HOOK_ONLY("_ZN2nn2fs18GetCacheStorageMaxEPiPl", hook_GetCacheStorageMax);

    // DLC (nn::aoc + MountAddOnContent) -> SD card
    HOOK_ONLY("_ZN2nn3aoc17CountAddOnContentEv", hook_CountAddOnContent);
    HOOK_ONLY("_ZN2nn3aoc16ListAddOnContentEPiii", hook_ListAddOnContent);
    HOOK_ONLY("_ZN2nn3aoc21GetAddOnContentBaseIdEv", hook_GetAddOnContentBaseId);
    HOOK_ONLY("_ZN2nn3aoc19PrepareAddOnContentEi", hook_PrepareAddOnContent);
    HOOK_ONLY("_ZN2nn3aoc16UpdateCachedListEv", hook_AocNoopVoid);
    HOOK_ONLY("_ZN2nn3aoc28CheckAddOnContentMountStatusEv", hook_AocOkU32);
    HOOK_ONLY("_ZN2nn3aoc23NotifyMountAddOnContentENS_3ncm6DataIdE", hook_NotifyAocDataId);
    HOOK_ONLY("_ZN2nn3aoc25NotifyUnmountAddOnContentENS_3ncm6DataIdE", hook_NotifyAocDataId);
    HOOK_ONLY("_ZN2nn2fs31QueryMountAddOnContentCacheSizeEPmi", hook_QueryMountAddOnContentCacheSize);
    HOOK_ONLY("_ZN2nn2fs17MountAddOnContentEPKciPvm", hook_MountAddOnContent);

    // File & Directory I/O (Read + Write)
    HOOK_SYM("_ZN2nn2fs12GetEntryTypeEPNS0_18DirectoryEntryTypeEPKc", hook_GetEntryType, real_GetEntryType);
    HOOK_SYM("_ZN2nn2fs8OpenFileEPNS0_10FileHandleEPKci", hook_OpenFile, real_OpenFile);
    HOOK_SYM("_ZN2nn2fs8ReadFileENS0_10FileHandleElPvm", hook_ReadFile4, real_ReadFile4);
    HOOK_SYM("_ZN2nn2fs8ReadFileENS0_10FileHandleElPvmRKNS0_10ReadOptionE", hook_ReadFile5Opt, real_ReadFile5Opt);
    HOOK_SYM("_ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvm", hook_ReadFile5Out, real_ReadFile5Out);
    HOOK_SYM("_ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvmRKNS0_10ReadOptionE", hook_ReadFile6, real_ReadFile6);
    HOOK_SYM("_ZN2nn2fs14ReadFileAtOnceEPKcPvm", hook_ReadFileAtOnce, real_ReadFileAtOnce);
    HOOK_SYM("_ZN2nn2fs9WriteFileENS0_10FileHandleElPKvmRKNS0_11WriteOptionE", hook_WriteFile, real_WriteFile);
    HOOK_SYM("_ZN2nn2fs9FlushFileENS0_10FileHandleE", hook_FlushFile, real_FlushFile);
    HOOK_SYM("_ZN2nn2fs11SetFileSizeENS0_10FileHandleEl", hook_SetFileSize, real_SetFileSize);
    HOOK_SYM("_ZN2nn2fs11GetFileSizeEPlNS0_10FileHandleE", hook_GetFileSize, real_GetFileSize);
    HOOK_SYM("_ZN2nn2fs15GetFileOpenModeENS0_10FileHandleE", hook_GetFileOpenMode, real_GetFileOpenMode);
    HOOK_SYM("_ZN2nn2fs9CloseFileENS0_10FileHandleE", hook_CloseFile, real_CloseFile);
    HOOK_SYM("_ZN2nn2fs10CreateFileEPKcl", hook_CreateFile2, real_CreateFile2);
    HOOK_SYM("_ZN2nn2fs10CreateFileEPKcli", hook_CreateFile3, real_CreateFile3);
    HOOK_SYM("_ZN2nn2fs24CreateAndWriteFileAtOnceEPKcPKvm", hook_CreateAndWriteFileAtOnce, real_CreateAndWriteFileAtOnce);
    HOOK_SYM("_ZN2nn2fs10DeleteFileEPKc", hook_DeleteFile, real_DeleteFile);
    HOOK_SYM("_ZN2nn2fs10RenameFileEPKcS2_", hook_RenameFile, real_RenameFile);
    HOOK_SYM("_ZN2nn2fs15CreateDirectoryEPKc", hook_CreateDirectory, real_CreateDirectory);
    HOOK_SYM("_ZN2nn2fs15DeleteDirectoryEPKc", hook_DeleteDirectory, real_DeleteDirectory);
    HOOK_SYM("_ZN2nn2fs26DeleteDirectoryRecursivelyEPKc", hook_DeleteDirectoryRec, real_DeleteDirectoryRec);
    HOOK_SYM("_ZN2nn2fs25CleanDirectoryRecursivelyEPKc", hook_CleanDirectoryRec, real_CleanDirectoryRec);
    HOOK_SYM("_ZN2nn2fs15RenameDirectoryEPKcS2_", hook_RenameDirectory, real_RenameDirectory);
    HOOK_SYM("_ZN2nn2fs16GetFreeSpaceSizeEPlPKc", hook_GetFreeSpaceSize, real_GetFreeSpaceSize);
    HOOK_SYM("_ZN2nn2fs17GetTotalSpaceSizeEPlPKc", hook_GetTotalSpaceSize, real_GetTotalSpaceSize);
    HOOK_SYM("_ZN2nn2fs6CommitEPKc", hook_Commit1, real_Commit1);
    HOOK_SYM("_ZN2nn2fs6CommitEPKcRKNS0_12CommitOptionE", hook_Commit2, real_Commit2);
    HOOK_SYM("_ZN2nn2fs6CommitEPKPKci", hook_CommitMulti, real_CommitMulti);
    HOOK_SYM("_ZN2nn2fs14CommitSaveDataEPKc", hook_CommitSaveData, real_CommitSaveData);
    HOOK_SYM("_ZN2nn2fs13OpenDirectoryEPNS0_15DirectoryHandleEPKci", hook_OpenDirectory, real_OpenDirectory);
    HOOK_SYM("_ZN2nn2fs13ReadDirectoryEPlPNS0_14DirectoryEntryENS0_15DirectoryHandleEl", hook_ReadDirectory, real_ReadDirectory);
    HOOK_SYM("_ZN2nn2fs22GetDirectoryEntryCountEPlNS0_15DirectoryHandleE", hook_GetDirEntryCount, real_GetDirEntryCount);
    HOOK_SYM("_ZN2nn2fs14CloseDirectoryENS0_15DirectoryHandleE", hook_CloseDirectory, real_CloseDirectory);

    // Service manager, VI, NVN & memory
    HOOK_SYM("_ZN2nn2sm16GetServiceHandleEPNS_3svc6HandleEPKcm", hook_GetServiceHandle, real_GetServiceHandle);
    HOOK_SYM("_ZN2nn2vi10InitializeEv", hook_ViInitialize, real_ViInitialize);
    HOOK_SYM("_ZN2nn2vi18OpenDefaultDisplayEPPNS0_7DisplayE", hook_ViOpenDefaultDisplay, real_ViOpenDefaultDisplay);
    HOOK_SYM("_ZN2nn2vi11CreateLayerEPPNS0_5LayerEPNS0_7DisplayE", hook_ViCreateLayer, real_ViCreateLayer);
    HOOK_SYM("nvnBootstrapLoader", hook_NvnBootstrapLoader, real_NvnBootstrapLoader);
    HOOK_SYM("_ZN2nn2os17SetMemoryHeapSizeEm", hook_SetMemoryHeapSize, real_SetMemoryHeapSize);
    HOOK_SYM("_ZN2nn2os15QueryMemoryInfoEPNS0_10MemoryInfoE", hook_QueryMemoryInfo, real_QueryMemoryInfo);
    HOOK_SYM("_ZN2nn2os29IsVirtualAddressMemoryEnabledEv", hook_IsVamEnabled, real_IsVamEnabled);
    HOOK_SYM("_ZN2nn2os21AllocateAddressRegionEPmm", hook_AllocAddrRegion, real_AllocAddrRegion);
    HOOK_SYM("_ZN2nn2os19AllocateMemoryPagesEmm", hook_AllocMemPages, real_AllocMemPages);
    HOOK_SYM("_ZN2nn2os15FreeMemoryPagesEmm", hook_FreeMemPages, real_FreeMemPages);
    HOOK_SYM("_ZN2nn2os12CreateThreadEPNS0_10ThreadTypeEPFvPvES3_S3_mi", hook_CreateThread6, real_CreateThread6);
    HOOK_SYM("_ZN2nn2os12CreateThreadEPNS0_10ThreadTypeEPFvPvES3_S3_mii", hook_CreateThread7, real_CreateThread7);
    HOOK_SYM("_ZNK2nn2os6detail26ThreadManagerImplByHorizon13MapAliasStackEPPvPKvm", hook_MapAliasStack, real_MapAliasStack);
    HOOK_SYM("_ZN2nn2os13SetThreadNameEPNS0_10ThreadTypeEPKc", hook_SetThreadName, real_SetThreadName);
    HOOK_SYM("_ZN2nn2os20SetThreadNamePointerEPNS0_10ThreadTypeEPKc", hook_SetThreadNamePtr, real_SetThreadNamePtr);
    HOOK_ONLY("_ZN2nn2os19AllocateMemoryBlockEPmm", hook_AllocateMemoryBlock);
    HOOK_ONLY("_ZN2nn2os15FreeMemoryBlockEmm", hook_FreeMemoryBlock);

    // Boot & abort trace
    HOOK_SYM("_init_libc1", hook_init_libc1, real_init_libc1);
    HOOK_SYM("nninitInitializeSdkModule", hook_init_sdk_mod, real_init_sdk_mod);
    HOOK_SYM("nninitStartup", hook_nninitStartup, real_nninitStartup);
    HOOK_SYM("nnMain", hook_nnMain, real_nnMain);
    HOOK_SYM("_ZN2nn4diag6detail9AbortImplEv", hook_AbortImpl0, real_AbortImpl0);
    HOOK_SYM("_ZN2nn4diag6detail9AbortImplEPKNS_6ResultE", hook_AbortImplRes, real_AbortImplRes);
    HOOK_SYM("_ZSt9terminatev", hook_StdTerminate, real_StdTerminate);
    HOOK_SYM("__assert_fail", hook_AssertFail, real_AssertFail);
    HOOK_SYM("_ZNSt3__122__libcpp_verbose_abortEPKcz", hook_LibcppVerboseAbort, real_LibcppVerboseAbort);
    HOOK_SYM("_ZNSt3__120__throw_system_errorEiPKc", hook_ThrowSystemError, real_ThrowSystemError);
    return 0;
}
