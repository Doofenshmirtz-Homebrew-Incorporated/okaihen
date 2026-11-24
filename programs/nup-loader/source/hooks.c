// SPDX-License-Identifier: MIT
#include "hooks.h"
#include "log.h"

#include <string.h>

#define MAX_ROM_MOUNTS 4
#define MAX_OPEN_FILES 256
#define MAX_OPEN_DIRS  64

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
    u32 file_idx;
} OpenNupFile;

typedef struct {
    bool in_use;
    u32 dir_idx;
    u32 cursor;
    int mode;
} OpenNupDir;

static NupArchive* g_nup = NULL;
static Handle g_hen_sm = INVALID_HANDLE;
static char g_mounts[MAX_ROM_MOUNTS][32] = {};
static OpenNupFile g_files[MAX_OPEN_FILES] = {};
static OpenNupDir g_dirs[MAX_OPEN_DIRS] = {};
static Mutex g_handle_lock;

static u32 (*real_Unmount)(const char*) = NULL;
static u32 (*real_OpenFile)(NnFileHandle*, const char*, int) = NULL;
static u32 (*real_ReadFile4)(NnFileHandle, s64, void*, size_t) = NULL;
static u32 (*real_ReadFile5Opt)(NnFileHandle, s64, void*, size_t, const void*) = NULL;
static u32 (*real_ReadFile5Out)(size_t*, NnFileHandle, s64, void*, size_t) = NULL;
static u32 (*real_ReadFile6)(size_t*, NnFileHandle, s64, void*, size_t, const void*) = NULL;
static u32 (*real_GetFileSize)(s64*, NnFileHandle) = NULL;
static void (*real_CloseFile)(NnFileHandle) = NULL;
static u32 (*real_GetEntryType)(u32*, const char*) = NULL;
static u32 (*real_OpenDirectory)(NnDirHandle*, const char*, int) = NULL;
static u32 (*real_ReadDirectory)(s64*, NnDirectoryEntry*, NnDirHandle, s64) = NULL;
static u32 (*real_GetDirEntryCount)(s64*, NnDirHandle) = NULL;
static void (*real_CloseDirectory)(NnDirHandle) = NULL;
static u32 (*real_GetServiceHandle)(u32*, const char*, size_t) = NULL;
static u32 (*real_SetMemoryHeapSize)(size_t) = NULL;
static void (*real_QueryMemoryInfo)(void*) = NULL;
static bool (*real_IsVamEnabled)(void) = NULL;
static u32 (*real_AllocMemPages)(u64, size_t) = NULL;
static void (*real_init_libc1)(void) = NULL;
static void (*real_init_sdk_mod)(void) = NULL;
static void (*real_nninitStartup)(void) = NULL;
static void (*real_nnMain)(void) = NULL;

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
    mutexInit(&g_handle_lock);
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
    mutexLock(&g_handle_lock);
    for (int i = 0; i < MAX_ROM_MOUNTS; i++) {
        if (strcmp(g_mounts[i], name) == 0) {
            mutexUnlock(&g_handle_lock);
            return 0;
        }
    }
    for (int i = 0; i < MAX_ROM_MOUNTS; i++) {
        if (!g_mounts[i][0]) {
            strncpy(g_mounts[i], name, sizeof(g_mounts[i]) - 1);
            mutexUnlock(&g_handle_lock);
            nupLogf("hook MountRom('%s') -> OK\n", name);
            return 0;
        }
    }
    mutexUnlock(&g_handle_lock);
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
        mutexLock(&g_handle_lock);
        for (int i = 0; i < MAX_ROM_MOUNTS; i++) {
            if (g_mounts[i][0] && strcmp(g_mounts[i], name) == 0) {
                g_mounts[i][0] = '\0';
                mutexUnlock(&g_handle_lock);
                return 0;
            }
        }
        mutexUnlock(&g_handle_lock);
    }
    return real_Unmount ? real_Unmount(name) : 0;
}

static u32 hook_GetEntryType(u32* out_type, const char* path) {
    const char* rel = match_rom_mount(path);
    if (!rel)
        return real_GetEntryType ? real_GetEntryType(out_type, path) : NN_FS_PATH_NOT_FOUND;
    bool is_dir = false;
    u32 idx = 0;
    if (!nupLookupRomfs(g_nup, rel, &is_dir, &idx))
        return NN_FS_PATH_NOT_FOUND;
    if (out_type)
        *out_type = is_dir ? 0 : 1;
    return 0;
}

static u32 hook_OpenFile(NnFileHandle* out, const char* path, int mode) {
    const char* rel = match_rom_mount(path);
    if (!rel)
        return real_OpenFile ? real_OpenFile(out, path, mode) : NN_FS_PATH_NOT_FOUND;
    bool is_dir = false;
    u32 idx = 0;
    if (!nupLookupRomfs(g_nup, rel, &is_dir, &idx) || is_dir)
        return NN_FS_PATH_NOT_FOUND;
    mutexLock(&g_handle_lock);
    for (int i = 0; i < MAX_OPEN_FILES; i++) {
        if (!g_files[i].in_use) {
            g_files[i].in_use = true;
            g_files[i].file_idx = idx;
            out->handle = &g_files[i];
            mutexUnlock(&g_handle_lock);
            return 0;
        }
    }
    mutexUnlock(&g_handle_lock);
    return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
}

static u32 hook_ReadFile6(size_t* out_size, NnFileHandle h, s64 off, void* dst, size_t sz, const void* opt) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile6 ? real_ReadFile6(out_size, h, off, dst, sz, opt) : NN_FS_INVALID_ARG;
    return nupReadFile(g_nup, f->file_idx, off, dst, sz, out_size);
}

static u32 hook_ReadFile5Out(size_t* out_size, NnFileHandle h, s64 off, void* dst, size_t sz) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile5Out ? real_ReadFile5Out(out_size, h, off, dst, sz) : NN_FS_INVALID_ARG;
    return nupReadFile(g_nup, f->file_idx, off, dst, sz, out_size);
}

static u32 hook_ReadFile5Opt(NnFileHandle h, s64 off, void* dst, size_t sz, const void* opt) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile5Opt ? real_ReadFile5Opt(h, off, dst, sz, opt) : NN_FS_INVALID_ARG;
    size_t got = 0;
    return nupReadFile(g_nup, f->file_idx, off, dst, sz, &got);
}

static u32 hook_ReadFile4(NnFileHandle h, s64 off, void* dst, size_t sz) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile4 ? real_ReadFile4(h, off, dst, sz) : NN_FS_INVALID_ARG;
    size_t got = 0;
    return nupReadFile(g_nup, f->file_idx, off, dst, sz, &got);
}

static u32 hook_GetFileSize(s64* out_size, NnFileHandle h) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_GetFileSize ? real_GetFileSize(out_size, h) : NN_FS_INVALID_ARG;
    if (out_size)
        *out_size = (s64)g_nup->files[f->file_idx].size;
    return 0;
}

static void hook_CloseFile(NnFileHandle h) {
    OpenNupFile* f = NULL;
    if (!is_our_file(h.handle, &f)) {
        if (real_CloseFile) real_CloseFile(h);
        return;
    }
    mutexLock(&g_handle_lock);
    f->in_use = false;
    mutexUnlock(&g_handle_lock);
}

static u32 hook_OpenDirectory(NnDirHandle* out, const char* path, int mode) {
    const char* rel = match_rom_mount(path);
    if (!rel)
        return real_OpenDirectory ? real_OpenDirectory(out, path, mode) : NN_FS_PATH_NOT_FOUND;
    bool is_dir = false;
    u32 idx = 0;
    if (!nupLookupRomfs(g_nup, rel, &is_dir, &idx) || !is_dir)
        return NN_FS_PATH_NOT_FOUND;
    mutexLock(&g_handle_lock);
    for (int i = 0; i < MAX_OPEN_DIRS; i++) {
        if (!g_dirs[i].in_use) {
            g_dirs[i].in_use = true;
            g_dirs[i].dir_idx = idx;
            g_dirs[i].cursor = 0;
            g_dirs[i].mode = mode;
            out->handle = &g_dirs[i];
            mutexUnlock(&g_handle_lock);
            return 0;
        }
    }
    mutexUnlock(&g_handle_lock);
    return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
}

static u32 hook_ReadDirectory(s64* out_count, NnDirectoryEntry* out_buf, NnDirHandle h, s64 max_count) {
    OpenNupDir* dir = NULL;
    if (!is_our_dir(h.handle, &dir))
        return real_ReadDirectory ? real_ReadDirectory(out_count, out_buf, h, max_count) : NN_FS_INVALID_ARG;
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
    mutexLock(&g_handle_lock);
    dir->in_use = false;
    mutexUnlock(&g_handle_lock);
}

static u32 hook_GetServiceHandle(u32* out_handle, const char* name, size_t name_len) {
    u32 rc = real_GetServiceHandle ? real_GetServiceHandle(out_handle, name, name_len)
                                   : MAKERESULT(Module_Libnx, LibnxError_NotFound);
    if (R_SUCCEEDED(rc) || g_hen_sm == INVALID_HANDLE || !name || !name_len || name_len > 8)
        return rc;
    char buf[9] = {};
    memcpy(buf, name, name_len);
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
    nupLogf("hook AllocateMemoryPages(addr=0x%llx, size=0x%zx) -> 0x%x\n",
            (unsigned long long)addr, size, rc);
    return rc;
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
    HOOK_SYM("_ZN2nn2fs11GetFileSizeEPlNS0_10FileHandleE", hook_GetFileSize, real_GetFileSize);
    HOOK_SYM("_ZN2nn2fs9CloseFileENS0_10FileHandleE", hook_CloseFile, real_CloseFile);
    HOOK_SYM("_ZN2nn2fs13OpenDirectoryEPNS0_15DirectoryHandleEPKci", hook_OpenDirectory, real_OpenDirectory);
    HOOK_SYM("_ZN2nn2fs13ReadDirectoryEPlPNS0_14DirectoryEntryENS0_15DirectoryHandleEl", hook_ReadDirectory, real_ReadDirectory);
    HOOK_SYM("_ZN2nn2fs22GetDirectoryEntryCountEPlNS0_15DirectoryHandleE", hook_GetDirEntryCount, real_GetDirEntryCount);
    HOOK_SYM("_ZN2nn2fs14CloseDirectoryENS0_15DirectoryHandleE", hook_CloseDirectory, real_CloseDirectory);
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
