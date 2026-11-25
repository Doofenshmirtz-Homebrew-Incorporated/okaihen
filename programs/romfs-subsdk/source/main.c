// SPDX-License-Identifier: MIT
// Freestanding Switch 2 subsdk NSO: redirects nn::fs RomFS calls to an SD folder
// via kaiHEN's privileged fsp-srv root, and falls back to kaiHEN's SM proxy
// for services denied to the donor title (e.g. pctl:s/a/r).

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  s64;
typedef u32      Result;
typedef u32      Handle;

#define INVALID_HANDLE      0u
#define CUR_PROCESS_HANDLE  0xFFFF8001u
#define R_SUCCEEDED(r)      ((r) == 0)
#define R_FAILED(r)         ((r) != 0)
#define MAKERESULT(m, d)    ((((m) & 0x1ffu)) | (((d) & 0x1fffu) << 9))

#define NN_FS_PATH_NOT_FOUND MAKERESULT(2, 1)
#define NN_FS_INVALID_ARG    MAKERESULT(2, 6002)
#define NN_FS_OUT_OF_HANDLES MAKERESULT(2, 6003)

#define FS_MAX_PATH 0x301

#define EXPORT __attribute__((visibility("default")))

extern Result rawSvcConnectToNamedPort(Handle* out, const char* name);
extern Result rawSvcSendSyncRequest(Handle session);
extern Result rawSvcCloseHandle(Handle h);
extern Result rawSvcSleepThread(s64 ns);
extern Result rawSvcQueryMemory(void* meminfo, u32* pageinfo, u64 addr);
extern Result rawSvcGetInfo(u64* out, u32 id0, Handle handle, u64 id1);

typedef struct {
    u64 addr;
    u64 size;
    u32 type;
    u32 attr;
    u32 perm;
    u32 device_refcount;
    u32 ipc_refcount;
    u32 pad;
} RawMemoryInfo;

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

// ---- Freestanding libc helpers ----
static size_t s_strlen(const char* s) {
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static int s_strcmp(const char* a, const char* b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static int s_memcmp(const void* a, const void* b, size_t n) {
    const u8* pa = (const u8*)a;
    const u8* pb = (const u8*)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

static void* s_memcpy(void* dst, const void* src, size_t n) {
    u8* d = (u8*)dst;
    const u8* s = (const u8*)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

static void* s_memset(void* dst, int v, size_t n) {
    u8* d = (u8*)dst;
    for (size_t i = 0; i < n; i++) d[i] = (u8)v;
    return dst;
}

static const char* s_strchr(const char* s, int c) {
    if (!s) return NULL;
    while (*s) {
        if (*s == (char)c) return s;
        s++;
    }
    return NULL;
}

// ---- Atomic spinlock (TLS-free, safe on any thread) ----
typedef struct {
    volatile int locked;
} SpinLock;

static inline void spin_lock(SpinLock* l) {
    while (__atomic_exchange_n(&l->locked, 1, __ATOMIC_ACQUIRE))
        rawSvcSleepThread(1000000LL);
}

static inline void spin_unlock(SpinLock* l) {
    __atomic_store_n(&l->locked, 0, __ATOMIC_RELEASE);
}

// ---- Raw HIPC CMIF helpers (uses hardware tpidrro_el0 IPC buffer) ----
static inline u32* get_tls_ipc(void) {
    u64 tls = 0;
    __asm__ volatile("mrs %0, tpidrro_el0" : "=r"(tls));
    return (u32*)(uintptr_t)tls;
}

static u64 encode_sm_name(const char* name, size_t len) {
    u64 v = 0;
    if (len > 8) len = 8;
    for (size_t i = 0; i < len; i++)
        v |= ((u64)(u8)name[i]) << (i * 8);
    return v;
}

// Parse CMIF response: returns result, optionally extracts first copy/move handle and u64 payload.
static Result cmif_parse_reply(u32* tls, Handle* out_copy, Handle* out_move, u64* out_u64, u32* out_u32) {
    const u32 h0 = tls[0];
    const u32 h1 = tls[1];
    u32 idx = 2;
    if (h1 & (1u << 31)) { // has_special_header
        const u32 sh = tls[idx++];
        const bool has_pid = (sh & 1u) != 0;
        const u32 n_copy = (sh >> 1) & 0xfu;
        const u32 n_move = (sh >> 5) & 0xfu;
        if (has_pid) idx += 2;
        if (out_copy) *out_copy = n_copy ? tls[idx] : INVALID_HANDLE;
        idx += n_copy;
        if (out_move) *out_move = n_move ? tls[idx] : INVALID_HANDLE;
        idx += n_move;
    }
    const u32 n_ptr  = (h0 >> 16) & 0xfu;
    const u32 n_send = (h0 >> 20) & 0xfu;
    const u32 n_recv = (h0 >> 24) & 0xfu;
    const u32 n_exch = (h0 >> 28) & 0xfu;
    idx += n_ptr * 2 + (n_send + n_recv + n_exch) * 3;
    // Align to 16 bytes (4 words)
    idx = (idx + 3u) & ~3u;
    // SFCO header: [magic "SFCO", pad, result, pad]
    if (tls[idx] != 0x4f434653u) // "SFCO"
        return MAKERESULT(10, 1);
    const Result rc = tls[idx + 2];
    if (out_u32) *out_u32 = tls[idx + 4];
    if (out_u64) {
        u64 lo = tls[idx + 4];
        u64 hi = tls[idx + 5];
        *out_u64 = lo | (hi << 32);
    }
    return rc;
}

static Result hipc_sm_register_client(Handle sm) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    // type=4, data_words=10 (pad + SFCI(4) + u64 pid(2))
    tls[0] = 4u;
    tls[1] = 10u | (1u << 31); // has_special_header
    tls[2] = 1u;               // send_pid
    // idx=5 -> align4 = 8
    tls[8]  = 0x49434653u; // "SFCI"
    tls[10] = 0u;          // cmd 0: RegisterClient
    Result rc = rawSvcSendSyncRequest(sm);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, NULL, NULL, NULL);
}

static Result hipc_sm_get_service(Handle sm, const char* name, size_t len, Handle* out) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    const u64 enc = encode_sm_name(name, len);
    tls[0] = 4u;
    tls[1] = 10u;
    // idx=2 -> align4 = 4
    tls[4] = 0x49434653u;
    tls[6] = 1u; // cmd 1: GetService
    tls[8] = (u32)(enc & 0xffffffffu);
    tls[9] = (u32)(enc >> 32);
    Result rc = rawSvcSendSyncRequest(sm);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, out, NULL, NULL);
}

static Result hipc_ro_initialize(Handle ro) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u;
    tls[1] = 10u | (1u << 31);
    tls[2] = 1u | (1u << 1); // send_pid + 1 copy handle
    tls[5] = CUR_PROCESS_HANDLE;
    // idx=6 -> align4 = 8
    tls[8]  = 0x49434653u;
    tls[10] = 4u; // RoCmd_Initialize
    Result rc = rawSvcSendSyncRequest(ro);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, NULL, NULL, NULL);
}

static Result hipc_ro_get_hen(Handle ro, Handle* out_hen) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u;
    tls[1] = 10u | (1u << 31);
    tls[2] = 1u; // send_pid
    // idx=5 -> align4 = 8
    tls[8]  = 0x49434653u;
    tls[10] = 65004u; // KaihenRoCommand_GetHomebrewSession
    Result rc = rawSvcSendSyncRequest(ro);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, out_hen, NULL, NULL, NULL);
}

static Result hipc_hen_get_copy_handle(Handle hen, u32 cmd, Handle* out) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u;
    tls[1] = 8u;
    tls[4] = 0x49434653u;
    tls[6] = cmd;
    Result rc = rawSvcSendSyncRequest(hen);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, out, NULL, NULL, NULL);
}

static Result hipc_fsp_open_sd(Handle fsp, Handle* out_sd) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u;
    tls[1] = 8u;
    tls[4] = 0x49434653u;
    tls[6] = 18u; // OpenSdCardFileSystem
    Result rc = rawSvcSendSyncRequest(fsp);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, out_sd, NULL, NULL);
}

// Pack a 2-word HIPC Static (Pointer/X) buffer descriptor at tls[idx]
static void pack_ptr_desc(u32* tls, u32 idx, const void* buf, u32 size, u32 counter) {
    const u64 addr = (u64)(uintptr_t)buf;
    tls[idx]     = (counter & 0x3fu) | (((u32)(addr >> 36) & 7u) << 6) |
                   (((u32)(addr >> 32) & 0xfu) << 12) | ((size & 0xffffu) << 16);
    tls[idx + 1] = (u32)(addr & 0xffffffffu);
}

// Pack a 3-word HIPC MapAlias (Send/Recv) buffer descriptor at tls[idx]
static void pack_map_desc(u32* tls, u32 idx, const void* buf, u64 size, u32 flags) {
    const u64 addr = (u64)(uintptr_t)buf;
    tls[idx]     = (u32)(size & 0xffffffffu);
    tls[idx + 1] = (u32)(addr & 0xffffffffu);
    tls[idx + 2] = (flags & 3u) |
                   (((u32)(addr >> 36) & 7u) << 2) |
                   (((u32)(size >> 32) & 0xfu) << 24) |
                   (((u32)(addr >> 32) & 0xfu) << 28);
}

static Result hipc_fs_get_entry_type(Handle sd, const char* path, u32* out_type) {
    char pbuf[FS_MAX_PATH];
    s_memset(pbuf, 0, sizeof(pbuf));
    const size_t n = s_strlen(path);
    s_memcpy(pbuf, path, n < FS_MAX_PATH - 1 ? n : FS_MAX_PATH - 1);

    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u | (1u << 16); // 1 ptr buf
    tls[1] = 8u;
    pack_ptr_desc(tls, 2, pbuf, FS_MAX_PATH, 0);
    // idx=4 -> aligned
    tls[4] = 0x49434653u;
    tls[6] = 7u; // GetEntryType
    Result rc = rawSvcSendSyncRequest(sd);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, NULL, NULL, out_type);
}

static Result hipc_fs_open_obj(Handle sd, u32 cmd, const char* path, u32 mode, Handle* out) {
    char pbuf[FS_MAX_PATH];
    s_memset(pbuf, 0, sizeof(pbuf));
    const size_t n = s_strlen(path);
    s_memcpy(pbuf, path, n < FS_MAX_PATH - 1 ? n : FS_MAX_PATH - 1);

    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u | (1u << 16); // 1 ptr buf
    tls[1] = 9u;
    pack_ptr_desc(tls, 2, pbuf, FS_MAX_PATH, 0);
    tls[4] = 0x49434653u;
    tls[6] = cmd; // 8 = OpenFile, 9 = OpenDirectory
    tls[8] = mode;
    Result rc = rawSvcSendSyncRequest(sd);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, out, NULL, NULL);
}

static Result hipc_fs_create_file(Handle sd, const char* path) {
    char pbuf[FS_MAX_PATH];
    s_memset(pbuf, 0, sizeof(pbuf));
    const size_t n = s_strlen(path);
    s_memcpy(pbuf, path, n < FS_MAX_PATH - 1 ? n : FS_MAX_PATH - 1);

    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u | (1u << 16);
    tls[1] = 12u;
    pack_ptr_desc(tls, 2, pbuf, FS_MAX_PATH, 0);
    tls[4] = 0x49434653u;
    tls[6] = 0u; // CreateFile(u32 flags, s64 size)
    tls[8] = 0u;
    tls[9] = 0u;
    tls[10] = 0u;
    tls[11] = 0u;
    Result rc = rawSvcSendSyncRequest(sd);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, NULL, NULL, NULL);
}

static Result hipc_fs_delete_file(Handle sd, const char* path) {
    char pbuf[FS_MAX_PATH];
    s_memset(pbuf, 0, sizeof(pbuf));
    const size_t n = s_strlen(path);
    s_memcpy(pbuf, path, n < FS_MAX_PATH - 1 ? n : FS_MAX_PATH - 1);

    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u | (1u << 16);
    tls[1] = 8u;
    pack_ptr_desc(tls, 2, pbuf, FS_MAX_PATH, 0);
    tls[4] = 0x49434653u;
    tls[6] = 1u; // DeleteFile
    Result rc = rawSvcSendSyncRequest(sd);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, NULL, NULL, NULL);
}

static Result hipc_fs_commit(Handle sd) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u;
    tls[1] = 8u;
    tls[4] = 0x49434653u;
    tls[6] = 10u; // Commit
    Result rc = rawSvcSendSyncRequest(sd);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, NULL, NULL, NULL);
}

static Result hipc_file_read(Handle f, s64 off, void* dst, u64 size, u64* out_read) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u | (1u << 24); // 1 recv buf
    tls[1] = 14u;
    pack_map_desc(tls, 2, dst, size, 1u); // Normal + NonSecure=1 -> flags=1
    // idx=5 -> align4 = 8
    tls[8]  = 0x49434653u;
    tls[10] = 0u; // IFile::Read
    tls[12] = 0u; // option = None
    tls[13] = 0u;
    tls[14] = (u32)((u64)off & 0xffffffffu);
    tls[15] = (u32)((u64)off >> 32);
    tls[16] = (u32)(size & 0xffffffffu);
    tls[17] = (u32)(size >> 32);
    Result rc = rawSvcSendSyncRequest(f);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, NULL, out_read, NULL);
}

static Result hipc_file_write(Handle f, s64 off, const void* src, u64 size, u32 opt) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u | (1u << 20); // 1 send buf
    tls[1] = 14u;
    pack_map_desc(tls, 2, src, size, 1u);
    tls[8]  = 0x49434653u;
    tls[10] = 1u; // IFile::Write
    tls[12] = opt;
    tls[13] = 0u;
    tls[14] = (u32)((u64)off & 0xffffffffu);
    tls[15] = (u32)((u64)off >> 32);
    tls[16] = (u32)(size & 0xffffffffu);
    tls[17] = (u32)(size >> 32);
    Result rc = rawSvcSendSyncRequest(f);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, NULL, NULL, NULL);
}

static Result hipc_file_get_size(Handle f, s64* out_size) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u;
    tls[1] = 8u;
    tls[4] = 0x49434653u;
    tls[6] = 4u; // IFile::GetSize
    Result rc = rawSvcSendSyncRequest(f);
    if (R_FAILED(rc)) return rc;
    u64 sz = 0;
    rc = cmif_parse_reply(tls, NULL, NULL, &sz, NULL);
    if (out_size) *out_size = (s64)sz;
    return rc;
}

static Result hipc_dir_read(Handle d, s64* out_cnt, NnDirectoryEntry* buf, u64 max_cnt) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u | (1u << 24); // 1 recv buf
    tls[1] = 8u;
    pack_map_desc(tls, 2, buf, max_cnt * sizeof(NnDirectoryEntry), 0u);
    tls[8]  = 0x49434653u;
    tls[10] = 0u; // IDirectory::Read
    Result rc = rawSvcSendSyncRequest(d);
    if (R_FAILED(rc)) return rc;
    u64 cnt = 0;
    rc = cmif_parse_reply(tls, NULL, NULL, &cnt, NULL);
    if (out_cnt) *out_cnt = (s64)cnt;
    return rc;
}

static Result hipc_dir_get_count(Handle d, s64* out_cnt) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u;
    tls[1] = 8u;
    tls[4] = 0x49434653u;
    tls[6] = 1u; // IDirectory::GetEntryCount
    Result rc = rawSvcSendSyncRequest(d);
    if (R_FAILED(rc)) return rc;
    u64 cnt = 0;
    rc = cmif_parse_reply(tls, NULL, NULL, &cnt, NULL);
    if (out_cnt) *out_cnt = (s64)cnt;
    return rc;
}

// ---- Global state ----
#define MAX_ROM_MOUNTS 4
#define MAX_OPEN_FILES 512
#define MAX_OPEN_DIRS  128

typedef struct {
    bool in_use;
    Handle h;
    s64 size;
} OpenSdFile;

typedef struct {
    bool in_use;
    Handle h;
} OpenSdDir;

static SpinLock g_init_lock = {0};
static SpinLock g_handle_lock = {0};
static SpinLock g_log_lock = {0};
static volatile int g_initialized = 0;

static Handle g_sd = INVALID_HANDLE;
static Handle g_hen_sm = INVALID_HANDLE;
static Handle g_log_file = INVALID_HANDLE;
static s64 g_log_pos = 0;
static char g_romfs_root[FS_MAX_PATH] = {};
static bool g_has_romfs = false;
static u32 g_open_count = 0;

static char g_mounts[MAX_ROM_MOUNTS][32] = {};
static OpenSdFile g_files[MAX_OPEN_FILES] = {};
static OpenSdDir g_dirs[MAX_OPEN_DIRS] = {};

// Real sdk function pointers resolved dynamically from sdk's DT_SYMTAB
static u32 (*real_Unmount)(const char*) = NULL;
static u32 (*real_GetEntryType)(u32*, const char*) = NULL;
static u32 (*real_OpenFile)(NnFileHandle*, const char*, int) = NULL;
static u32 (*real_ReadFile4)(NnFileHandle, s64, void*, size_t) = NULL;
static u32 (*real_ReadFile5Opt)(NnFileHandle, s64, void*, size_t, const void*) = NULL;
static u32 (*real_ReadFile5Out)(size_t*, NnFileHandle, s64, void*, size_t) = NULL;
static u32 (*real_ReadFile6)(size_t*, NnFileHandle, s64, void*, size_t, const void*) = NULL;
static u32 (*real_ReadFileAtOnce)(const char*, void*, size_t) = NULL;
static u32 (*real_GetFileSize)(s64*, NnFileHandle) = NULL;
static void (*real_CloseFile)(NnFileHandle) = NULL;
static u32 (*real_OpenDirectory)(NnDirHandle*, const char*, int) = NULL;
static u32 (*real_ReadDirectory)(s64*, NnDirectoryEntry*, NnDirHandle, s64) = NULL;
static u32 (*real_GetDirEntryCount)(s64*, NnDirHandle) = NULL;
static void (*real_CloseDirectory)(NnDirHandle) = NULL;
static u32 (*real_GetServiceHandle)(u32*, const char*, size_t) = NULL;

// ---- Tiny SD logger ----
static void log_raw(const char* s) {
    if (g_log_file == INVALID_HANDLE || !s) return;
    const size_t len = s_strlen(s);
    if (!len) return;
    spin_lock(&g_log_lock);
    if (g_log_file != INVALID_HANDLE) {
        if (R_SUCCEEDED(hipc_file_write(g_log_file, g_log_pos, s, len, 1u))) {
            g_log_pos += (s64)len;
            hipc_fs_commit(g_sd);
        }
    }
    spin_unlock(&g_log_lock);
}

static void fmt_hex(u64 v, char* out, int digits) {
    static const char hx[] = "0123456789abcdef";
    for (int i = digits - 1; i >= 0; i--) {
        out[i] = hx[v & 0xfu];
        v >>= 4;
    }
    out[digits] = '\0';
}

static void log_kv(const char* a, const char* b, const char* c) {
    char buf[384];
    size_t p = 0;
    const char* parts[3] = {a, b, c};
    for (int k = 0; k < 3; k++) {
        if (!parts[k]) continue;
        for (size_t i = 0; parts[k][i] && p + 2 < sizeof(buf); i++)
            buf[p++] = parts[k][i];
    }
    buf[p++] = '\n';
    buf[p] = '\0';
    log_raw(buf);
}

// ---- SDK dynamic symbol lookup ----
typedef struct { s64 d_tag; u64 d_val; } Elf64_Dyn;
typedef struct {
    u32 st_name;
    u8  st_info;
    u8  st_other;
    u16 st_shndx;
    u64 st_value;
    u64 st_size;
} Elf64_Sym;

extern char __code_start[];

static u64 sdk_base_addr = 0;
static const Elf64_Sym* sdk_symtab = NULL;
static const char* sdk_strtab = NULL;
static u64 sdk_strsz = 0;
static u32 sdk_symcount = 0;

static u64 lookup_sym_in_mod(u64 base, const Elf64_Sym* syms, u32 count,
                             const char* strs, u64 strsz, const char* name) {
    for (u32 i = 0; i < count; i++) {
        if (syms[i].st_shndx == 0 || syms[i].st_value == 0) continue;
        if (syms[i].st_name >= strsz) continue;
        if (s_strcmp(strs + syms[i].st_name, name) == 0)
            return base + syms[i].st_value;
    }
    return 0;
}

static void find_sdk_module(void) {
    const u64 my_base = (u64)(uintptr_t)__code_start;
    u64 addr = 0;
    for (int iter = 0; iter < 512; iter++) {
        RawMemoryInfo mi = {};
        u32 pi = 0;
        if (R_FAILED(rawSvcQueryMemory(&mi, &pi, addr)) || mi.size == 0)
            break;
        const u64 next = mi.addr + mi.size;
        if (next <= addr) break;
        addr = next;

        // MemType_CodeStatic == 3, Perm_Rx == 5
        if (mi.type != 3 || mi.perm != 5 || mi.addr == my_base || mi.size < 0x1000)
            continue;
        const u32 mod_off = *(const u32*)(uintptr_t)(mi.addr + 4);
        if (mod_off < 8 || mod_off + 0x20 > mi.size)
            continue;
        const u8* mod0 = (const u8*)(uintptr_t)(mi.addr + mod_off);
        if (s_memcmp(mod0, "MOD0", 4) != 0)
            continue;
        const int32_t dyn_rel = *(const int32_t*)(mod0 + 4);
        const Elf64_Dyn* dyn = (const Elf64_Dyn*)(mod0 + dyn_rel);
        u64 symtab = 0, strtab = 0, strsz = 0, hash = 0;
        for (int i = 0; i < 64 && dyn[i].d_tag != 0; i++) {
            if (dyn[i].d_tag == 4) hash = dyn[i].d_val;
            else if (dyn[i].d_tag == 5) strtab = dyn[i].d_val;
            else if (dyn[i].d_tag == 6) symtab = dyn[i].d_val;
            else if (dyn[i].d_tag == 10) strsz = dyn[i].d_val;
        }
        if (!symtab || !strtab || !strsz)
            continue;
        u32 nsyms = 0;
        if (hash) {
            nsyms = ((const u32*)(uintptr_t)(mi.addr + hash))[1];
        } else if (strtab > symtab) {
            nsyms = (u32)((strtab - symtab) / sizeof(Elf64_Sym));
        }
        if (nsyms == 0 || nsyms > 200000)
            continue;
        const Elf64_Sym* syms = (const Elf64_Sym*)(uintptr_t)(mi.addr + symtab);
        const char* strs = (const char*)(uintptr_t)(mi.addr + strtab);
        if (lookup_sym_in_mod(mi.addr, syms, nsyms, strs, strsz,
                              "_ZN2nn4init5StartEmmPFvvES2_S2_")) {
            sdk_base_addr = mi.addr;
            sdk_symtab = syms;
            sdk_strtab = strs;
            sdk_strsz = strsz;
            sdk_symcount = nsyms;
            break;
        }
    }
    if (!sdk_base_addr) return;
    #define RESOLVE(ptr, sym) \
        *(void**)&(ptr) = (void*)(uintptr_t)lookup_sym_in_mod( \
            sdk_base_addr, sdk_symtab, sdk_symcount, sdk_strtab, sdk_strsz, sym)
    RESOLVE(real_Unmount, "_ZN2nn2fs7UnmountEPKc");
    RESOLVE(real_GetEntryType, "_ZN2nn2fs12GetEntryTypeEPNS0_18DirectoryEntryTypeEPKc");
    RESOLVE(real_OpenFile, "_ZN2nn2fs8OpenFileEPNS0_10FileHandleEPKci");
    RESOLVE(real_ReadFile4, "_ZN2nn2fs8ReadFileENS0_10FileHandleElPvm");
    RESOLVE(real_ReadFile5Opt, "_ZN2nn2fs8ReadFileENS0_10FileHandleElPvmRKNS0_10ReadOptionE");
    RESOLVE(real_ReadFile5Out, "_ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvm");
    RESOLVE(real_ReadFile6, "_ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvmRKNS0_10ReadOptionE");
    RESOLVE(real_ReadFileAtOnce, "_ZN2nn2fs14ReadFileAtOnceEPKcPvm");
    RESOLVE(real_GetFileSize, "_ZN2nn2fs11GetFileSizeEPlNS0_10FileHandleE");
    RESOLVE(real_CloseFile, "_ZN2nn2fs9CloseFileENS0_10FileHandleE");
    RESOLVE(real_OpenDirectory, "_ZN2nn2fs13OpenDirectoryEPNS0_15DirectoryHandleEPKci");
    RESOLVE(real_ReadDirectory, "_ZN2nn2fs13ReadDirectoryEPlPNS0_14DirectoryEntryENS0_15DirectoryHandleEl");
    RESOLVE(real_GetDirEntryCount, "_ZN2nn2fs22GetDirectoryEntryCountEPlNS0_15DirectoryHandleE");
    RESOLVE(real_CloseDirectory, "_ZN2nn2fs14CloseDirectoryENS0_15DirectoryHandleE");
    RESOLVE(real_GetServiceHandle, "_ZN2nn2sm16GetServiceHandleEPNS_3svc6HandleEPKcm");
    #undef RESOLVE
}

static bool parse_hex64(const char* s, u64* out) {
    u64 v = 0;
    for (int i = 0; i < 16; i++) {
        char c = s[i];
        u64 d;
        if (c >= '0' && c <= '9') d = (u64)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (u64)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (u64)(c - 'A' + 10);
        else return false;
        v = (v << 4) | d;
    }
    *out = v;
    return true;
}

static void load_romfs_config(u64 program_id) {
    static const char* const cfg_paths[2] = {
        "/kaihen/romfs-redirect.cfg",
        "/kaihen/romfs-redirect.txt",
    };
    char buf[2048];
    s_memset(buf, 0, sizeof(buf));
    u64 got = 0;
    for (int p = 0; p < 2; p++) {
        Handle f = INVALID_HANDLE;
        if (R_SUCCEEDED(hipc_fs_open_obj(g_sd, 8u, cfg_paths[p], 1u, &f))) {
            hipc_file_read(f, 0, buf, sizeof(buf) - 1, &got);
            rawSvcCloseHandle(f);
            if (got > 0) break;
        }
    }
    if (!got) return;
    buf[got] = '\0';

    char fallback[FS_MAX_PATH] = {};
    char matched[FS_MAX_PATH] = {};
    const char* cur = buf;
    while (*cur) {
        while (*cur == '\r' || *cur == '\n' || *cur == ' ' || *cur == '\t') cur++;
        if (!*cur) break;
        const char* eol = cur;
        while (*eol && *eol != '\r' && *eol != '\n') eol++;
        const char* end = eol;
        while (end > cur && (end[-1] == ' ' || end[-1] == '\t')) end--;
        if (*cur != '#' && end > cur) {
            u64 tid = 0;
            if ((size_t)(end - cur) > 17 && parse_hex64(cur, &tid) &&
                (cur[16] == ' ' || cur[16] == '\t')) {
                const char* ps = cur + 17;
                while (ps < end && (*ps == ' ' || *ps == '\t')) ps++;
                if (tid == program_id && ps < end) {
                    size_t n = (size_t)(end - ps);
                    if (n >= FS_MAX_PATH) n = FS_MAX_PATH - 1;
                    s_memcpy(matched, ps, n);
                    matched[n] = '\0';
                    break;
                }
            } else if (*cur == '*' && (size_t)(end - cur) > 2 &&
                       (cur[1] == ' ' || cur[1] == '\t')) {
                const char* ps = cur + 2;
                while (ps < end && (*ps == ' ' || *ps == '\t')) ps++;
                size_t n = (size_t)(end - ps);
                if (n >= FS_MAX_PATH) n = FS_MAX_PATH - 1;
                s_memcpy(fallback, ps, n);
                fallback[n] = '\0';
            } else if (*cur == '/') {
                size_t n = (size_t)(end - cur);
                if (n >= FS_MAX_PATH) n = FS_MAX_PATH - 1;
                s_memcpy(fallback, cur, n);
                fallback[n] = '\0';
            }
        }
        cur = eol;
    }

    const char* chosen = matched[0] ? matched : fallback;
    if (!chosen[0]) return;

    size_t len = s_strlen(chosen);
    while (len > 1 && chosen[len - 1] == '/') len--;
    s_memcpy(g_romfs_root, chosen, len);
    g_romfs_root[len] = '\0';

    // If <chosen>/romfs exists as a directory, use that as RomFS root.
    if (len + 6 < FS_MAX_PATH) {
        char probe[FS_MAX_PATH];
        s_memcpy(probe, g_romfs_root, len);
        s_memcpy(probe + len, "/romfs", 7);
        u32 et = 0;
        if (R_SUCCEEDED(hipc_fs_get_entry_type(g_sd, probe, &et)) && et == 0) {
            s_memcpy(g_romfs_root, probe, len + 7);
        }
    }
    u32 et = 0;
    if (R_SUCCEEDED(hipc_fs_get_entry_type(g_sd, g_romfs_root, &et)) && et == 0) {
        g_has_romfs = true;
    }
}

static void ensure_init(void) {
    if (__atomic_load_n(&g_initialized, __ATOMIC_ACQUIRE))
        return;
    spin_lock(&g_init_lock);
    if (!g_initialized) {
        find_sdk_module();

        Handle sm = INVALID_HANDLE, ro = INVALID_HANDLE, hen = INVALID_HANDLE, fsp = INVALID_HANDLE;
        if (R_SUCCEEDED(rawSvcConnectToNamedPort(&sm, "sm:")) &&
            R_SUCCEEDED(hipc_sm_register_client(sm)) &&
            R_SUCCEEDED(hipc_sm_get_service(sm, "ldr:ro", 6, &ro)) &&
            R_SUCCEEDED(hipc_ro_initialize(ro)) &&
            R_SUCCEEDED(hipc_ro_get_hen(ro, &hen))) {
            if (R_SUCCEEDED(hipc_hen_get_copy_handle(hen, 16u, &fsp))) {
                hipc_fsp_open_sd(fsp, &g_sd);
                rawSvcCloseHandle(fsp);
            }
            hipc_hen_get_copy_handle(hen, 19u, &g_hen_sm);
        }
        if (hen != INVALID_HANDLE) rawSvcCloseHandle(hen);
        if (ro  != INVALID_HANDLE) rawSvcCloseHandle(ro);
        if (sm  != INVALID_HANDLE) rawSvcCloseHandle(sm);

        u64 pid = 0;
        rawSvcGetInfo(&pid, 18u, CUR_PROCESS_HANDLE, 0); // InfoType_ProgramId

        if (g_sd != INVALID_HANDLE) {
            hipc_fs_delete_file(g_sd, "/kaihen/romfs-subsdk.log");
            hipc_fs_create_file(g_sd, "/kaihen/romfs-subsdk.log");
            hipc_fs_open_obj(g_sd, 8u, "/kaihen/romfs-subsdk.log", 2u | 4u, &g_log_file);
            load_romfs_config(pid);

            char hx[17];
            fmt_hex(pid, hx, 16);
            log_kv("=== romfs-subsdk init: program_id=", hx, " ===");
            fmt_hex(sdk_base_addr, hx, 16);
            log_kv("  sdk_base=", hx, g_hen_sm != INVALID_HANDLE ? " hen_sm=OK" : " hen_sm=NO");
            log_kv("  romfs_root=", g_has_romfs ? g_romfs_root : "(NOT FOUND)", NULL);
        }

        __atomic_store_n(&g_initialized, 1, __ATOMIC_RELEASE);
    }
    spin_unlock(&g_init_lock);
}

// ---- Path & handle helpers ----
static const char* match_rom_mount(const char* path) {
    if (!path || !g_has_romfs) return NULL;
    const char* colon = s_strchr(path, ':');
    if (!colon) return NULL;
    const size_t len = (size_t)(colon - path);
    if (len == 0 || len >= sizeof(g_mounts[0])) return NULL;
    for (int i = 0; i < MAX_ROM_MOUNTS; i++) {
        if (g_mounts[i][0] && s_strlen(g_mounts[i]) == len &&
            s_memcmp(g_mounts[i], path, len) == 0) {
            return colon + 1;
        }
    }
    return NULL;
}

static void format_sd_path(const char* rel, char* out, size_t out_sz) {
    const size_t rlen = s_strlen(g_romfs_root);
    size_t p = 0;
    if (rlen < out_sz - 1) {
        s_memcpy(out, g_romfs_root, rlen);
        p = rlen;
    }
    while (*rel == '/') rel++;
    if (*rel && p + 1 < out_sz) {
        out[p++] = '/';
        while (*rel && p + 1 < out_sz)
            out[p++] = *rel++;
    }
    while (p > 1 && out[p - 1] == '/') p--;
    out[p] = '\0';
}

static bool is_our_file(void* h, OpenSdFile** out) {
    const uintptr_t p = (uintptr_t)h;
    const uintptr_t lo = (uintptr_t)&g_files[0];
    const uintptr_t hi = (uintptr_t)&g_files[MAX_OPEN_FILES];
    if (p >= lo && p < hi && ((p - lo) % sizeof(OpenSdFile)) == 0) {
        *out = (OpenSdFile*)h;
        return (*out)->in_use;
    }
    return false;
}

static bool is_our_dir(void* h, OpenSdDir** out) {
    const uintptr_t p = (uintptr_t)h;
    const uintptr_t lo = (uintptr_t)&g_dirs[0];
    const uintptr_t hi = (uintptr_t)&g_dirs[MAX_OPEN_DIRS];
    if (p >= lo && p < hi && ((p - lo) % sizeof(OpenSdDir)) == 0) {
        *out = (OpenSdDir*)h;
        return (*out)->in_use;
    }
    return false;
}

static u32 register_mount(const char* name) {
    ensure_init();
    if (!name || !name[0] || s_strlen(name) >= sizeof(g_mounts[0]))
        return NN_FS_INVALID_ARG;
    spin_lock(&g_handle_lock);
    for (int i = 0; i < MAX_ROM_MOUNTS; i++) {
        if (s_strcmp(g_mounts[i], name) == 0) {
            spin_unlock(&g_handle_lock);
            return 0;
        }
    }
    for (int i = 0; i < MAX_ROM_MOUNTS; i++) {
        if (!g_mounts[i][0]) {
            const size_t n = s_strlen(name);
            s_memcpy(g_mounts[i], name, n + 1);
            spin_unlock(&g_handle_lock);
            log_kv("MountRom: ", name, g_has_romfs ? " -> OK" : " -> NO ROMFS");
            return 0;
        }
    }
    spin_unlock(&g_handle_lock);
    return NN_FS_INVALID_ARG;
}

static Result read_file_loop(Handle h, s64 off, void* dst, size_t sz, size_t* out_read) {
    if (out_read) *out_read = 0;
    if (off < 0) return NN_FS_INVALID_ARG;
    u64 total = 0;
    Result rc = 0;
    while (total < sz) {
        u64 chunk = (sz - total) > 0x400000 ? 0x400000 : (sz - total);
        u64 got = 0;
        rc = hipc_file_read(h, off + (s64)total, (u8*)dst + total, chunk, &got);
        if (R_FAILED(rc)) break;
        total += got;
        if (got < chunk) break;
    }
    if (out_read) *out_read = (size_t)total;
    return rc;
}

// ---- Exported nn::fs hooks (override sdk via real rtld!) ----
EXPORT u32 _ZN2nn2fs22QueryMountRomCacheSizeEPm(size_t* out) {
    ensure_init();
    if (out) *out = 0x1000;
    return 0;
}
EXPORT u32 _ZN2nn2fs22QueryMountRomCacheSizeEPmNS_13ApplicationIdE(size_t* out, u64 a) {
    (void)a; ensure_init(); if (out) *out = 0x1000; return 0;
}
EXPORT u32 _ZN2nn2fs22QueryMountRomCacheSizeEPmi(size_t* out, int i) {
    (void)i; ensure_init(); if (out) *out = 0x1000; return 0;
}
EXPORT u32 _ZN2nn2fs8MountRomEPKc(const char* name) {
    return register_mount(name);
}
EXPORT u32 _ZN2nn2fs8MountRomEPKcPvm(const char* name, void* b, size_t s) {
    (void)b; (void)s; return register_mount(name);
}
EXPORT u32 _ZN2nn2fs8MountRomEPKcNS_13ApplicationIdEPvm(const char* name, u64 a, void* b, size_t s) {
    (void)a; (void)b; (void)s; return register_mount(name);
}
EXPORT u32 _ZN2nn2fs8MountRomEPKciPvm(const char* name, int i, void* b, size_t s) {
    (void)i; (void)b; (void)s; return register_mount(name);
}

EXPORT u32 _ZN2nn2fs7UnmountEPKc(const char* name) {
    ensure_init();
    if (name) {
        spin_lock(&g_handle_lock);
        for (int i = 0; i < MAX_ROM_MOUNTS; i++) {
            if (g_mounts[i][0] && s_strcmp(g_mounts[i], name) == 0) {
                g_mounts[i][0] = '\0';
                spin_unlock(&g_handle_lock);
                return 0;
            }
        }
        spin_unlock(&g_handle_lock);
    }
    return real_Unmount ? real_Unmount(name) : 0;
}

EXPORT u32 _ZN2nn2fs12GetEntryTypeEPNS0_18DirectoryEntryTypeEPKc(u32* out_type, const char* path) {
    ensure_init();
    const char* rel = match_rom_mount(path);
    if (!rel)
        return real_GetEntryType ? real_GetEntryType(out_type, path) : NN_FS_PATH_NOT_FOUND;
    char sd_path[FS_MAX_PATH];
    format_sd_path(rel, sd_path, sizeof(sd_path));
    u32 et = 0;
    if (R_FAILED(hipc_fs_get_entry_type(g_sd, sd_path, &et)))
        return NN_FS_PATH_NOT_FOUND;
    if (out_type) *out_type = et;
    return 0;
}

EXPORT u32 _ZN2nn2fs8OpenFileEPNS0_10FileHandleEPKci(NnFileHandle* out, const char* path, int mode) {
    ensure_init();
    const char* rel = match_rom_mount(path);
    if (!rel)
        return real_OpenFile ? real_OpenFile(out, path, mode) : NN_FS_PATH_NOT_FOUND;
    char sd_path[FS_MAX_PATH];
    format_sd_path(rel, sd_path, sizeof(sd_path));
    Handle fh = INVALID_HANDLE;
    if (R_FAILED(hipc_fs_open_obj(g_sd, 8u, sd_path, 1u, &fh)))
        return NN_FS_PATH_NOT_FOUND;
    s64 fsz = 0;
    hipc_file_get_size(fh, &fsz);
    spin_lock(&g_handle_lock);
    for (int i = 0; i < MAX_OPEN_FILES; i++) {
        if (!g_files[i].in_use) {
            g_files[i].in_use = true;
            g_files[i].h = fh;
            g_files[i].size = fsz;
            out->handle = &g_files[i];
            const u32 c = ++g_open_count;
            spin_unlock(&g_handle_lock);
            if (c <= 15) log_kv("OpenFile: ", path, " -> OK");
            return 0;
        }
    }
    spin_unlock(&g_handle_lock);
    rawSvcCloseHandle(fh);
    return NN_FS_OUT_OF_HANDLES;
}

EXPORT u32 _ZN2nn2fs14ReadFileAtOnceEPKcPvm(const char* path, void* dst, size_t sz) {
    ensure_init();
    const char* rel = match_rom_mount(path);
    if (!rel)
        return real_ReadFileAtOnce ? real_ReadFileAtOnce(path, dst, sz) : NN_FS_PATH_NOT_FOUND;
    char sd_path[FS_MAX_PATH];
    format_sd_path(rel, sd_path, sizeof(sd_path));
    Handle fh = INVALID_HANDLE;
    if (R_FAILED(hipc_fs_open_obj(g_sd, 8u, sd_path, 1u, &fh)))
        return NN_FS_PATH_NOT_FOUND;
    size_t got = 0;
    Result rc = read_file_loop(fh, 0, dst, sz, &got);
    rawSvcCloseHandle(fh);
    return rc;
}

EXPORT u32 _ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvmRKNS0_10ReadOptionE(
    size_t* out_size, NnFileHandle h, s64 off, void* dst, size_t sz, const void* opt) {
    OpenSdFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile6 ? real_ReadFile6(out_size, h, off, dst, sz, opt) : NN_FS_INVALID_ARG;
    return read_file_loop(f->h, off, dst, sz, out_size);
}

EXPORT u32 _ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvm(
    size_t* out_size, NnFileHandle h, s64 off, void* dst, size_t sz) {
    OpenSdFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile5Out ? real_ReadFile5Out(out_size, h, off, dst, sz) : NN_FS_INVALID_ARG;
    return read_file_loop(f->h, off, dst, sz, out_size);
}

EXPORT u32 _ZN2nn2fs8ReadFileENS0_10FileHandleElPvmRKNS0_10ReadOptionE(
    NnFileHandle h, s64 off, void* dst, size_t sz, const void* opt) {
    OpenSdFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile5Opt ? real_ReadFile5Opt(h, off, dst, sz, opt) : NN_FS_INVALID_ARG;
    size_t got = 0;
    return read_file_loop(f->h, off, dst, sz, &got);
}

EXPORT u32 _ZN2nn2fs8ReadFileENS0_10FileHandleElPvm(
    NnFileHandle h, s64 off, void* dst, size_t sz) {
    OpenSdFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile4 ? real_ReadFile4(h, off, dst, sz) : NN_FS_INVALID_ARG;
    size_t got = 0;
    return read_file_loop(f->h, off, dst, sz, &got);
}

EXPORT u32 _ZN2nn2fs11GetFileSizeEPlNS0_10FileHandleE(s64* out_size, NnFileHandle h) {
    OpenSdFile* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_GetFileSize ? real_GetFileSize(out_size, h) : NN_FS_INVALID_ARG;
    if (out_size) *out_size = f->size;
    return 0;
}

EXPORT void _ZN2nn2fs9CloseFileENS0_10FileHandleE(NnFileHandle h) {
    OpenSdFile* f = NULL;
    if (!is_our_file(h.handle, &f)) {
        if (real_CloseFile) real_CloseFile(h);
        return;
    }
    spin_lock(&g_handle_lock);
    Handle to_close = f->h;
    f->h = INVALID_HANDLE;
    f->in_use = false;
    spin_unlock(&g_handle_lock);
    if (to_close != INVALID_HANDLE)
        rawSvcCloseHandle(to_close);
}

EXPORT u32 _ZN2nn2fs13OpenDirectoryEPNS0_15DirectoryHandleEPKci(
    NnDirHandle* out, const char* path, int mode) {
    ensure_init();
    const char* rel = match_rom_mount(path);
    if (!rel)
        return real_OpenDirectory ? real_OpenDirectory(out, path, mode) : NN_FS_PATH_NOT_FOUND;
    char sd_path[FS_MAX_PATH];
    format_sd_path(rel, sd_path, sizeof(sd_path));
    Handle dh = INVALID_HANDLE;
    if (R_FAILED(hipc_fs_open_obj(g_sd, 9u, sd_path, (u32)mode, &dh)))
        return NN_FS_PATH_NOT_FOUND;
    spin_lock(&g_handle_lock);
    for (int i = 0; i < MAX_OPEN_DIRS; i++) {
        if (!g_dirs[i].in_use) {
            g_dirs[i].in_use = true;
            g_dirs[i].h = dh;
            out->handle = &g_dirs[i];
            spin_unlock(&g_handle_lock);
            return 0;
        }
    }
    spin_unlock(&g_handle_lock);
    rawSvcCloseHandle(dh);
    return NN_FS_OUT_OF_HANDLES;
}

EXPORT u32 _ZN2nn2fs13ReadDirectoryEPlPNS0_14DirectoryEntryENS0_15DirectoryHandleEl(
    s64* out_count, NnDirectoryEntry* out_buf, NnDirHandle h, s64 max_count) {
    OpenSdDir* d = NULL;
    if (!is_our_dir(h.handle, &d))
        return real_ReadDirectory ? real_ReadDirectory(out_count, out_buf, h, max_count) : NN_FS_INVALID_ARG;
    return hipc_dir_read(d->h, out_count, out_buf, (u64)max_count);
}

EXPORT u32 _ZN2nn2fs22GetDirectoryEntryCountEPlNS0_15DirectoryHandleE(s64* out_count, NnDirHandle h) {
    OpenSdDir* d = NULL;
    if (!is_our_dir(h.handle, &d))
        return real_GetDirEntryCount ? real_GetDirEntryCount(out_count, h) : NN_FS_INVALID_ARG;
    return hipc_dir_get_count(d->h, out_count);
}

EXPORT void _ZN2nn2fs14CloseDirectoryENS0_15DirectoryHandleE(NnDirHandle h) {
    OpenSdDir* d = NULL;
    if (!is_our_dir(h.handle, &d)) {
        if (real_CloseDirectory) real_CloseDirectory(h);
        return;
    }
    spin_lock(&g_handle_lock);
    Handle to_close = d->h;
    d->h = INVALID_HANDLE;
    d->in_use = false;
    spin_unlock(&g_handle_lock);
    if (to_close != INVALID_HANDLE)
        rawSvcCloseHandle(to_close);
}

// ---- Exported nn::sm::GetServiceHandle fallback via kaiHEN SM proxy ----
EXPORT u32 _ZN2nn2sm16GetServiceHandleEPNS_3svc6HandleEPKcm(
    u32* out_handle, const char* name, size_t name_len) {
    ensure_init();
    u32 rc = real_GetServiceHandle ? real_GetServiceHandle(out_handle, name, name_len)
                                   : MAKERESULT(21, 1);
    if (R_SUCCEEDED(rc) || g_hen_sm == INVALID_HANDLE || !name || !name_len || name_len > 8)
        return rc;
    Handle h = INVALID_HANDLE;
    if (R_SUCCEEDED(hipc_sm_get_service(g_hen_sm, name, name_len, &h)) && h != INVALID_HANDLE) {
        char sbuf[9];
        s_memset(sbuf, 0, sizeof(sbuf));
        s_memcpy(sbuf, name, name_len);
        log_kv("GetServiceHandle HEN proxy OK: ", sbuf, NULL);
        if (out_handle) *out_handle = h;
        return 0;
    }
    return rc;
}
