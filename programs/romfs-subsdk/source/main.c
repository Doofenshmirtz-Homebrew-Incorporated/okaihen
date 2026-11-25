// SPDX-License-Identifier: MIT
// Freestanding Switch 1 & Switch 2 subsdk NSO for native Loader (ldr:pm) launching:
// - Redirects nn::fs RomFS to a .nup archive (multi-partition NUP\x01/TOC\x01) or unpacked SD folder
//   (supporting <App>/game/romfs, <App>/romfs, and optional romfs_update/ overlay).
// - Redirects all SaveData / DeviceSaveData / CacheStorage / TemporaryStorage / BCAT to SD
//   (/kaihen/saves/<target_tid>/{user,device,cache,temp,bcat}/) with full RW support (zero NAND writes).
// - Redirects DLC (nn::aoc + nn::fs::MountAddOnContent) to multi-partition NUP DLCs or SD dlc/ folders.
// - Falls back to kaiHEN's SM proxy for services denied to the donor title (e.g. pctl:s/a/r).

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

#define INVALID_HANDLE              0u
#define CUR_PROCESS_HANDLE          0xFFFF8001u
#define R_SUCCEEDED(r)              ((r) == 0)
#define R_FAILED(r)                 ((r) != 0)
#define MAKERESULT(m, d)            ((((m) & 0x1ffu)) | (((d) & 0x1fffu) << 9))

#define NN_FS_PATH_NOT_FOUND        MAKERESULT(2, 1)
#define NN_FS_PATH_ALREADY_EXISTS   MAKERESULT(2, 2)
#define NN_FS_INVALID_ARG           MAKERESULT(2, 6002)
#define NN_FS_OUT_OF_HANDLES        MAKERESULT(2, 6003)
#define NN_FS_UNSUPPORTED_OPERATION MAKERESULT(2, 6300)

#define FS_MAX_PATH                 0x301
#define FS_OPEN_READ                1u
#define FS_OPEN_WRITE               2u
#define FS_OPEN_APPEND              4u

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

typedef struct { void* handle; } NnFileHandle;
typedef struct { void* handle; } NnDirHandle;

typedef struct {
    char name[0x301];
    u8 pad0[3];
    u8 type;
    u8 pad1[3];
    s64 file_size;
} NnDirectoryEntry;

_Static_assert(sizeof(NnDirectoryEntry) == 0x310, "NnDirectoryEntry size");

// ---- Multi-partition NUP\x01 / TOC\x01 structs ----
typedef struct {
    u64 title_id;
    u32 root_dir_idx;
    u32 exefs_dir_idx;
    u32 romfs_dir_idx;
    u32 version;
    u64 kind; // 0=game, 2=DLC
    u64 data_off;
    u64 data_size;
    u64 reserved[2];
} NupPartEntry;

_Static_assert(sizeof(NupPartEntry) == 0x40, "NupPartEntry size");

typedef struct {
    u32 name_off;
    u32 name_len;
    u32 first_child;
    u32 child_count;
    u32 reserved0;
    u32 reserved1;
} NupDirEntry;

_Static_assert(sizeof(NupDirEntry) == 0x18, "NupDirEntry size");

typedef struct {
    u32 name_off;
    u32 name_len;
    u64 size;
    u64 data_off;
    u64 size2;
    u8 sha256[32];
    u64 reserved0;
    u64 reserved1;
} NupFileEntry;

_Static_assert(sizeof(NupFileEntry) == 0x50, "NupFileEntry size");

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

// Hidden definitions so GCC-emitted struct copies/zeroing have zero UND symbols
__attribute__((visibility("hidden"))) void* memcpy(void* dst, const void* src, size_t n) {
    return s_memcpy(dst, src, n);
}

__attribute__((visibility("hidden"))) void* memset(void* dst, int v, size_t n) {
    return s_memset(dst, v, n);
}

static const char* s_strchr(const char* s, int c) {
    if (!s) return NULL;
    while (*s) {
        if (*s == (char)c) return s;
        s++;
    }
    return NULL;
}

static void append_str(char* dst, size_t dst_sz, size_t* pos, const char* s) {
    if (!s) return;
    while (*s && *pos + 1 < dst_sz)
        dst[(*pos)++] = *s++;
    dst[*pos] = '\0';
}

static void append_hex64(char* dst, size_t dst_sz, size_t* pos, u64 v) {
    static const char hx[] = "0123456789abcdef";
    for (int sh = 60; sh >= 0; sh -= 4) {
        if (*pos + 1 < dst_sz)
            dst[(*pos)++] = hx[(v >> sh) & 0xfu];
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

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool parse_hex64(const char* s, u64* out) {
    u64 v = 0;
    for (int i = 0; i < 16; i++) {
        int d = hex_nibble(s[i]);
        if (d < 0) return false;
        v = (v << 4) | (u64)d;
    }
    *out = v;
    return true;
}

static u64 extract_tid_from_path(const char* s) {
    if (!s) return 0;
    const size_t len = s_strlen(s);
    for (size_t i = 0; i + 16 <= len; i++) {
        u64 tid = 0;
        if (parse_hex64(s + i, &tid) &&
            (i == 0 || hex_nibble(s[i - 1]) < 0) &&
            (i + 16 == len || hex_nibble(s[i + 16]) < 0)) {
            if ((tid >> 56) == 0x01 || (tid >> 56) == 0x04)
                return tid;
        }
    }
    return 0;
}

static bool has_nup_ext(const char* s) {
    const size_t n = s_strlen(s);
    if (n < 5) return false;
    const char* e = s + n - 4;
    return e[0] == '.' &&
           (e[1] == 'n' || e[1] == 'N') &&
           (e[2] == 'u' || e[2] == 'U') &&
           (e[3] == 'p' || e[3] == 'P');
}

// ---- Atomic spinlock (TLS-free, safe on any thread) ----
typedef struct { volatile int locked; } SpinLock;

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

static Result cmif_parse_reply(u32* tls, Handle* out_copy, Handle* out_move, u64* out_u64, u32* out_u32) {
    const u32 h0 = tls[0];
    const u32 h1 = tls[1];
    u32 idx = 2;
    if (h1 & (1u << 31)) {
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
    idx += n_ptr * 2u + (n_send + n_recv + n_exch) * 3u;
    idx = (idx + 3u) & ~3u;
    if (tls[idx] != 0x4f434653u) // "SFCO"
        return MAKERESULT(11, 1);
    const Result rc = tls[idx + 2];
    if (R_SUCCEEDED(rc)) {
        if (out_u64) *out_u64 = (u64)tls[idx + 4] | ((u64)tls[idx + 5] << 32);
        if (out_u32) *out_u32 = tls[idx + 4];
    }
    return rc;
}

static Result hipc_sm_register_client(Handle sm) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u;
    tls[1] = 10u | (1u << 31);
    tls[2] = 1u;
    tls[8] = 0x49434653u;
    tls[10] = 0u;
    Result rc = rawSvcSendSyncRequest(sm);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, NULL, NULL, NULL);
}

static Result hipc_sm_get_service(Handle sm, const char* name, size_t len, Handle* out) {
    const u64 enc = encode_sm_name(name, len);
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u;
    tls[1] = 10u;
    tls[4] = 0x49434653u;
    tls[6] = 1u;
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
    tls[2] = 1u | (1u << 1);
    tls[5] = CUR_PROCESS_HANDLE;
    tls[8] = 0x49434653u;
    tls[10] = 4u;
    Result rc = rawSvcSendSyncRequest(ro);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, NULL, NULL, NULL);
}

static Result hipc_ro_get_hen(Handle ro, Handle* out_hen) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u;
    tls[1] = 10u | (1u << 31);
    tls[2] = 1u;
    tls[8] = 0x49434653u;
    tls[10] = 65001u;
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
    tls[6] = 18u;
    Result rc = rawSvcSendSyncRequest(fsp);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, out_sd, NULL, NULL);
}

static void pack_ptr_desc(u32* tls, u32 idx, const void* buf, u32 size, u32 counter) {
    const u64 addr = (u64)(uintptr_t)buf;
    tls[idx]     = (counter & 0x3fu) | (((u32)(addr >> 36) & 7u) << 6) |
                   (((u32)(addr >> 32) & 0xfu) << 12) | ((size & 0xffffu) << 16);
    tls[idx + 1] = (u32)(addr & 0xffffffffu);
}

static void pack_map_desc(u32* tls, u32 idx, const void* buf, u64 size, u32 flags) {
    const u64 addr = (u64)(uintptr_t)buf;
    tls[idx]     = (u32)(size & 0xffffffffu);
    tls[idx + 1] = (u32)(addr & 0xffffffffu);
    tls[idx + 2] = (flags & 3u) |
                   (((u32)(addr >> 36) & 7u) << 2) |
                   (((u32)(size >> 32) & 0xfu) << 24) |
                   (((u32)(addr >> 32) & 0xfu) << 28);
}

static void copy_fs_path(char out[FS_MAX_PATH], const char* path) {
    s_memset(out, 0, FS_MAX_PATH);
    if (!path) return;
    const size_t n = s_strlen(path);
    s_memcpy(out, path, n < FS_MAX_PATH - 1 ? n : FS_MAX_PATH - 1);
}

static Result hipc_fs_path_cmd(Handle sd, u32 cmd, const char* path, u64* out_u64, u32* out_u32) {
    char pbuf[FS_MAX_PATH];
    copy_fs_path(pbuf, path);
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u | (1u << 16);
    tls[1] = 8u;
    pack_ptr_desc(tls, 2, pbuf, FS_MAX_PATH, 0);
    tls[4] = 0x49434653u;
    tls[6] = cmd;
    Result rc = rawSvcSendSyncRequest(sd);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, NULL, out_u64, out_u32);
}

static Result hipc_fs_two_path_cmd(Handle sd, u32 cmd, const char* p1, const char* p2) {
    char b1[FS_MAX_PATH], b2[FS_MAX_PATH];
    copy_fs_path(b1, p1);
    copy_fs_path(b2, p2);
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u | (2u << 16);
    tls[1] = 8u;
    pack_ptr_desc(tls, 2, b1, FS_MAX_PATH, 0);
    pack_ptr_desc(tls, 4, b2, FS_MAX_PATH, 1);
    // idx=6 -> align4 = 8
    tls[8] = 0x49434653u;
    tls[10] = cmd;
    Result rc = rawSvcSendSyncRequest(sd);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, NULL, NULL, NULL);
}

static Result hipc_fs_get_entry_type(Handle sd, const char* path, u32* out_type) {
    return hipc_fs_path_cmd(sd, 7u, path, NULL, out_type);
}

static Result hipc_fs_open_obj(Handle sd, u32 cmd, const char* path, u32 mode, Handle* out) {
    char pbuf[FS_MAX_PATH];
    copy_fs_path(pbuf, path);
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u | (1u << 16);
    tls[1] = 9u;
    pack_ptr_desc(tls, 2, pbuf, FS_MAX_PATH, 0);
    tls[4] = 0x49434653u;
    tls[6] = cmd; // 8=OpenFile, 9=OpenDirectory
    tls[8] = mode;
    Result rc = rawSvcSendSyncRequest(sd);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, out, NULL, NULL);
}

static Result hipc_fs_create_file(Handle sd, const char* path, s64 size, u32 opt) {
    char pbuf[FS_MAX_PATH];
    copy_fs_path(pbuf, path);
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u | (1u << 16);
    tls[1] = 12u;
    pack_ptr_desc(tls, 2, pbuf, FS_MAX_PATH, 0);
    tls[4] = 0x49434653u;
    tls[6] = 0u; // CreateFile(u32 flags, pad, s64 size)
    tls[8] = opt;
    tls[9] = 0u;
    tls[10] = (u32)((u64)size & 0xffffffffu);
    tls[11] = (u32)((u64)size >> 32);
    Result rc = rawSvcSendSyncRequest(sd);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, NULL, NULL, NULL);
}

static Result hipc_fs_delete_file(Handle sd, const char* path) { return hipc_fs_path_cmd(sd, 1u, path, NULL, NULL); }
static Result hipc_fs_create_dir(Handle sd, const char* path) { return hipc_fs_path_cmd(sd, 2u, path, NULL, NULL); }
static Result hipc_fs_delete_dir(Handle sd, const char* path) { return hipc_fs_path_cmd(sd, 3u, path, NULL, NULL); }
static Result hipc_fs_delete_dir_rec(Handle sd, const char* path) { return hipc_fs_path_cmd(sd, 4u, path, NULL, NULL); }
static Result hipc_fs_rename_file(Handle sd, const char* p1, const char* p2) { return hipc_fs_two_path_cmd(sd, 5u, p1, p2); }
static Result hipc_fs_rename_dir(Handle sd, const char* p1, const char* p2) { return hipc_fs_two_path_cmd(sd, 6u, p1, p2); }
static Result hipc_fs_clean_dir_rec(Handle sd, const char* path) { return hipc_fs_path_cmd(sd, 11u, path, NULL, NULL); }
static Result hipc_fs_get_free_space(Handle sd, const char* path, s64* out) {
    u64 v = 0; Result rc = hipc_fs_path_cmd(sd, 12u, path, &v, NULL); if (R_SUCCEEDED(rc) && out) *out = (s64)v; return rc;
}
static Result hipc_fs_get_total_space(Handle sd, const char* path, s64* out) {
    u64 v = 0; Result rc = hipc_fs_path_cmd(sd, 13u, path, &v, NULL); if (R_SUCCEEDED(rc) && out) *out = (s64)v; return rc;
}

static Result hipc_fs_commit(Handle sd) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u;
    tls[1] = 8u;
    tls[4] = 0x49434653u;
    tls[6] = 10u;
    Result rc = rawSvcSendSyncRequest(sd);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, NULL, NULL, NULL);
}

static Result hipc_file_read(Handle f, s64 off, void* dst, u64 size, u64* out_read) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u | (1u << 24);
    tls[1] = 14u;
    pack_map_desc(tls, 2, dst, size, 1u);
    tls[8]  = 0x49434653u;
    tls[10] = 0u;
    tls[12] = 0u;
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
    tls[0] = 4u | (1u << 20);
    tls[1] = 14u;
    pack_map_desc(tls, 2, src, size, 1u);
    tls[8]  = 0x49434653u;
    tls[10] = 1u;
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

static Result hipc_file_flush(Handle f) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u;
    tls[1] = 8u;
    tls[4] = 0x49434653u;
    tls[6] = 2u;
    Result rc = rawSvcSendSyncRequest(f);
    if (R_FAILED(rc)) return rc;
    return cmif_parse_reply(tls, NULL, NULL, NULL, NULL);
}

static Result hipc_file_set_size(Handle f, s64 size) {
    u32* tls = get_tls_ipc();
    s_memset(tls, 0, 0x80);
    tls[0] = 4u;
    tls[1] = 10u;
    tls[4] = 0x49434653u;
    tls[6] = 3u;
    tls[8] = (u32)((u64)size & 0xffffffffu);
    tls[9] = (u32)((u64)size >> 32);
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
    tls[6] = 4u;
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
    tls[0] = 4u | (1u << 24);
    tls[1] = 8u;
    pack_map_desc(tls, 2, buf, max_cnt * sizeof(NnDirectoryEntry), 0u);
    tls[8]  = 0x49434653u;
    tls[10] = 0u;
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
    tls[6] = 1u;
    Result rc = rawSvcSendSyncRequest(d);
    if (R_FAILED(rc)) return rc;
    u64 cnt = 0;
    rc = cmif_parse_reply(tls, NULL, NULL, &cnt, NULL);
    if (out_cnt) *out_cnt = (s64)cnt;
    return rc;
}

// ---- Global VFS / NUP / DLC state ----
#define MAX_VFS_MOUNTS  32
#define MAX_OPEN_FILES  1024
#define MAX_OPEN_DIRS   256
#define MAX_DLC_ENTRIES 64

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
    char sd_root[FS_MAX_PATH];
    bool has_overlay;
    char sd_overlay[FS_MAX_PATH];
} VfsMount;

typedef struct {
    int index;
    bool is_nup;
    u32 nup_dir_idx;
    char sd_root[FS_MAX_PATH];
} DlcEntry;

typedef struct {
    bool in_use;
    bool is_nup;
    bool is_rw;
    int open_mode;
    u32 file_idx;
    Handle h;
    s64 size;
} OpenFileSlot;

typedef struct {
    bool in_use;
    bool is_nup;
    u32 dir_idx;
    u32 cursor;
    int mode;
    Handle h;
} OpenDirSlot;

// NUP archive state (TOC loaded lazily via sdk malloc on first MountRom/AOC)
typedef struct {
    bool is_nup_mode;
    bool toc_loaded;
    Handle file_h;
    u64 toc_off;
    u64 toc_size;
    u8* toc_buf;
    u32 part_count;
    u64 dir_count;
    u64 file_count;
    const NupPartEntry* parts;
    const NupDirEntry* dirs;
    const NupFileEntry* files;
    const u32* children;
    const char* strings;
    u64 str_size;
    u32 romfs_dir_idx;
    bool has_romfs;
} SubNup;

static SpinLock g_init_lock = {0};
static SpinLock g_nup_lock = {0};
static SpinLock g_handle_lock = {0};
static SpinLock g_log_lock = {0};
static volatile int g_initialized = 0;

static Handle g_sd = INVALID_HANDLE;
static Handle g_hen_sm = INVALID_HANDLE;
static Handle g_log_file = INVALID_HANDLE;
static s64 g_log_pos = 0;

static u64 g_target_tid = 0;
static char g_cfg_path[FS_MAX_PATH] = {};
static char g_romfs_root[FS_MAX_PATH] = {};
static char g_romfs_overlay[FS_MAX_PATH] = {};
static bool g_has_romfs = false;
static bool g_has_overlay = false;
static SubNup g_nup = {};

static VfsMount g_mounts[MAX_VFS_MOUNTS] = {};
static OpenFileSlot g_files[MAX_OPEN_FILES] = {};
static OpenDirSlot g_dirs[MAX_OPEN_DIRS] = {};
static DlcEntry g_dlcs[MAX_DLC_ENTRIES] = {};
static int g_dlc_count = 0;
static bool g_dlc_scanned = false;
static u32 g_open_count = 0;

// Real SDK function pointers resolved dynamically from sdk's DT_SYMTAB
static void* (*sdk_malloc)(size_t) = NULL;
static u32 (*real_Unmount)(const char*) = NULL;
static bool (*real_IsMounted)(const char*) = NULL;
static bool (*real_IsPathMounted)(const char*) = NULL;
static u32 (*real_GetEntryType)(u32*, const char*) = NULL;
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

// ---- Path & SD directory helpers ----
static void format_sd_subpath(const char* root, const char* rel, char* out, size_t out_sz) {
    size_t pos = 0;
    out[0] = '\0';
    append_str(out, out_sz, &pos, root);
    while (pos > 1 && out[pos - 1] == '/')
        out[--pos] = '\0';
    if (rel) {
        while (*rel == '/') rel++;
        if (*rel) {
            append_str(out, out_sz, &pos, "/");
            append_str(out, out_sz, &pos, rel);
        }
    }
    if (pos == 0)
        append_str(out, out_sz, &pos, "/");
}

static void format_save_root(u64 app_id, const char* kind_sub, int idx, char* out, size_t out_sz) {
    const u64 tid = app_id ? app_id : g_target_tid;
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
    if (g_sd == INVALID_HANDLE || !path || path[0] != '/')
        return;
    char tmp[FS_MAX_PATH];
    size_t len = s_strlen(path);
    if (len >= sizeof(tmp)) len = sizeof(tmp) - 1;
    s_memcpy(tmp, path, len);
    tmp[len] = '\0';
    for (size_t i = 1; i <= len; i++) {
        if (tmp[i] == '/' || tmp[i] == '\0') {
            char saved = tmp[i];
            tmp[i] = '\0';
            if (tmp[1] != '\0')
                hipc_fs_create_dir(g_sd, tmp);
            tmp[i] = saved;
        }
    }
}

static bool sd_dir_exists(const char* path) {
    if (g_sd == INVALID_HANDLE || !path || !path[0]) return false;
    u32 et = 0;
    return R_SUCCEEDED(hipc_fs_get_entry_type(g_sd, path, &et)) && et == 0;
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

static Result write_file_loop(Handle h, s64 off, const void* src, size_t sz, u32 opt) {
    if (off < 0) return NN_FS_INVALID_ARG;
    if (sz == 0) {
        if (opt & 1u) return hipc_file_flush(h);
        return 0;
    }
    u64 total = 0;
    while (total < sz) {
        u64 chunk = (sz - total) > 0x400000 ? 0x400000 : (sz - total);
        const u32 chunk_opt = (total + chunk >= sz) ? opt : 0u;
        Result rc = hipc_file_write(h, off + (s64)total, (const u8*)src + total, chunk, chunk_opt);
        if (R_FAILED(rc)) return rc;
        total += chunk;
    }
    return 0;
}

// ---- Multi-partition NUP\x01 / TOC\x01 support ----
static bool nup_lookup_in_dir(u32 root_dir_idx, const char* rel_path, bool* out_is_dir, u32* out_idx) {
    if (!g_nup.toc_loaded || root_dir_idx >= g_nup.dir_count)
        return false;
    u32 cur = root_dir_idx;
    const char* p = rel_path ? rel_path : "";
    while (*p == '/') p++;
    if (!*p) {
        if (out_is_dir) *out_is_dir = true;
        if (out_idx) *out_idx = cur;
        return true;
    }
    while (*p) {
        const char* seg = p;
        while (*p && *p != '/') p++;
        const size_t seg_len = (size_t)(p - seg);
        while (*p == '/') p++;
        const bool last = (*p == '\0');
        const NupDirEntry* d = &g_nup.dirs[cur];
        bool found = false;
        for (u32 i = 0; i < d->child_count; i++) {
            const u32 node = g_nup.children[d->first_child + i];
            if (node < g_nup.dir_count) {
                const NupDirEntry* cd = &g_nup.dirs[node];
                if (cd->name_len == seg_len &&
                    s_memcmp(g_nup.strings + cd->name_off, seg, seg_len) == 0) {
                    if (last) {
                        if (out_is_dir) *out_is_dir = true;
                        if (out_idx) *out_idx = node;
                        return true;
                    }
                    cur = node;
                    found = true;
                    break;
                }
            } else if (last && node < g_nup.dir_count + g_nup.file_count) {
                const u32 fidx = node - (u32)g_nup.dir_count;
                const NupFileEntry* cf = &g_nup.files[fidx];
                if (cf->name_len == seg_len &&
                    s_memcmp(g_nup.strings + cf->name_off, seg, seg_len) == 0) {
                    if (out_is_dir) *out_is_dir = false;
                    if (out_idx) *out_idx = fidx;
                    return true;
                }
            }
        }
        if (!found) return false;
    }
    return false;
}

static Result nup_read_file(u32 file_idx, s64 off, void* dst, size_t sz, size_t* out_read) {
    if (out_read) *out_read = 0;
    if (!g_nup.toc_loaded || file_idx >= g_nup.file_count || off < 0)
        return NN_FS_INVALID_ARG;
    const NupFileEntry* fe = &g_nup.files[file_idx];
    if ((u64)off >= fe->size)
        return 0;
    size_t want = sz;
    if ((u64)off + want > fe->size)
        want = (size_t)(fe->size - (u64)off);
    return read_file_loop(g_nup.file_h, (s64)(fe->data_off + (u64)off), dst, want, out_read);
}

static void ensure_nup_toc_loaded(void) {
    if (!g_nup.is_nup_mode || g_nup.toc_loaded || g_nup.file_h == INVALID_HANDLE)
        return;
    spin_lock(&g_nup_lock);
    if (!g_nup.toc_loaded && sdk_malloc && g_nup.toc_size >= 0x30 && g_nup.toc_size <= 0x4000000) {
        u8* buf = (u8*)sdk_malloc((size_t)g_nup.toc_size);
        if (buf) {
            size_t got = 0;
            if (R_SUCCEEDED(read_file_loop(g_nup.file_h, (s64)g_nup.toc_off, buf, (size_t)g_nup.toc_size, &got)) &&
                got == g_nup.toc_size && s_memcmp(buf, "TOC\x01", 4) == 0) {
                u32 part_cnt = 0;
                u64 dir_cnt = 0, file_cnt = 0, str_off = 0, str_sz = 0;
                s_memcpy(&part_cnt, buf + 0x04, 4);
                s_memcpy(&dir_cnt,  buf + 0x08, 8);
                s_memcpy(&file_cnt, buf + 0x10, 8);
                s_memcpy(&str_off,  buf + 0x18, 8);
                s_memcpy(&str_sz,   buf + 0x20, 8);
                const u64 parts_off = 0x30;
                const u64 dirs_off  = parts_off + (u64)part_cnt * sizeof(NupPartEntry);
                const u64 files_off = dirs_off  + dir_cnt * sizeof(NupDirEntry);
                const u64 child_off = files_off + file_cnt * sizeof(NupFileEntry);
                if (child_off <= str_off && str_off + str_sz <= g_nup.toc_size) {
                    g_nup.toc_buf    = buf;
                    g_nup.part_count = part_cnt;
                    g_nup.dir_count  = dir_cnt;
                    g_nup.file_count = file_cnt;
                    g_nup.parts      = (const NupPartEntry*)(buf + parts_off);
                    g_nup.dirs       = (const NupDirEntry*)(buf + dirs_off);
                    g_nup.files      = (const NupFileEntry*)(buf + files_off);
                    g_nup.children   = (const u32*)(buf + child_off);
                    g_nup.strings    = (const char*)(buf + str_off);
                    g_nup.str_size   = str_sz;
                    for (u32 pi = 0; pi < part_cnt; pi++) {
                        if (g_nup.parts[pi].kind == 0 && g_nup.parts[pi].romfs_dir_idx < dir_cnt) {
                            g_nup.romfs_dir_idx = g_nup.parts[pi].romfs_dir_idx;
                            g_nup.has_romfs = true;
                            if (g_nup.parts[pi].title_id)
                                g_target_tid = g_nup.parts[pi].title_id;
                            break;
                        }
                    }
                    g_nup.toc_loaded = true;
                    log_kv("NUP TOC loaded: ", g_cfg_path, g_nup.has_romfs ? " (romfs=OK)" : " (no romfs)");
                }
            }
        }
    }
    spin_unlock(&g_nup_lock);
}

// ---- DLC discovery ----
static int parse_dlc_index(const char* name) {
    if (!name || !name[0]) return -1;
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
    const size_t len = s_strlen(name);
    if (len < 16) {
        bool all_dec = true;
        int val = 0;
        for (size_t i = 0; i < len; i++) {
            if (name[i] < '0' || name[i] > '9' || val > 1000000) { all_dec = false; break; }
            val = val * 10 + (name[i] - '0');
        }
        if (all_dec) return val > 0 ? val : -1;
    }
    for (size_t i = 0; i + 16 <= len; i++) {
        u64 tid = 0;
        if (parse_hex64(name + i, &tid) &&
            (i == 0 || hex_nibble(name[i - 1]) < 0) &&
            (i + 16 == len || hex_nibble(name[i + 16]) < 0)) {
            int idx = (int)(tid & 0xFFFull);
            if (idx > 0) return idx;
        }
    }
    return -1;
}

static void add_dlc_sd(int idx, const char* root_path) {
    for (int i = 0; i < g_dlc_count; i++) if (g_dlcs[i].index == idx) return;
    if (g_dlc_count >= MAX_DLC_ENTRIES) return;
    g_dlcs[g_dlc_count].index = idx;
    g_dlcs[g_dlc_count].is_nup = false;
    g_dlcs[g_dlc_count].nup_dir_idx = 0;
    copy_fs_path(g_dlcs[g_dlc_count].sd_root, root_path);
    g_dlc_count++;
}

static void add_dlc_nup(int idx, u32 dir_idx) {
    for (int i = 0; i < g_dlc_count; i++) if (g_dlcs[i].index == idx) return;
    if (g_dlc_count >= MAX_DLC_ENTRIES) return;
    g_dlcs[g_dlc_count].index = idx;
    g_dlcs[g_dlc_count].is_nup = true;
    g_dlcs[g_dlc_count].nup_dir_idx = dir_idx;
    g_dlcs[g_dlc_count].sd_root[0] = '\0';
    g_dlc_count++;
}

static void resolve_dlc_sd_root(const char* sub, char* out, size_t out_sz) {
    (void)out_sz;
    char cand[FS_MAX_PATH];
    format_sd_subpath(sub, "romfs", cand, sizeof(cand));
    if (sd_dir_exists(cand)) { copy_fs_path(out, cand); return; }
    format_sd_subpath(sub, "0/romfs", cand, sizeof(cand));
    if (sd_dir_exists(cand)) { copy_fs_path(out, cand); return; }
    copy_fs_path(out, sub);
}

static void scan_dlc_sd_parent(const char* parent) {
    if (!sd_dir_exists(parent)) return;
    char direct[FS_MAX_PATH];
    format_sd_subpath(parent, "romfs", direct, sizeof(direct));
    if (sd_dir_exists(direct)) { add_dlc_sd(1, direct); return; }
    Handle dh = INVALID_HANDLE;
    if (R_FAILED(hipc_fs_open_obj(g_sd, 9u, parent, 1u, &dh))) return;
    NnDirectoryEntry ents[8];
    s64 got = 0;
    while (R_SUCCEEDED(hipc_dir_read(dh, &got, ents, 8)) && got > 0) {
        for (s64 i = 0; i < got; i++) {
            int idx = parse_dlc_index(ents[i].name);
            if (idx <= 0) continue;
            char sub[FS_MAX_PATH], romsub[FS_MAX_PATH];
            format_sd_subpath(parent, ents[i].name, sub, sizeof(sub));
            resolve_dlc_sd_root(sub, romsub, sizeof(romsub));
            add_dlc_sd(idx, romsub);
        }
    }
    rawSvcCloseHandle(dh);
}

static void ensure_dlcs_scanned(void) {
    if (g_dlc_scanned) return;
    ensure_nup_toc_loaded();
    spin_lock(&g_handle_lock);
    if (g_dlc_scanned) { spin_unlock(&g_handle_lock); return; }
    g_dlc_scanned = true;
    spin_unlock(&g_handle_lock);

    if (g_nup.toc_loaded) {
        for (u32 pi = 0; pi < g_nup.part_count; pi++) {
            const NupPartEntry* pe = &g_nup.parts[pi];
            if ((pe->kind == 2 || pe->exefs_dir_idx >= g_nup.dir_count) &&
                pe->romfs_dir_idx < g_nup.dir_count) {
                int idx = (int)(pe->title_id & 0xFFFull);
                if (idx > 0) add_dlc_nup(idx, pe->romfs_dir_idx);
            }
        }
    } else if (g_cfg_path[0]) {
        char dpath[FS_MAX_PATH];
        format_sd_subpath(g_cfg_path, "dlc", dpath, sizeof(dpath));
        scan_dlc_sd_parent(dpath);
        format_sd_subpath(g_cfg_path, "aoc", dpath, sizeof(dpath));
        scan_dlc_sd_parent(dpath);
    }
    if (g_target_tid) {
        char gpath[FS_MAX_PATH];
        size_t pos = 0;
        gpath[0] = '\0';
        append_str(gpath, sizeof(gpath), &pos, "/kaihen/dlc/");
        append_hex64(gpath, sizeof(gpath), &pos, g_target_tid);
        scan_dlc_sd_parent(gpath);
    }
    // Insertion sort by index
    for (int i = 1; i < g_dlc_count; i++) {
        DlcEntry key = g_dlcs[i];
        int j = i - 1;
        while (j >= 0 && g_dlcs[j].index > key.index) { g_dlcs[j + 1] = g_dlcs[j]; j--; }
        g_dlcs[j + 1] = key;
    }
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
        if (R_FAILED(rawSvcQueryMemory(&mi, &pi, addr)) || mi.size == 0) break;
        const u64 next = mi.addr + mi.size;
        if (next <= addr) break;
        addr = next;
        if (mi.type != 3 || mi.perm != 5 || mi.addr == my_base || mi.size < 0x1000) continue;
        const u32 mod_off = *(const u32*)(uintptr_t)(mi.addr + 4);
        if (mod_off < 8 || mod_off + 0x20 > mi.size) continue;
        const u8* mod0 = (const u8*)(uintptr_t)(mi.addr + mod_off);
        if (s_memcmp(mod0, "MOD0", 4) != 0) continue;
        const int32_t dyn_rel = *(const int32_t*)(mod0 + 4);
        const Elf64_Dyn* dyn = (const Elf64_Dyn*)(mod0 + dyn_rel);
        u64 symtab = 0, strtab = 0, strsz = 0, hash = 0;
        for (int i = 0; i < 64 && dyn[i].d_tag != 0; i++) {
            if (dyn[i].d_tag == 4) hash = dyn[i].d_val;
            else if (dyn[i].d_tag == 5) strtab = dyn[i].d_val;
            else if (dyn[i].d_tag == 6) symtab = dyn[i].d_val;
            else if (dyn[i].d_tag == 10) strsz = dyn[i].d_val;
        }
        if (!symtab || !strtab || !strsz) continue;
        u32 nsyms = hash ? ((const u32*)(uintptr_t)(mi.addr + hash))[1]
                         : (strtab > symtab ? (u32)((strtab - symtab) / sizeof(Elf64_Sym)) : 0);
        if (nsyms == 0 || nsyms > 200000) continue;
        const Elf64_Sym* syms = (const Elf64_Sym*)(uintptr_t)(mi.addr + symtab);
        const char* strs = (const char*)(uintptr_t)(mi.addr + strtab);
        if (lookup_sym_in_mod(mi.addr, syms, nsyms, strs, strsz, "_ZN2nn4init5StartEmmPFvvES2_S2_")) {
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
    RESOLVE(sdk_malloc, "malloc");
    RESOLVE(real_Unmount, "_ZN2nn2fs7UnmountEPKc");
    RESOLVE(real_IsMounted, "_ZN2nn2fs9IsMountedEPKc");
    RESOLVE(real_IsPathMounted, "_ZN2nn2fs13IsPathMountedEPKc");
    RESOLVE(real_GetEntryType, "_ZN2nn2fs12GetEntryTypeEPNS0_18DirectoryEntryTypeEPKc");
    RESOLVE(real_OpenFile, "_ZN2nn2fs8OpenFileEPNS0_10FileHandleEPKci");
    RESOLVE(real_ReadFile4, "_ZN2nn2fs8ReadFileENS0_10FileHandleElPvm");
    RESOLVE(real_ReadFile5Opt, "_ZN2nn2fs8ReadFileENS0_10FileHandleElPvmRKNS0_10ReadOptionE");
    RESOLVE(real_ReadFile5Out, "_ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvm");
    RESOLVE(real_ReadFile6, "_ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvmRKNS0_10ReadOptionE");
    RESOLVE(real_ReadFileAtOnce, "_ZN2nn2fs14ReadFileAtOnceEPKcPvm");
    RESOLVE(real_WriteFile, "_ZN2nn2fs9WriteFileENS0_10FileHandleElPKvmRKNS0_11WriteOptionE");
    RESOLVE(real_FlushFile, "_ZN2nn2fs9FlushFileENS0_10FileHandleE");
    RESOLVE(real_SetFileSize, "_ZN2nn2fs11SetFileSizeENS0_10FileHandleEl");
    RESOLVE(real_GetFileSize, "_ZN2nn2fs11GetFileSizeEPlNS0_10FileHandleE");
    RESOLVE(real_GetFileOpenMode, "_ZN2nn2fs15GetFileOpenModeENS0_10FileHandleE");
    RESOLVE(real_CloseFile, "_ZN2nn2fs9CloseFileENS0_10FileHandleE");
    RESOLVE(real_CreateFile2, "_ZN2nn2fs10CreateFileEPKcl");
    RESOLVE(real_CreateFile3, "_ZN2nn2fs10CreateFileEPKcli");
    RESOLVE(real_CreateAndWriteFileAtOnce, "_ZN2nn2fs24CreateAndWriteFileAtOnceEPKcPKvm");
    RESOLVE(real_DeleteFile, "_ZN2nn2fs10DeleteFileEPKc");
    RESOLVE(real_RenameFile, "_ZN2nn2fs10RenameFileEPKcS2_");
    RESOLVE(real_CreateDirectory, "_ZN2nn2fs15CreateDirectoryEPKc");
    RESOLVE(real_DeleteDirectory, "_ZN2nn2fs15DeleteDirectoryEPKc");
    RESOLVE(real_DeleteDirectoryRec, "_ZN2nn2fs26DeleteDirectoryRecursivelyEPKc");
    RESOLVE(real_CleanDirectoryRec, "_ZN2nn2fs25CleanDirectoryRecursivelyEPKc");
    RESOLVE(real_RenameDirectory, "_ZN2nn2fs15RenameDirectoryEPKcS2_");
    RESOLVE(real_GetFreeSpaceSize, "_ZN2nn2fs16GetFreeSpaceSizeEPlPKc");
    RESOLVE(real_GetTotalSpaceSize, "_ZN2nn2fs17GetTotalSpaceSizeEPlPKc");
    RESOLVE(real_Commit1, "_ZN2nn2fs6CommitEPKc");
    RESOLVE(real_Commit2, "_ZN2nn2fs6CommitEPKcRKNS0_12CommitOptionE");
    RESOLVE(real_CommitMulti, "_ZN2nn2fs6CommitEPKPKci");
    RESOLVE(real_CommitSaveData, "_ZN2nn2fs14CommitSaveDataEPKc");
    RESOLVE(real_OpenDirectory, "_ZN2nn2fs13OpenDirectoryEPNS0_15DirectoryHandleEPKci");
    RESOLVE(real_ReadDirectory, "_ZN2nn2fs13ReadDirectoryEPlPNS0_14DirectoryEntryENS0_15DirectoryHandleEl");
    RESOLVE(real_GetDirEntryCount, "_ZN2nn2fs22GetDirectoryEntryCountEPlNS0_15DirectoryHandleE");
    RESOLVE(real_CloseDirectory, "_ZN2nn2fs14CloseDirectoryENS0_15DirectoryHandleE");
    RESOLVE(real_GetServiceHandle, "_ZN2nn2sm16GetServiceHandleEPNS_3svc6HandleEPKcm");
    #undef RESOLVE
}

static void load_romfs_config(u64 donor_pid) {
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
                if (tid == donor_pid && ps < end) {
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
    s_memcpy(g_cfg_path, chosen, len);
    g_cfg_path[len] = '\0';

    u64 path_tid = extract_tid_from_path(g_cfg_path);
    if (path_tid) g_target_tid = path_tid;

    if (has_nup_ext(g_cfg_path)) {
        Handle nf = INVALID_HANDLE;
        if (R_SUCCEEDED(hipc_fs_open_obj(g_sd, 8u, g_cfg_path, 1u, &nf))) {
            u8 hdr[0x40];
            u64 hgot = 0;
            if (R_SUCCEEDED(hipc_file_read(nf, 0, hdr, sizeof(hdr), &hgot)) &&
                hgot >= 0x20 && s_memcmp(hdr, "NUP\x01", 4) == 0) {
                g_nup.is_nup_mode = true;
                g_nup.file_h = nf;
                s_memcpy(&g_nup.toc_off, hdr + 0x08, 8);
                s_memcpy(&g_nup.toc_size, hdr + 0x10, 8);
                u64 nup_tid = 0;
                s_memcpy(&nup_tid, hdr + 0x18, 8);
                if (nup_tid) g_target_tid = nup_tid;
                g_has_romfs = true;
                return;
            }
            rawSvcCloseHandle(nf);
        }
        return;
    }

    // Unpacked SD directory: support <App>/game/romfs, <App>/romfs, or direct romfs dir
    char cand[FS_MAX_PATH];
    format_sd_subpath(g_cfg_path, "game/romfs", cand, sizeof(cand));
    if (sd_dir_exists(cand)) {
        copy_fs_path(g_romfs_root, cand);
        g_has_romfs = true;
    } else {
        format_sd_subpath(g_cfg_path, "romfs", cand, sizeof(cand));
        if (sd_dir_exists(cand)) {
            copy_fs_path(g_romfs_root, cand);
            g_has_romfs = true;
        } else if (sd_dir_exists(g_cfg_path)) {
            copy_fs_path(g_romfs_root, g_cfg_path);
            g_has_romfs = true;
        }
    }
    format_sd_subpath(g_cfg_path, "romfs_update", cand, sizeof(cand));
    if (sd_dir_exists(cand)) {
        copy_fs_path(g_romfs_overlay, cand);
        g_has_overlay = true;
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

        u64 donor_pid = 0;
        rawSvcGetInfo(&donor_pid, 18u, CUR_PROCESS_HANDLE, 0);
        g_target_tid = donor_pid;

        if (g_sd != INVALID_HANDLE) {
            hipc_fs_create_dir(g_sd, "/kaihen");
            hipc_fs_delete_file(g_sd, "/kaihen/romfs-subsdk.log");
            hipc_fs_create_file(g_sd, "/kaihen/romfs-subsdk.log", 0, 0);
            hipc_fs_open_obj(g_sd, 8u, "/kaihen/romfs-subsdk.log", FS_OPEN_WRITE | FS_OPEN_APPEND, &g_log_file);
            load_romfs_config(donor_pid);

            char hx[17], tx[17];
            fmt_hex(donor_pid, hx, 16);
            fmt_hex(g_target_tid, tx, 16);
            log_kv("=== romfs-subsdk [sdvfs+nup+dlc] donor=", hx, " ===");
            log_kv("  target_tid=", tx, g_hen_sm != INVALID_HANDLE ? " hen_sm=OK" : " hen_sm=NO");
            log_kv("  source=", g_nup.is_nup_mode ? g_cfg_path : (g_has_romfs ? g_romfs_root : "(NONE)"),
                   g_nup.is_nup_mode ? " [NUP]" : " [RAW]");
        }
        __atomic_store_n(&g_initialized, 1, __ATOMIC_RELEASE);
    }
    spin_unlock(&g_init_lock);
}

// ---- VFS mount & handle lookup ----
static const VfsMount* match_vfs_mount(const char* path, const char** out_rel) {
    if (!path) return NULL;
    const char* colon = s_strchr(path, ':');
    if (!colon) return NULL;
    const size_t len = (size_t)(colon - path);
    if (len == 0 || len >= sizeof(g_mounts[0].name)) return NULL;
    for (int i = 0; i < MAX_VFS_MOUNTS; i++) {
        if (g_mounts[i].kind != MOUNT_NONE &&
            s_strlen(g_mounts[i].name) == len &&
            s_memcmp(g_mounts[i].name, path, len) == 0) {
            if (out_rel) *out_rel = colon + 1;
            return &g_mounts[i];
        }
    }
    return NULL;
}

static bool is_mount_ours(const char* name) {
    if (!name || !name[0]) return false;
    for (int i = 0; i < MAX_VFS_MOUNTS; i++) {
        if (g_mounts[i].kind != MOUNT_NONE && s_strcmp(g_mounts[i].name, name) == 0)
            return true;
    }
    return false;
}

static u32 register_mount_sd(const char* name, VfsMountKind kind, const char* root, const char* overlay) {
    if (!name || !name[0] || s_strlen(name) >= sizeof(g_mounts[0].name))
        return NN_FS_INVALID_ARG;
    spin_lock(&g_handle_lock);
    int slot = -1;
    for (int i = 0; i < MAX_VFS_MOUNTS; i++) {
        if (g_mounts[i].kind != MOUNT_NONE && s_strcmp(g_mounts[i].name, name) == 0) { slot = i; break; }
        if (slot < 0 && g_mounts[i].kind == MOUNT_NONE) slot = i;
    }
    if (slot < 0) { spin_unlock(&g_handle_lock); return NN_FS_INVALID_ARG; }
    s_memset(&g_mounts[slot], 0, sizeof(g_mounts[slot]));
    g_mounts[slot].kind = kind;
    s_memcpy(g_mounts[slot].name, name, s_strlen(name) + 1);
    if (root) copy_fs_path(g_mounts[slot].sd_root, root);
    if (overlay && overlay[0]) {
        g_mounts[slot].has_overlay = true;
        copy_fs_path(g_mounts[slot].sd_overlay, overlay);
    }
    spin_unlock(&g_handle_lock);
    return 0;
}

static u32 register_mount_nup(const char* name, u32 nup_dir) {
    if (!name || !name[0] || s_strlen(name) >= sizeof(g_mounts[0].name))
        return NN_FS_INVALID_ARG;
    spin_lock(&g_handle_lock);
    int slot = -1;
    for (int i = 0; i < MAX_VFS_MOUNTS; i++) {
        if (g_mounts[i].kind != MOUNT_NONE && s_strcmp(g_mounts[i].name, name) == 0) { slot = i; break; }
        if (slot < 0 && g_mounts[i].kind == MOUNT_NONE) slot = i;
    }
    if (slot < 0) { spin_unlock(&g_handle_lock); return NN_FS_INVALID_ARG; }
    s_memset(&g_mounts[slot], 0, sizeof(g_mounts[slot]));
    g_mounts[slot].kind = MOUNT_ROM_NUP;
    g_mounts[slot].nup_root_dir = nup_dir;
    s_memcpy(g_mounts[slot].name, name, s_strlen(name) + 1);
    spin_unlock(&g_handle_lock);
    return 0;
}

static void resolve_sd_read(const VfsMount* m, const char* rel, char* out, size_t out_sz) {
    if (m->has_overlay) {
        format_sd_subpath(m->sd_overlay, rel, out, out_sz);
        u32 et = 0;
        if (R_SUCCEEDED(hipc_fs_get_entry_type(g_sd, out, &et))) return;
    }
    format_sd_subpath(m->sd_root, rel, out, out_sz);
}

static bool is_our_file(void* h, OpenFileSlot** out) {
    const uintptr_t p = (uintptr_t)h;
    const uintptr_t lo = (uintptr_t)&g_files[0];
    const uintptr_t hi = (uintptr_t)&g_files[MAX_OPEN_FILES];
    if (p >= lo && p < hi && ((p - lo) % sizeof(OpenFileSlot)) == 0) {
        *out = (OpenFileSlot*)h;
        return (*out)->in_use;
    }
    return false;
}

static bool is_our_dir(void* h, OpenDirSlot** out) {
    const uintptr_t p = (uintptr_t)h;
    const uintptr_t lo = (uintptr_t)&g_dirs[0];
    const uintptr_t hi = (uintptr_t)&g_dirs[MAX_OPEN_DIRS];
    if (p >= lo && p < hi && ((p - lo) % sizeof(OpenDirSlot)) == 0) {
        *out = (OpenDirSlot*)h;
        return (*out)->in_use;
    }
    return false;
}

static u32 register_rom_mount(const char* name) {
    ensure_init();
    ensure_nup_toc_loaded();
    u32 rc;
    if (g_nup.is_nup_mode && g_nup.toc_loaded && g_nup.has_romfs) {
        rc = register_mount_nup(name, g_nup.romfs_dir_idx);
    } else if (g_has_romfs) {
        rc = register_mount_sd(name, MOUNT_SD_RO, g_romfs_root, g_has_overlay ? g_romfs_overlay : NULL);
    } else {
        rc = NN_FS_PATH_NOT_FOUND;
    }
    log_kv("MountRom: ", name ? name : "(null)", R_SUCCEEDED(rc) ? " -> OK" : " -> FAIL");
    return rc;
}

static u32 register_save_mount(const char* tag, const char* name, u64 app_id,
                               const char* sub, int idx, bool read_only) {
    ensure_init();
    char root[FS_MAX_PATH];
    format_save_root(app_id, sub, idx, root, sizeof(root));
    ensure_sd_dir_recursive(root);
    u32 rc = register_mount_sd(name, read_only ? MOUNT_SD_RO : MOUNT_SD_RW, root, NULL);
    log_kv(tag, ": ", root);
    return rc;
}

// ---- Exported nn::fs RomFS mount / query hooks ----
EXPORT u32 _ZN2nn2fs22QueryMountRomCacheSizeEPm(size_t* out) { ensure_init(); if (out) *out = 0x1000; return 0; }
EXPORT u32 _ZN2nn2fs22QueryMountRomCacheSizeEPmNS_13ApplicationIdE(size_t* out, u64 a) { (void)a; ensure_init(); if (out) *out = 0x1000; return 0; }
EXPORT u32 _ZN2nn2fs22QueryMountRomCacheSizeEPmi(size_t* out, int i) { (void)i; ensure_init(); if (out) *out = 0x1000; return 0; }
EXPORT u32 _ZN2nn2fs8MountRomEPKc(const char* name) { return register_rom_mount(name); }
EXPORT u32 _ZN2nn2fs8MountRomEPKcPvm(const char* name, void* b, size_t s) { (void)b; (void)s; return register_rom_mount(name); }
EXPORT u32 _ZN2nn2fs8MountRomEPKcNS_13ApplicationIdEPvm(const char* name, u64 a, void* b, size_t s) { (void)a; (void)b; (void)s; return register_rom_mount(name); }
EXPORT u32 _ZN2nn2fs8MountRomEPKciPvm(const char* name, int i, void* b, size_t s) { (void)i; (void)b; (void)s; return register_rom_mount(name); }
EXPORT bool _ZN2nn2fs11CanMountRomENS_13ApplicationIdE(u64 a) { (void)a; ensure_init(); return true; }

EXPORT u32 _ZN2nn2fs7UnmountEPKc(const char* name) {
    ensure_init();
    if (name) {
        spin_lock(&g_handle_lock);
        for (int i = 0; i < MAX_VFS_MOUNTS; i++) {
            if (g_mounts[i].kind != MOUNT_NONE && s_strcmp(g_mounts[i].name, name) == 0) {
                g_mounts[i].kind = MOUNT_NONE;
                g_mounts[i].name[0] = '\0';
                spin_unlock(&g_handle_lock);
                return 0;
            }
        }
        spin_unlock(&g_handle_lock);
    }
    return real_Unmount ? real_Unmount(name) : 0;
}

EXPORT bool _ZN2nn2fs9IsMountedEPKc(const char* name) {
    ensure_init();
    if (is_mount_ours(name)) return true;
    return real_IsMounted ? real_IsMounted(name) : false;
}

EXPORT bool _ZN2nn2fs13IsPathMountedEPKc(const char* path) {
    ensure_init();
    if (match_vfs_mount(path, NULL)) return true;
    return real_IsPathMounted ? real_IsPathMounted(path) : false;
}

// ---- Exported Save / DeviceSave / Cache / Temp / BCAT -> SD (zero NAND writes!) ----
EXPORT u32 _ZN2nn2fs13MountSaveDataEPKcRKNS_7account3UidE(const char* n, const void* u) { (void)u; return register_save_mount("MountSaveData", n, 0, "user", -1, false); }
EXPORT u32 _ZN2nn2fs13MountSaveDataEPKcNS0_6UserIdE(const char* n, u64 u0, u64 u1) { (void)u0; (void)u1; return register_save_mount("MountSaveData", n, 0, "user", -1, false); }
EXPORT u32 _ZN2nn2fs13MountSaveDataEPKcNS_13ApplicationIdERKNS_7account3UidE(const char* n, u64 a, const void* u) { (void)u; return register_save_mount("MountSaveData(App)", n, a, "user", -1, false); }
EXPORT u32 _ZN2nn2fs13MountSaveDataEPKcNS_3ncm13ApplicationIdENS0_6UserIdE(const char* n, u64 a, u64 u0, u64 u1) { (void)u0; (void)u1; return register_save_mount("MountSaveData(App)", n, a, "user", -1, false); }
EXPORT u32 _ZN2nn2fs21MountSaveDataReadOnlyEPKcNS_13ApplicationIdERKNS_7account3UidE(const char* n, u64 a, const void* u) { (void)u; return register_save_mount("MountSaveDataRO", n, a, "user", -1, true); }
EXPORT u32 _ZN2nn2fs21MountSaveDataReadOnlyEPKcNS_3ncm13ApplicationIdENS0_6UserIdE(const char* n, u64 a, u64 u0, u64 u1) { (void)u0; (void)u1; return register_save_mount("MountSaveDataRO", n, a, "user", -1, true); }
EXPORT u32 _ZN2nn2fs21MountSaveDataForDebugEPKc(const char* n) { return register_save_mount("MountSaveDataDbg", n, 0, "user", -1, false); }
EXPORT u32 _ZN2nn2fs14EnsureSaveDataERKNS_7account3UidE(const void* u) { (void)u; ensure_init(); char r[FS_MAX_PATH]; format_save_root(0, "user", -1, r, sizeof(r)); ensure_sd_dir_recursive(r); return 0; }
EXPORT bool _ZN2nn2fs18IsSaveDataExistingERKNS_7account3UidE(const void* u) { (void)u; ensure_init(); char r[FS_MAX_PATH]; format_save_root(0, "user", -1, r, sizeof(r)); ensure_sd_dir_recursive(r); return true; }
EXPORT bool _ZN2nn2fs18IsSaveDataExistingENS_13ApplicationIdERKNS_7account3UidE(u64 a, const void* u) { (void)u; ensure_init(); char r[FS_MAX_PATH]; format_save_root(a, "user", -1, r, sizeof(r)); ensure_sd_dir_recursive(r); return true; }
EXPORT u32 _ZN2nn2fs18IsSaveDataExistingEPbRKNS_7account3UidE(bool* out, const void* u) { (void)u; ensure_init(); char r[FS_MAX_PATH]; format_save_root(0, "user", -1, r, sizeof(r)); ensure_sd_dir_recursive(r); if (out) *out = true; return 0; }
EXPORT u32 _ZN2nn2fs18IsSaveDataExistingEPbNS_13ApplicationIdERKNS_7account3UidE(bool* out, u64 a, const void* u) { (void)u; ensure_init(); char r[FS_MAX_PATH]; format_save_root(a, "user", -1, r, sizeof(r)); ensure_sd_dir_recursive(r); if (out) *out = true; return 0; }
EXPORT u32 _ZN2nn2fs19MountDeviceSaveDataEPKc(const char* n) { return register_save_mount("MountDeviceSave", n, 0, "device", -1, false); }
EXPORT u32 _ZN2nn2fs19MountDeviceSaveDataEPKcNS_13ApplicationIdE(const char* n, u64 a) { return register_save_mount("MountDeviceSave", n, a, "device", -1, false); }
EXPORT u32 _ZN2nn2fs19MountDeviceSaveDataEPKcNS_3ncm13ApplicationIdE(const char* n, u64 a) { return register_save_mount("MountDeviceSave", n, a, "device", -1, false); }
EXPORT bool _ZN2nn2fs24IsDeviceSaveDataExistingENS_13ApplicationIdE(u64 a) { ensure_init(); char r[FS_MAX_PATH]; format_save_root(a, "device", -1, r, sizeof(r)); ensure_sd_dir_recursive(r); return true; }
EXPORT u32 _ZN2nn2fs17MountCacheStorageEPKc(const char* n) { return register_save_mount("MountCache", n, 0, "cache", -1, false); }
EXPORT u32 _ZN2nn2fs17MountCacheStorageEPKci(const char* n, int idx) { return register_save_mount("MountCache", n, 0, "cache", idx, false); }
EXPORT u32 _ZN2nn2fs17MountCacheStorageEPKcNS_3ncm13ApplicationIdE(const char* n, u64 a) { return register_save_mount("MountCache", n, a, "cache", -1, false); }
EXPORT u32 _ZN2nn2fs17MountCacheStorageEPKcNS_3ncm13ApplicationIdEi(const char* n, u64 a, int idx) { return register_save_mount("MountCache", n, a, "cache", idx, false); }
EXPORT u32 _ZN2nn2fs18CreateCacheStorageEill(int idx, s64 d, s64 j) { (void)d; (void)j; ensure_init(); char r[FS_MAX_PATH]; format_save_root(0, "cache", idx, r, sizeof(r)); ensure_sd_dir_recursive(r); return 0; }
EXPORT u32 _ZN2nn2fs18DeleteCacheStorageEi(int idx) { ensure_init(); char r[FS_MAX_PATH]; format_save_root(0, "cache", idx, r, sizeof(r)); if (g_sd != INVALID_HANDLE) hipc_fs_delete_dir_rec(g_sd, r); return 0; }
EXPORT u32 _ZN2nn2fs21MountTemporaryStorageEPKc(const char* n) { return register_save_mount("MountTemp", n, 0, "temp", -1, false); }
EXPORT u32 _ZN2nn2fs17MountBcatSaveDataEPKcNS_3ncm13ApplicationIdE(const char* n, u64 a) { return register_save_mount("MountBcat", n, a, "bcat", -1, false); }
EXPORT u32 _ZN2nn2fs14ExtendSaveDataERKNS_7account3UidEll(const void* u, s64 d, s64 j) { (void)u; (void)d; (void)j; return 0; }
EXPORT u32 _ZN2nn2fs20ExtendDeviceSaveDataEll(s64 d, s64 j) { (void)d; (void)j; return 0; }
EXPORT u32 _ZN2nn2fs15GetSaveDataSizeEPlS1_RKNS_7account3UidE(s64* d, s64* j, const void* u) { (void)u; if (d) *d = 0x4000000; if (j) *j = 0x1000000; return 0; }
EXPORT u32 _ZN2nn2fs18GetSaveDataSizeMaxEPlS1_(s64* d, s64* j) { if (d) *d = 0x10000000; if (j) *j = 0x4000000; return 0; }
EXPORT u32 _ZN2nn2fs21GetDeviceSaveDataSizeEPlS1_(s64* d, s64* j) { if (d) *d = 0x4000000; if (j) *j = 0x1000000; return 0; }
EXPORT u32 _ZN2nn2fs21GetDeviceSaveDataSizeEPlS1_NS_13ApplicationIdE(s64* d, s64* j, u64 a) { (void)a; if (d) *d = 0x4000000; if (j) *j = 0x1000000; return 0; }
EXPORT u32 _ZN2nn2fs24GetDeviceSaveDataSizeMaxEPlS1_(s64* d, s64* j) { if (d) *d = 0x10000000; if (j) *j = 0x4000000; return 0; }
EXPORT u32 _ZN2nn2fs19GetCacheStorageSizeEPlS1_i(s64* d, s64* j, int i) { (void)i; if (d) *d = 0x4000000; if (j) *j = 0x1000000; return 0; }
EXPORT u32 _ZN2nn2fs18GetCacheStorageMaxEPiPl(int* m, s64* s) { if (m) *m = 16; if (s) *s = 0x10000000; return 0; }

// ---- Exported DLC (nn::aoc + MountAddOnContent) hooks ----
EXPORT int _ZN2nn3aoc17CountAddOnContentEv(void) {
    ensure_init();
    ensure_dlcs_scanned();
    return g_dlc_count;
}

EXPORT int _ZN2nn3aoc16ListAddOnContentEPiii(int* out_indices, int offset, int count) {
    ensure_init();
    ensure_dlcs_scanned();
    int written = 0;
    if (out_indices && offset >= 0 && count > 0) {
        for (int i = offset; i < g_dlc_count && written < count; i++)
            out_indices[written++] = g_dlcs[i].index;
    }
    return written;
}

EXPORT u64 _ZN2nn3aoc21GetAddOnContentBaseIdEv(void) {
    ensure_init();
    return (g_target_tid & ~0xFFFull) + 0x1000ull;
}

EXPORT void _ZN2nn3aoc19PrepareAddOnContentEi(int idx) { (void)idx; }
EXPORT void _ZN2nn3aoc16UpdateCachedListEv(void) {}
EXPORT u32  _ZN2nn3aoc28CheckAddOnContentMountStatusEv(void) { return 0; }
EXPORT void _ZN2nn3aoc23NotifyMountAddOnContentENS_3ncm6DataIdE(u64 id) { (void)id; }
EXPORT void _ZN2nn3aoc25NotifyUnmountAddOnContentENS_3ncm6DataIdE(u64 id) { (void)id; }
EXPORT u32  _ZN2nn2fs31QueryMountAddOnContentCacheSizeEPmi(size_t* out, int idx) { (void)idx; ensure_init(); if (out) *out = 0x1000; return 0; }

EXPORT u32 _ZN2nn2fs17MountAddOnContentEPKciPvm(const char* name, int idx, void* cache, size_t cache_sz) {
    (void)cache; (void)cache_sz;
    ensure_init();
    ensure_dlcs_scanned();
    for (int i = 0; i < g_dlc_count; i++) {
        if (g_dlcs[i].index == idx) {
            u32 rc = g_dlcs[i].is_nup
                ? register_mount_nup(name, g_dlcs[i].nup_dir_idx)
                : register_mount_sd(name, MOUNT_SD_RO, g_dlcs[i].sd_root, NULL);
            log_kv("MountAddOnContent: ", name ? name : "(null)", R_SUCCEEDED(rc) ? " -> OK" : " -> FAIL");
            return rc;
        }
    }
    return NN_FS_PATH_NOT_FOUND;
}

// ---- Exported File & Directory I/O hooks (Read + Write) ----
EXPORT u32 _ZN2nn2fs12GetEntryTypeEPNS0_18DirectoryEntryTypeEPKc(u32* out_type, const char* path) {
    ensure_init();
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m)
        return real_GetEntryType ? real_GetEntryType(out_type, path) : NN_FS_PATH_NOT_FOUND;
    if (m->kind == MOUNT_SD_RO || m->kind == MOUNT_SD_RW) {
        char sd_path[FS_MAX_PATH];
        if (m->kind == MOUNT_SD_RO) resolve_sd_read(m, rel, sd_path, sizeof(sd_path));
        else format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
        u32 et = 0;
        Result rc = hipc_fs_get_entry_type(g_sd, sd_path, &et);
        if (R_FAILED(rc)) return rc;
        if (out_type) *out_type = et;
        return 0;
    }
    bool is_dir = false;
    u32 idx = 0;
    if (!nup_lookup_in_dir(m->nup_root_dir, rel, &is_dir, &idx))
        return NN_FS_PATH_NOT_FOUND;
    if (out_type) *out_type = is_dir ? 0u : 1u;
    return 0;
}

EXPORT u32 _ZN2nn2fs8OpenFileEPNS0_10FileHandleEPKci(NnFileHandle* out, const char* path, int mode) {
    ensure_init();
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m)
        return real_OpenFile ? real_OpenFile(out, path, mode) : NN_FS_PATH_NOT_FOUND;
    if (m->kind == MOUNT_SD_RO || m->kind == MOUNT_SD_RW) {
        if (m->kind == MOUNT_SD_RO && (mode & (FS_OPEN_WRITE | FS_OPEN_APPEND)))
            return NN_FS_UNSUPPORTED_OPERATION;
        char sd_path[FS_MAX_PATH];
        if (m->kind == MOUNT_SD_RO) resolve_sd_read(m, rel, sd_path, sizeof(sd_path));
        else format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
        u32 om = (m->kind == MOUNT_SD_RW) ? ((u32)mode & 7u) : FS_OPEN_READ;
        if (!om) om = FS_OPEN_READ;
        Handle fh = INVALID_HANDLE;
        Result rc = hipc_fs_open_obj(g_sd, 8u, sd_path, om, &fh);
        if (R_FAILED(rc)) return rc;
        s64 fsz = 0;
        hipc_file_get_size(fh, &fsz);
        spin_lock(&g_handle_lock);
        for (int i = 0; i < MAX_OPEN_FILES; i++) {
            if (!g_files[i].in_use) {
                g_files[i].in_use = true;
                g_files[i].is_nup = false;
                g_files[i].is_rw = (m->kind == MOUNT_SD_RW);
                g_files[i].open_mode = mode;
                g_files[i].h = fh;
                g_files[i].size = fsz;
                out->handle = &g_files[i];
                const u32 c = ++g_open_count;
                spin_unlock(&g_handle_lock);
                if (c <= 15) log_kv("OpenFile(sd): ", path, " -> OK");
                return 0;
            }
        }
        spin_unlock(&g_handle_lock);
        rawSvcCloseHandle(fh);
        return NN_FS_OUT_OF_HANDLES;
    }
    if (mode & (FS_OPEN_WRITE | FS_OPEN_APPEND))
        return NN_FS_UNSUPPORTED_OPERATION;
    bool is_dir = false;
    u32 idx = 0;
    if (!nup_lookup_in_dir(m->nup_root_dir, rel, &is_dir, &idx) || is_dir)
        return NN_FS_PATH_NOT_FOUND;
    spin_lock(&g_handle_lock);
    for (int i = 0; i < MAX_OPEN_FILES; i++) {
        if (!g_files[i].in_use) {
            g_files[i].in_use = true;
            g_files[i].is_nup = true;
            g_files[i].is_rw = false;
            g_files[i].open_mode = mode;
            g_files[i].file_idx = idx;
            g_files[i].h = INVALID_HANDLE;
            g_files[i].size = (s64)g_nup.files[idx].size;
            out->handle = &g_files[i];
            const u32 c = ++g_open_count;
            spin_unlock(&g_handle_lock);
            if (c <= 15) log_kv("OpenFile(nup): ", path, " -> OK");
            return 0;
        }
    }
    spin_unlock(&g_handle_lock);
    return NN_FS_OUT_OF_HANDLES;
}

EXPORT u32 _ZN2nn2fs14ReadFileAtOnceEPKcPvm(const char* path, void* dst, size_t sz) {
    ensure_init();
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m)
        return real_ReadFileAtOnce ? real_ReadFileAtOnce(path, dst, sz) : NN_FS_PATH_NOT_FOUND;
    if (m->kind == MOUNT_SD_RO || m->kind == MOUNT_SD_RW) {
        char sd_path[FS_MAX_PATH];
        if (m->kind == MOUNT_SD_RO) resolve_sd_read(m, rel, sd_path, sizeof(sd_path));
        else format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
        Handle fh = INVALID_HANDLE;
        Result rc = hipc_fs_open_obj(g_sd, 8u, sd_path, FS_OPEN_READ, &fh);
        if (R_FAILED(rc)) return rc;
        size_t got = 0;
        rc = read_file_loop(fh, 0, dst, sz, &got);
        rawSvcCloseHandle(fh);
        return rc;
    }
    bool is_dir = false;
    u32 idx = 0;
    if (!nup_lookup_in_dir(m->nup_root_dir, rel, &is_dir, &idx) || is_dir)
        return NN_FS_PATH_NOT_FOUND;
    size_t got = 0;
    return nup_read_file(idx, 0, dst, sz, &got);
}

EXPORT u32 _ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvmRKNS0_10ReadOptionE(
    size_t* out_size, NnFileHandle h, s64 off, void* dst, size_t sz, const void* opt) {
    OpenFileSlot* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile6 ? real_ReadFile6(out_size, h, off, dst, sz, opt) : NN_FS_INVALID_ARG;
    return f->is_nup ? nup_read_file(f->file_idx, off, dst, sz, out_size)
                     : read_file_loop(f->h, off, dst, sz, out_size);
}

EXPORT u32 _ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvm(
    size_t* out_size, NnFileHandle h, s64 off, void* dst, size_t sz) {
    OpenFileSlot* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile5Out ? real_ReadFile5Out(out_size, h, off, dst, sz) : NN_FS_INVALID_ARG;
    return f->is_nup ? nup_read_file(f->file_idx, off, dst, sz, out_size)
                     : read_file_loop(f->h, off, dst, sz, out_size);
}

EXPORT u32 _ZN2nn2fs8ReadFileENS0_10FileHandleElPvmRKNS0_10ReadOptionE(
    NnFileHandle h, s64 off, void* dst, size_t sz, const void* opt) {
    OpenFileSlot* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile5Opt ? real_ReadFile5Opt(h, off, dst, sz, opt) : NN_FS_INVALID_ARG;
    size_t got = 0;
    return f->is_nup ? nup_read_file(f->file_idx, off, dst, sz, &got)
                     : read_file_loop(f->h, off, dst, sz, &got);
}

EXPORT u32 _ZN2nn2fs8ReadFileENS0_10FileHandleElPvm(
    NnFileHandle h, s64 off, void* dst, size_t sz) {
    OpenFileSlot* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_ReadFile4 ? real_ReadFile4(h, off, dst, sz) : NN_FS_INVALID_ARG;
    size_t got = 0;
    return f->is_nup ? nup_read_file(f->file_idx, off, dst, sz, &got)
                     : read_file_loop(f->h, off, dst, sz, &got);
}

EXPORT u32 _ZN2nn2fs9WriteFileENS0_10FileHandleElPKvmRKNS0_11WriteOptionE(
    NnFileHandle h, s64 off, const void* src, size_t sz, const void* opt) {
    OpenFileSlot* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_WriteFile ? real_WriteFile(h, off, src, sz, opt) : NN_FS_INVALID_ARG;
    if (f->is_nup || !f->is_rw) return NN_FS_UNSUPPORTED_OPERATION;
    const u32 wopt = opt ? (*(const u32*)opt) : 0u;
    return write_file_loop(f->h, off, src, sz, wopt);
}

EXPORT u32 _ZN2nn2fs9FlushFileENS0_10FileHandleE(NnFileHandle h) {
    OpenFileSlot* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_FlushFile ? real_FlushFile(h) : NN_FS_INVALID_ARG;
    if (f->is_nup || !f->is_rw) return 0;
    return hipc_file_flush(f->h);
}

EXPORT u32 _ZN2nn2fs11SetFileSizeENS0_10FileHandleEl(NnFileHandle h, s64 size) {
    OpenFileSlot* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_SetFileSize ? real_SetFileSize(h, size) : NN_FS_INVALID_ARG;
    if (f->is_nup || !f->is_rw) return NN_FS_UNSUPPORTED_OPERATION;
    Result rc = hipc_file_set_size(f->h, size);
    if (R_SUCCEEDED(rc)) f->size = size;
    return rc;
}

EXPORT u32 _ZN2nn2fs11GetFileSizeEPlNS0_10FileHandleE(s64* out_size, NnFileHandle h) {
    OpenFileSlot* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_GetFileSize ? real_GetFileSize(out_size, h) : NN_FS_INVALID_ARG;
    if (!f->is_nup && f->is_rw) {
        s64 sz = 0;
        Result rc = hipc_file_get_size(f->h, &sz);
        if (R_SUCCEEDED(rc) && out_size) *out_size = sz;
        return rc;
    }
    if (out_size) *out_size = f->size;
    return 0;
}

EXPORT int _ZN2nn2fs15GetFileOpenModeENS0_10FileHandleE(NnFileHandle h) {
    OpenFileSlot* f = NULL;
    if (!is_our_file(h.handle, &f))
        return real_GetFileOpenMode ? real_GetFileOpenMode(h) : 0;
    return f->open_mode;
}

EXPORT void _ZN2nn2fs9CloseFileENS0_10FileHandleE(NnFileHandle h) {
    OpenFileSlot* f = NULL;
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

EXPORT u32 _ZN2nn2fs10CreateFileEPKcl(const char* path, s64 size) {
    ensure_init();
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m) return real_CreateFile2 ? real_CreateFile2(path, size) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW) return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    return hipc_fs_create_file(g_sd, sd_path, size, 0);
}

EXPORT u32 _ZN2nn2fs10CreateFileEPKcli(const char* path, s64 size, int option) {
    ensure_init();
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m) return real_CreateFile3 ? real_CreateFile3(path, size, option) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW) return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    return hipc_fs_create_file(g_sd, sd_path, size, (u32)option);
}

EXPORT u32 _ZN2nn2fs24CreateAndWriteFileAtOnceEPKcPKvm(const char* path, const void* src, size_t sz) {
    ensure_init();
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m) return real_CreateAndWriteFileAtOnce ? real_CreateAndWriteFileAtOnce(path, src, sz) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW) return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    Result rc = hipc_fs_create_file(g_sd, sd_path, (s64)sz, 0);
    if (R_FAILED(rc)) return rc;
    Handle fh = INVALID_HANDLE;
    rc = hipc_fs_open_obj(g_sd, 8u, sd_path, FS_OPEN_WRITE, &fh);
    if (R_FAILED(rc)) return rc;
    rc = write_file_loop(fh, 0, src, sz, 1u);
    rawSvcCloseHandle(fh);
    return rc;
}

EXPORT u32 _ZN2nn2fs10DeleteFileEPKc(const char* path) {
    ensure_init();
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m) return real_DeleteFile ? real_DeleteFile(path) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW) return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    return hipc_fs_delete_file(g_sd, sd_path);
}

EXPORT u32 _ZN2nn2fs10RenameFileEPKcS2_(const char* cur_path, const char* new_path) {
    ensure_init();
    const char *r1 = NULL, *r2 = NULL;
    const VfsMount* m1 = match_vfs_mount(cur_path, &r1);
    const VfsMount* m2 = match_vfs_mount(new_path, &r2);
    if (!m1 && !m2) return real_RenameFile ? real_RenameFile(cur_path, new_path) : NN_FS_PATH_NOT_FOUND;
    if (!m1 || !m2 || m1->kind != MOUNT_SD_RW || m2->kind != MOUNT_SD_RW) return NN_FS_UNSUPPORTED_OPERATION;
    char p1[FS_MAX_PATH], p2[FS_MAX_PATH];
    format_sd_subpath(m1->sd_root, r1, p1, sizeof(p1));
    format_sd_subpath(m2->sd_root, r2, p2, sizeof(p2));
    return hipc_fs_rename_file(g_sd, p1, p2);
}

EXPORT u32 _ZN2nn2fs15CreateDirectoryEPKc(const char* path) {
    ensure_init();
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m) return real_CreateDirectory ? real_CreateDirectory(path) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW) return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    return hipc_fs_create_dir(g_sd, sd_path);
}

EXPORT u32 _ZN2nn2fs15DeleteDirectoryEPKc(const char* path) {
    ensure_init();
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m) return real_DeleteDirectory ? real_DeleteDirectory(path) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW) return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    return hipc_fs_delete_dir(g_sd, sd_path);
}

EXPORT u32 _ZN2nn2fs26DeleteDirectoryRecursivelyEPKc(const char* path) {
    ensure_init();
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m) return real_DeleteDirectoryRec ? real_DeleteDirectoryRec(path) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW) return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    return hipc_fs_delete_dir_rec(g_sd, sd_path);
}

EXPORT u32 _ZN2nn2fs25CleanDirectoryRecursivelyEPKc(const char* path) {
    ensure_init();
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m) return real_CleanDirectoryRec ? real_CleanDirectoryRec(path) : NN_FS_PATH_NOT_FOUND;
    if (m->kind != MOUNT_SD_RW) return NN_FS_UNSUPPORTED_OPERATION;
    char sd_path[FS_MAX_PATH];
    format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
    return hipc_fs_clean_dir_rec(g_sd, sd_path);
}

EXPORT u32 _ZN2nn2fs15RenameDirectoryEPKcS2_(const char* cur_path, const char* new_path) {
    ensure_init();
    const char *r1 = NULL, *r2 = NULL;
    const VfsMount* m1 = match_vfs_mount(cur_path, &r1);
    const VfsMount* m2 = match_vfs_mount(new_path, &r2);
    if (!m1 && !m2) return real_RenameDirectory ? real_RenameDirectory(cur_path, new_path) : NN_FS_PATH_NOT_FOUND;
    if (!m1 || !m2 || m1->kind != MOUNT_SD_RW || m2->kind != MOUNT_SD_RW) return NN_FS_UNSUPPORTED_OPERATION;
    char p1[FS_MAX_PATH], p2[FS_MAX_PATH];
    format_sd_subpath(m1->sd_root, r1, p1, sizeof(p1));
    format_sd_subpath(m2->sd_root, r2, p2, sizeof(p2));
    return hipc_fs_rename_dir(g_sd, p1, p2);
}

EXPORT u32 _ZN2nn2fs16GetFreeSpaceSizeEPlPKc(s64* out_size, const char* path) {
    ensure_init();
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m) return real_GetFreeSpaceSize ? real_GetFreeSpaceSize(out_size, path) : NN_FS_PATH_NOT_FOUND;
    if (m->kind == MOUNT_SD_RW) {
        char sd_path[FS_MAX_PATH];
        format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
        return hipc_fs_get_free_space(g_sd, sd_path, out_size);
    }
    if (out_size) *out_size = 0;
    return 0;
}

EXPORT u32 _ZN2nn2fs17GetTotalSpaceSizeEPlPKc(s64* out_size, const char* path) {
    ensure_init();
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m) return real_GetTotalSpaceSize ? real_GetTotalSpaceSize(out_size, path) : NN_FS_PATH_NOT_FOUND;
    if (m->kind == MOUNT_SD_RW) {
        char sd_path[FS_MAX_PATH];
        format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
        return hipc_fs_get_total_space(g_sd, sd_path, out_size);
    }
    if (out_size) *out_size = 0;
    return 0;
}

EXPORT u32 _ZN2nn2fs6CommitEPKc(const char* name) {
    ensure_init();
    if (is_mount_ours(name)) { if (g_sd != INVALID_HANDLE) hipc_fs_commit(g_sd); return 0; }
    return real_Commit1 ? real_Commit1(name) : 0;
}

EXPORT u32 _ZN2nn2fs6CommitEPKcRKNS0_12CommitOptionE(const char* name, const void* opt) {
    ensure_init();
    if (is_mount_ours(name)) { if (g_sd != INVALID_HANDLE) hipc_fs_commit(g_sd); return 0; }
    return real_Commit2 ? real_Commit2(name, opt) : 0;
}

EXPORT u32 _ZN2nn2fs6CommitEPKPKci(const char* const* names, int count) {
    ensure_init();
    bool any_ours = false, any_real = false;
    for (int i = 0; i < count; i++) {
        if (names && is_mount_ours(names[i])) any_ours = true;
        else any_real = true;
    }
    if (any_ours && g_sd != INVALID_HANDLE) hipc_fs_commit(g_sd);
    if (any_real && real_CommitMulti) return real_CommitMulti(names, count);
    return 0;
}

EXPORT u32 _ZN2nn2fs14CommitSaveDataEPKc(const char* name) {
    ensure_init();
    if (is_mount_ours(name)) { if (g_sd != INVALID_HANDLE) hipc_fs_commit(g_sd); return 0; }
    return real_CommitSaveData ? real_CommitSaveData(name) : 0;
}

EXPORT u32 _ZN2nn2fs13OpenDirectoryEPNS0_15DirectoryHandleEPKci(NnDirHandle* out, const char* path, int mode) {
    ensure_init();
    const char* rel = NULL;
    const VfsMount* m = match_vfs_mount(path, &rel);
    if (!m) return real_OpenDirectory ? real_OpenDirectory(out, path, mode) : NN_FS_PATH_NOT_FOUND;
    if (m->kind == MOUNT_SD_RO || m->kind == MOUNT_SD_RW) {
        char sd_path[FS_MAX_PATH];
        if (m->kind == MOUNT_SD_RO) resolve_sd_read(m, rel, sd_path, sizeof(sd_path));
        else format_sd_subpath(m->sd_root, rel, sd_path, sizeof(sd_path));
        Handle dh = INVALID_HANDLE;
        Result rc = hipc_fs_open_obj(g_sd, 9u, sd_path, (u32)mode, &dh);
        if (R_FAILED(rc)) return rc;
        spin_lock(&g_handle_lock);
        for (int i = 0; i < MAX_OPEN_DIRS; i++) {
            if (!g_dirs[i].in_use) {
                g_dirs[i].in_use = true;
                g_dirs[i].is_nup = false;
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
    bool is_dir = false;
    u32 idx = 0;
    if (!nup_lookup_in_dir(m->nup_root_dir, rel, &is_dir, &idx) || !is_dir)
        return NN_FS_PATH_NOT_FOUND;
    spin_lock(&g_handle_lock);
    for (int i = 0; i < MAX_OPEN_DIRS; i++) {
        if (!g_dirs[i].in_use) {
            g_dirs[i].in_use = true;
            g_dirs[i].is_nup = true;
            g_dirs[i].dir_idx = idx;
            g_dirs[i].cursor = 0;
            g_dirs[i].mode = mode;
            g_dirs[i].h = INVALID_HANDLE;
            out->handle = &g_dirs[i];
            spin_unlock(&g_handle_lock);
            return 0;
        }
    }
    spin_unlock(&g_handle_lock);
    return NN_FS_OUT_OF_HANDLES;
}

EXPORT u32 _ZN2nn2fs13ReadDirectoryEPlPNS0_14DirectoryEntryENS0_15DirectoryHandleEl(
    s64* out_count, NnDirectoryEntry* out_buf, NnDirHandle h, s64 max_count) {
    OpenDirSlot* dir = NULL;
    if (!is_our_dir(h.handle, &dir))
        return real_ReadDirectory ? real_ReadDirectory(out_count, out_buf, h, max_count) : NN_FS_INVALID_ARG;
    if (!dir->is_nup)
        return hipc_dir_read(dir->h, out_count, out_buf, (u64)max_count);
    const NupDirEntry* d = &g_nup.dirs[dir->dir_idx];
    s64 written = 0;
    while (written < max_count && dir->cursor < d->child_count) {
        const u32 node = g_nup.children[d->first_child + dir->cursor++];
        if (node < g_nup.dir_count) {
            if (!(dir->mode & 1)) continue;
            const NupDirEntry* cd = &g_nup.dirs[node];
            s_memset(&out_buf[written], 0, sizeof(out_buf[written]));
            size_t n = cd->name_len < 0x300 ? cd->name_len : 0x300;
            s_memcpy(out_buf[written].name, g_nup.strings + cd->name_off, n);
            out_buf[written].type = 0;
            written++;
        } else if (node < g_nup.dir_count + g_nup.file_count) {
            if (!(dir->mode & 2)) continue;
            const NupFileEntry* cf = &g_nup.files[node - g_nup.dir_count];
            s_memset(&out_buf[written], 0, sizeof(out_buf[written]));
            size_t n = cf->name_len < 0x300 ? cf->name_len : 0x300;
            s_memcpy(out_buf[written].name, g_nup.strings + cf->name_off, n);
            out_buf[written].type = 1;
            out_buf[written].file_size = (s64)cf->size;
            written++;
        }
    }
    if (out_count) *out_count = written;
    return 0;
}

EXPORT u32 _ZN2nn2fs22GetDirectoryEntryCountEPlNS0_15DirectoryHandleE(s64* out_count, NnDirHandle h) {
    OpenDirSlot* dir = NULL;
    if (!is_our_dir(h.handle, &dir))
        return real_GetDirEntryCount ? real_GetDirEntryCount(out_count, h) : NN_FS_INVALID_ARG;
    if (!dir->is_nup)
        return hipc_dir_get_count(dir->h, out_count);
    const NupDirEntry* d = &g_nup.dirs[dir->dir_idx];
    s64 cnt = 0;
    for (u32 i = 0; i < d->child_count; i++) {
        const u32 node = g_nup.children[d->first_child + i];
        if (node < g_nup.dir_count) { if (dir->mode & 1) cnt++; }
        else if (node < g_nup.dir_count + g_nup.file_count) { if (dir->mode & 2) cnt++; }
    }
    if (out_count) *out_count = cnt;
    return 0;
}

EXPORT void _ZN2nn2fs14CloseDirectoryENS0_15DirectoryHandleE(NnDirHandle h) {
    OpenDirSlot* dir = NULL;
    if (!is_our_dir(h.handle, &dir)) {
        if (real_CloseDirectory) real_CloseDirectory(h);
        return;
    }
    spin_lock(&g_handle_lock);
    Handle to_close = dir->h;
    dir->h = INVALID_HANDLE;
    dir->in_use = false;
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
    char sbuf[9];
    s_memset(sbuf, 0, sizeof(sbuf));
    s_memcpy(sbuf, name, name_len);
    log_kv("GetServiceHandle HEN proxy: ", sbuf, NULL);
    Handle h = INVALID_HANDLE;
    if (R_SUCCEEDED(hipc_sm_get_service(g_hen_sm, name, name_len, &h)) && h != INVALID_HANDLE) {
        if (out_handle) *out_handle = h;
        return 0;
    }
    return rc;
}
