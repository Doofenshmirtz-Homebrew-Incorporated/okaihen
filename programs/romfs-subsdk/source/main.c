// SPDX-License-Identifier: MIT
// Freestanding Switch 1 & Switch 2 SVC/HIPC shim subsdk NSO for direct native
// Loader (SetNextPackage) launching.
//
// Zero C++ symbol hooks, zero libc/libnx dependencies, zero game heap usage:
// - Connects to ldr:ro -> KaihenRoCommand_GetHomebrewSession (65004) ->
//   opens resident /kaihen/plugins/nupvfs.nso + HEN SM proxy + SD FS root.
// - Queries active game metadata from nupvfs.nso and mounts RomFS/DLC slots in
//   nupvfs.nso (zero RAM overhead in the game process).
// - Scans RW .data for NUP_SVC_HOOK_MAGIC embedded in patched sdk and binds
//   nup_subsdk_svc_entry so all sdk SVCs route through this HIPC shim.
// - Intercepts sm: (HEN SM proxy 0x1015 fallback), fsp-srv (RomFS/DLC via nupvfs
//   IStorage + SD-backed SaveData/Cache/Temp/BCAT + hard NAND/BIS block), and aoc:u.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "save_map.h"

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  s64;
typedef u32      Result;
typedef u32      Handle;

#define INVALID_HANDLE      0u
#define CUR_PROCESS_HANDLE  0xFFFF8001u
#define R_SUCCEEDED(r)      ((r) == 0u)
#define R_FAILED(r)         ((r) != 0u)
#define MAKERESULT(m, d)    ((((m) & 0x1ffu)) | (((d) & 0x1fffu) << 9))

#define FS_RC_NOT_FOUND     MAKERESULT(2u, 1u)
#define FS_RC_INVALID_ARG   MAKERESULT(2u, 6002u)
#define FS_RC_UNSUPPORTED   MAKERESULT(2u, 6300u)
#define FS_RC_NAND_BLOCKED  0x2EE202u

#define CMIF_IN_MAGIC       0x49434653u /* "SFCI" */
#define CMIF_OUT_MAGIC      0x4F434653u /* "SFCO" */

// Must match source/native_boot.c patched sdk data hook block
#define NUP_SVC_HOOK_MAGIC0 0x56535F50554E5353ull /* "SSNUP_SV" */
#define NUP_SVC_HOOK_MAGIC1 0x314B4F4F485F4353ull /* "SC_HOOK1" */

typedef struct {
    u64 magic0;
    u64 magic1;
    volatile u64 entry_fn;
    u64 reserved;
} NupSvcHookSlot;

// Must match source/nupvfs_proto.h
#define NUPVFS_MAGIC            0x56465331u
#define NUPVFS_FLAG_MODS        (1u << 0)
#define NUPVFS_FLAG_TELEMETRY   (1u << 8)
#define NUPVFS_CMD_GET_INFO     1u
#define NUPVFS_CMD_MOUNT_ROMFS  2u
#define NUPVFS_CMD_READ_ROMFS   3u
#define NUPVFS_CMD_GET_ACTIVE   6u
#define NUPVFS_CMD_ATTACH_RING  11u
#define NUPVFS_CMD_READ_RING    12u
#define NUPVFS_CMD_DETACH_RING  13u

typedef struct {
    u32 slot_size;
    u32 slot_count;
} NupVfsRingAttachReq;

typedef struct {
    u32 ring_id;
    u32 slot_size;
} NupVfsRingAttachReply;

typedef struct {
    u32 slot_id;
    u32 ring_id;
    u32 ring_slot;
    u32 need;
    u64 offset;
    u64 size;
} NupVfsReadRingReq;

typedef struct {
    u64 title_id;
    u32 prog_idx;
    u32 num_layers;
} NupVfsMountReq;

typedef struct {
    u32 slot_id;
    u32 cached;
    u64 total_size;
} NupVfsMountReply;

typedef struct {
    u32 slot_id;
    u32 need;  // for a read-ahead: the part wanted now; it may stop at the end of that part's file
    u64 offset;
    u64 size;
} NupVfsReadReq;

typedef struct {
    u64 title_id;
    u32 prog_idx;
    u32 flags;
} NupVfsActiveGame;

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

extern Result rawSvcConnectToNamedPort(Handle* out, const char* name);
extern Result rawSvcSendSyncRequest(Handle session);
extern Result rawSvcSendSyncRequestWithUserBuffer(void* buf, u64 size, Handle session);
extern Result rawSvcCloseHandle(Handle h);
extern Result rawSvcCreateTransferMemory(Handle* out, void* addr, size_t size, u32 perm);
extern Result rawSvcClearEvent(Handle h);
extern Result rawSvcResetSignal(Handle h);
extern Result rawSvcWaitSynchronization(int32_t* out_index, const Handle* handles, int32_t count, u64 timeout);
extern void   rawSvcSleepThread(s64 ns);
extern Result rawSvcQueryMemory(RawMemoryInfo* meminfo, u32* pageinfo, u64 addr);
extern u8*    rawGetTls(void);
extern void   nup_subsdk_svc_entry(void);

// Weak imports from the game's nnSdk (bound by rtld, same as kaihen/attach).
// Horizon allows only one sm: connection per process; using nn::sm avoids
// colliding with the SDK's own sm: session.
extern Result nnSmInitialize(void) __asm__("_ZN2nn2sm10InitializeEv") __attribute__((weak));
extern void   nnSmFinalize(void) __asm__("_ZN2nn2sm8FinalizeEv") __attribute__((weak));
extern Result nnSmGetServiceHandle(Handle* out, const char* name, size_t length)
    __asm__("_ZN2nn2sm16GetServiceHandleEPNS_3svc6HandleEPKcm") __attribute__((weak));

// --- Freestanding helpers ---

static void* s_memcpy(void* dst, const void* src, size_t n) {
    u8* d = (u8*)dst;
    const u8* s = (const u8*)src;
    typedef struct { u64 a, b; } __attribute__((packed, may_alias)) Chunk;
    size_t i = 0;
    for (; n - i >= sizeof(Chunk); i += sizeof(Chunk))
        *(Chunk*)(d + i) = *(const Chunk*)(s + i);
    for (; i < n; i++) d[i] = s[i];
    return dst;
}

static void* s_memset(void* dst, int v, size_t n) {
    u8* d = (u8*)dst;
    for (size_t i = 0; i < n; i++) d[i] = (u8)v;
    return dst;
}

static size_t s_strlen(const char* s) {
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

static int s_strcmp(const char* a, const char* b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static int s_strncmp(const char* a, const char* b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i] || !a[i])
            return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
    }
    return 0;
}

#define SUBSDK_MAX_EXTRA_SAC 16
static char g_extra_sac[SUBSDK_MAX_EXTRA_SAC][16] = {};
static u32  g_extra_sac_count = 0;
static bool g_quirk_force_offline = false;
static bool g_quirk_handheld_boost = false;

static bool subsdk_is_quirk_blocked(const char* name) {
    return s_strncmp(name, "fsp", 3) == 0 || s_strncmp(name, "ldr", 3) == 0 ||
           s_strncmp(name, "ro:", 3) == 0 || s_strncmp(name, "sm:", 3) == 0;
}

static bool subsdk_extra_sac_declares(const char* name) {
    if (!name || !name[0]) return false;
    for (u32 i = 0; i < g_extra_sac_count; i++) {
        const char* e = g_extra_sac[i];
        const size_t n = s_strlen(e);
        if (n > 0 && e[n - 1] == '*') {
            if (s_strncmp(name, e, n - 1) == 0) return true;
        } else if (s_strcmp(name, e) == 0) {
            return true;
        }
    }
    return false;
}

// Keep core services and SDK probe-fallback services (bsd:s/bsd:a -> bsd:u,
// nsd:a -> nsd:u, mii:e -> mii:u) returning real 0x1015 instead of proxying via HEN.
static bool subsdk_hen_proxy_allowed(const char* name) {
    if (subsdk_extra_sac_declares(name) && !subsdk_is_quirk_blocked(name))
        return true;
    static const char* const blocked_prefixes[] = {
        "nv", "vi:", "vi2:", "dispdrv", "gsv", "fsp", "applet",
        "aud", "ldr", "ro:", "sm:", "lm", "apm"
    };
    static const char* const blocked_exact[] = {
        "hid", "acc:u0", "set", "time:u", "pl:u",
        "bsd:s", "bsd:a", "nsd:a", "mii:e"
    };
    for (size_t i = 0; i < sizeof(blocked_prefixes) / sizeof(blocked_prefixes[0]); i++) {
        if (s_strncmp(name, blocked_prefixes[i], s_strlen(blocked_prefixes[i])) == 0)
            return false;
    }
    for (size_t i = 0; i < sizeof(blocked_exact) / sizeof(blocked_exact[0]); i++) {
        if (s_strcmp(name, blocked_exact[i]) == 0)
            return false;
    }
    return true;
}

static u32 rd32(const u8* p) { u32 v; s_memcpy(&v, p, 4); return v; }
static u64 rd64(const u8* p) { u64 v; s_memcpy(&v, p, 8); return v; }
static void wr32(u8* p, u32 v) { s_memcpy(p, &v, 4); }

static void hex64(u64 v, char out[17]) {
    static const char d[] = "0123456789abcdef";
    for (int i = 15; i >= 0; i--) {
        out[i] = d[v & 0xFu];
        v >>= 4;
    }
    out[16] = '\0';
}

static size_t s_append(char* dst, size_t cap, size_t pos, const char* src) {
    while (src && *src && pos + 1 < cap)
        dst[pos++] = *src++;
    if (cap) dst[pos] = '\0';
    return pos;
}

// --- Spinlock ---

static volatile u32 g_lock = 0;
static volatile u32 g_vfs_lock = 0;

// Horizon runs only the highest-priority ready thread on a core, and the ARM yield hint does not
// deschedule: a spinner can starve a lower-priority holder on its core forever (g_vfs_lock is
// held across a blocking IPC to nupvfs). Past a short spin, sleep so the holder gets to run.
static void spin_lock(volatile u32* lk) {
    for (u32 n = 0; __atomic_exchange_n(lk, 1u, __ATOMIC_ACQUIRE) != 0u; n++) {
        if (n < 64u)
            __asm__ volatile("yield");
        else
            rawSvcSleepThread(50000); // 50 us; a timeout of 0 would yield to equal priority only
    }
}

static void spin_unlock(volatile u32* lk) {
    __atomic_store_n(lk, 0u, __ATOMIC_RELEASE);
}

// --- Minimal CMIF client helper (uses TLS directly) ---

static Result cmif_call(Handle session, u32 cmd,
                        const void* in_data, size_t in_sz,
                        void* out_data, size_t out_sz,
                        bool send_pid, Handle in_copy_h,
                        const void* a_buf, size_t a_sz,
                        void* b_buf, size_t b_sz,
                        Handle* out_copy_h, Handle* out_move_h) {
    u8* m = rawGetTls();
    s_memset(m, 0, 0x100);

    const u32 num_a = (a_buf && a_sz) ? 1u : 0u;
    const u32 num_b = (b_buf && b_sz) ? 1u : 0u;
    const u32 num_copy = (in_copy_h != INVALID_HANDLE) ? 1u : 0u;
    const u32 has_special = (send_pid || num_copy) ? 1u : 0u;
    const u32 data_words = (u32)((0x10u + 0x10u + in_sz + 3u) / 4u);

    wr32(m + 0, 4u | (num_a << 20) | (num_b << 24));
    wr32(m + 4, (data_words & 0x3FFu) | (has_special << 31));

    size_t off = 8;
    if (has_special) {
        wr32(m + off, (send_pid ? 1u : 0u) | (num_copy << 1));
        off += 4;
        if (send_pid) off += 8;
        if (num_copy) { wr32(m + off, in_copy_h); off += 4; }
    }
    if (num_a) {
        const u64 addr = (u64)(uintptr_t)a_buf;
        wr32(m + off + 0, (u32)a_sz);
        wr32(m + off + 4, (u32)addr);
        wr32(m + off + 8, (u32)((((addr >> 32) & 0xFu) << 28) | (((a_sz >> 32) & 0xFu) << 24) |
                                (((addr >> 36) & 0x7u) << 2)));
        off += 12;
    }
    if (num_b) {
        const u64 addr = (u64)(uintptr_t)b_buf;
        wr32(m + off + 0, (u32)b_sz);
        wr32(m + off + 4, (u32)addr);
        wr32(m + off + 8, (u32)((((addr >> 32) & 0xFu) << 28) | (((b_sz >> 32) & 0xFu) << 24) |
                                (((addr >> 36) & 0x7u) << 2)));
        off += 12;
    }

    const size_t aligned = (off + 15u) & ~15u;
    wr32(m + aligned + 0, CMIF_IN_MAGIC);
    wr32(m + aligned + 4, 0u);
    wr32(m + aligned + 8, cmd);
    wr32(m + aligned + 12, 0u);
    if (in_data && in_sz)
        s_memcpy(m + aligned + 16, in_data, in_sz);

    const Result krc = rawSvcSendSyncRequest(session);
    if (R_FAILED(krc))
        return krc;

    const u32 h0 = rd32(m + 0);
    const u32 h1 = rd32(m + 4);
    const u32 nx = (h0 >> 16) & 0xFu;
    const u32 na = (h0 >> 20) & 0xFu;
    const u32 nb = (h0 >> 24) & 0xFu;
    const u32 nw = (h0 >> 28) & 0xFu;
    size_t roff = 8;
    if (h1 & 0x80000000u) {
        const u32 sh = rd32(m + roff); roff += 4;
        if (sh & 1u) roff += 8;
        const u32 nc = (sh >> 1) & 0xFu;
        const u32 nm = (sh >> 5) & 0xFu;
        if (nc && out_copy_h) *out_copy_h = rd32(m + roff);
        roff += nc * 4u;
        if (nm && out_move_h) *out_move_h = rd32(m + roff);
        roff += nm * 4u;
    }
    roff += nx * 8u + (na + nb + nw) * 12u;
    const size_t raligned = (roff + 15u) & ~15u;
    if (raligned + 16 > 0x100 || rd32(m + raligned) != CMIF_OUT_MAGIC)
        return MAKERESULT(11u, 1u);
    const Result res = rd32(m + raligned + 8);
    if (R_SUCCEEDED(res) && out_data && out_sz && raligned + 16 + out_sz <= 0x100)
        s_memcpy(out_data, m + raligned + 16, out_sz);
    return res;
}

static Result tipc_call(Handle session, u32 cmd,
                        const void* in_data, size_t in_sz,
                        bool send_pid, Handle* out_copy_h, Handle* out_move_h) {
    u8* m = rawGetTls();
    s_memset(m, 0, 0x100);

    const u32 data_words = (u32)((in_sz + 3u) / 4u);
    const u32 has_special = send_pid ? 1u : 0u;
    wr32(m + 0, 16u + cmd);
    wr32(m + 4, (data_words & 0x3FFu) | (has_special << 31));

    size_t off = 8;
    if (has_special) {
        wr32(m + off, 1u);
        off += 4 + 8;
    }
    if (in_data && in_sz)
        s_memcpy(m + off, in_data, in_sz);

    const Result krc = rawSvcSendSyncRequest(session);
    if (R_FAILED(krc))
        return krc;

    const u32 h0 = rd32(m + 0);
    const u32 h1 = rd32(m + 4);
    const u32 nx = (h0 >> 16) & 0xFu;
    const u32 na = (h0 >> 20) & 0xFu;
    const u32 nb = (h0 >> 24) & 0xFu;
    const u32 nw = (h0 >> 28) & 0xFu;
    size_t roff = 8;
    if (h1 & 0x80000000u) {
        const u32 sh = rd32(m + roff); roff += 4;
        if (sh & 1u) roff += 8;
        const u32 nc = (sh >> 1) & 0xFu;
        const u32 nm = (sh >> 5) & 0xFu;
        if (nc && out_copy_h) *out_copy_h = rd32(m + roff);
        roff += nc * 4u;
        if (nm && out_move_h) *out_move_h = rd32(m + roff);
        roff += nm * 4u;
    }
    roff += nx * 8u + (na + nb + nw) * 12u;
    if (roff + 4 > 0x100)
        return MAKERESULT(11u, 1u);
    return rd32(m + roff);
}

static void tipc_close_session(Handle h) {
    if (h == INVALID_HANDLE) return;
    u8* m = rawGetTls();
    s_memset(m, 0, 0x10);
    wr32(m + 0, 15u); // TipcCommandType_Close
    rawSvcSendSyncRequest(h);
    rawSvcCloseHandle(h);
}

// --- Resident kaiHEN + nupvfs + SD state ---

#define SUBSDK_FS_MAX_PATH 0x301u
#define SUBSDK_VFS_POOL    4u
#define SUBSDK_BOUNCE_BLK  0x20000u /* 128 KiB per pool slot = 512 KiB shared TransferMemory ring */
#define SUBSDK_META_SLOTS  8u
#define SUBSDK_META_BLK    0x4000u
#define SUBSDK_RA_SLOTS    4u
#define SUBSDK_RA_BLK      0x8000u

static Handle g_hen_sm = INVALID_HANDLE;
static Handle g_vfs = INVALID_HANDLE;
static Handle g_vfs_pool[SUBSDK_VFS_POOL] = {};
static u32    g_vfs_pool_count = 0;
static volatile u32 g_vfs_busy_mask = 0;
static Handle g_ring_tmem = INVALID_HANDLE;
static u32    g_ring_id = 0;
static Handle g_sd = INVALID_HANDLE;
static Handle g_log_file = INVALID_HANDLE;
static s64    g_log_off = 0;
static volatile u32 g_sd_lock = 0;
static volatile u32 g_cache_lock = 0;
static volatile u32 g_log_vfs_reads = 0;
static volatile u32 g_log_svc_cnt = 0;
static volatile u32 g_log_fsp_cnt = 0;   // reads on virtual storages
static volatile u32 g_log_fsp_other = 0; // every other fsp-srv request
// Set once the game gets fsp-srv from sm: from then on no session is guessed to be fsp-srv by
// its command ids, which other services' domains share (am: 21 GetDesiredLanguage, 200, 210).
static volatile u32 g_fsp_via_sm = 0;
static volatile u32 g_fsp_auto_detected = 0;
static volatile u32 g_fsp_domain_root = 0;
static volatile u32 g_sm_tracked = 0;
volatile u32 g_subsdk_fast_ok = 0;
volatile u32 g_subsdk_has_vhandles = 0;
volatile u16 g_subsdk_hash_cnt[256] = {};
static u8     g_vfs_bounce[SUBSDK_VFS_POOL][SUBSDK_BOUNCE_BLK] __attribute__((aligned(0x1000)));
static u64    g_title_id = 0;
static u32    g_prog_idx = 0;
static u32    g_vfs_flags = NUPVFS_FLAG_MODS;
static char   g_game_root[0x300] = {};

static u32    g_romfs_slot[8] = {};
static u64    g_romfs_size[8] = {};
static u64    g_romfs_meta_end[17] = {};
static u32    g_active_slot = 0;
static u64    g_active_size = 0;

typedef struct {
    u32 slot;
    u32 len;
    u64 off;
    u32 lru;
    u8  valid;
    u8  busy;
} SubsdkCacheTag;

static u32            g_cache_clock = 0;
static SubsdkCacheTag g_meta_tags[SUBSDK_META_SLOTS] = {};
static u8             g_meta_bufs[SUBSDK_META_SLOTS][SUBSDK_META_BLK] __attribute__((aligned(0x1000)));
static SubsdkCacheTag g_ra_tags[SUBSDK_RA_SLOTS] = {};
static u8             g_ra_bufs[SUBSDK_RA_SLOTS][SUBSDK_RA_BLK] __attribute__((aligned(0x1000)));

static Handle vfs_pool_acquire(u32* out_idx) {
    const u32 n = g_vfs_pool_count;
    if (n <= 1u) {
        *out_idx = 0xFFFFFFFFu;
        spin_lock(&g_vfs_lock);
        return g_vfs;
    }
    const u32 full = (1u << n) - 1u;
    for (u32 spin = 0;; spin++) {
        u32 mask = __atomic_load_n(&g_vfs_busy_mask, __ATOMIC_RELAXED);
        const u32 free_bits = (~mask) & full;
        if (free_bits != 0u) {
            const u32 idx = (u32)__builtin_ctz(free_bits);
            const u32 bit = 1u << idx;
            if (__atomic_compare_exchange_n(&g_vfs_busy_mask, &mask, mask | bit, false,
                                            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                *out_idx = idx;
                return g_vfs_pool[idx];
            }
            continue;
        }
        if (spin < 64u)
            __asm__ volatile("yield");
        else
            rawSvcSleepThread(50000);
    }
}

static void vfs_pool_release(u32 idx) {
    if (idx == 0xFFFFFFFFu) {
        spin_unlock(&g_vfs_lock);
        return;
    }
    __atomic_fetch_and(&g_vfs_busy_mask, ~(1u << idx), __ATOMIC_RELEASE);
}

static size_t s_append_u32(char* dst, size_t cap, size_t pos, u32 v);
static size_t s_append_hex(char* dst, size_t cap, size_t pos, u64 v);
static void subsdk_log_line(const char* s);

static void vfs_ring_init(void) {
    if (g_vfs == INVALID_HANDLE || g_ring_id != 0)
        return;
    Handle tm = INVALID_HANDLE;
    // Owner keeps Perm_R (1): nupvfs maps RW via svcMapTransferMemory and writes
    // directly into g_vfs_bounce[pidx], while romfs-subsdk only reads out.
    if (R_FAILED(rawSvcCreateTransferMemory(&tm, g_vfs_bounce, sizeof(g_vfs_bounce), 1u)) ||
        tm == INVALID_HANDLE)
        return;
    const NupVfsRingAttachReq req = { SUBSDK_BOUNCE_BLK, SUBSDK_VFS_POOL };
    NupVfsRingAttachReply rep = {};
    const Result rc = cmif_call(g_vfs, NUPVFS_CMD_ATTACH_RING, &req, sizeof(req), &rep, sizeof(rep),
                                false, tm, NULL, 0, NULL, 0, NULL, NULL);
    if (R_SUCCEEDED(rc) && rep.ring_id != 0 && rep.slot_size >= SUBSDK_BOUNCE_BLK) {
        g_ring_tmem = tm;
        g_ring_id = rep.ring_id;
    } else {
        // Restore g_vfs_bounce to normal RW for standard HipcMapAlias bounce fallback.
        rawSvcCloseHandle(tm);
    }
}

static Result vfs_read_via_slot(Handle vh, u32 bslot, u32 slot, u32 need, u64 off, u64 chunk,
                                u8* dst, u64* out_got) {
    u64 got = 0;
    Result rc;
    if (g_ring_id != 0) {
        const NupVfsReadRingReq rreq = { slot, g_ring_id, bslot, need, off, chunk };
        rc = cmif_call(vh, NUPVFS_CMD_READ_RING, &rreq, sizeof(rreq), &got, sizeof(got),
                       false, INVALID_HANDLE, NULL, 0, NULL, 0, NULL, NULL);
    } else {
        const NupVfsReadReq rreq = { slot, need, off, chunk };
        rc = cmif_call(vh, NUPVFS_CMD_READ_ROMFS, &rreq, sizeof(rreq), &got, sizeof(got),
                       false, INVALID_HANDLE, NULL, 0, g_vfs_bounce[bslot], (size_t)chunk, NULL, NULL);
    }
    if (R_FAILED(rc)) return rc;
    if (got) {
        const u64 n = got < chunk ? got : chunk;
        s_memcpy(dst, g_vfs_bounce[bslot], (size_t)n);
    }
    *out_got = got;
    return 0;
}

// --- The game's RomFS straight from its .nsd ---
//
// Load-inator names the place when the RomFS lies in the .nsd as it is and no mod goes over it
// (<root>/romfs.nsdref). The files stay open, so a read is one request to fsp-srv, which writes into
// the game's buffer. Whatever this can't read, nupvfs does, as for every other game.

//
// FS takes up to twice as long for a read that starts or ends inside a sector, and almost all do: the
// .nsd puts the RomFS at any place. Those are read as whole sectors to a buffer and copied. Where the
// game's own buffer lies makes no difference to FS.

#define SUBSDK_DIRECT_FILES 4u // a session serves one read at a time
#define SUBSDK_DIRECT_BLK   0x100000u
#define SUBSDK_SECTOR       0x200u

static u8 g_direct_bufs[SUBSDK_DIRECT_FILES][SUBSDK_DIRECT_BLK] __attribute__((aligned(0x1000)));

static struct {
    volatile u32 slot; // nupvfs's slot of the same RomFS; 0: not in use
    u32    nfiles;
    u32    next;
    u64    base;
    u64    size;
    Handle files[SUBSDK_DIRECT_FILES];
    volatile u8 busy[SUBSDK_DIRECT_FILES]; // g_direct_bufs
} g_direct = {};

static volatile u32 g_direct_reads = 0;
static volatile u32 g_direct_missed = 0;
static volatile u64 g_read_ticks = 0; // of the game's RomFS reads, whoever served them
static volatile u64 g_read_bytes = 0;

static u64 timer_ticks(void) {
#ifdef __aarch64__
    u64 t;
    __asm__ volatile("mrs %0, cntpct_el0" : "=r"(t));
    return t;
#else
    return 0;
#endif
}

static u64 timer_per_ms(void) {
#ifdef __aarch64__
    u64 f;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(f));
    return f >= 1000u ? f / 1000u : 1u;
#else
    return 1;
#endif
}

static Result cmif_call_fs_ex(Handle session, u32 cmd, const void* in_data, size_t in_sz,
                              void* out_data, size_t out_sz, const void* x0, size_t x0_sz,
                              const void* x1, size_t x1_sz, const void* a_buf, size_t a_sz,
                              void* b_buf, size_t b_sz, u32 ab_mode, Handle* out_move_h);

static Result direct_file_read(Handle file, u64 off, u8* dst, u64 size) {
    const struct { u32 opt; u32 pad; s64 off; u64 sz; } rd = { 0u, 0u, (s64)off, size };
    u64 got = 0;
    const Result rc = cmif_call_fs_ex(file, 0u /* Read */, &rd, sizeof(rd), &got, sizeof(got),
                                      NULL, 0, NULL, 0, NULL, 0, dst, (size_t)size, 1u /* NonSecure */, NULL);
    if (R_FAILED(rc)) return rc;
    return got == size ? 0 : FS_RC_NOT_FOUND;
}

// A read by way of a buffer, when that is faster and one is free; *done is false otherwise.
static Result direct_read_sectors(u32 first, u64 at, u8* dst, u64 size, bool* done) {
    *done = false;
    const u64 end = g_direct.base + g_direct.size; // the file may end here, inside a sector
    const u64 lo = at & ~(u64)(SUBSDK_SECTOR - 1u);
    u64 hi = (at + size + SUBSDK_SECTOR - 1u) & ~(u64)(SUBSDK_SECTOR - 1u);
    if (hi > end) hi = end;
    if ((lo == at && hi == at + size) || hi - lo > SUBSDK_DIRECT_BLK) return 0;
    for (u32 n = 0; n < g_direct.nfiles; n++) {
        const u32 i = (first + n) % g_direct.nfiles;
        if (__atomic_exchange_n(&g_direct.busy[i], 1u, __ATOMIC_ACQUIRE)) continue;
        const Result rc = direct_file_read(g_direct.files[i], lo, g_direct_bufs[i], hi - lo);
        if (R_SUCCEEDED(rc)) s_memcpy(dst, g_direct_bufs[i] + (at - lo), (size_t)size);
        __atomic_store_n(&g_direct.busy[i], 0u, __ATOMIC_RELEASE);
        *done = true;
        return rc;
    }
    return 0;
}

// All of the range, or false.
static bool direct_read(u32 slot, u64 off, u8* dst, u64 size) {
    if (!slot || __atomic_load_n(&g_direct.slot, __ATOMIC_ACQUIRE) != slot ||
        off > g_direct.size || size > g_direct.size - off)
        return false;
    const u32 i = __atomic_fetch_add(&g_direct.next, 1u, __ATOMIC_RELAXED) % g_direct.nfiles;
    bool done;
    Result rc = direct_read_sectors(i, g_direct.base + off, dst, size, &done);
    if (!done) rc = direct_file_read(g_direct.files[i], g_direct.base + off, dst, size);
    if (R_SUCCEEDED(rc)) {
        __atomic_fetch_add(&g_direct_reads, 1u, __ATOMIC_RELAXED);
        return true;
    }
    __atomic_fetch_add(&g_direct_missed, 1u, __ATOMIC_RELAXED);
    // The kernel refuses some of the game's buffers, and only those. An error of FS's is for good.
    if ((rc & 0x1FFu) == 2u)
        __atomic_store_n(&g_direct.slot, 0u, __ATOMIC_RELEASE);
    return false;
}

static Result vfs_read_chunk(u32 slot, u64 off, u8* dst, u64 chunk, u64* out_got) {
    if (direct_read(slot, off, dst, chunk)) {
        *out_got = chunk;
        return 0;
    }
    // Fast path: when a shared TransferMemory ring is attached and the read fits in one
    // 128 KiB slot, avoid per-IPC HipcMapAlias page remapping altogether.
    if (g_ring_id != 0 && chunk <= SUBSDK_BOUNCE_BLK) {
        u32 pidx = 0xFFFFFFFFu;
        const Handle vh = vfs_pool_acquire(&pidx);
        const u32 bslot = pidx < SUBSDK_VFS_POOL ? pidx : 0u;
        const Result rc = vfs_read_via_slot(vh, bslot, slot, 0u, off, chunk, dst, out_got);
        vfs_pool_release(pidx);
        if (R_SUCCEEDED(rc)) return 0;
        // nupvfs may have dropped the ring: read as without one.
    }

    const NupVfsReadReq rreq = { slot, 0u, off, chunk };
    u64 got = 0;
    u32 pidx = 0xFFFFFFFFu;
    const Handle vh = vfs_pool_acquire(&pidx);
    Result rc = cmif_call(vh, NUPVFS_CMD_READ_ROMFS, &rreq, sizeof(rreq), &got, sizeof(got),
                          false, INVALID_HANDLE, NULL, 0, dst, (size_t)chunk, NULL, NULL);
    if (R_SUCCEEDED(rc)) {
        vfs_pool_release(pidx);
        *out_got = got;
        return 0;
    }
    // Fallback through per-pool-slot 128 KiB bounce buffer if kernel refuses to map
    // the game's VAM/alias buffer into nupvfs (0xd401 InvalidMemoryState).
    // Lock-free: each acquired pool slot owns g_vfs_bounce[bslot] exclusively!
    static u32 s_bounced = 0;
    const u32 nbounced = __atomic_add_fetch(&s_bounced, 1u, __ATOMIC_RELAXED);
    if ((nbounced & (nbounced - 1u)) == 0u) {
        char lb[128]; size_t lp = 0;
        lp = s_append(lb, sizeof(lb), lp, "[vfs] bounced reads=");
        lp = s_append_u32(lb, sizeof(lb), lp, nbounced);
        lp = s_append(lb, sizeof(lb), lp, " sz=");
        lp = s_append_hex(lb, sizeof(lb), lp, chunk);
        lp = s_append(lb, sizeof(lb), lp, " rc=");
        lp = s_append_hex(lb, sizeof(lb), lp, rc);
        lp = s_append(lb, sizeof(lb), lp, "\n");
        subsdk_log_line(lb);
    }
    const u32 bslot = pidx < SUBSDK_VFS_POOL ? pidx : 0u;
    u64 bdone = 0;
    Result brc = 0;
    while (bdone < chunk) {
        const u64 bchunk = (chunk - bdone) > SUBSDK_BOUNCE_BLK ? SUBSDK_BOUNCE_BLK : (chunk - bdone);
        u64 bgot = 0;
        brc = vfs_read_via_slot(vh, bslot, slot, 0u, off + bdone, bchunk, dst + bdone, &bgot);
        if (R_FAILED(brc)) break;
        bdone += bgot;
        if (bgot < bchunk) break;
    }
    vfs_pool_release(pidx);
    if (R_FAILED(brc)) return brc;
    *out_got = bdone;
    return 0;
}

static bool vfs_try_cached_read(u32 slot, u64 total_size, u64 off, u64 want, u8* dst) {
    if (!want || !slot || slot > 16u || off >= total_size)
        return false;
    const u64 meta_end = g_romfs_meta_end[slot];
    const bool is_meta = (meta_end != 0 && off < meta_end && want <= (meta_end - off));
    SubsdkCacheTag* tags = is_meta ? g_meta_tags : g_ra_tags;
    const u32 nslots = is_meta ? SUBSDK_META_SLOTS : SUBSDK_RA_SLOTS;
    const u32 blk_sz = is_meta ? SUBSDK_META_BLK : SUBSDK_RA_BLK;
    const u32 max_want = is_meta ? (SUBSDK_META_BLK / 2u) : (SUBSDK_RA_BLK / 2u);
    if (want > max_want)
        return false;

    // File data from the read itself on: small files may lie before it in the same block, and each
    // costs nupvfs an open. From an .nsd there are no opens, and a read is best started on a sector.
    u64 blk_base = is_meta ? off & ~((u64)blk_sz - 1ull) : off;
    if (!is_meta && __atomic_load_n(&g_direct.slot, __ATOMIC_ACQUIRE) == slot) {
        const u64 in_sector = (g_direct.base + off) & (SUBSDK_SECTOR - 1u);
        blk_base -= in_sector < off ? in_sector : off;
    }
    if ((off - blk_base) + want > blk_sz)
        return false; // Straddles two cache blocks: let direct streaming serve it

    spin_lock(&g_cache_lock);
    u32 victim = nslots;
    u32 best_lru = 0xFFFFFFFFu;
    for (u32 i = 0; i < nslots; i++) {
        SubsdkCacheTag* t = &tags[i];
        if (t->valid && !t->busy && t->slot == slot &&
            off >= t->off && want <= (u64)t->len && (off - t->off) <= (u64)t->len - want) {
            t->lru = ++g_cache_clock;
            u8* cbuf = is_meta ? g_meta_bufs[i] : g_ra_bufs[i];
            s_memcpy(dst, cbuf + (size_t)(off - t->off), (size_t)want);
            spin_unlock(&g_cache_lock);
            return true;
        }
        if (!t->busy) {
            if (!t->valid) {
                victim = i;
                best_lru = 0;
            } else if (t->lru < best_lru) {
                best_lru = t->lru;
                victim = i;
            }
        }
    }
    if (victim >= nslots) {
        spin_unlock(&g_cache_lock);
        return false;
    }
    tags[victim].busy = 1u;
    tags[victim].valid = 0u;
    spin_unlock(&g_cache_lock);

    u64 fill = blk_sz;
    if (total_size - blk_base < fill)
        fill = total_size - blk_base;
    u8* vbuf = is_meta ? g_meta_bufs[victim] : g_ra_bufs[victim];
    const u32 need = is_meta ? 0u : (u32)(off - blk_base + want);
    u64 got = 0;
    Result rc = 0;
    if (direct_read(slot, blk_base, vbuf, fill)) {
        got = fill;
    } else {
        u32 pidx = 0xFFFFFFFFu;
        const Handle vh = vfs_pool_acquire(&pidx);
        if (g_ring_id != 0 && fill <= SUBSDK_BOUNCE_BLK) {
            const u32 bslot = pidx < SUBSDK_VFS_POOL ? pidx : 0u;
            rc = vfs_read_via_slot(vh, bslot, slot, need, blk_base, fill, vbuf, &got);
        } else {
            const NupVfsReadReq rreq = { slot, need, blk_base, fill };
            rc = cmif_call(vh, NUPVFS_CMD_READ_ROMFS, &rreq, sizeof(rreq), &got, sizeof(got),
                           false, INVALID_HANDLE, NULL, 0, vbuf, (size_t)fill, NULL, NULL);
        }
        vfs_pool_release(pidx);
    }

    bool ok = false;
    spin_lock(&g_cache_lock);
    if (R_SUCCEEDED(rc) && got > 0 && (off - blk_base) + want <= got) {
        s_memcpy(dst, vbuf + (size_t)(off - blk_base), (size_t)want);
        tags[victim].slot = slot;
        tags[victim].off = blk_base;
        tags[victim].len = (u32)got;
        tags[victim].lru = ++g_cache_clock;
        tags[victim].valid = 1u;
        ok = true;
    }
    tags[victim].busy = 0u;
    spin_unlock(&g_cache_lock);
    return ok;
}

#define SUBSDK_MAX_DLCS 32
typedef struct {
    u32 index;
    u32 vfs_slot;
    u64 total_size;
    char sd_root[0x280];
} SubsdkDlc;

typedef struct {
    char name[SUBSDK_FS_MAX_PATH];
    u8   pad[3];
    int8_t type;
    u8   pad2[3];
    s64  file_size;
} SubsdkDirEntry;

static SubsdkDlc g_dlcs[SUBSDK_MAX_DLCS] = {};
static u32       g_dlc_count = 0;
static volatile u32 g_dlc_mount_lock = 0;

// CMIF helper supporting 0..2 X-buffers (IFileSystem paths) + optional A/B buffer.
static Result cmif_call_fs_ex(Handle session, u32 cmd,
                              const void* in_data, size_t in_sz,
                              void* out_data, size_t out_sz,
                              const void* x0, size_t x0_sz,
                              const void* x1, size_t x1_sz,
                              const void* a_buf, size_t a_sz,
                              void* b_buf, size_t b_sz,
                              u32 ab_mode, Handle* out_move_h) {
    u8* m = rawGetTls();
    s_memset(m, 0, 0x100);

    const u32 num_x = (x0 && x0_sz ? 1u : 0u) + (x1 && x1_sz ? 1u : 0u);
    const u32 num_a = (a_buf && a_sz) ? 1u : 0u;
    const u32 num_b = (b_buf && b_sz) ? 1u : 0u;
    const u32 data_words = (u32)((0x10u + 0x10u + in_sz + 3u) / 4u);

    wr32(m + 0, 4u | (num_x << 16) | (num_a << 20) | (num_b << 24));
    wr32(m + 4, (data_words & 0x3FFu));

    size_t off = 8;
    if (x0 && x0_sz) {
        const u64 addr = (u64)(uintptr_t)x0;
        wr32(m + off + 0, 0u | ((u32)((addr >> 36) & 0xFu) << 6) |
                          ((u32)((addr >> 32) & 0xFu) << 12) | ((u32)(x0_sz & 0xFFFFu) << 16));
        wr32(m + off + 4, (u32)addr);
        off += 8;
    }
    if (x1 && x1_sz) {
        const u64 addr = (u64)(uintptr_t)x1;
        wr32(m + off + 0, 1u | ((u32)((addr >> 36) & 0xFu) << 6) |
                          ((u32)((addr >> 32) & 0xFu) << 12) | ((u32)(x1_sz & 0xFFFFu) << 16));
        wr32(m + off + 4, (u32)addr);
        off += 8;
    }
    if (num_a) {
        const u64 addr = (u64)(uintptr_t)a_buf;
        wr32(m + off + 0, (u32)a_sz);
        wr32(m + off + 4, (u32)addr);
        wr32(m + off + 8, (u32)((ab_mode & 3u) | (((addr >> 32) & 0xFu) << 28) | (((a_sz >> 32) & 0xFu) << 24) |
                                (((addr >> 36) & 0x7u) << 2)));
        off += 12;
    }
    if (num_b) {
        const u64 addr = (u64)(uintptr_t)b_buf;
        wr32(m + off + 0, (u32)b_sz);
        wr32(m + off + 4, (u32)addr);
        wr32(m + off + 8, (u32)((ab_mode & 3u) | (((addr >> 32) & 0xFu) << 28) | (((b_sz >> 32) & 0xFu) << 24) |
                                (((addr >> 36) & 0x7u) << 2)));
        off += 12;
    }

    const size_t aligned = (off + 15u) & ~15u;
    wr32(m + aligned + 0, CMIF_IN_MAGIC);
    wr32(m + aligned + 4, 0u);
    wr32(m + aligned + 8, cmd);
    wr32(m + aligned + 12, 0u);
    if (in_data && in_sz)
        s_memcpy(m + aligned + 16, in_data, in_sz);

    const Result krc = rawSvcSendSyncRequest(session);
    if (R_FAILED(krc))
        return krc;

    const u32 h0 = rd32(m + 0);
    const u32 h1 = rd32(m + 4);
    const u32 nx = (h0 >> 16) & 0xFu;
    const u32 na = (h0 >> 20) & 0xFu;
    const u32 nb = (h0 >> 24) & 0xFu;
    const u32 nw = (h0 >> 28) & 0xFu;
    size_t roff = 8;
    if (h1 & 0x80000000u) {
        const u32 sh = rd32(m + roff); roff += 4;
        if (sh & 1u) roff += 8;
        const u32 nc = (sh >> 1) & 0xFu;
        const u32 nm = (sh >> 5) & 0xFu;
        roff += nc * 4u;
        if (nm && out_move_h) *out_move_h = rd32(m + roff);
        roff += nm * 4u;
    }
    roff += nx * 8u + (na + nb + nw) * 12u;
    const size_t raligned = (roff + 15u) & ~15u;
    if (raligned + 16 > 0x100 || rd32(m + raligned) != CMIF_OUT_MAGIC)
        return MAKERESULT(11u, 1u);
    const Result res = rd32(m + raligned + 8);
    if (R_SUCCEEDED(res) && out_data && out_sz && raligned + 16 + out_sz <= 0x100)
        s_memcpy(out_data, m + raligned + 16, out_sz);
    return res;
}

static Result cmif_call_fs(Handle session, u32 cmd,
                           const void* in_data, size_t in_sz,
                           void* out_data, size_t out_sz,
                           const void* x0, size_t x0_sz,
                           const void* x1, size_t x1_sz,
                           const void* a_buf, size_t a_sz,
                           void* b_buf, size_t b_sz,
                           Handle* out_move_h) {
    return cmif_call_fs_ex(session, cmd, in_data, in_sz, out_data, out_sz,
                           x0, x0_sz, x1, x1_sz, a_buf, a_sz, b_buf, b_sz, 0u, out_move_h);
}

static void sd_close_session(Handle h) {
    if (h == INVALID_HANDLE) return;
    u8* m = rawGetTls();
    s_memset(m, 0, 0x10);
    wr32(m + 0, 2u); // CMIF Close
    rawSvcSendSyncRequest(h);
    rawSvcCloseHandle(h);
}

static Result sd_mkdir(const char* path) {
    if (g_sd == INVALID_HANDLE) return FS_RC_INVALID_ARG;
    char pbuf[SUBSDK_FS_MAX_PATH];
    s_memset(pbuf, 0, sizeof(pbuf));
    s_append(pbuf, sizeof(pbuf), 0, path);
    spin_lock(&g_sd_lock);
    const Result rc = cmif_call_fs(g_sd, 2u, NULL, 0, NULL, 0, pbuf, sizeof(pbuf), NULL, 0, NULL, 0, NULL, 0, NULL);
    spin_unlock(&g_sd_lock);
    return rc;
}

static void sd_mkdir_recursive(const char* path) {
    char tmp[SUBSDK_FS_MAX_PATH];
    size_t len = s_strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return;
    s_memcpy(tmp, path, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            sd_mkdir(tmp);
            tmp[i] = '/';
        }
    }
    sd_mkdir(tmp);
}

static Result sd_rename_dir(const char* from, const char* to) {
    if (g_sd == INVALID_HANDLE) return FS_RC_INVALID_ARG;
    char a[SUBSDK_FS_MAX_PATH], b[SUBSDK_FS_MAX_PATH];
    s_memset(a, 0, sizeof(a));
    s_memset(b, 0, sizeof(b));
    s_append(a, sizeof(a), 0, from);
    s_append(b, sizeof(b), 0, to);
    spin_lock(&g_sd_lock);
    const Result rc = cmif_call_fs(g_sd, 6u /* RenameDirectory */, NULL, 0, NULL, 0, a, sizeof(a), b, sizeof(b),
                                   NULL, 0, NULL, 0, NULL);
    spin_unlock(&g_sd_lock);
    return rc;
}

static bool sd_dir_exists(const char* path) {
    if (g_sd == INVALID_HANDLE) return false;
    char pbuf[SUBSDK_FS_MAX_PATH];
    s_memset(pbuf, 0, sizeof(pbuf));
    s_append(pbuf, sizeof(pbuf), 0, path);
    u32 et = 0;
    spin_lock(&g_sd_lock);
    const Result rc = cmif_call_fs(g_sd, 7u, NULL, 0, &et, sizeof(et), pbuf, sizeof(pbuf), NULL, 0, NULL, 0, NULL, 0, NULL);
    spin_unlock(&g_sd_lock);
    return R_SUCCEEDED(rc) && et == 0u; // 0 = Directory
}

static bool sd_file_exists(const char* path) {
    if (g_sd == INVALID_HANDLE) return false;
    char pbuf[SUBSDK_FS_MAX_PATH];
    s_memset(pbuf, 0, sizeof(pbuf));
    s_append(pbuf, sizeof(pbuf), 0, path);
    u32 et = 0;
    spin_lock(&g_sd_lock);
    const Result rc = cmif_call_fs(g_sd, 7u, NULL, 0, &et, sizeof(et), pbuf, sizeof(pbuf), NULL, 0, NULL, 0, NULL, 0, NULL);
    spin_unlock(&g_sd_lock);
    return R_SUCCEEDED(rc) && et == 1u; // 1 = File
}

static size_t s_append_u32(char* dst, size_t cap, size_t pos, u32 v) {
    char rev[12];
    size_t n = 0;
    do { rev[n++] = (char)('0' + (v % 10u)); v /= 10u; } while (v && n < sizeof(rev));
    while (n > 0 && pos + 1 < cap) dst[pos++] = rev[--n];
    if (cap) dst[pos] = '\0';
    return pos;
}

static size_t s_append_hex(char* dst, size_t cap, size_t pos, u64 v) {
    static const char d[] = "0123456789abcdef";
    char rev[16];
    size_t n = 0;
    do { rev[n++] = d[v & 0xFu]; v >>= 4; } while (v && n < sizeof(rev));
    pos = s_append(dst, cap, pos, "0x");
    while (n > 0 && pos + 1 < cap) dst[pos++] = rev[--n];
    if (cap) dst[pos] = '\0';
    return pos;
}

static void subsdk_log_init(void) {
    if (g_sd == INVALID_HANDLE) return;
    sd_mkdir_recursive("/kaihen/logs");
    char pbuf[SUBSDK_FS_MAX_PATH];
    s_memset(pbuf, 0, sizeof(pbuf));
    s_append(pbuf, sizeof(pbuf), 0, "/kaihen/logs/romfs-subsdk.log");
    spin_lock(&g_sd_lock);
    const u32 mode = 6u; // Write | Append
    Result rc = cmif_call_fs(g_sd, 8u /* OpenFile */, &mode, sizeof(mode), NULL, 0,
                             pbuf, sizeof(pbuf), NULL, 0, NULL, 0, NULL, 0, &g_log_file);
    if (R_FAILED(rc) || g_log_file == INVALID_HANDLE) {
        const struct { u32 opt; u32 pad; s64 sz; } cf = { 0u, 0u, 0ll };
        cmif_call_fs(g_sd, 0u /* CreateFile */, &cf, sizeof(cf), NULL, 0,
                     pbuf, sizeof(pbuf), NULL, 0, NULL, 0, NULL, 0, NULL);
        cmif_call_fs(g_sd, 8u /* OpenFile */, &mode, sizeof(mode), NULL, 0,
                     pbuf, sizeof(pbuf), NULL, 0, NULL, 0, NULL, 0, &g_log_file);
    }
    g_log_off = 0;
    if (g_log_file != INVALID_HANDLE) {
        s64 cur_sz = 0;
        if (R_SUCCEEDED(cmif_call_fs(g_log_file, 4u /* GetSize */, NULL, 0, &cur_sz, sizeof(cur_sz),
                                     NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL)) && cur_sz > 0) {
            g_log_off = cur_sz;
        }
    }
    spin_unlock(&g_sd_lock);
}

static void subsdk_log_line(const char* s) {
    if (g_log_file == INVALID_HANDLE || !s) return;
    if (!s[0]) return;
    u8* tls = rawGetTls();
    u8 saved_tls[0x100];
    s_memcpy(saved_tls, tls, sizeof(saved_tls));
    spin_lock(&g_sd_lock);
    // Seconds since power on, the clock of native-boot.log and of crash reports.
    static char line[640]; // under g_sd_lock
    const u64 ms = timer_ticks() / timer_per_ms();
    const u32 frac = (u32)(ms % 1000u);
    size_t len = 0;
    while (*s == '\n' && len < 2u) line[len++] = *s++;
    len = s_append(line, sizeof(line), len, "[");
    len = s_append_u32(line, sizeof(line), len, (u32)(ms / 1000u));
    len = s_append(line, sizeof(line), len, frac < 10u ? ".00" : frac < 100u ? ".0" : ".");
    len = s_append_u32(line, sizeof(line), len, frac);
    len = s_append(line, sizeof(line), len, "] ");
    len = s_append(line, sizeof(line), len, s);
    const struct { u32 opt; u32 pad; s64 off; u64 sz; } wr = { 1u /* Flush */, 0u, g_log_off, (u64)len };
    if (R_SUCCEEDED(cmif_call_fs_ex(g_log_file, 1u /* Write */, &wr, sizeof(wr), NULL, 0,
                                    NULL, 0, NULL, 0, line, len, NULL, 0, 1u /* NonSecure */, NULL))) {
        g_log_off += (s64)len;
    }
    spin_unlock(&g_sd_lock);
    s_memcpy(tls, saved_tls, sizeof(saved_tls));
}

// --- Read recorder ---
// With nupvfs's telemetry on, every RomFS read goes to /kaihen/logs/reads_<title ID>.bin, which
// Load-inator's tools/read_order.py turns into the order the game loads its files in.

typedef struct {
    u64 off;
    u32 size;
    u32 start_us; // since ReadLogHeader.start
    u32 took_us;
    u16 slot;
    u16 thread;   // tells the threads apart, nothing more
} ReadLogEntry;
_Static_assert(sizeof(ReadLogEntry) == 24, "read_order.py reads these");

typedef struct {
    char magic[8]; // "SUBREAD1"
    u64 title_id;
    u64 romfs_size;
    u32 slot;      // the one romfs_size is of
    u32 entry_size;
} ReadLogHeader;
_Static_assert(sizeof(ReadLogHeader) == 32, "read_order.py reads this");

enum { READ_LOG_ENTRIES = 256, READ_LOG_MAX = 8u << 20 };

static struct {
    Handle file;
    u32 lock;
    u32 cur;                // the buffer being filled
    u32 used;
    bool writing;           // one thread writes the other buffer
    u64 start, flushed;     // ticks
    s64 pos;
    ReadLogEntry buf[2][READ_LOG_ENTRIES];
} g_reads = { .file = INVALID_HANDLE };

static Result read_log_write(const void* data, size_t size) {
    const struct { u32 opt; u32 pad; s64 off; u64 sz; } wr = { 0u, 0u, g_reads.pos, (u64)size };
    const Result rc = cmif_call_fs_ex(g_reads.file, 1u /* Write */, &wr, sizeof(wr), NULL, 0, NULL, 0,
                                      NULL, 0, data, size, NULL, 0, 1u /* NonSecure */, NULL);
    if (R_SUCCEEDED(rc)) g_reads.pos += (s64)size;
    return rc;
}

static void read_log_init(u32 slot, u64 romfs_size) {
    if (!(g_vfs_flags & NUPVFS_FLAG_TELEMETRY) || g_sd == INVALID_HANDLE || !slot) return;
    char htid[17], path[SUBSDK_FS_MAX_PATH];
    s_memset(path, 0, sizeof(path));
    hex64(g_title_id, htid);
    size_t p = s_append(path, sizeof(path), 0, "/kaihen/logs/reads_");
    p = s_append(path, sizeof(path), p, htid);
    s_append(path, sizeof(path), p, ".bin");
    const struct { u32 opt; u32 pad; s64 sz; } cf = { 0u, 0u, 0ll };
    const u32 mode = 6u; // Write | Append
    Handle file = INVALID_HANDLE;
    spin_lock(&g_sd_lock);
    cmif_call_fs(g_sd, 1u /* DeleteFile */, NULL, 0, NULL, 0, path, sizeof(path), NULL, 0, NULL, 0, NULL, 0, NULL);
    cmif_call_fs(g_sd, 0u /* CreateFile */, &cf, sizeof(cf), NULL, 0, path, sizeof(path), NULL, 0, NULL, 0,
                 NULL, 0, NULL);
    const Result rc = cmif_call_fs(g_sd, 8u /* OpenFile */, &mode, sizeof(mode), NULL, 0, path, sizeof(path),
                                   NULL, 0, NULL, 0, NULL, 0, &file);
    spin_unlock(&g_sd_lock);
    if (R_FAILED(rc) || file == INVALID_HANDLE) return;
    static ReadLogHeader h;
    s_memcpy(h.magic, "SUBREAD1", 8);
    h.title_id = g_title_id;
    h.romfs_size = romfs_size;
    h.slot = slot;
    h.entry_size = sizeof(ReadLogEntry);
    g_reads.file = file;
    g_reads.pos = 0;
    g_reads.start = g_reads.flushed = timer_ticks();
    if (R_FAILED(read_log_write(&h, sizeof(h)))) {
        g_reads.file = INVALID_HANDLE;
        sd_close_session(file);
        return;
    }
    subsdk_log_line("[reads] recording every RomFS read\n");
}

// On the game's thread, with its message in the TLS. Never waits for the SD card of another thread:
// an entry without room is lost.
static void read_log_add(u32 slot, u64 off, u64 size, u64 t0, u64 t1) {
    if (__atomic_load_n(&g_reads.file, __ATOMIC_ACQUIRE) == INVALID_HANDLE) return;
    const u64 per_ms = timer_per_ms();
    spin_lock(&g_reads.lock);
    if (g_reads.used < READ_LOG_ENTRIES)
        g_reads.buf[g_reads.cur][g_reads.used++] = (ReadLogEntry){
            off, (u32)size, (u32)((t0 - g_reads.start) * 1000u / per_ms), (u32)((t1 - t0) * 1000u / per_ms),
            (u16)slot, (u16)((uintptr_t)rawGetTls() >> 9) };
    // Every second as well, as the game is closed without a word.
    const bool write = !g_reads.writing && g_reads.pos < (s64)READ_LOG_MAX &&
                       (g_reads.used >= READ_LOG_ENTRIES / 2u || t1 - g_reads.flushed > per_ms * 1000u);
    const ReadLogEntry* data = g_reads.buf[g_reads.cur];
    const size_t bytes = g_reads.used * sizeof(ReadLogEntry);
    if (write) {
        g_reads.writing = true;
        g_reads.cur ^= 1u;
        g_reads.used = 0;
        g_reads.flushed = t1;
    }
    spin_unlock(&g_reads.lock);
    if (!write) return;
    u8* tls = rawGetTls();
    u8 saved_tls[0x100];
    s_memcpy(saved_tls, tls, sizeof(saved_tls));
    read_log_write(data, bytes);
    s_memcpy(tls, saved_tls, sizeof(saved_tls));
    spin_lock(&g_reads.lock);
    g_reads.writing = false;
    spin_unlock(&g_reads.lock);
}

static char g_save_map[4096]; // SAVE_MAP_PATH's text, read once from init

// A user's save, in the folder Load-inator uses for it too (save_map.h). legacy is where native
// boot kept one save for all users: it becomes the save of the first user who opens the game's
// for writing (move) and has none yet.
static void account_save_dir(const char* htid, const u64 uid[2], const char* legacy, bool move,
                             char* out, size_t out_sz) {
    if (uid[0] || uid[1]) {
        char huid[SAVE_MAP_UID + 1u], dir[64];
        hex64(uid[1], huid);
        hex64(uid[0], huid + 16);
        if (!save_map_find(g_save_map, huid, dir, sizeof(dir)))
            s_append(dir, sizeof(dir), s_append(dir, sizeof(dir), 0, "user_"), huid);
        size_t p = s_append(out, out_sz, 0, "/kaihen/saves/");
        p = s_append(out, out_sz, p, dir);
        if (move) sd_mkdir_recursive(out);
        p = s_append(out, out_sz, p, "/");
        s_append(out, out_sz, p, htid);
        if (sd_dir_exists(out) || !sd_dir_exists(legacy)) return;
        // Another thread may have moved it. If nobody has, it is used where it is: an empty new
        // folder would hide the progress for good.
        if (move && (R_SUCCEEDED(sd_rename_dir(legacy, out)) || sd_dir_exists(out))) return;
    }
    s_append(out, out_sz, 0, legacy);
}

static void format_save_dir(u64 app_id, u8 save_type, const u64 uid[2], u16 save_idx, u64 sys_id,
                            bool move, char* out, size_t out_sz) {
    const u64 tid = app_id ? app_id : g_title_id;
    char htid[17], hsys[17];
    hex64(tid, htid);
    // What the title's users share, as in Load-inator, which moved it from the old place if it could.
    char old[64];
    size_t p = s_append(out, out_sz, 0, "/kaihen/saves/system/");
    p = s_append(out, out_sz, p, htid);
    s_append(old, sizeof(old), s_append(old, sizeof(old), 0, "/kaihen/saves/"), htid);
    if (!sd_dir_exists(out) && sd_dir_exists(old)) p = s_append(out, out_sz, 0, old);
    p = s_append(out, out_sz, p, "/");
    if (save_type == 0u) {
        hex64(sys_id, hsys);
        p = s_append(out, out_sz, p, "sys_");
        p = s_append(out, out_sz, p, hsys);
    } else if (save_type == 1u) {
        char legacy[80];
        s_append(legacy, sizeof(legacy), s_append(legacy, sizeof(legacy), 0, out), "user");
        account_save_dir(htid, uid, legacy, move, out, out_sz);
    } else if (save_type == 2u) {
        p = s_append(out, out_sz, p, "bcat");
    } else if (save_type == 3u) {
        p = s_append(out, out_sz, p, "device");
    } else if (save_type == 4u) {
        p = s_append(out, out_sz, p, "temp");
    } else if (save_type == 5u) {
        p = s_append(out, out_sz, p, "cache_");
        p = s_append_u32(out, out_sz, p, (u32)save_idx);
    } else {
        p = s_append(out, out_sz, p, "type_");
        p = s_append_u32(out, out_sz, p, (u32)save_type);
    }
}

// --- Session & Virtual Object tables ---

#define MAX_SESS     128
#define VOBJ_MAX     128
#define VOBJ_BASE    0x60000000u
#define VHANDLE_MAX  64
#define VHANDLE_BASE 0x4E550000u
#define VHANDLE_MASK 0xFFFF0000u

typedef enum {
    SESS_NONE = 0, SESS_SM, SESS_FSP_SRV, SESS_AOC,
    SESS_NIFM, SESS_NIFM_GEN, SESS_NIFM_REQ,
    SESS_ACC, SESS_ACC_MGR,
    SESS_OTHER // named by sm as something else, so never guessed to be fsp-srv (until that is found)
} SessKind;
typedef enum { VOBJ_NONE = 0, VOBJ_STORAGE, VOBJ_FS, VOBJ_FILE, VOBJ_DIR, VOBJ_EVENT, VOBJ_SAVE_READER } VObjKind;

#define NIFM_DOM_OBJ_MAX 16
static u32 g_nifm_gen_objs[NIFM_DOM_OBJ_MAX] = {};
static u32 g_nifm_req_objs[NIFM_DOM_OBJ_MAX] = {};
static u32 g_acc_mgr_objs[NIFM_DOM_OBJ_MAX]  = {};
static volatile u32 g_log_offline_cnt = 0;

static void nifm_obj_add(u32 arr[NIFM_DOM_OBJ_MAX], u32 id) {
    if (!id) return;
    spin_lock(&g_lock);
    int emp = -1;
    for (int i = 0; i < NIFM_DOM_OBJ_MAX; i++) {
        if (arr[i] == id) { spin_unlock(&g_lock); return; }
        if (emp < 0 && arr[i] == 0) emp = i;
    }
    if (emp >= 0) arr[emp] = id;
    spin_unlock(&g_lock);
}

static bool nifm_obj_has(const u32 arr[NIFM_DOM_OBJ_MAX], u32 id) {
    if (!id) return false;
    for (int i = 0; i < NIFM_DOM_OBJ_MAX; i++)
        if (arr[i] == id) return true;
    return false;
}

static void nifm_obj_del(u32 arr[NIFM_DOM_OBJ_MAX], u32 id) {
    if (!id) return;
    spin_lock(&g_lock);
    for (int i = 0; i < NIFM_DOM_OBJ_MAX; i++)
        if (arr[i] == id) { arr[i] = 0; break; }
    spin_unlock(&g_lock);
}

static void extract_reply_obj(const u8* m, bool is_dom, Handle* out_move, u32* out_dom_obj) {
    *out_move = INVALID_HANDLE;
    *out_dom_obj = 0u;
    const u32 h0 = rd32(m), h1 = rd32(m + 4);
    size_t roff = 8;
    if (h1 & 0x80000000u) {
        const u32 sh = rd32(m + roff); roff += 4;
        if (sh & 1u) roff += 8;
        const u32 nc = (sh >> 1) & 0xFu;
        const u32 nm = (sh >> 5) & 0xFu;
        roff += nc * 4u;
        if (nm) *out_move = rd32(m + roff);
        roff += nm * 4u;
    }
    roff += ((h0 >> 16) & 0xFu) * 8u + (((h0 >> 20) & 0xFu) + ((h0 >> 24) & 0xFu) + ((h0 >> 28) & 0xFu)) * 12u;
    if (is_dom) {
        // cmifParseResponse: DomainOutHeader (16B) + CmifOutHeader (16B) + out_raw (0B) -> objects[0]
        const size_t raw = (roff + 15u) & ~15u;
        const u32 dh0 = rd32(m + raw);
        const u32 num_objs = dh0 & 0xFFu;
        if (num_objs > 0 && raw + 36u <= 0x100u)
            *out_dom_obj = rd32(m + raw + 32u);
    }
}

typedef struct { Handle h; SessKind kind; bool is_domain; u32 domain_root; } TrackedSess;
typedef struct {
    VObjKind kind;
    u32 vfs_slot;
    u64 total_size;
    Handle sd_h;
    bool read_only;
    u64 reader_pos; // VOBJ_SAVE_READER: entries already read
    char sd_root[0x120];
} VirtObj;

static TrackedSess g_sess[MAX_SESS] = {};
static VirtObj     g_vobjs[VOBJ_MAX] = {};
static VirtObj     g_vhandles[VHANDLE_MAX] = {};

static bool is_vobj(u32 id) { return id >= VOBJ_BASE && id < VOBJ_BASE + VOBJ_MAX; }
static bool is_vhandle(Handle h) { return (h & VHANDLE_MASK) == VHANDLE_BASE && (h - VHANDLE_BASE) < VHANDLE_MAX; }

#include "standin.h"

static inline u32 subsdk_sess_hash(Handle h) {
    return ((u32)h ^ ((u32)h >> 15)) & 0xFFu;
}

static void sess_add_ex(Handle h, SessKind k, bool is_dom, u32 dom_root) {
    spin_lock(&g_lock);
    int emp = -1;
    for (int i = 0; i < MAX_SESS; i++) {
        if (g_sess[i].kind != SESS_NONE && g_sess[i].h == h) {
            g_sess[i].kind = k; g_sess[i].is_domain = is_dom; g_sess[i].domain_root = dom_root;
            if (k == SESS_SM)
                __atomic_store_n(&g_sm_tracked, 1u, __ATOMIC_RELEASE);
            if (__atomic_load_n(&g_sm_tracked, __ATOMIC_RELAXED) &&
                __atomic_load_n(&g_fsp_via_sm, __ATOMIC_RELAXED) &&
                !__atomic_load_n(&g_fsp_auto_detected, __ATOMIC_RELAXED))
                __atomic_store_n(&g_subsdk_fast_ok, 1u, __ATOMIC_RELEASE);
            spin_unlock(&g_lock); return;
        }
        if (emp < 0 && g_sess[i].kind == SESS_NONE) emp = i;
    }
    if (emp >= 0) {
        g_sess[emp].h = h; g_sess[emp].kind = k;
        g_sess[emp].is_domain = is_dom; g_sess[emp].domain_root = dom_root;
        const u32 hb = subsdk_sess_hash(h);
        __atomic_store_n(&g_subsdk_hash_cnt[hb], (u16)(g_subsdk_hash_cnt[hb] + 1u), __ATOMIC_RELEASE);
        if (k == SESS_SM)
            __atomic_store_n(&g_sm_tracked, 1u, __ATOMIC_RELEASE);
        if (__atomic_load_n(&g_sm_tracked, __ATOMIC_RELAXED) &&
            __atomic_load_n(&g_fsp_via_sm, __ATOMIC_RELAXED) &&
            !__atomic_load_n(&g_fsp_auto_detected, __ATOMIC_RELAXED))
            __atomic_store_n(&g_subsdk_fast_ok, 1u, __ATOMIC_RELEASE);
    }
    spin_unlock(&g_lock);
}

static void sess_add(Handle h, SessKind k) {
    sess_add_ex(h, k, false, 0u);
}

static void sess_del(Handle h) {
    const u32 hb = subsdk_sess_hash(h);
    if (__atomic_load_n(&g_subsdk_hash_cnt[hb], __ATOMIC_ACQUIRE) == 0u)
        return;
    spin_lock(&g_lock);
    for (int i = 0; i < MAX_SESS; i++) {
        if (g_sess[i].kind != SESS_NONE && g_sess[i].h == h) {
            g_sess[i].h = 0; g_sess[i].kind = SESS_NONE;
            g_sess[i].is_domain = false; g_sess[i].domain_root = 0;
            if (g_subsdk_hash_cnt[hb] > 0u)
                __atomic_store_n(&g_subsdk_hash_cnt[hb], (u16)(g_subsdk_hash_cnt[hb] - 1u), __ATOMIC_RELEASE);
            break;
        }
    }
    spin_unlock(&g_lock);
}

// Once sm has handed out fsp-srv nothing is guessed any more: forget the sessions kept only to
// rule them out, so that the trampoline's fast path skips them.
static void sess_forget_others(void) {
    spin_lock(&g_lock);
    for (int i = 0; i < MAX_SESS; i++) {
        if (g_sess[i].kind != SESS_OTHER) continue;
        const u32 hb = subsdk_sess_hash(g_sess[i].h);
        if (g_subsdk_hash_cnt[hb] > 0u)
            __atomic_store_n(&g_subsdk_hash_cnt[hb], (u16)(g_subsdk_hash_cnt[hb] - 1u), __ATOMIC_RELEASE);
        g_sess[i] = (TrackedSess){};
    }
    spin_unlock(&g_lock);
}

static u32 vobj_alloc_copy(const VirtObj* init) {
    spin_lock(&g_lock);
    for (u32 i = 0; i < VOBJ_MAX; i++) {
        if (g_vobjs[i].kind == VOBJ_NONE) {
            g_vobjs[i] = *init;
            spin_unlock(&g_lock); return VOBJ_BASE + i;
        }
    }
    spin_unlock(&g_lock);
    return 0;
}

static Handle vhandle_alloc_copy(const VirtObj* init) {
    if (init->kind == VOBJ_EVENT)
        __atomic_store_n(&g_subsdk_has_vhandles, 1u, __ATOMIC_RELEASE);
    spin_lock(&g_lock);
    for (u32 i = 0; i < VHANDLE_MAX; i++) {
        if (g_vhandles[i].kind == VOBJ_NONE) {
            g_vhandles[i] = *init;
            spin_unlock(&g_lock); return VHANDLE_BASE + i;
        }
    }
    spin_unlock(&g_lock);
    return INVALID_HANDLE;
}

static void vobj_release(VirtObj* vo) {
    Handle close_h = INVALID_HANDLE;
    spin_lock(&g_lock);
    if (vo->kind == VOBJ_FILE || vo->kind == VOBJ_DIR)
        close_h = vo->sd_h;
    s_memset(vo, 0, sizeof(*vo));
    spin_unlock(&g_lock);
    if (close_h != INVALID_HANDLE)
        sd_close_session(close_h);
}

static u32 vobj_alloc(VObjKind k, u32 slot, u64 sz) {
    VirtObj vo = {};
    vo.kind = k; vo.vfs_slot = slot; vo.total_size = sz;
    return vobj_alloc_copy(&vo);
}

static Handle vhandle_alloc(VObjKind k, u32 slot, u64 sz) {
    VirtObj vo = {};
    vo.kind = k; vo.vfs_slot = slot; vo.total_size = sz;
    return vhandle_alloc_copy(&vo);
}

// --- Minimal HIPC parser & reply writer ---

typedef struct { u64 addr; u64 size; } BufDesc;
typedef struct {
    u32 type;
    bool is_tipc;
    bool is_domain;
    u8 domain_cmd;
    u32 domain_obj;
    u32 cmd;
    const u8* raw_in;
    u32 raw_in_bytes;
    BufDesc x[2];
    u32 num_x;
    BufDesc a[2];
    u32 num_a;
    BufDesc b0;
    bool has_b0;
} ParsedReq;

static bool parse_req(const u8* m, bool sess_dom, ParsedReq* o) {
    s_memset(o, 0, sizeof(*o));
    const u32 h0 = rd32(m + 0);
    const u32 h1 = rd32(m + 4);
    o->type = h0 & 0xFFFFu;
    if (o->type >= 16u) {
        o->is_tipc = true;
        o->cmd = o->type - 16u;
        size_t off = 8;
        if (h1 & 0x80000000u) {
            const u32 sh = rd32(m + off); off += 4;
            if (sh & 1u) off += 8;
            off += (((sh >> 1) & 0xFu) + ((sh >> 5) & 0xFu)) * 4u;
        }
        off += ((h0 >> 16) & 0xFu) * 8u + (((h0 >> 20) & 0xFu) + ((h0 >> 24) & 0xFu) + ((h0 >> 28) & 0xFu)) * 12u;
        if (off > 0x100) return false;
        o->raw_in = m + off;
        o->raw_in_bytes = (u32)(0x100 - off);
        return true;
    }
    const u32 nx = (h0 >> 16) & 0xFu;
    const u32 na = (h0 >> 20) & 0xFu;
    const u32 nb = (h0 >> 24) & 0xFu;
    const u32 nw = (h0 >> 28) & 0xFu;
    size_t off = 8;
    if (h1 & 0x80000000u) {
        const u32 sh = rd32(m + off); off += 4;
        if (sh & 1u) off += 8;
        off += (((sh >> 1) & 0xFu) + ((sh >> 5) & 0xFu)) * 4u;
    }
    for (u32 i = 0; i < nx && off + 8 <= 0x100; i++, off += 8) {
        if (o->num_x < 2) {
            const u32 x0 = rd32(m + off), x1 = rd32(m + off + 4);
            o->x[o->num_x].addr = (u64)x1 | (((u64)((x0 >> 12) & 0xFu)) << 32) | (((u64)((x0 >> 6) & 0x7u)) << 36);
            o->x[o->num_x].size = (u64)(x0 >> 16);
            o->num_x++;
        }
    }
    for (u32 i = 0; i < na && off + 12 <= 0x100; i++, off += 12) {
        if (o->num_a < 2) {
            const u32 w0 = rd32(m + off), w1 = rd32(m + off + 4), w2 = rd32(m + off + 8);
            o->a[o->num_a].size = (u64)w0 | (((u64)((w2 >> 24) & 0xFu)) << 32);
            o->a[o->num_a].addr = (u64)w1 | (((u64)((w2 >> 28) & 0xFu)) << 32) | (((u64)((w2 >> 2) & 0x7u)) << 36);
            o->num_a++;
        }
    }
    if (nb >= 1 && off + 12 <= 0x100) {
        const u32 w0 = rd32(m + off), w1 = rd32(m + off + 4), w2 = rd32(m + off + 8);
        o->b0.size = (u64)w0 | (((u64)((w2 >> 24) & 0xFu)) << 32);
        o->b0.addr = (u64)w1 | (((u64)((w2 >> 28) & 0xFu)) << 32) | (((u64)((w2 >> 2) & 0x7u)) << 36);
        o->has_b0 = true;
    }
    off += (nb + nw) * 12u;
    const size_t aligned = (off + 15u) & ~15u;
    if (aligned + 16 > 0x100) return false;

    const bool is_ctrl = (o->type == 5u || o->type == 7u);
    if (sess_dom && !is_ctrl) {
        if (aligned + 16 > 0x100) return false;
        const u8 dcmd = m[aligned];
        if (dcmd != 1u && dcmd != 2u) return false;
        o->is_domain = true;
        o->domain_cmd = dcmd;
        o->domain_obj = rd32(m + aligned + 4);
        if (dcmd == 2u) return (m[aligned + 1] == 0u && rd32(m + aligned + 8) == 0u);
        if (aligned + 32 > 0x100 || rd32(m + aligned + 16) != CMIF_IN_MAGIC) return false;
        o->cmd = rd32(m + aligned + 24);
        o->raw_in = m + aligned + 32;
        o->raw_in_bytes = (u32)(0x100 - (aligned + 32));
        return true;
    }
    if (rd32(m + aligned) != CMIF_IN_MAGIC) return false;
    o->cmd = rd32(m + aligned + 8);
    o->raw_in = m + aligned + 16;
    o->raw_in_bytes = (u32)(0x100 - (aligned + 16));
    return true;
}

static void write_reply(u8* m, bool dom, Result rc, const void* out, size_t out_sz,
                        u32 out_obj, Handle move_h, Handle copy_h) {
    s_memset(m, 0, 0x100);
    const u32 nc = copy_h != INVALID_HANDLE ? 1u : 0u;
    const u32 nm = move_h != INVALID_HANDLE ? 1u : 0u;
    const u32 sp = (nc || nm) ? 1u : 0u;
    const u32 dom_objs = (dom && out_obj) ? 1u : 0u;
    const u32 words = (u32)((0x10u + (dom ? 0x10u : 0u) + 0x10u + out_sz + dom_objs * 4u + 3u) / 4u);
    wr32(m + 0, 0u);
    wr32(m + 4, (words & 0x3FFu) | (sp << 31));
    size_t off = 8;
    if (sp) {
        wr32(m + off, (nc << 1) | (nm << 5)); off += 4;
        if (nc) { wr32(m + off, copy_h); off += 4; }
        if (nm) { wr32(m + off, move_h); off += 4; }
    }
    const size_t al = (off + 15u) & ~15u;
    size_t p = al;
    if (dom) { wr32(m + p, dom_objs); p += 16; }
    wr32(m + p + 0, CMIF_OUT_MAGIC);
    wr32(m + p + 8, rc);
    p += 16;
    if (out && out_sz) { s_memcpy(m + p, out, out_sz); p += out_sz; }
    if (dom_objs) wr32(m + ((p + 3u) & ~3u), out_obj);
}

static void write_tipc_reply(u8* m, Result rc, Handle move_h) {
    s_memset(m, 0, 0x100);
    const u32 nm = move_h != INVALID_HANDLE ? 1u : 0u;
    wr32(m + 0, 0u);
    wr32(m + 4, 1u | (nm << 31));
    size_t off = 8;
    if (nm) { wr32(m + off, nm << 5); off += 4; wr32(m + off, move_h); off += 4; }
    wr32(m + off, rc);
}

// --- Path helpers for SD-backed virtual IFileSystem ---

static bool read_ipc_path(const ParsedReq* req, u32 idx, char* out, size_t out_sz) {
    u64 addr = 0, sz = 0;
    if (idx < req->num_x && req->x[idx].addr && req->x[idx].size) {
        addr = req->x[idx].addr; sz = req->x[idx].size;
    } else if (idx < req->num_a && req->a[idx].addr && req->a[idx].size) {
        addr = req->a[idx].addr; sz = req->a[idx].size;
    } else {
        return false;
    }
    const char* src = (const char*)(uintptr_t)addr;
    size_t n = sz < out_sz - 1 ? (size_t)sz : out_sz - 1;
    size_t i = 0;
    for (; i < n && src[i]; i++) out[i] = src[i];
    out[i] = '\0';
    return true;
}

static bool join_sd_subpath(const char* root, const char* rel, char* out, size_t out_sz) {
    if (!root || !root[0] || !rel) return false;
    // Reject parent traversal
    for (const char* p = rel; *p; p++) {
        if (p[0] == '.' && p[1] == '.' && (p == rel || p[-1] == '/') && (p[2] == '\0' || p[2] == '/'))
            return false;
    }
    size_t pos = s_append(out, out_sz, 0, root);
    if (rel[0] == '\0' || (rel[0] == '/' && rel[1] == '\0'))
        return true;
    if (rel[0] != '/') pos = s_append(out, out_sz, pos, "/");
    pos = s_append(out, out_sz, pos, rel);
    return pos + 1 < out_sz;
}

static bool path_is_root(const char* rel) {
    return !rel || rel[0] == '\0' || (rel[0] == '/' && rel[1] == '\0');
}

// --- Cache storages: folders on the SD, as in Load-inator's svc_saves.c ---

#define SAVE_TYPE_CACHE   5u
#define CACHE_DIR_PREFIX  "cache_"
#define FS_RC_NO_TARGET   MAKERESULT(2u, 1002u)

typedef struct {
    u64 save_data_id;
    u8  space_id, type, pad[6];
    u64 uid[2];
    u64 system_save_data_id;
    u64 application_id;
    u64 size;
    u16 index;
    u8  rank, unk[0x25];
} SubsdkSaveInfo;
_Static_assert(sizeof(SubsdkSaveInfo) == 0x60, "nn::fs::SaveDataInfo");

static void cache_storage_dir(u16 index, char* out, size_t out_sz) {
    const u64 no_uid[2] = {};
    format_save_dir(0, SAVE_TYPE_CACHE, no_uid, index, 0, false, out, out_sz);
}

// Index of a "cache_<n>" folder, or -1. Only the spelling format_save_dir writes counts.
static int parse_cache_index(const char* name) {
    const size_t n = sizeof(CACHE_DIR_PREFIX) - 1;
    if (s_strncmp(name, CACHE_DIR_PREFIX, n) != 0) return -1;
    const char* p = name + n;
    if (!*p || (*p == '0' && p[1])) return -1;
    u32 v = 0;
    for (; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        v = v * 10u + (u32)(*p - '0');
        if (v > 0xFFFFu) return -1;
    }
    return (int)v;
}

// Lists the game's cache storages into out, after the first skip of them.
static s64 list_cache_storages(SubsdkSaveInfo* out, u64 max, u64 skip) {
    char dir[SUBSDK_FS_MAX_PATH];
    s_memset(dir, 0, sizeof(dir));
    cache_storage_dir(0, dir, sizeof(dir));
    size_t n = s_strlen(dir);
    while (n > 0 && dir[n - 1] != '/') dir[--n] = '\0';
    if (n > 0) dir[n - 1] = '\0';
    Handle dir_h = INVALID_HANDLE;
    const u32 mode = 1u; // ReadDirs
    spin_lock(&g_sd_lock);
    const Result orc = cmif_call_fs(g_sd, 9u /* OpenDirectory */, &mode, sizeof(mode), NULL, 0,
                                    dir, sizeof(dir), NULL, 0, NULL, 0, NULL, 0, &dir_h);
    spin_unlock(&g_sd_lock);
    if (R_FAILED(orc) || dir_h == INVALID_HANDLE) return 0;
    s64 written = 0;
    SubsdkDirEntry ents[4];
    while ((u64)written < max) {
        s64 got = 0;
        const Result rrc = cmif_call_fs(dir_h, 0u /* Read */, NULL, 0, &got, sizeof(got),
                                        NULL, 0, NULL, 0, NULL, 0, ents, sizeof(ents), NULL);
        if (R_FAILED(rrc) || got <= 0) break;
        for (s64 i = 0; i < got && (u64)written < max; i++) {
            const int idx = parse_cache_index(ents[i].name);
            if (idx < 0) continue;
            if (skip) { skip--; continue; }
            SubsdkSaveInfo* o = &out[written++];
            s_memset(o, 0, sizeof(*o));
            o->save_data_id = 0x1000000000000004ull + (u64)idx;
            o->space_id = 1u; // User
            o->type = SAVE_TYPE_CACHE;
            o->application_id = g_title_id;
            o->size = 0x80000000ull; // what GetCacheStorageSize (34) answers
            o->index = (u16)idx;
        }
    }
    sd_close_session(dir_h);
    return written;
}

// Exported (module.ver): rtld binds the game's imports to the first module that defines them, and
// subsdks come before sdk. The sdk sends these to appletOE, which answers for the donor title: it
// has no cache storage, so creating one fails and the sdk aborts (Fantasy Life).
#define SUBSDK_EXPORT __attribute__((visibility("default"), used))

SUBSDK_EXPORT Result nnFsCreateCacheStorage(int index, s64 data_size, s64 journal_size)
    __asm__("_ZN2nn2fs18CreateCacheStorageEill");
SUBSDK_EXPORT Result nnFsDeleteCacheStorage(int index) __asm__("_ZN2nn2fs18DeleteCacheStorageEi");

static void log_cache_storage(const char* what, const char* dir, Result rc) {
    char lb[400]; size_t lp = 0;
    lp = s_append(lb, sizeof(lb), lp, what);
    lp = s_append(lb, sizeof(lb), lp, dir);
    lp = s_append(lb, sizeof(lb), lp, " rc=");
    lp = s_append_hex(lb, sizeof(lb), lp, rc);
    s_append(lb, sizeof(lb), lp, "\n");
    subsdk_log_line(lb);
}

Result nnFsCreateCacheStorage(int index, s64 data_size, s64 journal_size) {
    (void)data_size; // an SD folder has no fixed size
    (void)journal_size;
    if (index < 0 || index > 0xFFFF) return FS_RC_INVALID_ARG;
    char dir[SUBSDK_FS_MAX_PATH];
    cache_storage_dir((u16)index, dir, sizeof(dir));
    sd_mkdir_recursive(dir);
    const Result rc = sd_dir_exists(dir) ? 0 : FS_RC_NOT_FOUND;
    log_cache_storage("[save] CreateCacheStorage ", dir, rc);
    return rc;
}

Result nnFsDeleteCacheStorage(int index) {
    if (index < 0 || index > 0xFFFF) return FS_RC_INVALID_ARG;
    char dir[SUBSDK_FS_MAX_PATH];
    s_memset(dir, 0, sizeof(dir));
    cache_storage_dir((u16)index, dir, sizeof(dir));
    Result rc = FS_RC_NO_TARGET;
    if (sd_dir_exists(dir)) {
        spin_lock(&g_sd_lock);
        rc = cmif_call_fs(g_sd, 4u /* DeleteDirectoryRecursively */, NULL, 0, NULL, 0, dir, sizeof(dir),
                          NULL, 0, NULL, 0, NULL, 0, NULL);
        spin_unlock(&g_sd_lock);
    }
    log_cache_storage("[save] DeleteCacheStorage ", dir, rc);
    return rc;
}

// --- Storage / FS / File / Dir virtual object handler ---

static bool handle_vobj(VirtObj* vo, u8* m, const ParsedReq* req) {
    const bool dom = req->is_domain;
    if (vo->kind == VOBJ_STORAGE) {
        if (req->cmd == 0u) { // Read(s64 off, u64 size) -> B-buf
            if (!req->has_b0 || !req->b0.addr || !g_vfs) {
                write_reply(m, dom, FS_RC_INVALID_ARG, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                return true;
            }
            const u64 off = rd64(req->raw_in + 0);
            const u64 sz  = rd64(req->raw_in + 8);
            const u64 want = sz < req->b0.size ? sz : req->b0.size;
            u8* dst = (u8*)(uintptr_t)req->b0.addr;
            const u64 t0 = timer_ticks();
            u64 done = 0;
            Result rc = 0;
            if (want > 0 && off < vo->total_size && want <= vo->total_size - off &&
                vfs_try_cached_read(vo->vfs_slot, vo->total_size, off, want, dst)) {
                done = want;
            }
            while (done < want) {
                const u64 chunk = (want - done) > 0x400000ull ? 0x400000ull : (want - done);
                u64 got = 0;
                rc = vfs_read_chunk(vo->vfs_slot, off + done, dst + done, chunk, &got);
                if (R_FAILED(rc))
                    break;
                done += got;
                if (got < chunk) break;
            }
            const u64 t1 = timer_ticks();
            __atomic_fetch_add(&g_read_ticks, t1 - t0, __ATOMIC_RELAXED);
            if (R_SUCCEEDED(rc)) read_log_add(vo->vfs_slot, off, done, t0, t1);
            __atomic_fetch_add(&g_read_bytes, done, __ATOMIC_RELAXED);
            // Failures and the first 4 reads always log; periodic read heartbeats only run when
            // telemetry is explicitly enabled so SD flushes never stall gameplay streaming.
            const u32 nread = __atomic_fetch_add(&g_log_vfs_reads, 1u, __ATOMIC_RELAXED);
            if (R_FAILED(rc) || nread < 4u ||
                ((g_vfs_flags & NUPVFS_FLAG_TELEMETRY) && (nread & 1023u) == 0u)) {
                char lb[256]; size_t lp = 0;
                lp = s_append(lb, sizeof(lb), lp, "[vfs] read n=");
                lp = s_append_u32(lb, sizeof(lb), lp, nread);
                lp = s_append(lb, sizeof(lb), lp, " slot=");
                lp = s_append_u32(lb, sizeof(lb), lp, vo->vfs_slot);
                lp = s_append(lb, sizeof(lb), lp, " off=");
                lp = s_append_hex(lb, sizeof(lb), lp, off);
                lp = s_append(lb, sizeof(lb), lp, " sz=");
                lp = s_append_hex(lb, sizeof(lb), lp, want);
                lp = s_append(lb, sizeof(lb), lp, " rc=");
                lp = s_append_hex(lb, sizeof(lb), lp, rc);
                lp = s_append(lb, sizeof(lb), lp, " total_kib=");
                lp = s_append_u32(lb, sizeof(lb), lp, (u32)(g_read_bytes >> 10));
                lp = s_append(lb, sizeof(lb), lp, " ms=");
                lp = s_append_u32(lb, sizeof(lb), lp, (u32)(g_read_ticks / timer_per_ms()));
                lp = s_append(lb, sizeof(lb), lp, " direct=");
                lp = s_append_u32(lb, sizeof(lb), lp, g_direct_reads);
                lp = s_append(lb, sizeof(lb), lp, " missed=");
                lp = s_append_u32(lb, sizeof(lb), lp, g_direct_missed);
                lp = s_append(lb, sizeof(lb), lp, "\n");
                subsdk_log_line(lb);
            }
            write_reply(m, dom, rc, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        if (req->cmd == 4u) { // GetSize
            const s64 sz = (s64)vo->total_size;
            write_reply(m, dom, 0, &sz, sizeof(sz), 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        if (req->cmd == 2u) { // Flush
            write_reply(m, dom, 0, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        if (req->cmd == 5u) { // OperateRange
            u8 info[0x40] = {};
            write_reply(m, dom, 0, info, sizeof(info), 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        write_reply(m, dom, FS_RC_UNSUPPORTED, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
        return true;
    }

    if (vo->kind == VOBJ_FS) {
        if (g_sd == INVALID_HANDLE) {
            write_reply(m, dom, FS_RC_INVALID_ARG, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        char rel1[SUBSDK_FS_MAX_PATH], rel2[SUBSDK_FS_MAX_PATH];
        char sd1[SUBSDK_FS_MAX_PATH], sd2[SUBSDK_FS_MAX_PATH];
        switch (req->cmd) {
        case 0u: { // CreateFile(u32 opt, u32 pad, s64 size)
            if (vo->read_only || !read_ipc_path(req, 0, rel1, sizeof(rel1)) ||
                !join_sd_subpath(vo->sd_root, rel1, sd1, sizeof(sd1))) {
                write_reply(m, dom, vo->read_only ? FS_RC_UNSUPPORTED : FS_RC_INVALID_ARG, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                return true;
            }
            const struct { u32 opt; u32 pad; s64 sz; } in = { rd32(req->raw_in), 0, (s64)rd64(req->raw_in + 8) };
            spin_lock(&g_sd_lock);
            const Result rc = cmif_call_fs(g_sd, 0u, &in, sizeof(in), NULL, 0, sd1, sizeof(sd1), NULL, 0, NULL, 0, NULL, 0, NULL);
            spin_unlock(&g_sd_lock);
            write_reply(m, dom, rc, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        case 1u: case 2u: case 3u: case 4u: case 13u: { // DeleteFile/CreateDir/DeleteDir/DeleteDirRec/CleanDirRec
            if (vo->read_only || !read_ipc_path(req, 0, rel1, sizeof(rel1)) ||
                ((req->cmd == 3u || req->cmd == 4u) && path_is_root(rel1)) ||
                !join_sd_subpath(vo->sd_root, rel1, sd1, sizeof(sd1))) {
                write_reply(m, dom, vo->read_only ? FS_RC_UNSUPPORTED : FS_RC_INVALID_ARG, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                return true;
            }
            spin_lock(&g_sd_lock);
            const Result rc = cmif_call_fs(g_sd, req->cmd, NULL, 0, NULL, 0, sd1, sizeof(sd1), NULL, 0, NULL, 0, NULL, 0, NULL);
            spin_unlock(&g_sd_lock);
            write_reply(m, dom, rc, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        case 5u: case 6u: { // RenameFile / RenameDirectory
            if (vo->read_only || !read_ipc_path(req, 0, rel1, sizeof(rel1)) ||
                !read_ipc_path(req, 1, rel2, sizeof(rel2)) ||
                !join_sd_subpath(vo->sd_root, rel1, sd1, sizeof(sd1)) ||
                !join_sd_subpath(vo->sd_root, rel2, sd2, sizeof(sd2))) {
                write_reply(m, dom, vo->read_only ? FS_RC_UNSUPPORTED : FS_RC_INVALID_ARG, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                return true;
            }
            spin_lock(&g_sd_lock);
            const Result rc = cmif_call_fs(g_sd, req->cmd, NULL, 0, NULL, 0, sd1, sizeof(sd1), sd2, sizeof(sd2), NULL, 0, NULL, 0, NULL);
            spin_unlock(&g_sd_lock);
            write_reply(m, dom, rc, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        case 7u: { // GetEntryType
            if (!read_ipc_path(req, 0, rel1, sizeof(rel1)) ||
                !join_sd_subpath(vo->sd_root, rel1, sd1, sizeof(sd1))) {
                write_reply(m, dom, FS_RC_INVALID_ARG, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                return true;
            }
            u32 et = 0;
            spin_lock(&g_sd_lock);
            const Result rc = cmif_call_fs(g_sd, 7u, NULL, 0, &et, sizeof(et), sd1, sizeof(sd1), NULL, 0, NULL, 0, NULL, 0, NULL);
            spin_unlock(&g_sd_lock);
            write_reply(m, dom, rc, &et, sizeof(et), 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        case 8u: case 9u: { // OpenFile / OpenDirectory
            const u32 mode = rd32(req->raw_in);
            if ((req->cmd == 8u && vo->read_only && (mode & 6u)) ||
                !read_ipc_path(req, 0, rel1, sizeof(rel1)) ||
                !join_sd_subpath(vo->sd_root, rel1, sd1, sizeof(sd1))) {
                write_reply(m, dom, FS_RC_INVALID_ARG, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                return true;
            }
            const u32 eff_mode = (req->cmd == 8u && vo->read_only) ? 1u : (mode ? mode : 1u);
            Handle child_h = INVALID_HANDLE;
            spin_lock(&g_sd_lock);
            const Result rc = cmif_call_fs(g_sd, req->cmd, &eff_mode, sizeof(eff_mode), NULL, 0,
                                           sd1, sizeof(sd1), NULL, 0, NULL, 0, NULL, 0, &child_h);
            spin_unlock(&g_sd_lock);
            if (R_FAILED(rc) || child_h == INVALID_HANDLE) {
                write_reply(m, dom, R_FAILED(rc) ? rc : FS_RC_NOT_FOUND, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                return true;
            }
            VirtObj cvo = {};
            cvo.kind = (req->cmd == 8u) ? VOBJ_FILE : VOBJ_DIR;
            cvo.sd_h = child_h;
            cvo.read_only = vo->read_only;
            if (dom) {
                const u32 oid = vobj_alloc_copy(&cvo);
                if (!oid) { sd_close_session(child_h); write_reply(m, true, FS_RC_INVALID_ARG, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE); return true; }
                write_reply(m, true, 0, NULL, 0, oid, INVALID_HANDLE, INVALID_HANDLE);
            } else {
                const Handle vh = vhandle_alloc_copy(&cvo);
                if (vh == INVALID_HANDLE) { sd_close_session(child_h); write_reply(m, false, FS_RC_INVALID_ARG, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE); return true; }
                write_reply(m, false, 0, NULL, 0, 0, vh, INVALID_HANDLE);
            }
            return true;
        }
        case 10u: { // Commit
            if (!vo->read_only) {
                spin_lock(&g_sd_lock);
                cmif_call_fs(g_sd, 10u, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL);
                spin_unlock(&g_sd_lock);
            }
            write_reply(m, dom, 0, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        case 11u: { // GetFreeSpaceSize
            s64 sz = 0x40000000ll;
            write_reply(m, dom, 0, &sz, sizeof(sz), 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        case 12u: { // GetTotalSpaceSize
            s64 sz = 0x80000000ll;
            write_reply(m, dom, 0, &sz, sizeof(sz), 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        case 14u: { // GetFileTimeStampRaw
            u8 ts[0x20] = {};
            ts[0x18] = 1;
            write_reply(m, dom, 0, ts, sizeof(ts), 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        default:
            write_reply(m, dom, FS_RC_UNSUPPORTED, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
    }

    if (vo->kind == VOBJ_FILE) {
        switch (req->cmd) {
        case 0u: { // Read(u32 opt, u32 pad, s64 off, u64 size) -> B-buf, out u64 got
            if (!req->has_b0 || !req->b0.addr) {
                write_reply(m, dom, FS_RC_INVALID_ARG, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                return true;
            }
            const u32 opt = rd32(req->raw_in + 0);
            const s64 off = (s64)rd64(req->raw_in + 8);
            const u64 sz  = rd64(req->raw_in + 16);
            const u64 want = sz < req->b0.size ? sz : req->b0.size;
            u64 total = 0;
            Result rc = 0;
            while (total < want) {
                const u64 chunk = (want - total) > 0x400000ull ? 0x400000ull : (want - total);
                const struct { u32 opt; u32 pad; s64 off; u64 sz; } in = { opt, 0, off + (s64)total, chunk };
                u64 got = 0;
                rc = cmif_call_fs_ex(vo->sd_h, 0u, &in, sizeof(in), &got, sizeof(got),
                                     NULL, 0, NULL, 0, NULL, 0, (u8*)(uintptr_t)req->b0.addr + total, (size_t)chunk,
                                     1u /* NonSecure */, NULL);
                if (R_FAILED(rc)) break;
                total += got;
                if (got < chunk) break;
            }
            write_reply(m, dom, rc, &total, sizeof(total), 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        case 1u: { // Write(u32 opt, u32 pad, s64 off, u64 size) <- A-buf
            if (vo->read_only) { write_reply(m, dom, FS_RC_UNSUPPORTED, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE); return true; }
            const u32 opt = rd32(req->raw_in + 0);
            const s64 off = (s64)rd64(req->raw_in + 8);
            const u64 sz  = rd64(req->raw_in + 16);
            if (sz == 0) {
                const Result rc = (opt & 1u) ? cmif_call_fs(vo->sd_h, 2u, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL) : 0;
                write_reply(m, dom, rc, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                return true;
            }
            if (req->num_a == 0 || !req->a[0].addr) {
                write_reply(m, dom, FS_RC_INVALID_ARG, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                return true;
            }
            const u64 want = sz < req->a[0].size ? sz : req->a[0].size;
            u64 total = 0;
            Result rc = 0;
            while (total < want) {
                const u64 chunk = (want - total) > 0x400000ull ? 0x400000ull : (want - total);
                const struct { u32 opt; u32 pad; s64 off; u64 sz; } in = { (total + chunk >= want) ? opt : 0u, 0, off + (s64)total, chunk };
                rc = cmif_call_fs_ex(vo->sd_h, 1u, &in, sizeof(in), NULL, 0,
                                     NULL, 0, NULL, 0, (const u8*)(uintptr_t)req->a[0].addr + total, (size_t)chunk,
                                     NULL, 0, 1u /* NonSecure */, NULL);
                if (R_FAILED(rc)) break;
                total += chunk;
            }
            write_reply(m, dom, rc, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        case 2u: { // Flush
            const Result rc = vo->read_only ? 0 : cmif_call_fs(vo->sd_h, 2u, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL);
            write_reply(m, dom, rc, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        case 3u: { // SetSize(s64 size)
            if (vo->read_only) { write_reply(m, dom, FS_RC_UNSUPPORTED, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE); return true; }
            const s64 sz = (s64)rd64(req->raw_in);
            const Result rc = cmif_call_fs(vo->sd_h, 3u, &sz, sizeof(sz), NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL);
            write_reply(m, dom, rc, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        case 4u: { // GetSize
            s64 sz = 0;
            const Result rc = cmif_call_fs(vo->sd_h, 4u, NULL, 0, &sz, sizeof(sz), NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL);
            write_reply(m, dom, rc, &sz, sizeof(sz), 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        case 5u: { // OperateRange
            u8 info[0x40] = {};
            write_reply(m, dom, 0, info, sizeof(info), 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        default:
            write_reply(m, dom, FS_RC_UNSUPPORTED, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
    }

    if (vo->kind == VOBJ_SAVE_READER) { // ISaveDataInfoReader
        if (req->cmd != 0u || !req->has_b0 || !req->b0.addr) {
            write_reply(m, dom, req->cmd ? FS_RC_UNSUPPORTED : FS_RC_INVALID_ARG, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        const s64 got = list_cache_storages((SubsdkSaveInfo*)(uintptr_t)req->b0.addr,
                                            req->b0.size / sizeof(SubsdkSaveInfo), vo->reader_pos);
        vo->reader_pos += (u64)got;
        write_reply(m, dom, 0, &got, sizeof(got), 0, INVALID_HANDLE, INVALID_HANDLE);
        return true;
    }

    if (vo->kind == VOBJ_DIR) {
        if (req->cmd == 0u) { // Read -> B-buf, out s64 count
            if (!req->has_b0 || !req->b0.addr) {
                write_reply(m, dom, FS_RC_INVALID_ARG, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                return true;
            }
            s64 got = 0;
            const Result rc = cmif_call_fs(vo->sd_h, 0u, NULL, 0, &got, sizeof(got),
                                           NULL, 0, NULL, 0, NULL, 0, (void*)(uintptr_t)req->b0.addr, (size_t)req->b0.size, NULL);
            write_reply(m, dom, rc, &got, sizeof(got), 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        if (req->cmd == 1u) { // GetEntryCount
            s64 cnt = 0;
            const Result rc = cmif_call_fs(vo->sd_h, 1u, NULL, 0, &cnt, sizeof(cnt), NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL);
            write_reply(m, dom, rc, &cnt, sizeof(cnt), 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        write_reply(m, dom, FS_RC_UNSUPPORTED, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
        return true;
    }

    return false;
}

static bool is_nand_blocked_fsp_cmd(u32 cmd) {
    switch (cmd) {
    case 11u: case 12u: case 18u: case 19u: case 21u:
    case 64u: case 65u: case 100u: case 101u: case 102u:
    case 110u: case 130u: case 400u: case 603u: case 604u:
    case 605u: case 614u: case 1110u: case 1300u:
        return true;
    default:
        return false;
    }
}

static bool forward_control_track(u64* regs, Handle h, const TrackedSess* s, u8* m,
                                  const ParsedReq* req, bool ubuf, u64 usz) {
    if (req->cmd != 0u && req->cmd != 2u && req->cmd != 4u)
        return false;
    const Result krc = ubuf ? rawSvcSendSyncRequestWithUserBuffer(m, usz, h)
                            : rawSvcSendSyncRequest(h);
    regs[0] = krc;
    if (R_FAILED(krc))
        return true;
    const u32 h0 = rd32(m), h1 = rd32(m + 4);
    size_t roff = 8;
    Handle nh = INVALID_HANDLE;
    if (h1 & 0x80000000u) {
        const u32 sh = rd32(m + roff); roff += 4;
        if (sh & 1u) roff += 8;
        const u32 nc = (sh >> 1) & 0xFu;
        const u32 nm = (sh >> 5) & 0xFu;
        roff += nc * 4u;
        if (nm) nh = rd32(m + roff);
        roff += nm * 4u;
    }
    roff += ((h0 >> 16) & 0xFu) * 8u + (((h0 >> 20) & 0xFu) + ((h0 >> 24) & 0xFu) + ((h0 >> 28) & 0xFu)) * 12u;
    const size_t ral = (roff + 15u) & ~15u;
    if (ral + 16 > 0x100 || rd32(m + ral) != CMIF_OUT_MAGIC)
        return true;
    const Result res = rd32(m + ral + 8);
    if (R_FAILED(res))
        return true;
    if (req->cmd == 0u && ral + 20 <= 0x100) {
        const u32 root = rd32(m + ral + 16);
        sess_add_ex(h, s->kind, true, root);
        if (s->kind == SESS_FSP_SRV && root != 0u)
            __atomic_store_n(&g_fsp_domain_root, root, __ATOMIC_RELEASE);
    } else if ((req->cmd == 2u || req->cmd == 4u) && nh != INVALID_HANDLE) {
        sess_add_ex(nh, s->kind, s->is_domain, s->domain_root);
    }
    return true;
}

static void mount_slot_via_vfs(const char* rom_dir, u32 prog_idx, u32* out_slot, u64* out_size);

static SubsdkDlc* get_mounted_dlc(u32 dlc_idx) {
    SubsdkDlc* found = NULL;
    for (u32 i = 0; i < g_dlc_count; i++) {
        if (g_dlcs[i].index == dlc_idx) { found = &g_dlcs[i]; break; }
    }
    if (!found) return NULL;
    if (found->vfs_slot != 0) return found;
    spin_lock(&g_dlc_mount_lock);
    if (found->vfs_slot == 0) {
        u32 slot = 0; u64 sz = 0;
        mount_slot_via_vfs(found->sd_root, 0x100u + found->index, &slot, &sz);
        found->total_size = sz;
        __atomic_store_n(&found->vfs_slot, slot, __ATOMIC_RELEASE);
    }
    spin_unlock(&g_dlc_mount_lock);
    return found->vfs_slot ? found : NULL;
}

static bool resolve_rom_dir(u32 prog_idx, char* out, size_t out_sz) {
    if (!g_game_root[0]) return false;
    const size_t rlen = s_strlen(g_game_root);
    if (prog_idx == 0 && g_prog_idx > 0 && rlen > 9 && s_strcmp(g_game_root + rlen - 9, "/program1") == 0) {
        const size_t plen = rlen - 9;
        if (plen + 7 < out_sz) {
            s_memcpy(out, g_game_root, plen);
            out[plen] = '\0';
            s_append(out, out_sz, plen, "/romfs");
            if (sd_dir_exists(out)) return true;
        }
    }
    size_t p = s_append(out, out_sz, 0, g_game_root);
    s_append(out, out_sz, p, "/romfs");
    return sd_dir_exists(out);
}

// --- SVC Dispatcher (invoked on private 64 KiB stack from start.S) ---

int subsdkSvcDispatch(u64* regs, u32 svc_num) {
    switch (svc_num) {
    case 0x12: { // ClearEvent
        const Handle h = (Handle)regs[0];
        if (is_stood_handle(h) || is_vhandle(h)) {
            regs[0] = 0;
            return 1;
        }
        return 0;
    }
    case 0x16: { // CloseHandle
        const Handle h = (Handle)regs[0];
        if (is_stood_handle(h)) {
            regs[0] = 0;
            return 1;
        }
        if (is_vhandle(h)) {
            vobj_release(&g_vhandles[h - VHANDLE_BASE]);
            regs[0] = 0;
            return 1;
        }
        sess_del(h);
        return 0;
    }
    case 0x17: { // ResetSignal
        const Handle h = (Handle)regs[0];
        if (is_stood_handle(h) || is_vhandle(h)) {
            regs[0] = 0;
            return 1;
        }
        return 0;
    }
    case 0x18: { // WaitSynchronization
        const Handle* all = (const Handle*)(uintptr_t)regs[1];
        const int32_t count = (int32_t)regs[2];
        Handle real[64];
        u32 place[64];
        u32 used = 0, mine = 0;
        if (all && count > 0 && count <= 64) {
            for (int32_t k = 0; k < count; k++) {
                if (is_stood_handle(all[k]) || is_vhandle(all[k])) {
                    mine++;
                } else {
                    real[used] = all[k];
                    place[used++] = (u32)k;
                }
            }
        }
        if (!mine)
            return 0;
        int32_t idx = -1;
        const Result rc = rawSvcWaitSynchronization(&idx, real, (int32_t)used, regs[3]);
        regs[0] = rc;
        regs[1] = (R_SUCCEEDED(rc) && idx >= 0 && (u32)idx < used) ? place[idx] : (u64)(s64)idx;
        return 1;
    }
    case 0x1F: { // ConnectToNamedPort
        const char* name = (const char*)(uintptr_t)regs[1];
        Handle out = INVALID_HANDLE;
        const Result rc = rawSvcConnectToNamedPort(&out, name);
        regs[0] = rc;
        regs[1] = out;
        if (R_SUCCEEDED(rc) && name && s_strcmp(name, "sm:") == 0) {
            sess_add(out, SESS_SM);
            char lb[96]; size_t lp = 0;
            lp = s_append(lb, sizeof(lb), lp, "[port] sm: h=");
            lp = s_append_hex(lb, sizeof(lb), lp, out);
            lp = s_append(lb, sizeof(lb), lp, "\n");
            subsdk_log_line(lb);
        }
        return 1;
    }
    case 0x21:
    case 0x22: {
        const bool ubuf = (svc_num == 0x22);
        const Handle h = ubuf ? (Handle)regs[2] : (Handle)regs[0];
        u8* m = ubuf ? (u8*)(uintptr_t)regs[0] : rawGetTls();
        const u64 usz = ubuf ? regs[1] : 0x100ull;

        u8 snap[0x100];
        s_memcpy(snap, m, sizeof(snap));

        if (is_stood_handle(h)) {
            regs[0] = handle_stood_ipc(m, h);
            return 1;
        }

        if (is_vhandle(h)) {
            VirtObj* vo = &g_vhandles[h - VHANDLE_BASE];
            ParsedReq req;
            if (vo->kind != VOBJ_NONE && parse_req(snap, false, &req) && handle_vobj(vo, m, &req)) {
                regs[0] = 0;
                return 1;
            }
            write_reply(m, false, FS_RC_INVALID_ARG, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
            regs[0] = 0;
            return 1;
        }

        TrackedSess s = {};
        spin_lock(&g_lock);
        for (int i = 0; i < MAX_SESS; i++) {
            if (g_sess[i].kind != SESS_NONE && g_sess[i].h == h) { s = g_sess[i]; break; }
        }
        spin_unlock(&g_lock);
        if (s.kind == SESS_NONE) {
            const u32 h0 = rd32(snap + 0), h1 = rd32(snap + 4);
            const u32 mtype = h0 & 0xFFFFu;
            // 1. Auto-detect already-open sm: session (TIPC GetService type 17)
            if (mtype == 17u && (h0 >> 16) == 0u &&
                (h1 & 0x800003FFu) >= 2u && (h1 & 0x80000000u) == 0u &&
                snap[8] >= 0x21u && snap[8] <= 0x7Eu) {
                sess_add(h, SESS_SM);
                s.h = h;
                s.kind = SESS_SM;
            } else if (mtype == 4u || mtype == 6u) {
                // 2. Auto-detect already-open fsp-srv (non-domain or domain) when opened before _init()
                ParsedReq probe;
                bool matched = false;
                // Only a guess, for an fsp-srv opened before _init: once sm has handed out the real
                // one, an am domain that sends cmd 210 must not be taken for it.
                const bool guess_fsp = __atomic_load_n(&g_fsp_via_sm, __ATOMIC_ACQUIRE) == 0u;
                const u32 known_fsp_root = __atomic_load_n(&g_fsp_domain_root, __ATOMIC_ACQUIRE);
                if (parse_req(snap, true, &probe) && probe.is_domain) {
                    if ((probe.domain_cmd == 1u || probe.domain_cmd == 2u) && is_vobj(probe.domain_obj)) {
                        // Unambiguous: sibling fsp-srv domain clone opened before _init()
                        // (e.g. nn::fs's session pool) accessing one of our virtual objects
                        // (0x60000000+). Passing it to real fsp-srv triggers 0xF601 / 2011-0301.
                        __atomic_store_n(&g_fsp_auto_detected, 1u, __ATOMIC_RELEASE);
                        sess_add_ex(h, SESS_FSP_SRV, true, known_fsp_root);
                        s.h = h; s.kind = SESS_FSP_SRV; s.is_domain = true; s.domain_root = known_fsp_root;
                        matched = true;
                    } else if (probe.domain_cmd == 1u && guess_fsp &&
                               (probe.cmd == 200u || probe.cmd == 201u || probe.cmd == 203u || probe.cmd == 205u ||
                                probe.cmd == 210u || probe.cmd == 211u || probe.cmd == 212u ||
                                probe.cmd == 51u || probe.cmd == 52u || probe.cmd == 53u ||
                                (known_fsp_root != 0u && probe.domain_obj == known_fsp_root &&
                                 (probe.cmd == 202u || probe.cmd == 601u || probe.cmd == 612u ||
                                  is_nand_blocked_fsp_cmd(probe.cmd))))) {
                        __atomic_store_n(&g_fsp_auto_detected, 1u, __ATOMIC_RELEASE);
                        if (known_fsp_root == 0u && probe.domain_obj != 0u)
                            __atomic_store_n(&g_fsp_domain_root, probe.domain_obj, __ATOMIC_RELEASE);
                        sess_add_ex(h, SESS_FSP_SRV, true, probe.domain_obj);
                        s.h = h; s.kind = SESS_FSP_SRV; s.is_domain = true; s.domain_root = probe.domain_obj;
                        matched = true;
                    }
                } else if (parse_req(snap, false, &probe) && !probe.is_domain) {
                    if (guess_fsp && (probe.cmd == 200u || probe.cmd == 201u || probe.cmd == 203u || probe.cmd == 205u ||
                        probe.cmd == 210u || probe.cmd == 211u || probe.cmd == 212u ||
                        probe.cmd == 51u || probe.cmd == 52u || probe.cmd == 53u)) {
                        __atomic_store_n(&g_fsp_auto_detected, 1u, __ATOMIC_RELEASE);
                        sess_add_ex(h, SESS_FSP_SRV, false, 0u);
                        s.h = h; s.kind = SESS_FSP_SRV; s.is_domain = false; s.domain_root = 0u;
                        matched = true;
                    } else if (probe.cmd == 1u && probe.num_x == 0 && probe.num_a == 0 && !probe.has_b0 &&
                               (h1 & 0x80000000u) == 0u && probe.raw_in_bytes >= 8) {
                        // Auto-detect already-open CMIF sm: GetService (e.g. Sw1/compat nnSdk type=6 cmd=1)
                        bool looks_sm = true;
                        int nlen = 0;
                        bool seen_nul = false;
                        for (int ci = 0; ci < 8; ci++) {
                            const u8 c = probe.raw_in[ci];
                            if (c == 0) { seen_nul = true; continue; }
                            if (seen_nul) { looks_sm = false; break; }
                            const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                                            (c >= '0' && c <= '9') || c == ':' || c == '-' || c == '_';
                            if (!ok) { looks_sm = false; break; }
                            nlen++;
                        }
                        if (looks_sm && nlen >= 2) {
                            sess_add(h, SESS_SM);
                            s.h = h; s.kind = SESS_SM; s.is_domain = false; s.domain_root = 0u;
                            matched = true;
                        }
                    }
                }
                if (matched) {
                    char lb[128]; size_t lp = 0;
                    lp = s_append(lb, sizeof(lb), lp, s.kind == SESS_SM ? "[auto] sm: h=" : "[auto] fsp-srv h=");
                    lp = s_append_hex(lb, sizeof(lb), lp, h);
                    lp = s_append(lb, sizeof(lb), lp, " dom=");
                    lp = s_append_u32(lb, sizeof(lb), lp, s.is_domain ? 1u : 0u);
                    lp = s_append(lb, sizeof(lb), lp, " root=");
                    lp = s_append_hex(lb, sizeof(lb), lp, s.domain_root);
                    lp = s_append(lb, sizeof(lb), lp, " cmd=");
                    lp = s_append_u32(lb, sizeof(lb), lp, probe.cmd);
                    lp = s_append(lb, sizeof(lb), lp, "\n");
                    subsdk_log_line(lb);
                } else {
                    if (__atomic_fetch_add(&g_log_svc_cnt, 1u, __ATOMIC_RELAXED) < 64u) {
                        u32 pcmd = 0xFFFFFFFFu;
                        u32 pdom = 0, pobj = 0, pin0 = 0;
                        bool has_in0 = false;
                        if (parse_req(snap, true, &probe) && probe.is_domain) {
                            pcmd = probe.cmd; pdom = 1; pobj = probe.domain_obj;
                            if (probe.domain_cmd == 1u && probe.raw_in_bytes >= 4u) {
                                pin0 = rd32(probe.raw_in); has_in0 = true;
                            }
                        } else if (parse_req(snap, false, &probe)) {
                            pcmd = probe.cmd;
                            if (probe.raw_in_bytes >= 4u) {
                                pin0 = rd32(probe.raw_in); has_in0 = true;
                            }
                        }
                        char lb[200]; size_t lp = 0;
                        lp = s_append(lb, sizeof(lb), lp, "[svc] untracked h=");
                        lp = s_append_hex(lb, sizeof(lb), lp, h);
                        lp = s_append(lb, sizeof(lb), lp, " h0=");
                        lp = s_append_hex(lb, sizeof(lb), lp, h0);
                        lp = s_append(lb, sizeof(lb), lp, " dom=");
                        lp = s_append_u32(lb, sizeof(lb), lp, pdom);
                        if (pdom) {
                            lp = s_append(lb, sizeof(lb), lp, " obj=");
                            lp = s_append_hex(lb, sizeof(lb), lp, pobj);
                        }
                        lp = s_append(lb, sizeof(lb), lp, " cmd=");
                        lp = s_append_u32(lb, sizeof(lb), lp, pcmd);
                        if (has_in0 && pcmd == 22u) {
                            lp = s_append(lb, sizeof(lb), lp, " in0=");
                            lp = s_append_hex(lb, sizeof(lb), lp, pin0);
                        }
                        lp = s_append(lb, sizeof(lb), lp, "\n");
                        subsdk_log_line(lb);
                    }
                    return 0;
                }
            } else {
                if (mtype >= 16u && __atomic_fetch_add(&g_log_svc_cnt, 1u, __ATOMIC_RELAXED) < 64u) {
                    char lb[140]; size_t lp = 0;
                    lp = s_append(lb, sizeof(lb), lp, "[svc] tipc h=");
                    lp = s_append_hex(lb, sizeof(lb), lp, h);
                    lp = s_append(lb, sizeof(lb), lp, " h0=");
                    lp = s_append_hex(lb, sizeof(lb), lp, h0);
                    lp = s_append(lb, sizeof(lb), lp, " h1=");
                    lp = s_append_hex(lb, sizeof(lb), lp, h1);
                    lp = s_append(lb, sizeof(lb), lp, "\n");
                    subsdk_log_line(lb);
                }
                return 0;
            }
        }

        ParsedReq req;
        if (!parse_req(snap, s.is_domain, &req))
            return 0;

        if (s.kind == SESS_OTHER) // the real service answers; its clones are not fsp-srv either
            return (req.type == 5u || req.type == 7u) &&
                   forward_control_track(regs, h, &s, m, &req, ubuf, usz) ? 1 : 0;

        if (s.kind == SESS_SM) {
            if (req.type == 5u || req.type == 7u)
                return forward_control_track(regs, h, &s, m, &req, ubuf, usz) ? 1 : 0;
            if (req.cmd != 1u || req.raw_in_bytes < 8)
                return 0;
            char name[9] = {};
            s_memcpy(name, req.raw_in, 8);
            const Result krc = ubuf ? rawSvcSendSyncRequestWithUserBuffer(m, usz, h)
                                    : rawSvcSendSyncRequest(h);
            if (R_SUCCEEDED(krc)) {
                // Extract reply rc & move handle
                const u32 h0 = rd32(m), h1 = rd32(m + 4);
                size_t roff = 8;
                Handle out_h = INVALID_HANDLE;
                if (h1 & 0x80000000u) {
                    const u32 sh = rd32(m + roff); roff += 4;
                    if (sh & 1u) roff += 8;
                    const u32 nc = (sh >> 1) & 0xFu;
                    const u32 nm = (sh >> 5) & 0xFu;
                    roff += nc * 4u;
                    if (nm) out_h = rd32(m + roff);
                    roff += nm * 4u;
                }
                roff += ((h0 >> 16) & 0xFu) * 8u + (((h0 >> 20) & 0xFu) + ((h0 >> 24) & 0xFu) + ((h0 >> 28) & 0xFu)) * 12u;
                u32 ipc_rc = req.is_tipc ? rd32(m + roff) : rd32(m + ((roff + 15u) & ~15u) + 8);
                bool via_hen = false;
                bool via_standin = false;
                if (ipc_rc == 0x1015u && g_hen_sm != INVALID_HANDLE && subsdk_hen_proxy_allowed(name)) {
                    u8 save_m[0x100]; s_memcpy(save_m, m, 0x100);
                    Handle ph = INVALID_HANDLE;
                    u64 enc = 0; s_memcpy(&enc, name, 8);
                    const Result prc = cmif_call(g_hen_sm, 1u, &enc, 8, NULL, 0, false, INVALID_HANDLE,
                                                 NULL, 0, NULL, 0, NULL, &ph);
                    if (R_SUCCEEDED(prc) && ph != INVALID_HANDLE) {
                        if (req.is_tipc) write_tipc_reply(m, 0, ph);
                        else write_reply(m, false, 0, NULL, 0, 0, ph, INVALID_HANDLE);
                        out_h = ph;
                        ipc_rc = 0;
                        via_hen = true;
                    } else {
                        s_memcpy(m, save_m, 0x100);
                    }
                }
                if (ipc_rc == 0x1015u && subsdk_hen_proxy_allowed(name)) {
                    const Handle sh = standin_create(name);
                    if (sh != INVALID_HANDLE) {
                        if (req.is_tipc) write_tipc_reply(m, 0, sh);
                        else write_reply(m, false, 0, NULL, 0, 0, sh, INVALID_HANDLE);
                        out_h = sh;
                        ipc_rc = 0;
                        via_standin = true;
                    }
                }
                if (R_SUCCEEDED(ipc_rc) && out_h != INVALID_HANDLE && !via_standin) {
                    if (s_strcmp(name, "fsp-srv") == 0) {
                        __atomic_store_n(&g_fsp_via_sm, 1u, __ATOMIC_RELEASE);
                        sess_forget_others();
                        sess_add(out_h, SESS_FSP_SRV);
                    }
                    else if (s_strcmp(name, "aoc:u") == 0) sess_add(out_h, SESS_AOC);
                    else if (g_quirk_force_offline &&
                             (s_strcmp(name, "nifm:u") == 0 || s_strcmp(name, "nifm:a") == 0))
                        sess_add(out_h, SESS_NIFM);
                    else if (g_quirk_force_offline &&
                             (s_strcmp(name, "acc:u0") == 0 || s_strcmp(name, "acc:u1") == 0))
                        sess_add(out_h, SESS_ACC);
                    else if (__atomic_load_n(&g_fsp_via_sm, __ATOMIC_ACQUIRE) == 0u)
                        sess_add(out_h, SESS_OTHER); // hid's 200, 203 and 11 are fsp-srv commands too
                }
                if (s_strcmp(name, "fsp-srv") == 0 || s_strcmp(name, "aoc:u") == 0 || ipc_rc == 0x1015u ||
                    via_hen || via_standin || subsdk_extra_sac_declares(name) ||
                    (g_quirk_force_offline && (s_strcmp(name, "nifm:u") == 0 || s_strcmp(name, "nifm:a") == 0 ||
                                               s_strcmp(name, "acc:u0") == 0 || s_strcmp(name, "acc:u1") == 0))) {
                    char lb[140]; size_t lp = 0;
                    lp = s_append(lb, sizeof(lb), lp, "[sm] ");
                    lp = s_append(lb, sizeof(lb), lp, name);
                    lp = s_append(lb, sizeof(lb), lp, " rc=");
                    lp = s_append_hex(lb, sizeof(lb), lp, ipc_rc);
                    lp = s_append(lb, sizeof(lb), lp, " h=");
                    lp = s_append_hex(lb, sizeof(lb), lp, out_h);
                    if (via_hen) lp = s_append(lb, sizeof(lb), lp, " via=hen");
                    if (via_standin) lp = s_append(lb, sizeof(lb), lp, " via=standin");
                    lp = s_append(lb, sizeof(lb), lp, "\n");
                    subsdk_log_line(lb);
                }
            }
            regs[0] = krc;
            return 1;
        }

        if (g_quirk_force_offline &&
            (s.kind == SESS_NIFM || s.kind == SESS_NIFM_GEN || s.kind == SESS_NIFM_REQ)) {
            if (req.type == 5u || req.type == 7u)
                return forward_control_track(regs, h, &s, m, &req, ubuf, usz) ? 1 : 0;
            const bool dom = req.is_domain;
            if (dom && req.domain_cmd == 2u) {
                nifm_obj_del(g_nifm_gen_objs, req.domain_obj);
                nifm_obj_del(g_nifm_req_objs, req.domain_obj);
                return 0;
            }
            const bool is_gen = (s.kind == SESS_NIFM_GEN) || (dom && nifm_obj_has(g_nifm_gen_objs, req.domain_obj));
            const bool is_req = (s.kind == SESS_NIFM_REQ) || (dom && nifm_obj_has(g_nifm_req_objs, req.domain_obj));
            if (is_req) {
                switch (req.cmd) {
                case 0u: { // GetRequestState -> 1 (Unaccepted)
                    const u32 st = 1u;
                    write_reply(m, dom, 0, &st, sizeof(st), 0, INVALID_HANDLE, INVALID_HANDLE);
                    regs[0] = 0;
                    return 1;
                }
                case 1u: { // GetResult -> 0 (no error: suppresses HandleNetworkRequestErrorResult 2110-0101 popup)
                    write_reply(m, dom, 0u, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                    regs[0] = 0;
                    return 1;
                }
                case 4u: { // Submit -> no-op
                    write_reply(m, dom, 0, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                    regs[0] = 0;
                    return 1;
                }
                default:
                    return 0;
                }
            }
            if (is_gen) {
                switch (req.cmd) {
                case 4u: { // CreateRequest
                    const Result krc = ubuf ? rawSvcSendSyncRequestWithUserBuffer(m, usz, h)
                                            : rawSvcSendSyncRequest(h);
                    if (R_SUCCEEDED(krc)) {
                        Handle mh = INVALID_HANDLE; u32 oid = 0u;
                        extract_reply_obj(m, dom, &mh, &oid);
                        if (dom && oid) nifm_obj_add(g_nifm_req_objs, oid);
                        else if (!dom && mh != INVALID_HANDLE) sess_add(mh, SESS_NIFM_REQ);
                    }
                    regs[0] = krc;
                    return 1;
                }
                case 12u: // GetCurrentIpAddress
                case 15u: // GetCurrentIpConfigInfo
                    write_reply(m, dom, 0xd46eu, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                    regs[0] = 0;
                    return 1;
                case 18u: { // GetInternetConnectionStatus
                    if (__atomic_fetch_add(&g_log_offline_cnt, 1u, __ATOMIC_RELAXED) < 16u)
                        subsdk_log_line("[offline] nifm GetInternetConnectionStatus -> 0xd46e\n");
                    u8 z[12] = {};
                    write_reply(m, dom, 0xd46eu, z, sizeof(z), 0, INVALID_HANDLE, INVALID_HANDLE);
                    regs[0] = 0;
                    return 1;
                }
                case 21u: { // IsAnyInternetRequestAccepted -> false
                    if (__atomic_fetch_add(&g_log_offline_cnt, 1u, __ATOMIC_RELAXED) < 16u)
                        subsdk_log_line("[offline] nifm IsAnyInternetRequestAccepted -> 0\n");
                    const u8 no = 0u;
                    write_reply(m, dom, 0, &no, sizeof(no), 0, INVALID_HANDLE, INVALID_HANDLE);
                    regs[0] = 0;
                    return 1;
                }
                default:
                    return 0;
                }
            }
            // IStaticService: CreateGeneralServiceOld (4) / CreateGeneralService (5)
            if (req.cmd == 4u || req.cmd == 5u) {
                const Result krc = ubuf ? rawSvcSendSyncRequestWithUserBuffer(m, usz, h)
                                        : rawSvcSendSyncRequest(h);
                if (R_SUCCEEDED(krc)) {
                    Handle mh = INVALID_HANDLE; u32 oid = 0u;
                    extract_reply_obj(m, dom, &mh, &oid);
                    if (dom && oid) nifm_obj_add(g_nifm_gen_objs, oid);
                    else if (!dom && mh != INVALID_HANDLE) sess_add(mh, SESS_NIFM_GEN);
                }
                regs[0] = krc;
                return 1;
            }
            return 0;
        }

        if (g_quirk_force_offline && (s.kind == SESS_ACC || s.kind == SESS_ACC_MGR)) {
            if (req.type == 5u || req.type == 7u)
                return forward_control_track(regs, h, &s, m, &req, ubuf, usz) ? 1 : 0;
            const bool dom = req.is_domain;
            if (dom && req.domain_cmd == 2u) {
                nifm_obj_del(g_acc_mgr_objs, req.domain_obj);
                return 0;
            }
            const bool is_mgr = (s.kind == SESS_ACC_MGR) || (dom && nifm_obj_has(g_acc_mgr_objs, req.domain_obj));
            if (is_mgr) {
                if (req.cmd == 0u || req.cmd == 1u) { // CheckAvailability / GetAccountId
                    if (__atomic_fetch_add(&g_log_offline_cnt, 1u, __ATOMIC_RELAXED) < 16u)
                        subsdk_log_line("[offline] acc IManagerForApplication -> 0xc87c (unavailable)\n");
                    // Module 124 (account), Desc 100 (NetworkServiceAccountUnavailable)
                    write_reply(m, dom, 0xC87Cu, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                    regs[0] = 0;
                    return 1;
                }
                return 0;
            }
            // IAccountServiceForApplication: GetBaasAccountManagerForApplication (101)
            if (req.cmd == 101u) {
                const Result krc = ubuf ? rawSvcSendSyncRequestWithUserBuffer(m, usz, h)
                                        : rawSvcSendSyncRequest(h);
                if (R_SUCCEEDED(krc)) {
                    Handle mh = INVALID_HANDLE; u32 oid = 0u;
                    extract_reply_obj(m, dom, &mh, &oid);
                    if (dom && oid) nifm_obj_add(g_acc_mgr_objs, oid);
                    else if (!dom && mh != INVALID_HANDLE) sess_add(mh, SESS_ACC_MGR);
                }
                regs[0] = krc;
                return 1;
            }
            return 0;
        }

        if (s.kind == SESS_AOC) {
            if (req.type == 5u || req.type == 7u)
                return forward_control_track(regs, h, &s, m, &req, ubuf, usz) ? 1 : 0;
            if (req.is_domain && req.domain_cmd == 2u)
                return 0;
            const bool dom = req.is_domain;
            switch (req.cmd) {
            case 2u: { // CountAddOnContent
                const u32 cnt = g_dlc_count;
                write_reply(m, dom, 0, &cnt, sizeof(cnt), 0, INVALID_HANDLE, INVALID_HANDLE);
                regs[0] = 0;
                return 1;
            }
            case 3u: { // ListAddOnContent(u32 off, u32 want) -> out u32 written + B-buf u32[]
                const u32 off = req.raw_in_bytes >= 4 ? rd32(req.raw_in + 0) : 0u;
                const u32 want = req.raw_in_bytes >= 8 ? rd32(req.raw_in + 4) : 0u;
                u32 n = 0;
                if (req.has_b0 && req.b0.addr && req.b0.size >= 4) {
                    u32* dst = (u32*)(uintptr_t)req.b0.addr;
                    const u32 max_n = (u32)(req.b0.size / 4u);
                    for (u32 k = off; k < g_dlc_count && n < want && n < max_n; k++)
                        dst[n++] = g_dlcs[k].index;
                }
                write_reply(m, dom, 0, &n, sizeof(n), 0, INVALID_HANDLE, INVALID_HANDLE);
                regs[0] = 0;
                return 1;
            }
            case 5u: { // GetAddOnContentBaseId
                const u64 base_id = (g_title_id & ~0xFFFull) + 0x1000ull;
                write_reply(m, dom, 0, &base_id, sizeof(base_id), 0, INVALID_HANDLE, INVALID_HANDLE);
                regs[0] = 0;
                return 1;
            }
            case 6u: case 7u: case 11u: case 12u: case 50u:
                write_reply(m, dom, 0, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                regs[0] = 0;
                return 1;
            case 8u:  // GetAddOnContentListChangedEvent
            case 10u: { // GetAddOnContentListChangedEventWithProcessId
                const Handle eh = vhandle_alloc(VOBJ_EVENT, 0, 0);
                write_reply(m, dom, eh != INVALID_HANDLE ? 0 : FS_RC_INVALID_ARG,
                            NULL, 0, 0, INVALID_HANDLE, eh);
                regs[0] = 0;
                return 1;
            }
            default:
                return 0;
            }
        }

        if (s.kind == SESS_FSP_SRV) {
            // Reads on our storages are many and have their own [vfs] heartbeat: keep them out of
            // the budget for everything else, so the last request before a hang shows up.
            const bool vread = req.is_domain && req.domain_cmd == 1u && is_vobj(req.domain_obj) && req.cmd == 0u;
            const u32 nlog = __atomic_fetch_add(vread ? &g_log_fsp_cnt : &g_log_fsp_other, 1u, __ATOMIC_RELAXED);
            if (vread ? nlog < 16u : nlog < 400u) {
                char lb[140]; size_t lp = 0;
                lp = s_append(lb, sizeof(lb), lp, "[fsp] type=");
                lp = s_append_u32(lb, sizeof(lb), lp, req.type);
                lp = s_append(lb, sizeof(lb), lp, " dom=");
                lp = s_append_u32(lb, sizeof(lb), lp, req.is_domain ? 1u : 0u);
                lp = s_append(lb, sizeof(lb), lp, " dc=");
                lp = s_append_u32(lb, sizeof(lb), lp, req.domain_cmd);
                lp = s_append(lb, sizeof(lb), lp, " obj=");
                lp = s_append_hex(lb, sizeof(lb), lp, req.domain_obj);
                lp = s_append(lb, sizeof(lb), lp, " root=");
                lp = s_append_hex(lb, sizeof(lb), lp, s.domain_root);
                lp = s_append(lb, sizeof(lb), lp, " cmd=");
                lp = s_append_u32(lb, sizeof(lb), lp, req.cmd);
                lp = s_append(lb, sizeof(lb), lp, "\n");
                subsdk_log_line(lb);
            }
            if (req.type == 5u || req.type == 7u)
                return forward_control_track(regs, h, &s, m, &req, ubuf, usz) ? 1 : 0;
            if (req.is_domain && is_vobj(req.domain_obj)) {
                if (req.domain_cmd == 2u) {
                    vobj_release(&g_vobjs[req.domain_obj - VOBJ_BASE]);
                    write_reply(m, true, 0, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                    regs[0] = 0;
                    return 1;
                }
                VirtObj* vo = &g_vobjs[req.domain_obj - VOBJ_BASE];
                if (handle_vobj(vo, m, &req)) {
                    regs[0] = 0;
                    return 1;
                }
            }
            if (req.is_domain && req.domain_cmd != 1u)
                return 0;
            if (req.is_domain && s.is_domain && s.domain_root && req.domain_obj != s.domain_root)
                return 0;
            if (is_nand_blocked_fsp_cmd(req.cmd)) {
                write_reply(m, req.is_domain, FS_RC_NAND_BLOCKED, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                regs[0] = 0;
                return 1;
            }
            if ((req.cmd == 51u || req.cmd == 52u || req.cmd == 53u) && g_sd != INVALID_HANDLE) {
                u64 app_id = 0, sys_id = 0, uid[2] = {};
                u8 save_type = 1u;
                u16 save_idx = 0u;
                if (req.raw_in_bytes >= 8u + 0x24u) {
                    app_id = rd64(req.raw_in + 8u + 0x00u);
                    s_memcpy(uid, req.raw_in + 8u + 0x08u, sizeof(uid));
                    sys_id = rd64(req.raw_in + 8u + 0x18u);
                    save_type = req.raw_in[8u + 0x20u];
                    s_memcpy(&save_idx, req.raw_in + 8u + 0x22u, 2u);
                }
                const bool is_ro = (req.cmd == 53u);
                const bool is_other = (app_id != 0 && g_title_id != 0 &&
                                       (app_id & ~0xFFFull) != (g_title_id & ~0xFFFull));
                VirtObj vo = {};
                vo.kind = VOBJ_FS;
                vo.read_only = is_ro;
                format_save_dir(app_id, save_type, uid, save_idx, sys_id, !is_ro && !is_other,
                                vo.sd_root, sizeof(vo.sd_root));
                {
                    char lb[400]; size_t lp = 0;
                    lp = s_append(lb, sizeof(lb), lp, "[save] type=");
                    lp = s_append_u32(lb, sizeof(lb), lp, save_type);
                    lp = s_append(lb, sizeof(lb), lp, " uid=");
                    lp = s_append_hex(lb, sizeof(lb), lp, uid[1]);
                    lp = s_append(lb, sizeof(lb), lp, ":");
                    lp = s_append_hex(lb, sizeof(lb), lp, uid[0]);
                    lp = s_append(lb, sizeof(lb), lp, " map=");
                    lp = s_append_u32(lb, sizeof(lb), lp, g_save_map[0] ? 1u : 0u);
                    lp = s_append(lb, sizeof(lb), lp, " ");
                    lp = s_append(lb, sizeof(lb), lp, vo.sd_root);
                    s_append(lb, sizeof(lb), lp, "\n");
                    subsdk_log_line(lb);
                }
                if (is_other) {
                    if (!is_ro || !sd_dir_exists(vo.sd_root)) {
                        write_reply(m, req.is_domain, MAKERESULT(2u, 1002u), NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                        regs[0] = 0;
                        return 1;
                    }
                } else if (!is_ro) {
                    sd_mkdir_recursive(vo.sd_root);
                } else if (!sd_dir_exists(vo.sd_root)) {
                    write_reply(m, req.is_domain, MAKERESULT(2u, 1002u), NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                    regs[0] = 0;
                    return 1;
                }
                if (req.is_domain) {
                    const u32 oid = vobj_alloc_copy(&vo);
                    write_reply(m, true, oid ? 0 : FS_RC_INVALID_ARG, NULL, 0, oid, INVALID_HANDLE, INVALID_HANDLE);
                } else {
                    const Handle vh = vhandle_alloc_copy(&vo);
                    write_reply(m, false, vh ? 0 : FS_RC_INVALID_ARG, NULL, 0, 0, vh, INVALID_HANDLE);
                }
                regs[0] = 0;
                return 1;
            }
            if (req.cmd == 22u || req.cmd == 23u || req.cmd == 24u || req.cmd == 25u ||
                req.cmd == 28u || req.cmd == 32u || req.cmd == 33u || req.cmd == 35u ||
                req.cmd == 37u || req.cmd == 59u || req.cmd == 66u || req.cmd == 70u) {
                write_reply(m, req.is_domain, 0, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                regs[0] = 0;
                return 1;
            }
            if (req.cmd == 62u && g_sd != INVALID_HANDLE) { // OpenSaveDataInfoReaderOnlyCacheStorage
                const VirtObj vo = { .kind = VOBJ_SAVE_READER };
                if (req.is_domain) {
                    const u32 oid = vobj_alloc_copy(&vo);
                    write_reply(m, true, oid ? 0 : FS_RC_INVALID_ARG, NULL, 0, oid, INVALID_HANDLE, INVALID_HANDLE);
                } else {
                    const Handle vh = vhandle_alloc_copy(&vo);
                    write_reply(m, false, vh ? 0 : FS_RC_INVALID_ARG, NULL, 0, 0, vh, INVALID_HANDLE);
                }
                regs[0] = 0;
                return 1;
            }
            if (req.cmd == 34u) { // GetCacheStorageSize
                const s64 sizes[2] = { 0x80000000ll, 0x80000000ll };
                write_reply(m, req.is_domain, 0, sizes, sizeof(sizes), 0, INVALID_HANDLE, INVALID_HANDLE);
                regs[0] = 0;
                return 1;
            }
            if (req.cmd == 601u) { // QuerySaveDataTotalSize
                const s64 dsz = (req.raw_in_bytes >= 8u) ? (s64)rd64(req.raw_in + 0) : 0;
                const s64 jsz = (req.raw_in_bytes >= 16u) ? (s64)rd64(req.raw_in + 8) : 0;
                const s64 total = dsz + jsz + 0x100000ll;
                write_reply(m, req.is_domain, 0, &total, sizeof(total), 0, INVALID_HANDLE, INVALID_HANDLE);
                regs[0] = 0;
                return 1;
            }
            if (req.cmd == 612u) { // GetFreeSpaceSizeForSaveData
                const s64 free_sz = 0x40000000ll;
                write_reply(m, req.is_domain, 0, &free_sz, sizeof(free_sz), 0, INVALID_HANDLE, INVALID_HANDLE);
                regs[0] = 0;
                return 1;
            }
            if ((req.cmd == 2u || req.cmd == 9u || req.cmd == 204u) && g_sd != INVALID_HANDLE) {
                u32 pidx = g_prog_idx;
                if (req.cmd == 204u && req.raw_in_bytes >= 1) {
                    pidx = req.raw_in[0];
                } else if (req.cmd == 9u && req.raw_in_bytes >= 8) {
                    const u64 pid = rd64(req.raw_in);
                    if (g_title_id && (pid & ~0xFFFull) != (g_title_id & ~0xFFFull))
                        return 0; // SystemData: pass through
                    pidx = (u32)(pid & 7u);
                }
                VirtObj vo = {};
                vo.kind = VOBJ_FS;
                vo.read_only = true;
                if (!resolve_rom_dir(pidx, vo.sd_root, sizeof(vo.sd_root))) {
                    write_reply(m, req.is_domain, MAKERESULT(2u, 1002u), NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                    regs[0] = 0;
                    return 1;
                }
                if (req.is_domain) {
                    const u32 oid = vobj_alloc_copy(&vo);
                    write_reply(m, true, oid ? 0 : FS_RC_INVALID_ARG, NULL, 0, oid, INVALID_HANDLE, INVALID_HANDLE);
                } else {
                    const Handle vh = vhandle_alloc_copy(&vo);
                    write_reply(m, false, vh ? 0 : FS_RC_INVALID_ARG, NULL, 0, 0, vh, INVALID_HANDLE);
                }
                regs[0] = 0;
                return 1;
            }
            if (req.cmd == 200u || req.cmd == 201u || req.cmd == 202u || req.cmd == 203u ||
                req.cmd == 205u || req.cmd == 210u || req.cmd == 211u || req.cmd == 212u) {
                u32 slot = g_active_slot;
                u64 size = g_active_size;
                if (req.cmd == 202u && req.raw_in_bytes >= 16) {
                    const u64 data_id = rd64(req.raw_in + 8);
                    if ((data_id >> 12) == 0x0100000000000ull || (data_id >> 12) == 0x0400000000000ull)
                        return 0; // SystemData archive (Mii, fonts, etc.): pass through
                    SubsdkDlc* dlc = get_mounted_dlc((u32)(data_id & 0xFFFull));
                    if (!dlc) {
                        write_reply(m, req.is_domain, MAKERESULT(2u, 1002u), NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                        regs[0] = 0;
                        return 1;
                    }
                    slot = dlc->vfs_slot;
                    size = dlc->total_size;
                } else if ((req.cmd == 205u || req.cmd == 212u) && req.raw_in_bytes >= 1 && req.raw_in[0] < 8 && g_romfs_slot[req.raw_in[0]]) {
                    slot = g_romfs_slot[req.raw_in[0]];
                    size = g_romfs_size[req.raw_in[0]];
                } else if ((req.cmd == 201u || req.cmd == 211u) && req.raw_in_bytes >= 8) {
                    const u64 pid = rd64(req.raw_in);
                    if (g_title_id && (pid & ~0xFFFull) != (g_title_id & ~0xFFFull))
                        return 0; // System data archive: pass through
                    const u32 idx = (u32)(pid & 7u);
                    if (g_romfs_slot[idx]) { slot = g_romfs_slot[idx]; size = g_romfs_size[idx]; }
                }
                if (!slot) {
                    write_reply(m, req.is_domain, FS_RC_NOT_FOUND, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                    regs[0] = 0;
                    return 1;
                }
                if (req.is_domain) {
                    const u32 oid = vobj_alloc(VOBJ_STORAGE, slot, size);
                    write_reply(m, true, oid ? 0 : FS_RC_INVALID_ARG, NULL, 0, oid, INVALID_HANDLE, INVALID_HANDLE);
                } else {
                    const Handle vh = vhandle_alloc(VOBJ_STORAGE, slot, size);
                    write_reply(m, false, vh ? 0 : FS_RC_INVALID_ARG, NULL, 0, 0, vh, INVALID_HANDLE);
                }
                {
                    char lb[140]; size_t lp = 0;
                    lp = s_append(lb, sizeof(lb), lp, "[fsp] rom cmd=");
                    lp = s_append_u32(lb, sizeof(lb), lp, req.cmd);
                    lp = s_append(lb, sizeof(lb), lp, " slot=");
                    lp = s_append_u32(lb, sizeof(lb), lp, slot);
                    lp = s_append(lb, sizeof(lb), lp, " sz=");
                    lp = s_append_hex(lb, sizeof(lb), lp, size);
                    lp = s_append(lb, sizeof(lb), lp, "\n");
                    subsdk_log_line(lb);
                }
                regs[0] = 0;
                return 1;
            }
        }
        return 0;
    }
    default:
        return 0;
    }
}

// --- Mount RomFS slot in resident nupvfs.nso ---

static void append_layer(char* layers, size_t cap, size_t* pos, u32* count, const char* path) {
    if (!path || !path[0] || *count >= 16u)
        return;
    const size_t n = s_strlen(path);
    if (*pos + n + 1u >= cap)
        return;
    s_memcpy(layers + *pos, path, n + 1u);
    *pos += n + 1u;
    (*count)++;
}

static void mount_slot_via_vfs(const char* rom_dir, u32 prog_idx, u32* out_slot, u64* out_size) {
    if (!g_vfs || !rom_dir || !rom_dir[0])
        return;
    static char layers[0x1800];
    size_t pos = 0;
    u32 count = 0;

    append_layer(layers, sizeof(layers), &pos, &count, rom_dir);

    // Optional <app_root>/romfs_update for program 0 (matching native_boot.c and svc_hipc.c)
    if (prog_idx == 0 && g_game_root[0]) {
        char app[0x300];
        size_t plen = s_strlen(g_game_root);
        if (plen < sizeof(app)) {
            s_memcpy(app, g_game_root, plen + 1u);
            if (plen > 9 && s_strcmp(app + plen - 9, "/program1") == 0) { plen -= 9; app[plen] = '\0'; }
            if (plen > 5 && s_strcmp(app + plen - 5, "/game") == 0) { plen -= 5; app[plen] = '\0'; }
            char upd[0x340];
            size_t up = s_append(upd, sizeof(upd), 0, app);
            s_append(upd, sizeof(upd), up, "/romfs_update");
            if (sd_dir_exists(upd))
                append_layer(layers, sizeof(layers), &pos, &count, upd);
        }
    }

    if (g_title_id && (g_vfs_flags & NUPVFS_FLAG_MODS)) {
        char tid_hex[17];
        hex64(g_title_id, tid_hex);

        // 1. Enabled named packs in /kaihen/mods/<tid>/packs/<name> (alphabetical)
        char packs_dir[SUBSDK_FS_MAX_PATH];
        s_memset(packs_dir, 0, sizeof(packs_dir));
        size_t pdp = s_append(packs_dir, sizeof(packs_dir), 0, "/kaihen/mods/");
        pdp = s_append(packs_dir, sizeof(packs_dir), pdp, tid_hex);
        s_append(packs_dir, sizeof(packs_dir), pdp, "/packs");

        Handle dir_h = INVALID_HANDLE;
        const u32 mode = 1u; // ReadDirs
        spin_lock(&g_sd_lock);
        const Result orc = (g_sd != INVALID_HANDLE)
            ? cmif_call_fs(g_sd, 9u /* OpenDirectory */, &mode, sizeof(mode), NULL, 0,
                           packs_dir, sizeof(packs_dir), NULL, 0, NULL, 0, NULL, 0, &dir_h)
            : 1u;
        spin_unlock(&g_sd_lock);
        if (R_SUCCEEDED(orc) && dir_h != INVALID_HANDLE) {
            static char pnames[12][64];
            u32 pcnt = 0;
            SubsdkDirEntry ents[4];
            for (;;) {
                s64 got = 0;
                const Result rrc = cmif_call_fs(dir_h, 0u /* Read */, NULL, 0, &got, sizeof(got),
                                                NULL, 0, NULL, 0, NULL, 0, ents, sizeof(ents), NULL);
                if (R_FAILED(rrc) || got <= 0) break;
                for (s64 i = 0; i < got && pcnt < 12; i++) {
                    const char* nm = ents[i].name;
                    if (!nm[0] || nm[0] == '.' || nm[0] == '_')
                        continue;
                    if (s_strlen(nm) >= sizeof(pnames[0]))
                        continue;
                    char dis[0x240];
                    size_t dp = s_append(dis, sizeof(dis), 0, packs_dir);
                    dp = s_append(dis, sizeof(dis), dp, "/");
                    dp = s_append(dis, sizeof(dis), dp, nm);
                    s_append(dis, sizeof(dis), dp, "/.disabled");
                    if (sd_file_exists(dis))
                        continue;
                    s_append(pnames[pcnt++], sizeof(pnames[0]), 0, nm);
                }
            }
            sd_close_session(dir_h);

            // Insertion sort alphabetically to match qsort(cmp_mod_pack)
            for (u32 i = 1; i < pcnt; i++) {
                char key[64];
                s_memcpy(key, pnames[i], sizeof(key));
                u32 j = i;
                while (j > 0 && s_strcmp(pnames[j - 1], key) > 0) {
                    s_memcpy(pnames[j], pnames[j - 1], sizeof(pnames[0]));
                    j--;
                }
                s_memcpy(pnames[j], key, sizeof(key));
            }
            for (u32 i = 0; i < pcnt && count < 14u; i++) {
                char cand[0x280];
                if (prog_idx > 0) {
                    size_t cp = s_append(cand, sizeof(cand), 0, packs_dir);
                    cp = s_append(cand, sizeof(cand), cp, "/");
                    cp = s_append(cand, sizeof(cand), cp, pnames[i]);
                    cp = s_append(cand, sizeof(cand), cp, "/program");
                    cp = s_append_u32(cand, sizeof(cand), cp, prog_idx);
                    s_append(cand, sizeof(cand), cp, "/romfs");
                    if (sd_dir_exists(cand)) {
                        append_layer(layers, sizeof(layers), &pos, &count, cand);
                        continue;
                    }
                }
                size_t cp = s_append(cand, sizeof(cand), 0, packs_dir);
                cp = s_append(cand, sizeof(cand), cp, "/");
                cp = s_append(cand, sizeof(cand), cp, pnames[i]);
                s_append(cand, sizeof(cand), cp, "/romfs");
                if (sd_dir_exists(cand))
                    append_layer(layers, sizeof(layers), &pos, &count, cand);
            }
        }

        // 2. Flat title mods (highest priority)
        if (prog_idx > 0 && count < 15u) {
            char mod1[0x140];
            size_t mp = s_append(mod1, sizeof(mod1), 0, "/kaihen/mods/");
            mp = s_append(mod1, sizeof(mod1), mp, tid_hex);
            mp = s_append(mod1, sizeof(mod1), mp, "/program");
            mp = s_append_u32(mod1, sizeof(mod1), mp, prog_idx);
            s_append(mod1, sizeof(mod1), mp, "/romfs");
            if (sd_dir_exists(mod1))
                append_layer(layers, sizeof(layers), &pos, &count, mod1);
        }
        if (count < 16u) {
            char mod2[0x120];
            size_t mp = s_append(mod2, sizeof(mod2), 0, "/kaihen/mods/");
            mp = s_append(mod2, sizeof(mod2), mp, tid_hex);
            s_append(mod2, sizeof(mod2), mp, "/romfs");
            if (sd_dir_exists(mod2))
                append_layer(layers, sizeof(layers), &pos, &count, mod2);
        }
    }

    const NupVfsMountReq req = { g_title_id, prog_idx, count };
    NupVfsMountReply rep = {};
    u32 mpidx = 0xFFFFFFFFu;
    const Handle mvh = vfs_pool_acquire(&mpidx);
    const Result mrc = cmif_call(mvh, NUPVFS_CMD_MOUNT_ROMFS, &req, sizeof(req), &rep, sizeof(rep),
                                 false, INVALID_HANDLE, layers, pos, NULL, 0, NULL, NULL);
    vfs_pool_release(mpidx);
    if (R_SUCCEEDED(mrc) && rep.slot_id != 0) {
        *out_slot = rep.slot_id;
        *out_size = rep.total_size;
        if (rep.slot_id <= 16u && rep.total_size >= 80u) {
            u8 hdr80[80] = {};
            u64 hgot = 0;
            if (R_SUCCEEDED(vfs_read_chunk(rep.slot_id, 0ull, hdr80, 80ull, &hgot)) &&
                hgot == 80u && rd64(hdr80 + 0) == 0x50ull) {
                const u64 fdo = rd64(hdr80 + 0x48u);
                if (fdo >= 80u && fdo <= rep.total_size)
                    g_romfs_meta_end[rep.slot_id] = fdo;
            }
        }
    }
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int parse_dlc_index(const char* name) {
    const size_t len = s_strlen(name);
    for (size_t i = 0; i + 16 <= len; i++) {
        u64 tid = 0;
        bool ok = true;
        for (size_t j = 0; j < 16; j++) {
            const int nib = hex_nibble(name[i + j]);
            if (nib < 0) { ok = false; break; }
            tid = (tid << 4) | (u64)nib;
        }
        if (ok && (tid >> 48) != 0) {
            const int idx = (int)(tid & 0xFFFull);
            if (idx > 0) return idx;
        }
    }
    return -1;
}

static void scan_dlcs_on_sd(void) {
    if (g_sd == INVALID_HANDLE || !g_game_root[0]) return;
    char parent[0x300];
    size_t plen = s_strlen(g_game_root);
    if (plen >= sizeof(parent)) return;
    s_memcpy(parent, g_game_root, plen + 1);
    if (plen > 9 && s_strcmp(parent + plen - 9, "/program1") == 0) { plen -= 9; parent[plen] = '\0'; }
    if (plen > 5 && s_strcmp(parent + plen - 5, "/game") == 0) { plen -= 5; parent[plen] = '\0'; }
    char dlc_dir[SUBSDK_FS_MAX_PATH];
    s_memset(dlc_dir, 0, sizeof(dlc_dir));
    size_t dp = s_append(dlc_dir, sizeof(dlc_dir), 0, parent);
    s_append(dlc_dir, sizeof(dlc_dir), dp, "/dlc");

    Handle dir_h = INVALID_HANDLE;
    const u32 mode = 1u; // ReadDirs
    spin_lock(&g_sd_lock);
    const Result orc = cmif_call_fs(g_sd, 9u /* OpenDirectory */, &mode, sizeof(mode), NULL, 0,
                                    dlc_dir, sizeof(dlc_dir), NULL, 0, NULL, 0, NULL, 0, &dir_h);
    spin_unlock(&g_sd_lock);
    if (R_FAILED(orc) || dir_h == INVALID_HANDLE) return;

    SubsdkDirEntry ents[4];
    for (;;) {
        s64 got = 0;
        const Result rrc = cmif_call_fs(dir_h, 0u /* Read */, NULL, 0, &got, sizeof(got),
                                        NULL, 0, NULL, 0, NULL, 0, ents, sizeof(ents), NULL);
        if (R_FAILED(rrc) || got <= 0) break;
        for (s64 i = 0; i < got && g_dlc_count < SUBSDK_MAX_DLCS; i++) {
            const int idx = parse_dlc_index(ents[i].name);
            if (idx <= 0) continue;
            bool dup = false;
            for (u32 k = 0; k < g_dlc_count; k++) {
                if (g_dlcs[k].index == (u32)idx) { dup = true; break; }
            }
            if (dup) continue;
            char cand[0x280];
            size_t cp = s_append(cand, sizeof(cand), 0, dlc_dir);
            cp = s_append(cand, sizeof(cand), cp, "/");
            cp = s_append(cand, sizeof(cand), cp, ents[i].name);
            size_t base_cp = cp;
            s_append(cand, sizeof(cand), base_cp, "/romfs");
            if (!sd_dir_exists(cand)) {
                s_append(cand, sizeof(cand), base_cp, "/0/romfs");
                if (!sd_dir_exists(cand)) continue;
            }
            SubsdkDlc* slot = &g_dlcs[g_dlc_count++];
            s_memset(slot, 0, sizeof(*slot));
            slot->index = (u32)idx;
            s_append(slot->sd_root, sizeof(slot->sd_root), 0, cand);
        }
    }
    sd_close_session(dir_h);
}

// Reads a text file of up to cap - 1 bytes; out is "" if there is none.
static size_t sd_read_text(const char* path, char* out, size_t cap) {
    out[0] = '\0';
    if (g_sd == INVALID_HANDLE) return 0;
    char pbuf[SUBSDK_FS_MAX_PATH];
    s_memset(pbuf, 0, sizeof(pbuf));
    s_append(pbuf, sizeof(pbuf), 0, path);
    Handle fh = INVALID_HANDLE;
    const u32 mode = 1u; // Read
    spin_lock(&g_sd_lock);
    const Result orc = cmif_call_fs(g_sd, 8u /* OpenFile */, &mode, sizeof(mode), NULL, 0,
                                    pbuf, sizeof(pbuf), NULL, 0, NULL, 0, NULL, 0, &fh);
    spin_unlock(&g_sd_lock);
    if (R_FAILED(orc) || fh == INVALID_HANDLE) return 0;
    const struct { u32 opt; u32 pad; s64 off; u64 sz; } rd = { 0u, 0u, 0ll, cap - 1 };
    u64 got = 0;
    const Result rrc = cmif_call_fs_ex(fh, 0u /* Read */, &rd, sizeof(rd), &got, sizeof(got),
                                       NULL, 0, NULL, 0, NULL, 0, out, cap - 1, 1u /* NonSecure */, NULL);
    sd_close_session(fh);
    if (R_FAILED(rrc)) got = 0;
    if (got > cap - 1) got = cap - 1;
    out[got] = '\0';
    return (size_t)got;
}

// "<key>=0x<hex>" on a line of text, as Load-inator writes it.
static bool ref_hex(const char* text, const char* key, u64* out) {
    const size_t klen = s_strlen(key);
    for (const char* p = text; *p;) {
        if (s_strncmp(p, key, klen) == 0) {
            u64 v = 0;
            u32 n = 0;
            for (p += klen; hex_nibble(*p) >= 0 && n < 16u; p++, n++)
                v = (v << 4) | (u64)hex_nibble(*p);
            *out = v;
            return n > 0 && (*p == '\n' || *p == '\0');
        }
        while (*p && *p != '\n') p++;
        if (*p) p++;
    }
    return false;
}

// Opens the .nsd that <rom_dir>.nsdref names for the RomFS that nupvfs has in slot. Only when it starts
// with the header nupvfs reads there: another file may have taken the place.
static void direct_open(const char* rom_dir, u32 slot, u64 size) {
    if (g_sd == INVALID_HANDLE || !slot || slot > 16u || size < 80u) return;
    char path[SUBSDK_FS_MAX_PATH];
    s_memset(path, 0, sizeof(path));
    s_append(path, sizeof(path), s_append(path, sizeof(path), 0, rom_dir), ".nsdref");
    static char text[0x400];
    if (!sd_read_text(path, text, sizeof(text)) || s_strncmp(text, "path=/", 6) != 0) return;
    u64 base = 0, ref_size = 0;
    if (!ref_hex(text, "offset=0x", &base) || !ref_hex(text, "size=0x", &ref_size) || ref_size != size ||
        base > 0x7FFFFFFFFFFFFFFFull - size)
        return;
    size_t n = 0;
    s_memset(path, 0, sizeof(path));
    while (text[5 + n] && text[5 + n] != '\n') {
        if (n + 1u >= sizeof(path)) return;
        path[n] = text[5 + n];
        n++;
    }

    const u32 mode = 1u; // Read
    u32 nfiles = 0;
    for (; nfiles < SUBSDK_DIRECT_FILES; nfiles++) {
        Handle fh = INVALID_HANDLE;
        spin_lock(&g_sd_lock);
        const Result rc = cmif_call_fs(g_sd, 8u /* OpenFile */, &mode, sizeof(mode), NULL, 0,
                                       path, sizeof(path), NULL, 0, NULL, 0, NULL, 0, &fh);
        spin_unlock(&g_sd_lock);
        if (R_FAILED(rc) || fh == INVALID_HANDLE) break;
        g_direct.files[nfiles] = fh;
    }
    u8 want[80] = {}, have[80] = {}, last = 0;
    u64 got = 0;
    const bool same = nfiles && R_SUCCEEDED(vfs_read_chunk(slot, 0ull, want, sizeof(want), &got)) &&
                      got == sizeof(want) &&
                      R_SUCCEEDED(direct_file_read(g_direct.files[0], base, have, sizeof(have))) &&
                      R_SUCCEEDED(direct_file_read(g_direct.files[0], base + size - 1u, &last, 1u));
    u32 diff = same ? 0u : 1u;
    for (u32 i = 0; i < sizeof(want); i++)
        diff |= (u32)(want[i] ^ have[i]);
    if (diff) {
        for (u32 i = 0; i < nfiles; i++)
            sd_close_session(g_direct.files[i]);
    } else {
        g_direct.nfiles = nfiles;
        g_direct.base = base;
        g_direct.size = size;
        __atomic_store_n(&g_direct.slot, slot, __ATOMIC_RELEASE);
    }
    char lb[128]; size_t lp = 0;
    lp = s_append(lb, sizeof(lb), lp, diff ? "[direct] not used: files=" : "[direct] RomFS from the .nsd: files=");
    lp = s_append_u32(lb, sizeof(lb), lp, nfiles);
    lp = s_append(lb, sizeof(lb), lp, " at=");
    lp = s_append_hex(lb, sizeof(lb), lp, base);
    lp = s_append(lb, sizeof(lb), lp, "\n");
    subsdk_log_line(lb);
}

static void load_quirks(void) {
    // Built-in default matching nupQuirksDefaultForceOffline()
    g_quirk_force_offline = (g_title_id == 0x0100a7c01b792000ull);
    g_quirk_handheld_boost = false;
    if (g_sd == INVALID_HANDLE || !g_title_id) return;
    char tid_hex[17];
    hex64(g_title_id, tid_hex);
    char qpath[SUBSDK_FS_MAX_PATH];
    s_memset(qpath, 0, sizeof(qpath));
    size_t qp = s_append(qpath, sizeof(qpath), 0, "/kaihen/config/quirks/");
    qp = s_append(qpath, sizeof(qpath), qp, tid_hex);
    s_append(qpath, sizeof(qpath), qp, ".ini");

    // nup-loader writes the quirk ini from a 4 KiB buffer and extra_sac= is its last line, so a
    // shorter read can cut it off. Static: read once, from init.
    static char buf[4096];
    const size_t got = sd_read_text(qpath, buf, sizeof(buf));
    if (!got) return;

    const char* p = buf;
    if (got >= 3 && (u8)p[0] == 0xEF && (u8)p[1] == 0xBB && (u8)p[2] == 0xBF)
        p += 3;
    while (*p) {
        const char* line = p;
        while (*p && *p != '\n' && *p != '\r') p++;
        const char* end = p;
        while (*p == '\n' || *p == '\r') p++;
        while (line < end && (*line == ' ' || *line == '\t')) line++;
        while (end > line && (end[-1] == ' ' || end[-1] == '\t')) end--;
        if (line >= end || *line == '#' || *line == ';')
            continue;
        const char* eq = line;
        while (eq < end && *eq != '=') eq++;
        if (eq >= end) continue;
        const char* kend = eq;
        while (kend > line && (kend[-1] == ' ' || kend[-1] == '\t')) kend--;
        const char* val = eq + 1;
        while (val < end && (*val == ' ' || *val == '\t')) val++;
        const size_t klen = (size_t)(kend - line);
        const size_t vlen = (size_t)(end - val);

        if (klen == 9 && s_strncmp(line, "extra_sac", 9) == 0) {
            const char* q = val;
            while (q < end && g_extra_sac_count < SUBSDK_MAX_EXTRA_SAC) {
                while (q < end && (*q == ' ' || *q == '\t' || *q == ',')) q++;
                const char* tok = q;
                while (q < end && *q != ',' && *q != ' ' && *q != '\t') q++;
                const size_t tlen = (size_t)(q - tok);
                if (tlen > 0 && tlen < sizeof(g_extra_sac[0])) {
                    s_memcpy(g_extra_sac[g_extra_sac_count], tok, tlen);
                    g_extra_sac[g_extra_sac_count][tlen] = '\0';
                    g_extra_sac_count++;
                }
            }
        } else if (klen == 13 && s_strncmp(line, "force_offline", 13) == 0 && vlen > 0) {
            g_quirk_force_offline = (*val != '0');
        } else if (klen == 14 && s_strncmp(line, "handheld_boost", 14) == 0 && vlen > 0) {
            g_quirk_handheld_boost = (*val != '0');
        }
    }
}

static void apply_handheld_boost_quirk(void) {
    if (!g_quirk_handheld_boost || g_hen_sm == INVALID_HANDLE)
        return;
    // Check charger via psm (cmd 1 = GetChargerType, cmd 14 = IsEnoughPowerSupplied)
    u64 svc_name = 0;
    s_memcpy(&svc_name, "psm", 3);
    Handle psm = INVALID_HANDLE;
    if (R_FAILED(cmif_call(g_hen_sm, 1u, &svc_name, 8, NULL, 0, false, INVALID_HANDLE,
                           NULL, 0, NULL, 0, NULL, &psm)) || psm == INVALID_HANDLE)
        return;
    u32 charger = 0;
    u8 enough = 0;
    const Result rc1 = cmif_call(psm, 1u, NULL, 0, &charger, sizeof(charger), false, INVALID_HANDLE,
                                 NULL, 0, NULL, 0, NULL, NULL);
    const Result rc2 = cmif_call(psm, 14u, NULL, 0, &enough, sizeof(enough), false, INVALID_HANDLE,
                                 NULL, 0, NULL, 0, NULL, NULL);
    sd_close_session(psm);
    if (R_FAILED(rc1) || R_FAILED(rc2) || charger != 1u || !enough)
        return;

    // Open apm -> cmd 0 OpenSession -> cmd 0 SetPerformanceConfiguration(Normal=0, 0x30001)
    svc_name = 0;
    s_memcpy(&svc_name, "apm", 3);
    Handle apm = INVALID_HANDLE;
    if (R_FAILED(cmif_call(g_hen_sm, 1u, &svc_name, 8, NULL, 0, false, INVALID_HANDLE,
                           NULL, 0, NULL, 0, NULL, &apm)) || apm == INVALID_HANDLE)
        return;
    Handle sess = INVALID_HANDLE;
    Result arc = cmif_call(apm, 0u, NULL, 0, NULL, 0, false, INVALID_HANDLE,
                           NULL, 0, NULL, 0, NULL, &sess);
    if (R_SUCCEEDED(arc) && sess != INVALID_HANDLE) {
        const struct { u32 mode; u32 cfg; } in = { 0u, 0x30001u };
        arc = cmif_call(sess, 0u, &in, sizeof(in), NULL, 0, false, INVALID_HANDLE,
                        NULL, 0, NULL, 0, NULL, NULL);
        sd_close_session(sess);
    }
    sd_close_session(apm);
    char lb[128]; size_t lp = 0;
    lp = s_append(lb, sizeof(lb), lp, "[init] handheld_boost: charger=");
    lp = s_append_u32(lb, sizeof(lb), lp, charger);
    lp = s_append(lb, sizeof(lb), lp, " enough=");
    lp = s_append_u32(lb, sizeof(lb), lp, enough ? 1u : 0u);
    lp = s_append(lb, sizeof(lb), lp, " rc=");
    lp = s_append_hex(lb, sizeof(lb), lp, arc);
    lp = s_append(lb, sizeof(lb), lp, "\n");
    subsdk_log_line(lb);
}

// --- Bind patched sdk's NUP_SVC_HOOK_MAGIC slot via svcQueryMemory ---

static u32 bind_sdk_svc_hooks(void) {
    u32 bound = 0;
    u64 addr = 0;
    for (;;) {
        RawMemoryInfo mi = {};
        u32 pi = 0;
        if (R_FAILED(rawSvcQueryMemory(&mi, &pi, addr)))
            break;
        // Look for RW static data segments (type 3 = CodeStatic/CodeMutable)
        if ((mi.perm & 3u) == 3u && (mi.type == 4u || mi.type == 3u) && mi.size >= 0x1000 && mi.size <= 0x4000000) {
            const u64 end = mi.addr + mi.size;
            for (u64 p = mi.addr; p + sizeof(NupSvcHookSlot) <= end; p += 8) {
                NupSvcHookSlot* slot = (NupSvcHookSlot*)(uintptr_t)p;
                if (slot->magic0 == NUP_SVC_HOOK_MAGIC0 && slot->magic1 == NUP_SVC_HOOK_MAGIC1) {
                    __atomic_store_n(&slot->entry_fn, (u64)(uintptr_t)nup_subsdk_svc_entry, __ATOMIC_RELEASE);
                    bound++;
                }
            }
        }
        const u64 next = mi.addr + mi.size;
        if (next <= addr)
            break;
        addr = next;
    }
    return bound;
}

// --- DT_INIT entry: nnrtld invokes DT_INIT (not DT_INIT_ARRAY) before nnMain ---

static volatile u32 g_init_done = 0;

static Result open_ldr_ro(Handle* out_ro) {
    *out_ro = INVALID_HANDLE;
    if (nnSmInitialize && nnSmFinalize && nnSmGetServiceHandle) {
        Result rc = nnSmInitialize();
        if (R_SUCCEEDED(rc)) {
            rc = nnSmGetServiceHandle(out_ro, "ldr:ro", 6);
            nnSmFinalize();
            if (R_SUCCEEDED(rc) && *out_ro != INVALID_HANDLE)
                return 0;
        }
    }
    Handle sm = INVALID_HANDLE;
    Result rc = rawSvcConnectToNamedPort(&sm, "sm:");
    if (R_FAILED(rc))
        return rc;
    const u64 zero = 0;
    tipc_call(sm, 0u /* RegisterClient */, &zero, 8, true, NULL, NULL);
    u64 ro_name = 0;
    s_memcpy(&ro_name, "ldr:ro", 6);
    rc = tipc_call(sm, 1u /* GetService */, &ro_name, 8, false, NULL, out_ro);
    tipc_close_session(sm);
    return rc;
}

void _init(void) {
    if (__atomic_exchange_n(&g_init_done, 1u, __ATOMIC_ACQ_REL) != 0u)
        return;
    // 1. Open ldr:ro -> KaihenRoCommand_AttachProcess (65019) -> GetHomebrewSession (65004)
    const u64 zero = 0;
    Handle ro = INVALID_HANDLE;
    if (R_FAILED(open_ldr_ro(&ro)) || ro == INVALID_HANDLE) {
        bind_sdk_svc_hooks();
        return;
    }

    // AttachProcess binds RO without claiming the game's NRO context; fall back to Initialize (4)
    Result arc = cmif_call(ro, 65019u /* AttachProcess */, &zero, 8, NULL, 0, true, CUR_PROCESS_HANDLE, NULL, 0, NULL, 0, NULL, NULL);
    if (R_FAILED(arc))
        cmif_call(ro, 4u /* Initialize */, &zero, 8, NULL, 0, true, CUR_PROCESS_HANDLE, NULL, 0, NULL, 0, NULL, NULL);
    Handle hen = INVALID_HANDLE;
    const Result hrc = cmif_call(ro, 65004u /* GetHomebrewSession */, &zero, 8, NULL, 0,
                                 true, INVALID_HANDLE, NULL, 0, NULL, 0, &hen, NULL);
    sd_close_session(ro);
    if (R_FAILED(hrc) || hen == INVALID_HANDLE) {
        bind_sdk_svc_hooks();
        return;
    }

    // 2. Get SD IFileSystem (cmd 16 -> OpenSdCardFileSystem cmd 18), HEN SM proxy (cmd 19),
    //    and resident nupvfs plugin session (cmd 22)
    Handle fs_root = INVALID_HANDLE;
    if (R_SUCCEEDED(cmif_call(hen, 16u, NULL, 0, NULL, 0, false, INVALID_HANDLE, NULL, 0, NULL, 0, &fs_root, NULL)) &&
        fs_root != INVALID_HANDLE) {
        cmif_call_fs(fs_root, 18u /* OpenSdCardFileSystem */, NULL, 0, NULL, 0,
                     NULL, 0, NULL, 0, NULL, 0, NULL, 0, &g_sd);
        sd_close_session(fs_root);
    }
    subsdk_log_init();
    subsdk_log_line("\n=== romfs-subsdk launch ===\n");
    cmif_call(hen, 19u, NULL, 0, NULL, 0, false, INVALID_HANDLE, NULL, 0, NULL, 0, &g_hen_sm, NULL);
    char pname[64] = {};
    s_memcpy(pname, "nupvfs", 6);
    for (u32 i = 0; i < SUBSDK_VFS_POOL; i++) {
        Handle vh = INVALID_HANDLE;
        if (R_FAILED(cmif_call(hen, 22u, pname, sizeof(pname), NULL, 0, false, INVALID_HANDLE,
                               NULL, 0, NULL, 0, &vh, NULL)) || vh == INVALID_HANDLE)
            break;
        g_vfs_pool[g_vfs_pool_count++] = vh;
    }
    if (g_vfs_pool_count > 0)
        g_vfs = g_vfs_pool[0];
    sd_close_session(hen);

    if (g_vfs != INVALID_HANDLE) {
        vfs_ring_init();
        NupVfsActiveGame ag = {};
        if (R_SUCCEEDED(cmif_call(g_vfs, NUPVFS_CMD_GET_ACTIVE, NULL, 0, &ag, sizeof(ag),
                                  false, INVALID_HANDLE, NULL, 0, g_game_root, sizeof(g_game_root), NULL, NULL))) {
            g_title_id = ag.title_id;
            g_prog_idx = ag.prog_idx;
            g_vfs_flags = ag.flags;
        }
        if (g_game_root[0]) {
            char rom[0x340];
            size_t p = 0;
            p = s_append(rom, sizeof(rom), p, g_game_root);
            p = s_append(rom, sizeof(rom), p, "/romfs");
            mount_slot_via_vfs(rom, g_prog_idx, &g_active_slot, &g_active_size);
            direct_open(rom, g_active_slot, g_active_size);
            read_log_init(g_active_slot, g_active_size);
            if (g_prog_idx < 8) {
                g_romfs_slot[g_prog_idx] = g_active_slot;
                g_romfs_size[g_prog_idx] = g_active_size;
            }
            // Multi-program Switch 2 Editions (e.g. Z-A, XCX): when booted from
            // <game>/program1 (prog_idx=1), also mount base <game>/romfs as slot 0.
            const size_t rlen = s_strlen(g_game_root);
            if (g_prog_idx > 0 && rlen > 9 && s_strcmp(g_game_root + rlen - 9, "/program1") == 0) {
                char base_rom[0x340];
                const size_t plen = rlen - 9;
                if (plen + 7 < sizeof(base_rom)) {
                    s_memcpy(base_rom, g_game_root, plen);
                    base_rom[plen] = '\0';
                    s_append(base_rom, sizeof(base_rom), plen, "/romfs");
                    mount_slot_via_vfs(base_rom, 0u, &g_romfs_slot[0], &g_romfs_size[0]);
                }
            }
        }
    }
    load_quirks();
    sd_read_text(SAVE_MAP_PATH, g_save_map, sizeof(g_save_map));
    apply_handheld_boost_quirk();
    scan_dlcs_on_sd();

    // 3. Activate patched sdk SVC thunks
    const u32 hooks = bind_sdk_svc_hooks();
    {
        char lb[380]; size_t lp = 0;
        lp = s_append(lb, sizeof(lb), lp, "[init] tid=");
        lp = s_append_hex(lb, sizeof(lb), lp, g_title_id);
        lp = s_append(lb, sizeof(lb), lp, " prog=");
        lp = s_append_u32(lb, sizeof(lb), lp, g_prog_idx);
        lp = s_append(lb, sizeof(lb), lp, " vfs=");
        lp = s_append_hex(lb, sizeof(lb), lp, g_vfs);
        lp = s_append(lb, sizeof(lb), lp, " ring=");
        lp = s_append_u32(lb, sizeof(lb), lp, g_ring_id);
        lp = s_append(lb, sizeof(lb), lp, " sm=");
        lp = s_append_hex(lb, sizeof(lb), lp, g_hen_sm);
        lp = s_append(lb, sizeof(lb), lp, " s0=");
        lp = s_append_u32(lb, sizeof(lb), lp, g_romfs_slot[0]);
        lp = s_append(lb, sizeof(lb), lp, " s1=");
        lp = s_append_u32(lb, sizeof(lb), lp, g_romfs_slot[1]);
        lp = s_append(lb, sizeof(lb), lp, " dlcs=");
        lp = s_append_u32(lb, sizeof(lb), lp, g_dlc_count);
        lp = s_append(lb, sizeof(lb), lp, " xsac=");
        lp = s_append_u32(lb, sizeof(lb), lp, g_extra_sac_count);
        lp = s_append(lb, sizeof(lb), lp, " fo=");
        lp = s_append_u32(lb, sizeof(lb), lp, g_quirk_force_offline ? 1u : 0u);
        lp = s_append(lb, sizeof(lb), lp, " hhb=");
        lp = s_append_u32(lb, sizeof(lb), lp, g_quirk_handheld_boost ? 1u : 0u);
        lp = s_append(lb, sizeof(lb), lp, " hooks=");
        lp = s_append_u32(lb, sizeof(lb), lp, hooks);
        lp = s_append(lb, sizeof(lb), lp, " root=");
        lp = s_append(lb, sizeof(lb), lp, g_game_root);
        lp = s_append(lb, sizeof(lb), lp, "\n");
        subsdk_log_line(lb);
    }
    if (g_extra_sac_count) {
        char lb[320]; size_t lp = 0;
        lp = s_append(lb, sizeof(lb), lp, "[init] extra_sac:");
        for (u32 i = 0; i < g_extra_sac_count; i++) {
            lp = s_append(lb, sizeof(lb), lp, " ");
            lp = s_append(lb, sizeof(lb), lp, g_extra_sac[i]);
        }
        lp = s_append(lb, sizeof(lb), lp, "\n");
        subsdk_log_line(lb);
    }
}
