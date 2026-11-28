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
#define NUPVFS_CMD_GET_INFO     1u
#define NUPVFS_CMD_MOUNT_ROMFS  2u
#define NUPVFS_CMD_READ_ROMFS   3u
#define NUPVFS_CMD_GET_ACTIVE   6u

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
    u32 pad;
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
extern Result rawSvcQueryMemory(RawMemoryInfo* meminfo, u32* pageinfo, u64 addr);
extern u8*    rawGetTls(void);
extern void   nup_subsdk_svc_entry(void);

// --- Freestanding helpers ---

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

static size_t s_strlen(const char* s) {
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

static int s_strcmp(const char* a, const char* b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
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

static void spin_lock(volatile u32* lk) {
    while (__atomic_exchange_n(lk, 1u, __ATOMIC_ACQUIRE) != 0u)
        __asm__ volatile("yield");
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

// --- Resident kaiHEN + nupvfs state ---

static Handle g_hen_sm = INVALID_HANDLE;
static Handle g_vfs = INVALID_HANDLE;
static u64    g_title_id = 0;
static u32    g_prog_idx = 0;
static u32    g_vfs_flags = NUPVFS_FLAG_MODS;
static char   g_game_root[0x300] = {};

static u32    g_romfs_slot[8] = {};
static u64    g_romfs_size[8] = {};
static u32    g_active_slot = 0;
static u64    g_active_size = 0;

// --- Session & Virtual Object tables ---

#define MAX_SESS     64
#define VOBJ_MAX     64
#define VOBJ_BASE    0x60000000u
#define VHANDLE_MAX  32
#define VHANDLE_BASE 0x4E550000u
#define VHANDLE_MASK 0xFFFF0000u

typedef enum { SESS_NONE = 0, SESS_SM, SESS_FSP_SRV, SESS_AOC } SessKind;
typedef enum { VOBJ_NONE = 0, VOBJ_STORAGE, VOBJ_EVENT } VObjKind;

typedef struct { Handle h; SessKind kind; bool is_domain; } TrackedSess;
typedef struct { VObjKind kind; u32 vfs_slot; u64 total_size; } VirtObj;

static TrackedSess g_sess[MAX_SESS] = {};
static VirtObj     g_vobjs[VOBJ_MAX] = {};
static VirtObj     g_vhandles[VHANDLE_MAX] = {};

static bool is_vobj(u32 id) { return id >= VOBJ_BASE && id < VOBJ_BASE + VOBJ_MAX; }
static bool is_vhandle(Handle h) { return (h & VHANDLE_MASK) == VHANDLE_BASE && (h - VHANDLE_BASE) < VHANDLE_MAX; }

static void sess_add(Handle h, SessKind k) {
    spin_lock(&g_lock);
    int emp = -1;
    for (int i = 0; i < MAX_SESS; i++) {
        if (g_sess[i].kind != SESS_NONE && g_sess[i].h == h) {
            g_sess[i].kind = k; g_sess[i].is_domain = false;
            spin_unlock(&g_lock); return;
        }
        if (emp < 0 && g_sess[i].kind == SESS_NONE) emp = i;
    }
    if (emp >= 0) { g_sess[emp].h = h; g_sess[emp].kind = k; g_sess[emp].is_domain = false; }
    spin_unlock(&g_lock);
}

static void sess_del(Handle h) {
    spin_lock(&g_lock);
    for (int i = 0; i < MAX_SESS; i++) {
        if (g_sess[i].h == h) { g_sess[i].h = 0; g_sess[i].kind = SESS_NONE; g_sess[i].is_domain = false; break; }
    }
    spin_unlock(&g_lock);
}

static u32 vobj_alloc(VObjKind k, u32 slot, u64 sz) {
    spin_lock(&g_lock);
    for (u32 i = 0; i < VOBJ_MAX; i++) {
        if (g_vobjs[i].kind == VOBJ_NONE) {
            g_vobjs[i].kind = k; g_vobjs[i].vfs_slot = slot; g_vobjs[i].total_size = sz;
            spin_unlock(&g_lock); return VOBJ_BASE + i;
        }
    }
    spin_unlock(&g_lock);
    return 0;
}

static Handle vhandle_alloc(VObjKind k, u32 slot, u64 sz) {
    spin_lock(&g_lock);
    for (u32 i = 0; i < VHANDLE_MAX; i++) {
        if (g_vhandles[i].kind == VOBJ_NONE) {
            g_vhandles[i].kind = k; g_vhandles[i].vfs_slot = slot; g_vhandles[i].total_size = sz;
            spin_unlock(&g_lock); return VHANDLE_BASE + i;
        }
    }
    spin_unlock(&g_lock);
    return INVALID_HANDLE;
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
    off += nx * 8u + na * 12u;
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
        o->is_domain = true;
        o->domain_cmd = m[aligned];
        o->domain_obj = rd32(m + aligned + 4);  // CmifDomainInHeader.object_id (+4; +8 is padding)
        if (o->domain_cmd == 2u) return true;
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

// --- Storage handler (zero-copy IPC into resident nupvfs.nso) ---

static bool handle_vobj(VirtObj* vo, u8* m, const ParsedReq* req) {
    if (vo->kind != VOBJ_STORAGE)
        return false;
    const bool dom = req->is_domain;
    if (req->cmd == 0u) { // Read(s64 off, u64 size) -> B-buf
        if (!req->has_b0 || !req->b0.addr || !g_vfs) {
            write_reply(m, dom, FS_RC_INVALID_ARG, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
            return true;
        }
        const u64 off = rd64(req->raw_in + 0);
        const u64 sz  = rd64(req->raw_in + 8);
        const u64 want = sz < req->b0.size ? sz : req->b0.size;
        u8* dst = (u8*)(uintptr_t)req->b0.addr;
        u64 done = 0;
        Result rc = 0;
        while (done < want) {
            const u64 chunk = (want - done) > 0x400000ull ? 0x400000ull : (want - done);
            const NupVfsReadReq rreq = { vo->vfs_slot, 0u, off + done, chunk };
            u64 got = 0;
            spin_lock(&g_vfs_lock);
            rc = cmif_call(g_vfs, NUPVFS_CMD_READ_ROMFS, &rreq, sizeof(rreq), &got, sizeof(got),
                           false, INVALID_HANDLE, NULL, 0, dst + done, (size_t)chunk, NULL, NULL);
            spin_unlock(&g_vfs_lock);
            if (R_FAILED(rc)) break;
            done += got;
            if (got < chunk) break;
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

// --- SVC Dispatcher (invoked on private 64 KiB stack from start.S) ---

int subsdkSvcDispatch(u64* regs, u32 svc_num) {
    switch (svc_num) {
    case 0x16: { // CloseHandle
        const Handle h = (Handle)regs[0];
        if (is_vhandle(h)) {
            spin_lock(&g_lock);
            g_vhandles[h - VHANDLE_BASE].kind = VOBJ_NONE;
            spin_unlock(&g_lock);
            regs[0] = 0;
            return 1;
        }
        sess_del(h);
        return 0;
    }
    case 0x1F: { // ConnectToNamedPort
        const char* name = (const char*)(uintptr_t)regs[1];
        Handle out = INVALID_HANDLE;
        const Result rc = rawSvcConnectToNamedPort(&out, name);
        regs[0] = rc;
        regs[1] = out;
        if (R_SUCCEEDED(rc) && name && s_strcmp(name, "sm:") == 0)
            sess_add(out, SESS_SM);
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
        if (s.kind == SESS_NONE)
            return 0;

        ParsedReq req;
        if (!parse_req(snap, s.is_domain, &req))
            return 0;

        if (s.kind == SESS_SM && req.cmd == 1u && req.raw_in_bytes >= 8) {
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
                if (ipc_rc == 0x1015u && g_hen_sm != INVALID_HANDLE) {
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
                    } else {
                        s_memcpy(m, save_m, 0x100);
                    }
                }
                if (R_SUCCEEDED(ipc_rc) && out_h != INVALID_HANDLE) {
                    if (s_strcmp(name, "fsp-srv") == 0) sess_add(out_h, SESS_FSP_SRV);
                    else if (s_strcmp(name, "aoc:u") == 0) sess_add(out_h, SESS_AOC);
                }
            }
            regs[0] = krc;
            return 1;
        }

        if (s.kind == SESS_FSP_SRV) {
            if ((req.type == 5u || req.type == 7u) && req.cmd == 0u) {
                const Result krc = ubuf ? rawSvcSendSyncRequestWithUserBuffer(m, usz, h)
                                        : rawSvcSendSyncRequest(h);
                if (R_SUCCEEDED(krc)) {
                    spin_lock(&g_lock);
                    for (int i = 0; i < MAX_SESS; i++)
                        if (g_sess[i].h == h) { g_sess[i].is_domain = true; break; }
                    spin_unlock(&g_lock);
                }
                regs[0] = krc;
                return 1;
            }
            if (req.is_domain && is_vobj(req.domain_obj)) {
                if (req.domain_cmd == 2u) {
                    spin_lock(&g_lock);
                    g_vobjs[req.domain_obj - VOBJ_BASE].kind = VOBJ_NONE;
                    spin_unlock(&g_lock);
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
            if (req.cmd == 11u || req.cmd == 12u || req.cmd == 19u || req.cmd == 21u) {
                write_reply(m, req.is_domain, FS_RC_NAND_BLOCKED, NULL, 0, 0, INVALID_HANDLE, INVALID_HANDLE);
                regs[0] = 0;
                return 1;
            }
            if (req.cmd == 200u || req.cmd == 205u || req.cmd == 201u) {
                u32 slot = g_active_slot;
                u64 size = g_active_size;
                if (req.cmd == 205u && req.raw_in_bytes >= 1 && req.raw_in[0] < 8 && g_romfs_slot[req.raw_in[0]]) {
                    slot = g_romfs_slot[req.raw_in[0]];
                    size = g_romfs_size[req.raw_in[0]];
                } else if (req.cmd == 201u && req.raw_in_bytes >= 8) {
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

static void mount_slot_via_vfs(const char* rom_dir, u32 prog_idx, u32* out_slot, u64* out_size) {
    if (!g_vfs || !rom_dir || !rom_dir[0])
        return;
    char layers[0x900];
    size_t pos = 0;
    u32 count = 0;

    const size_t n0 = s_strlen(rom_dir);
    s_memcpy(layers + pos, rom_dir, n0 + 1);
    pos += n0 + 1;
    count++;

    if (g_title_id && (g_vfs_flags & NUPVFS_FLAG_MODS)) {
        char tid_hex[17];
        hex64(g_title_id, tid_hex);
        char mod[0x120];
        size_t mp = 0;
        mp = s_append(mod, sizeof(mod), mp, "/kaihen/mods/");
        mp = s_append(mod, sizeof(mod), mp, tid_hex);
        mp = s_append(mod, sizeof(mod), mp, "/romfs");
        if (pos + mp + 1 < sizeof(layers)) {
            s_memcpy(layers + pos, mod, mp + 1);
            pos += mp + 1;
            count++;
        }
    }

    const NupVfsMountReq req = { g_title_id, prog_idx, count };
    NupVfsMountReply rep = {};
    if (R_SUCCEEDED(cmif_call(g_vfs, NUPVFS_CMD_MOUNT_ROMFS, &req, sizeof(req), &rep, sizeof(rep),
                              false, INVALID_HANDLE, layers, pos, NULL, 0, NULL, NULL)) &&
        rep.slot_id != 0) {
        *out_slot = rep.slot_id;
        *out_size = rep.total_size;
    }
}

// --- Bind patched sdk's NUP_SVC_HOOK_MAGIC slot via svcQueryMemory ---

static void bind_sdk_svc_hooks(void) {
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
                }
            }
        }
        const u64 next = mi.addr + mi.size;
        if (next <= addr)
            break;
        addr = next;
    }
}

// --- Constructor: runs via native rtld before main / nnMain ---

__attribute__((constructor))
static void romfs_subsdk_init(void) {
    // 1. Open sm: -> ldr:ro -> KaihenRoCommand_GetHomebrewSession (65004)
    Handle sm = INVALID_HANDLE;
    if (R_FAILED(rawSvcConnectToNamedPort(&sm, "sm:")))
        return;
    const u64 zero = 0;
    cmif_call(sm, 0u /* RegisterClient */, &zero, 8, NULL, 0, true, INVALID_HANDLE, NULL, 0, NULL, 0, NULL, NULL);

    u64 ro_name = 0;
    s_memcpy(&ro_name, "ldr:ro", 6);
    Handle ro = INVALID_HANDLE;
    if (R_FAILED(cmif_call(sm, 1u /* GetService */, &ro_name, 8, NULL, 0, false, INVALID_HANDLE,
                           NULL, 0, NULL, 0, NULL, &ro)) || ro == INVALID_HANDLE) {
        rawSvcCloseHandle(sm);
        return;
    }
    rawSvcCloseHandle(sm);

    // Initialize ldr:ro for our process, then request HEN homebrew session
    cmif_call(ro, 4u /* Initialize */, &zero, 8, NULL, 0, true, CUR_PROCESS_HANDLE, NULL, 0, NULL, 0, NULL, NULL);
    Handle hen = INVALID_HANDLE;
    const Result hrc = cmif_call(ro, 65004u /* GetHomebrewSession */, &zero, 8, NULL, 0,
                                 true, INVALID_HANDLE, NULL, 0, NULL, 0, &hen, NULL);
    rawSvcCloseHandle(ro);
    if (R_FAILED(hrc) || hen == INVALID_HANDLE)
        return;

    // 2. Get HEN SM proxy (cmd 19) + resident nupvfs plugin session (cmd 22)
    cmif_call(hen, 19u, NULL, 0, NULL, 0, false, INVALID_HANDLE, NULL, 0, NULL, 0, &g_hen_sm, NULL);
    char pname[64] = {};
    s_memcpy(pname, "nupvfs", 6);
    cmif_call(hen, 22u, pname, sizeof(pname), NULL, 0, false, INVALID_HANDLE, NULL, 0, NULL, 0, &g_vfs, NULL);
    rawSvcCloseHandle(hen);

    if (g_vfs != INVALID_HANDLE) {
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
            if (g_prog_idx < 8) {
                g_romfs_slot[g_prog_idx] = g_active_slot;
                g_romfs_size[g_prog_idx] = g_active_size;
            }
        }
    }

    // 3. Activate patched sdk SVC thunks
    bind_sdk_svc_hooks();
}
