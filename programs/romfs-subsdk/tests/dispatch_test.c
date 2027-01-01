// SPDX-License-Identifier: MIT
// Host test of the SVC dispatcher (source/main.c as built for the console) over a fake kernel:
// replays the requests two Switch 1 games sent when native boot failed.
//   cc -std=gnu11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-pie -no-pie
//      -pthread -o /tmp/dispatch_test tests/dispatch_test.c && /tmp/dispatch_test
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#ifndef __aarch64__
__asm__(".macro yield\n.endm"); // main.c's spin hint, which only arm64 has
#endif
#define _init subsdk_init // the C runtime has its own
#include "../source/main.c"
#undef _init

// Keep ASan from moving locals off the low stack main() sets up.
const char* __asan_default_options(void) { return "detect_stack_use_after_return=0"; }

enum { H_SM = 0x101fe, H_HID = 0xe01ea, H_FSP = 0xf01e9, H_SD = 0x1001, H_DIR = 0x1002, H_VFS = 0x1003,
       H_REF = 0x1004, H_READS = 0x1005, H_NSD = 0x1010 /* and on: one per open */ };

static u8 g_tls[0x200] __attribute__((aligned(16)));
static char g_dirs[32][0x100]; // the fake SD card: directories only
static char g_listing[0x100];
static int g_listed;
static int exit_code;

u8* rawGetTls(void) { return g_tls; }
void nup_subsdk_svc_entry(void) {}
Result rawSvcConnectToNamedPort(Handle* out, const char* name) { (void)name; *out = H_SM; return 0; }
Result rawSvcSendSyncRequestWithUserBuffer(void* b, u64 s, Handle h) { (void)b; (void)s; (void)h; return 0; }
Result rawSvcCloseHandle(Handle h) { (void)h; return 0; }
Result rawSvcCreateTransferMemory(Handle* out, void* addr, size_t size, u32 perm) {
    (void)addr; (void)size; (void)perm;
    *out = 0x5555u;
    return 0;
}
Result rawSvcClearEvent(Handle h) { (void)h; return 0; }
Result rawSvcResetSignal(Handle h) { (void)h; return 0; }
Result rawSvcWaitSynchronization(int32_t* i, const Handle* h, int32_t c, u64 t) {
    (void)h; (void)c; (void)t; *i = 0; return 0;
}
void rawSvcSleepThread(s64 ns) { (void)ns; }
Result rawSvcQueryMemory(RawMemoryInfo* m, u32* p, u64 a) { (void)m; (void)p; (void)a; return 1; }

static int dir_find(const char* path) {
    for (int i = 0; i < 32; i++)
        if (g_dirs[i][0] && !strcmp(g_dirs[i], path)) return i;
    return -1;
}

static void dir_make(const char* path) {
    for (int i = 0; i < 32 && dir_find(path) < 0; i++)
        if (!g_dirs[i][0]) snprintf(g_dirs[i], sizeof(g_dirs[i]), "%s", path);
}

// The .nsd with nupvfs's RomFS at NSD_AT, and what Load-inator wrote about it.
enum { NSD_AT = 0x12340 };
static char g_ref[0x200];
static int g_nsd_open, g_nsd_reads;
static u32 g_nsd_used;    // which of its handles were read
static int g_nsd_cut;     // reads that start or end inside a sector
static u8 g_nsd_wrong;    // another file took its place
static Result g_nsd_rc;   // FS's answer
static Result g_nsd_krc;  // the kernel's
static u8 rom_byte(u64 n);

static void file_request(Handle h, const ParsedReq* r) {
    if (r->cmd != 0) { write_reply(g_tls, false, FS_RC_UNSUPPORTED, NULL, 0, 0, 0, 0); return; }
    const u64 at = rd64(r->raw_in + 8), size = rd64(r->raw_in + 16);
    u8* dst = (u8*)(uintptr_t)r->b0.addr;
    u64 got = 0;
    assert(r->b0.size >= size);
    if (h == H_REF) {
        got = strlen(g_ref) < size ? strlen(g_ref) : size;
        memcpy(dst, g_ref, got);
    } else {
        g_nsd_reads++;
        g_nsd_cut += (at | size) % 0x200 != 0;
        g_nsd_used |= 1u << (h - H_NSD);
        if (g_nsd_rc) { write_reply(g_tls, false, g_nsd_rc, NULL, 0, 0, 0, 0); return; }
        for (; got < size && at + got < NSD_AT + 0x40000u; got++)
            dst[got] = at + got < NSD_AT ? 0 : (u8)(rom_byte(at + got - NSD_AT) ^ g_nsd_wrong);
    }
    write_reply(g_tls, false, 0, &got, sizeof(got), 0, 0, 0);
}

// What the read recorder wrote.
static u8 g_rec[0x10000];
static size_t g_rec_size;
static int g_rec_writes;

static void reads_request(const ParsedReq* r) {
    const u64 at = rd64(r->raw_in + 8), size = rd64(r->raw_in + 16);
    assert(r->cmd == 1 && at == g_rec_size && at + size <= sizeof(g_rec));
    memcpy(g_rec + at, (const void*)(uintptr_t)r->a[0].addr, size);
    g_rec_size += size;
    g_rec_writes++;
    memset(g_tls, 0xCC, 0x100); // as the kernel may: the game's message is gone
    write_reply(g_tls, false, 0, NULL, 0, 0, 0, 0);
}

static void sd_request(const ParsedReq* r) {
    char path[0x100] = {};
    if (r->num_x) snprintf(path, sizeof(path), "%s", (const char*)(uintptr_t)r->x[0].addr);
    const size_t n = strlen(path);
    const int at = dir_find(path);
    const u32 is_dir = 0;
    switch (r->cmd) {
    case 0: case 1: write_reply(g_tls, false, 0, NULL, 0, 0, 0, 0); return;
    case 8:
        if (strstr(path, "/reads_")) {
            assert(!strcmp(path, "/kaihen/logs/reads_0100755017ee0000.bin"));
            write_reply(g_tls, false, 0, NULL, 0, 0, H_READS, 0);
        } else if (g_ref[0] && !strcmp(path, "/stage/romfs.nsdref")) write_reply(g_tls, false, 0, NULL, 0, 0, H_REF, 0);
        else if (!strcmp(path, "/games/A [x].nsd")) write_reply(g_tls, false, 0, NULL, 0, 0, H_NSD + g_nsd_open++, 0);
        else write_reply(g_tls, false, FS_RC_NOT_FOUND, NULL, 0, 0, 0, 0);
        return;
    case 2: dir_make(path); write_reply(g_tls, false, 0, NULL, 0, 0, 0, 0); return;
    case 4:
        for (int i = 0; i < 32; i++)
            if (!strncmp(g_dirs[i], path, n) && (!g_dirs[i][n] || g_dirs[i][n] == '/')) g_dirs[i][0] = 0;
        write_reply(g_tls, false, at < 0 ? FS_RC_NOT_FOUND : 0, NULL, 0, 0, 0, 0);
        return;
    case 7: write_reply(g_tls, false, at < 0 ? FS_RC_NOT_FOUND : 0, &is_dir, 4, 0, 0, 0); return;
    case 9:
        strcpy(g_listing, path);
        g_listed = 0;
        write_reply(g_tls, false, at < 0 ? FS_RC_NOT_FOUND : 0, NULL, 0, 0, at < 0 ? 0 : H_DIR, 0);
        return;
    default: write_reply(g_tls, false, FS_RC_UNSUPPORTED, NULL, 0, 0, 0, 0); return;
    }
}

static void dir_request(const ParsedReq* r) {
    SubsdkDirEntry* out = (SubsdkDirEntry*)(uintptr_t)r->b0.addr;
    const s64 max = (s64)(r->b0.size / sizeof(*out));
    const size_t n = strlen(g_listing);
    s64 got = 0;
    for (; g_listed < 32 && got < max; g_listed++) {
        const char* d = g_dirs[g_listed];
        if (strncmp(d, g_listing, n) || d[n] != '/' || strchr(d + n + 1, '/')) continue;
        memset(&out[got], 0, sizeof(*out));
        snprintf(out[got++].name, 64, "%.63s", d + n + 1);
    }
    write_reply(g_tls, false, 0, &got, sizeof(got), 0, 0, 0);
}

// nupvfs over a RomFS of 0x600-byte files; byte n of it is n * 7 >> 3.
enum { ROM_SIZE = 0x40000, ROM_META = 0x4000, ROM_FILE = 0x600 };
static NupVfsReadReq g_vfs_req;
static int g_vfs_reads;
static bool g_vfs_old; // one that doesn't know NupVfsReadReq.need
static u8 rom_byte(u64 n) { return (u8)(n * 7 >> 3); }

static u8* g_ring_base = NULL;
static u32 g_ring_slot_sz = 0;
static u32 g_ring_slot_cnt = 0;
static int g_ring_reads = 0;
static bool g_ring_gone = false;

static void vfs_request(const ParsedReq* r) {
    if (r->cmd == NUPVFS_CMD_ATTACH_RING) {
        NupVfsRingAttachReq req;
        memcpy(&req, r->raw_in, sizeof(req));
        g_ring_base = &g_vfs_bounce[0][0];
        g_ring_slot_sz = req.slot_size;
        g_ring_slot_cnt = req.slot_count;
        const NupVfsRingAttachReply rep = { 7u, req.slot_size };
        write_reply(g_tls, false, 0, &rep, sizeof(rep), 0, 0, 0);
        return;
    }
    if (r->cmd == NUPVFS_CMD_READ_RING) {
        if (g_ring_gone) { write_reply(g_tls, false, FS_RC_NOT_FOUND, NULL, 0, 0, 0, 0); return; }
        NupVfsReadRingReq rr;
        memcpy(&rr, r->raw_in, sizeof(rr));
        assert(rr.ring_id == 7u && rr.ring_slot < g_ring_slot_cnt && rr.size <= g_ring_slot_sz);
        g_vfs_req.slot_id = rr.slot_id;
        g_vfs_req.need = rr.need;
        g_vfs_req.offset = rr.offset;
        g_vfs_req.size = rr.size;
        g_vfs_reads++;
        g_ring_reads++;
        u64 n = rr.size;
        if (rr.need && !g_vfs_old) {
            const u64 last = rr.offset + rr.need - 1;
            const u64 end = last - (last - ROM_META) % ROM_FILE + ROM_FILE;
            if (n > end - rr.offset) n = end - rr.offset;
        }
        u8* dst = g_ring_base + (size_t)rr.ring_slot * g_ring_slot_sz;
        for (u64 i = 0; i < n; i++) dst[i] = rom_byte(rr.offset + i);
        write_reply(g_tls, false, 0, &n, sizeof(n), 0, 0, 0);
        return;
    }
    memcpy(&g_vfs_req, r->raw_in, sizeof(g_vfs_req));
    g_vfs_reads++;
    u64 n = g_vfs_req.size;
    assert(r->cmd == NUPVFS_CMD_READ_ROMFS && r->b0.size >= n && g_vfs_req.offset + n <= ROM_SIZE);
    if (g_vfs_req.need && !g_vfs_old) {
        const u64 last = g_vfs_req.offset + g_vfs_req.need - 1;
        const u64 end = last - (last - ROM_META) % ROM_FILE + ROM_FILE;
        if (n > end - g_vfs_req.offset) n = end - g_vfs_req.offset;
    }
    for (u64 i = 0; i < n; i++) ((u8*)(uintptr_t)r->b0.addr)[i] = rom_byte(g_vfs_req.offset + i);
    write_reply(g_tls, false, 0, &n, sizeof(n), 0, 0, 0);
}

Result rawSvcSendSyncRequest(Handle h) {
    ParsedReq r;
    const bool closing = (rd32(g_tls) & 0xFFFFu) == 2u;
    if (h >= H_NSD && h < H_NSD + 32 && closing) g_nsd_open--;
    if (!parse_req(g_tls, false, &r)) { memset(g_tls, 0, 0x100); return 0; }
    if (h >= H_NSD && h < H_NSD + 32 && g_nsd_krc) return g_nsd_krc;
    char name[9] = {};
    memcpy(name, r.raw_in, 8);
    if (h == H_SM) write_reply(g_tls, false, 0, NULL, 0, 0, !strcmp(name, "hid") ? H_HID : H_FSP, 0);
    else if (h == H_SD) sd_request(&r);
    else if (h == H_READS) reads_request(&r);
    else if (h == H_DIR) dir_request(&r);
    else if (h == H_REF || (h >= H_NSD && h < H_NSD + 32)) file_request(h, &r);
    else if (h == H_VFS) vfs_request(&r);
    else write_reply(g_tls, false, 0, NULL, 0, 0, 0, 0);
    return 0;
}

// One game request through the sdk's patched svcSendSyncRequest. True if the shim answered it.
static bool send_req(Handle h, u32 dom_obj, u32 cmd, const void* in, size_t in_sz, void* b, size_t b_sz) {
    memset(g_tls, 0, 0x100);
    wr32(g_tls + 0, 4u | (b ? 1u << 24 : 0));
    wr32(g_tls + 4, 0x10);
    size_t off = 8;
    if (b) {
        const u64 a = (u64)(uintptr_t)b;
        assert(a >> 36 == 0);
        wr32(g_tls + off, (u32)b_sz);
        wr32(g_tls + off + 4, (u32)a);
        wr32(g_tls + off + 8, (u32)(a >> 32) << 28);
        off += 12;
    }
    off = (off + 15) & ~(size_t)15;
    if (dom_obj) {
        g_tls[off] = 1;
        wr32(g_tls + off + 4, dom_obj);
        off += 16;
    }
    wr32(g_tls + off, CMIF_IN_MAGIC);
    wr32(g_tls + off + 8, cmd);
    if (in) memcpy(g_tls + off + 16, in, in_sz);
    u64 regs[8] = { h };
    return subsdkSvcDispatch(regs, 0x21) != 0;
}

static void get_service(const char* name) {
    char enc[8] = {};
    memcpy(enc, name, strlen(name));
    assert(send_req(H_SM, 0, 1, enc, 8, NULL, 0));
}

static void reset_sessions(void) {
    memset(g_sess, 0, sizeof(g_sess));
    memset(g_vobjs, 0, sizeof(g_vobjs));
    memset((void*)g_subsdk_hash_cnt, 0, sizeof(g_subsdk_hash_cnt));
    g_fsp_via_sm = g_fsp_auto_detected = g_fsp_domain_root = g_sm_tracked = g_subsdk_fast_ok = 0;
    g_romfs_slot[0] = g_active_slot = 1;
    g_romfs_size[0] = g_active_size = 0x1000;
}

// Go Vacation (0100C1800A9B6000): hid starts before the game asks sm for fsp-srv and shares its
// command ids. Taken for fsp-srv, its ActivateTouchScreen (11) got the NAND block's 2002-6001.
static void test_hid_is_not_fsp(void) {
    static const u32 cmds[] = { 0, 103, 120, 102, 100, 203, 200, 200, 200, 200, 1, 11 };
    reset_sessions();
    get_service("hid");
    for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++)
        if (send_req(H_HID, 0, cmds[i], NULL, 0, NULL, 0)) {
            printf("FAIL: hid cmd %u answered as fsp-srv\n", cmds[i]);
            exit_code = 1;
        }
    get_service("fsp-srv");
    assert(send_req(H_FSP, 0, 200, NULL, 0, NULL, 0));
    // The trampoline's fast path is on again and hid is out of its way.
    if (!g_subsdk_fast_ok || g_subsdk_hash_cnt[subsdk_sess_hash(H_HID)]) {
        printf("FAIL: fast path off after fsp-srv was found\n");
        exit_code = 1;
    }
}

// An fsp-srv the sdk opened before _init never comes through sm: it is still recognised.
static void test_early_fsp_is_found(void) {
    reset_sessions();
    get_service("hid");
    assert(send_req(0x7777, 0, 200, NULL, 0, NULL, 0));
}

// Fantasy Life (0100755017EE0000): lists its cache storages, finds none and creates one. The sdk
// asked appletOE for it, which refused (the donor declares none), and aborted.
static void test_cache_storage(void) {
    static SubsdkSaveInfo info[2];
    const s64* count = (const s64*)(void*)(g_tls + 0x30);
    reset_sessions();
    g_sd = H_SD;
    g_title_id = 0x0100755017ee0000ull;
    sess_add_ex(H_FSP, SESS_FSP_SRV, true, 0x3d33);

    assert(send_req(H_FSP, 0x3d33, 62, NULL, 0, NULL, 0));
    const u32 none = rd32(g_tls + 0x30);
    assert(is_vobj(none));
    assert(send_req(H_FSP, none, 0, NULL, 0, info, sizeof(info)) && rd32(g_tls + 0x28) == 0 && *count == 0);

    assert(nnFsCreateCacheStorage(-1, 0, 0) == FS_RC_INVALID_ARG);
    assert(nnFsCreateCacheStorage(0, 0x1000, 0x1000) == 0 && nnFsCreateCacheStorage(12, 0, 0) == 0);
    assert(dir_find("/kaihen/saves/system/0100755017ee0000/cache_0") >= 0);
    dir_make("/kaihen/saves/system/0100755017ee0000/device");
    dir_make("/kaihen/saves/system/0100755017ee0000/cache_007");

    // One entry at a time: the reader keeps its place, and lists nothing but cache storages.
    assert(send_req(H_FSP, 0x3d33, 62, NULL, 0, NULL, 0));
    const u32 rd = rd32(g_tls + 0x30);
    for (int i = 0; i < 2; i++) {
        assert(send_req(H_FSP, rd, 0, NULL, 0, info, sizeof(info[0])) && *count == 1);
        assert(info[0].type == SAVE_TYPE_CACHE && info[0].index == (i ? 12 : 0) &&
               info[0].application_id == g_title_id);
    }
    assert(send_req(H_FSP, rd, 0, NULL, 0, info, sizeof(info)) && *count == 0);

    assert(nnFsDeleteCacheStorage(0) == 0 && nnFsDeleteCacheStorage(0) == FS_RC_NO_TARGET);
    assert(dir_find("/kaihen/saves/system/0100755017ee0000/cache_12") >= 0);
}

// True if the read came out right. *asked: whether it went to nupvfs.
static bool small_read(u64 off, u64 want, bool* asked) {
    static u8 buf[0x4000];
    memset(buf, 0xEE, sizeof(buf));
    const int before = g_vfs_reads;
    if (!vfs_try_cached_read(1, ROM_SIZE, off, want, buf)) return false;
    for (u64 i = 0; i < want; i++)
        if (buf[i] != rom_byte(off + i)) return false;
    *asked = g_vfs_reads != before;
    return true;
}

// Switch Sports (04008E001F098000) has 48702 files, most of them tiny: a small read fetched the 32 KiB
// around it, and nupvfs opened every file in there.
static void test_small_reads_stay_in_their_file(void) {
    bool asked;
    g_vfs = H_VFS;
    g_vfs_pool_count = 0;
    g_romfs_meta_end[1] = ROM_META;
    for (int old = 0; old < 2; old++) {
        g_vfs_old = old;
        memset(g_ra_tags, 0, sizeof(g_ra_tags));
        const u64 f = ROM_META + 20 * ROM_FILE;
        assert(small_read(f + 0x10, 0x100, &asked) && asked);
        assert(g_vfs_req.offset == f + 0x10 && g_vfs_req.need == 0x100 && g_vfs_req.size == SUBSDK_RA_BLK);
        assert(small_read(f + 0x110, ROM_FILE - 0x110, &asked) && !asked); // the rest of the file
        assert(small_read(f + ROM_FILE, 0x80, &asked) && asked == !old);   // the next one
        assert(small_read(f - 0x80, 0x100, &asked) && asked);              // over the end of a file
        assert(small_read(ROM_SIZE - 0x20, 0x20, &asked) && asked && g_vfs_req.size == 0x20);
        assert(small_read(0x1234, 0x40, &asked) && g_vfs_req.size == SUBSDK_META_BLK && !g_vfs_req.need);
        memset(g_meta_tags, 0, sizeof(g_meta_tags));
    }
}

static void test_transfer_memory_ring(void) {
    g_vfs = H_VFS;
    g_vfs_pool[0] = H_VFS;
    g_vfs_pool_count = 1;
    g_ring_id = 0;
    g_ring_reads = 0;
    g_vfs_old = false;
    vfs_ring_init();
    assert(g_ring_id == 7u);

    static u8 out[0x10000];
    memset(out, 0, sizeof(out));
    u64 got = 0;
    assert(vfs_read_chunk(1, ROM_META + 0x123, out, sizeof(out), &got) == 0);
    assert(got == sizeof(out));
    assert(g_ring_reads == 1);
    for (size_t i = 0; i < sizeof(out); i++)
        assert(out[i] == rom_byte(ROM_META + 0x123 + i));

    // Cache fill path should also go through NUPVFS_CMD_READ_RING
    memset(g_ra_tags, 0, sizeof(g_ra_tags));
    bool asked = false;
    assert(small_read(ROM_META + 0x10, 0x100, &asked) && asked);
    assert(g_ring_reads == 2);

    // nupvfs dropped the ring: the reads go on without it.
    g_ring_gone = true;
    memset(out, 0, sizeof(out));
    got = 0;
    assert(vfs_read_chunk(1, ROM_META + 0x321, out, sizeof(out), &got) == 0 && got == sizeof(out));
    for (size_t i = 0; i < sizeof(out); i++)
        assert(out[i] == rom_byte(ROM_META + 0x321 + i));
    g_ring_gone = false;
    g_ring_id = 0;
}

static void direct_try(const char* ref) {
    memset(&g_direct, 0, sizeof(g_direct));
    memset(g_ra_tags, 0, sizeof(g_ra_tags));
    memset(g_meta_tags, 0, sizeof(g_meta_tags));
    g_nsd_open = 0;
    snprintf(g_ref, sizeof(g_ref), "%s", ref);
    direct_open("/stage/romfs", 1, ROM_SIZE);
}

static void direct_expect(u64 off, u64 size, int from_nsd, int from_vfs) {
    static u8 out[0x30000];
    const int nsd = g_nsd_reads, vfs = g_vfs_reads;
    u64 got = 0;
    memset(out, 0xEE, sizeof(out));
    assert(vfs_read_chunk(1, off, out, size, &got) == 0 && got == size);
    for (u64 i = 0; i < size; i++) assert(out[i] == rom_byte(off + i));
    assert(g_nsd_reads - nsd == from_nsd && (g_vfs_reads > vfs) == (from_vfs > 0));
}

// An .nsd that holds the RomFS as it is: read there, and from nupvfs when that fails.
static void test_direct_nsd(void) {
    static const char good[] = "path=/games/A [x].nsd\noffset=0x12340\nsize=0x40000\n";
    bool asked = false;
    g_sd = H_SD;
    g_vfs = g_vfs_pool[0] = H_VFS;
    g_vfs_pool_count = 1;
    g_ring_id = 0;
    g_vfs_old = false;
    g_romfs_meta_end[1] = ROM_META;

    direct_try(good);
    assert(g_direct.slot == 1 && g_nsd_open == (int)SUBSDK_DIRECT_FILES);
    g_nsd_used = 0;
    for (int i = 0; i < 4; i++) direct_expect(ROM_META + 0x123, 0x30000, 1, 0);
    assert(g_nsd_used == 0xFu);
    direct_expect(ROM_SIZE - 1, 1, 1, 0);
    assert(small_read(0x1234, 0x40, &asked) && !asked);
    assert(small_read(ROM_META + 5, 0x40, &asked) && !asked);
    // Whole sectors, except for the last one of the file.
    g_nsd_cut = 0;
    for (u64 off = ROM_META; off < ROM_META + 0x600; off += 0x6D) direct_expect(off, 0x1000 + off % 0x333, 1, 0);
    memset(g_ra_tags, 0, sizeof(g_ra_tags));
    for (u32 i = 1; i < 8; i++) assert(small_read(ROM_META + i * 0x4321, 0x40, &asked) && !asked);
    assert(!g_nsd_cut);
    direct_expect(ROM_SIZE - 0x1234, 0x1234, 1, 0);
    // No buffer is free: as it is, to the game's.
    memset((void*)g_direct.busy, 1, sizeof(g_direct.busy));
    direct_expect(ROM_META + 0x123, 0x30000, 1, 0);
    memset((void*)g_direct.busy, 0, sizeof(g_direct.busy));
    // Another slot is another RomFS.
    u8 b;
    assert(!direct_read(2, 0, &b, 1) && !direct_read(0, 0, &b, 1));
    assert(!direct_read(1, ROM_SIZE, &b, 1) && !direct_read(1, ~0ull, &b, 2));

    // A buffer the kernel won't lend: nupvfs, for this read only.
    g_nsd_krc = 0xd401;
    direct_expect(0x8000, 0x1000, 0, 1);
    g_nsd_krc = 0;
    direct_expect(0x8000, 0x1000, 1, 0);
    // FS can't read the file: nupvfs from then on.
    g_nsd_rc = FS_RC_NOT_FOUND;
    direct_expect(0x8000, 0x1000, 1, 1);
    g_nsd_rc = 0;
    direct_expect(0x8000, 0x1000, 0, 1);

    // Another file at that path, and its handles are closed again.
    g_nsd_wrong = 1;
    direct_try(good);
    assert(!g_direct.slot && g_nsd_open == 0);
    g_nsd_wrong = 0;
    static const char* const bad[] = {
        "", "path=games/A [x].nsd\noffset=0x12340\nsize=0x40000\n", "path=/games/A [x].nsd\nsize=0x40000\n",
        "path=/games/A [x].nsd\noffset=0x12340\nsize=0x3ffff\n",
        "path=/games/A [x].nsd\noffset=0x12340z\nsize=0x40000\n",
        "path=/games/A [x].nsd\noffset=0x12341\nsize=0x40000\n", // ends past the file
        "path=/games/A [x].nsd\noffset=0xffffffffffffffff\nsize=0x40000\n",
        "path=/games/gone.nsd\noffset=0x12340\nsize=0x40000\n",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        direct_try(bad[i]);
        assert(!g_direct.slot && g_nsd_open == 0);
        direct_expect(0x8000, 0x1000, 0, 1);
    }
    g_ref[0] = 0;
}

// Every read once and in order, the game's message untouched, and nothing at all without telemetry.
static void test_read_recorder(void) {
    enum { N = 1000 };
    g_sd = H_SD;
    g_title_id = 0x0100755017ee0000ull;
    g_vfs_flags = 0;
    read_log_init(1, ROM_SIZE);
    read_log_add(1, 0, 1, 0, 0);
    assert(g_reads.file == INVALID_HANDLE && !g_rec_writes);
    g_vfs_flags = NUPVFS_FLAG_TELEMETRY;
    read_log_init(1, ROM_SIZE);
    assert(g_reads.file == H_READS && g_rec_size == sizeof(ReadLogHeader));
    for (u32 i = 0; i < N; i++) {
        memset(g_tls, (int)i, sizeof(g_tls));
        read_log_add(1, 0x123456789ull + i, i + 1, i, i + 2);
        for (size_t k = 0; k < sizeof(g_tls); k++) assert(g_tls[k] == (u8)i);
    }
    const ReadLogHeader* h = (const void*)g_rec;
    assert(!memcmp(h->magic, "SUBREAD1", 8) && h->title_id == g_title_id && h->romfs_size == ROM_SIZE && h->slot == 1);
    const ReadLogEntry* e = (const void*)(g_rec + sizeof(*h));
    const u32 n = (u32)((g_rec_size - sizeof(*h)) / sizeof(*e));
    assert(n + g_reads.used == N && n > N - READ_LOG_ENTRIES && g_rec_writes > 2);
    for (u32 i = 0; i < n; i++)
        assert(e[i].off == 0x123456789ull + i && e[i].size == i + 1 && e[i].slot == 1);
    // While another thread writes, entries wait for it, and only those without room are lost.
    const int writes = g_rec_writes;
    g_reads.writing = true;
    for (u32 i = 0; i < 2 * READ_LOG_ENTRIES; i++) read_log_add(1, i, 1, 0, 0);
    assert(g_rec_writes == writes && g_reads.used == READ_LOG_ENTRIES);
    g_reads.writing = false;
    g_reads.file = INVALID_HANDLE;
    g_vfs_flags = 0;
}

static void* run(void* arg) {
    (void)arg;
    test_hid_is_not_fsp();
    test_early_fsp_is_found();
    test_cache_storage();
    test_small_reads_stay_in_their_file();
    test_transfer_memory_ring();
    test_direct_nsd();
    test_read_recorder();
    return NULL;
}

int main(void) {
    // IPC descriptors hold 39-bit addresses, so the buffers on the stack must be low as well.
    void* stack = mmap(NULL, 0x200000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    assert(stack != MAP_FAILED);
    pthread_attr_t attr;
    pthread_t t;
    pthread_attr_init(&attr);
    pthread_attr_setstack(&attr, stack, 0x200000);
    assert(!pthread_create(&t, &attr, run, NULL));
    pthread_join(t, NULL);
    printf("dispatch_test: %s\n", exit_code ? "FAIL" : "PASS");
    return exit_code;
}
