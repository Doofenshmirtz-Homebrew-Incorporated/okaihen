// SPDX-License-Identifier: MIT
// blacklist: deploy a custom `pl:s` function-authorization policy into the BCAT
// delivery cache that `sdb` reads.
//
// The policy `sdb` consumes is `/blacklist.json`. Two copies exist:
//   1. bundled, signed SystemData content 0400000000000828 (plFuncAuth) - read-only;
//   2. delivered, the BCAT cache for resource 040000000000102e, which lives in
//      system save 8000000000010005, owned by bcat.
// This app owns (2): it mounts that save through HEN's promoted FS root and
// rewrites the cached JSON plus the digests that describe it.
//
// It never touches the signed content, never patches code, and every byte it
// overwrites is copied to SD first so Y can put the cache back.
//
// Exit codes / UI: A = verify (default), X = apply from SD, Y = restore backup.
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <switch.h>
#include <kaihen.h>

#define SAVE_ID       0x8000000000010005ULL
// pl:s policy database. `sdb` mounts it for its whole lifetime, which is
// expected to make cmd 51/52/53 answer 0xe02 TargetLocked even from this
// promoted root; the probe mode proves which of the two it is.
#define PROBE_SAVE_ID 0x8000000000000045ULL
#define SPACE_SYSTEM  0

#define JSON_PATH     "/directories/blacklist/files/blacklist.json"
#define META_PATH     "/directories/blacklist/files.meta"
#define LIST_PATH     "/list.msgpack"
#define DIRMETA_PATH  "/directories.meta"
#define ETAG_PATH     "/etag.bin"
#define PASS_PATH     "/passphrase.bin"

#define SD_DIR        "sdmc:/kaihen/blacklist"
#define SD_PROPOSED   SD_DIR "/blacklist.json"
#define SD_BACKUP     SD_DIR "/backup"
#define SD_LOG_DIR    "sdmc:/kaihen/logs"
#define SD_LOG        SD_LOG_DIR "/blacklist-actions.log"

#define MAX_FILE      0x10000
#define META_RECORD   0x80      // one files.meta record
#define META_DIGEST   0x30      // digest words inside a record
#define META_SIZE     0x28      // size inside a record
#define META_COUNT    0x04      // first record offset (u32 count first)

static Service g_hen = {};
static bool g_hen_ready = false;
static FsFileSystem g_fs = {};
static bool g_mounted = false;

// ---------------------------------------------------------------------------
// MD5 (RFC 1321). The delivery cache index stores MD5 of each file; there is no
// MD5 in libnx, so the app carries its own.
// ---------------------------------------------------------------------------
typedef struct {
    u32 h[4];
    u64 bits;
    u8 buf[64];
} Md5;

static const u32 kMd5K[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
};
static const u8 kMd5R[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
};

static u32 rotl(u32 v, u32 n) { return (v << n) | (v >> (32 - n)); }

static void md5_block(Md5* c, const u8* p) {
    u32 w[16];
    for (int i = 0; i < 16; i++)
        w[i] = (u32)p[i * 4] | (u32)p[i * 4 + 1] << 8 | (u32)p[i * 4 + 2] << 16 | (u32)p[i * 4 + 3] << 24;
    u32 a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    for (int i = 0; i < 64; i++) {
        u32 f, g;
        if (i < 16) { f = (b & cc) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & cc); g = (5 * i + 1) & 15; }
        else if (i < 48) { f = b ^ cc ^ d; g = (3 * i + 5) & 15; }
        else { f = cc ^ (b | ~d); g = (7 * i) & 15; }
        const u32 tmp = d;
        d = cc;
        cc = b;
        b = b + rotl(a + f + kMd5K[i] + w[g], kMd5R[i]);
        a = tmp;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
}

static void md5_init(Md5* c) {
    c->h[0] = 0x67452301; c->h[1] = 0xefcdab89; c->h[2] = 0x98badcfe; c->h[3] = 0x10325476;
    c->bits = 0;
}

static void md5_update(Md5* c, const void* data, size_t len) {
    const u8* p = data;
    size_t have = (size_t)((c->bits >> 3) & 63);
    c->bits += (u64)len << 3;
    if (have) {
        const size_t need = 64 - have < len ? 64 - have : len;
        memcpy(c->buf + have, p, need);
        p += need; len -= need;
        if (have + need == 64) md5_block(c, c->buf);
    }
    while (len >= 64) { md5_block(c, p); p += 64; len -= 64; }
    if (len) memcpy(c->buf, p, len);
}

static void md5_final(Md5* c, u8 out[16]) {
    const u64 bits = c->bits;
    const u8 pad[64] = { 0x80 };
    const size_t have = (size_t)((bits >> 3) & 63);
    md5_update(c, pad, have < 56 ? 56 - have : 120 - have);
    u8 len[8];
    for (int i = 0; i < 8; i++) len[i] = (u8)(bits >> (8 * i));
    md5_update(c, len, 8);
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++) out[i * 4 + j] = (u8)(c->h[i] >> (8 * j));
}

static void md5_calc(const void* data, size_t len, u8 out[16]) {
    Md5 c; md5_init(&c); md5_update(&c, data, len); md5_final(&c, out);
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------
static void hex32(const u8 digest[16], char out[33]) {
    static const char* digits = "0123456789abcdef";
    for (int i = 0; i < 16; i++) { out[i * 2] = digits[digest[i] >> 4]; out[i * 2 + 1] = digits[digest[i] & 15]; }
    out[32] = 0;
}

// The delivery index writes each MD5 as two little-endian u64 words, i.e. every
// 8-byte half in reverse byte order. The transform is its own inverse.
static void md5_meta_order(const u8 in[16], u8 out[16]) {
    for (int i = 0; i < 16; i++) out[i] = in[(i & ~7) + (7 - (i & 7))];
}

static Result open_hen(void) {
    Service ro = {};
    Result rc = kaihenGetRoSession(&ro);
    if (R_FAILED(rc)) return rc;
    rc = kaihenOpenHomebrewSession(&ro, &g_hen);
    if (R_SUCCEEDED(rc)) g_hen_ready = true;
    return rc;
}

// Mount the bcat delivery-cache save through HEN's promoted FS root.
// 52 = OpenSaveDataFileSystemBySystemSaveDataId (read-write), 53 = read-only.
static Result mount_save(u32 command, u64 save_id) {
    if (g_mounted) { fsFsClose(&g_fs); g_mounted = false; }

    Handle root_handle = INVALID_HANDLE;
    Result rc = henGetFilesystemRoot(&g_hen, &root_handle);
    if (R_FAILED(rc)) return rc;

    Service root = {};
    serviceCreate(&root, root_handle);

    // inline (72) = { u8 space_id; u8 pad[7]; SaveDataAttribute attr[0x40] }
    u8 in[72] = {};
    in[0] = SPACE_SYSTEM;
    FsSaveDataAttribute attr = {
        .application_id = 0,
        .save_data_type = FsSaveDataType_System,
        .save_data_rank = 0,
        .save_data_index = 0,
        .system_save_data_id = save_id,
    };
    memcpy(in + 8, &attr, sizeof attr);

    FsFileSystem fs = {};
    rc = serviceDispatchImpl(&root, command, in, sizeof in, NULL, 0, (SfDispatchParams){
        .out_num_objects = 1,
        .out_objects = &fs.s,
    });
    serviceClose(&root);
    if (R_FAILED(rc)) return rc;

    // A path method proves the handle is usable and the permission check passed.
    FsDirEntryType type = 0;
    rc = fsFsGetEntryType(&fs, "/", &type);
    if (R_FAILED(rc)) { fsFsClose(&fs); return rc; }
    g_fs = fs;
    g_mounted = true;
    return 0;
}

static void unmount_save(void) {
    if (g_mounted) { fsFsClose(&g_fs); g_mounted = false; }
}

static Result read_cache(const char* path, u8* out, u64 cap, u64* len) {
    FsFile file = {};
    Result rc = fsFsOpenFile(&g_fs, path, FsOpenMode_Read, &file);
    if (R_FAILED(rc)) return rc;
    s64 size = 0;
    rc = fsFileGetSize(&file, &size);
    if (R_SUCCEEDED(rc) && (size < 0 || (u64)size > cap))
        rc = MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (R_SUCCEEDED(rc)) {
        u64 got = 0;
        rc = fsFileRead(&file, 0, out, (u64)size, 0, &got);
        if (R_SUCCEEDED(rc) && got != (u64)size)
            rc = MAKERESULT(Module_Libnx, LibnxError_BadInput);
        else if (R_SUCCEEDED(rc))
            *len = got;
    }
    fsFileClose(&file);
    return rc;
}

static Result write_cache(const char* path, const u8* data, u64 len) {
    FsDirEntryType type = 0;
    Result rc = fsFsGetEntryType(&g_fs, path, &type);
    if (R_SUCCEEDED(rc)) {
        FsFile file = {};
        rc = fsFsOpenFile(&g_fs, path, FsOpenMode_Write, &file);
        if (R_FAILED(rc)) return rc;
        rc = fsFileSetSize(&file, (s64)len);
        if (R_SUCCEEDED(rc))
            rc = fsFileWrite(&file, 0, data, len, 0);
        fsFileClose(&file);
    } else {
        FsFile file = {};
        rc = fsFsCreateFile(&g_fs, path, (s64)len, 0);
        if (R_FAILED(rc)) return rc;
        rc = fsFsOpenFile(&g_fs, path, FsOpenMode_Write, &file);
        if (R_FAILED(rc)) return rc;
        rc = fsFileSetSize(&file, (s64)len);
        if (R_SUCCEEDED(rc))
            rc = fsFileWrite(&file, 0, data, len, 0);
        fsFileClose(&file);
    }
    return rc;
}

static Result sd_read(const char* path, u8* out, u64 cap, u64* len) {
    FILE* f = fopen(path, "rb");
    if (!f) return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    const size_t got = fread(out, 1, cap, f);
    const bool overflow = !feof(f);
    fclose(f);
    if (overflow) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    *len = got;
    return 0;
}

static Result sd_write(const char* path, const u8* data, u64 len) {
    FILE* f = fopen(path, "wb");
    if (!f) return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    const size_t put = fwrite(data, 1, len, f);
    fflush(f);
    fclose(f);
    if (put != len) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return 0;
}

// Append to a file, creating it when absent. Actions are logged so a result
// survives leaving the app: this console has no host channel from an NRO.
static Result sd_append(const char* path, const void* data, size_t len) {
    FILE* f = fopen(path, "ab");
    if (!f) return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    const size_t put = fwrite(data, 1, len, f);
    fflush(f);
    fclose(f);
    if (put != len) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return 0;
}

// "version": N and a record count from the policy JSON, enough to recognise a
// deployable file. Full validation belongs to blacklist/tool.py on the host.
// The buffer must be NUL terminated by the caller.
static bool json_summary(const u8* data, u64 len, int* version, int* records, bool* ok) {
    const char* text = (const char*)data;
    *ok = false;
    *version = -1;
    *records = 0;
    if (len < 2 || text[0] != '{') return false;
    const char* v = strstr(text, "\"version\"");
    if (v && (v = strchr(v, ':')) != NULL) *version = (int)strtol(v + 1, NULL, 10);
    const char* r = strstr(text, "\"records\"");
    if (!r) return false;
    for (const char* p = r; (p = strstr(p, "\"application_id\"")) != NULL; p++) (*records)++;
    *ok = *version >= 0 && *records > 0;
    return true;
}

// files.meta accessors: a u32 count then 0x80-byte records.
static u32 meta_count(const u8* meta) { u32 v; memcpy(&v, meta, 4); return v; }
static u64 meta_size(const u8* meta) { u64 v; memcpy(&v, meta + META_COUNT + META_SIZE, 8); return v; }
static void meta_set_size(u8* meta, u64 v) { memcpy(meta + META_COUNT + META_SIZE, &v, 8); }

typedef struct {
    const char* label;
    const char* cache_path;
    char sd_path[96];
} CacheFile;

static CacheFile kFiles[] = {
    { "blacklist.json",  JSON_PATH,    SD_BACKUP "/blacklist.json"  },
    { "files.meta",      META_PATH,    SD_BACKUP "/files.meta"      },
    { "list.msgpack",    LIST_PATH,    SD_BACKUP "/list.msgpack"    },
    { "directories.meta", DIRMETA_PATH, SD_BACKUP "/directories.meta" },
    { "etag.bin",        ETAG_PATH,    SD_BACKUP "/etag.bin"        },
    { "passphrase.bin",  PASS_PATH,    SD_BACKUP "/passphrase.bin"  },
};
#define FILE_COUNT (sizeof kFiles / sizeof kFiles[0])

static u8 g_json[MAX_FILE];
static u8 g_meta[MAX_FILE];
static u8 g_list[MAX_FILE];
static u8 g_scratch[MAX_FILE];
static u8 g_proposed[MAX_FILE];

// ---------------------------------------------------------------------------
// operations
// ---------------------------------------------------------------------------

// Read the cache and report what `sdb` would currently see. No writes.
static Result do_verify(char* report, size_t cap) {
    Result rc = mount_save(53, SAVE_ID);
    if (R_FAILED(rc)) { snprintf(report, cap, "mount (read-only) failed: 0x%x", rc); return rc; }

    u64 json_len = 0, meta_len = 0, list_len = 0;
    rc = read_cache(JSON_PATH, g_json, sizeof g_json, &json_len);
    if (R_FAILED(rc)) { snprintf(report, cap, "read blacklist.json failed: 0x%x", rc); return rc; }
    g_json[json_len] = 0;
    rc = read_cache(META_PATH, g_meta, sizeof g_meta, &meta_len);
    if (R_FAILED(rc)) { snprintf(report, cap, "read files.meta failed: 0x%x", rc); return rc; }
    rc = read_cache(LIST_PATH, g_list, sizeof g_list, &list_len);
    if (R_FAILED(rc)) { snprintf(report, cap, "read list.msgpack failed: 0x%x", rc); return rc; }

    int version = -1, records = 0;
    bool sane = false;
    json_summary(g_json, json_len, &version, &records, &sane);

    u8 md5[16], stored[16], plain[16];
    md5_calc(g_json, json_len, md5);
    char md5hex[33];
    hex32(md5, md5hex);
    bool meta_ok = false;
    char meta_hex[33] = "-";
    if (meta_len >= META_COUNT + META_RECORD &&
        meta_count(g_meta) == 1 &&
        meta_size(g_meta) == json_len) {
        memcpy(stored, g_meta + META_COUNT + META_DIGEST, 16);
        md5_meta_order(stored, plain);
        meta_ok = memcmp(plain, md5, 16) == 0;
        hex32(plain, meta_hex);
    }

    char line[64] = "";
    u64 proposed_len = 0;
    if (R_SUCCEEDED(sd_read(SD_PROPOSED, g_proposed, sizeof g_proposed, &proposed_len))) {
        g_proposed[proposed_len] = 0;
        int pv = -1, pr = 0;
        bool psane = false;
        json_summary(g_proposed, proposed_len, &pv, &pr, &psane);
        u8 pmd5[16];
        md5_calc(g_proposed, proposed_len, pmd5);
        char phex[33];
        hex32(pmd5, phex);
        snprintf(line, sizeof line, "SD: %s v%d/%d rec, %llu B\n    md5 %s", psane ? "ok" : "BAD",
                 pv, pr, (unsigned long long)proposed_len, phex);
    } else {
        snprintf(line, sizeof line, "SD: no %s", SD_PROPOSED);
    }

    unmount_save();
    snprintf(report, cap,
        "cache 8000000000010005\n"
        "  json     %llu B  %s\n"
        "  policy   v%d  records %d\n"
        "  md5      %s\n"
        "  meta     %s (says %s)\n"
        "  msgpack  %llu B\n"
        "%s",
        (unsigned long long)json_len, sane ? "parsed" : "UNPARSED",
        version, records, md5hex,
        meta_ok ? "MATCH" : "MISMATCH", meta_hex,
        (unsigned long long)list_len, line);
    return 0;
}

// Copy every cache file this app can touch to SD before modifying anything.
static Result do_backup(char* report, size_t cap) {
    Result rc = mount_save(53, SAVE_ID);
    if (R_FAILED(rc)) { snprintf(report, cap, "mount (read-only) failed: 0x%x", rc); return rc; }
    mkdir(SD_DIR, 0777);
    mkdir(SD_BACKUP, 0777);

    char failed[64] = "";
    int saved = 0;
    for (unsigned i = 0; i < FILE_COUNT; i++) {
        u64 len = 0;
        rc = read_cache(kFiles[i].cache_path, g_scratch, sizeof g_scratch, &len);
        if (R_FAILED(rc)) { snprintf(failed, sizeof failed, "%s 0x%x", kFiles[i].label, rc); continue; }
        rc = sd_write(kFiles[i].sd_path, g_scratch, len);
        if (R_FAILED(rc)) { snprintf(failed, sizeof failed, "sd %s 0x%x", kFiles[i].label, rc); continue; }
        saved++;
    }
    unmount_save();
    snprintf(report, cap, "backup: %d/%d files -> %s\n%s%s", saved, (int)FILE_COUNT, SD_BACKUP,
             failed[0] ? "failed: " : "", failed);
    return saved == (int)FILE_COUNT ? 0 : MAKERESULT(Module_Libnx, LibnxError_BadInput);
}

// Patch list.msgpack in place: the file digest is 32 lowercase hex characters
// and the size is a msgpack uint16 (0xCD + big endian), so both are fixed width
// and need no reserialisation.
static Result patch_msgpack(const u8* old_hex, const u8* new_hex, u16 old_size, u16 new_size, u64 list_len) {
    if (list_len > MAX_FILE) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    int found_digest = -1, found_size = -1;
    for (u64 i = 0; i + 32 <= list_len; i++) {
        if (!memcmp(g_list + i, old_hex, 32)) {
            if (found_digest >= 0) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
            found_digest = (int)i;
        }
    }
    for (u64 i = 0; i + 3 <= list_len; i++) {
        if (g_list[i] == 0xCD && g_list[i + 1] == (old_size >> 8) && g_list[i + 2] == (old_size & 0xFF)) {
            if (found_size >= 0) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
            found_size = (int)i;
        }
    }
    if (found_digest < 0 || found_size < 0) return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    memcpy(g_list + found_digest, new_hex, 32);
    g_list[found_size + 1] = (u8)(new_size >> 8);
    g_list[found_size + 2] = (u8)(new_size & 0xFF);
    return 0;
}

// Deploy sdmc:/kaihen/blacklist/blacklist.json into the delivery cache.
static Result do_apply(char* report, size_t cap) {
    u64 proposed_len = 0;
    Result rc = sd_read(SD_PROPOSED, g_proposed, sizeof g_proposed, &proposed_len);
    if (R_FAILED(rc)) { snprintf(report, cap, "no %s", SD_PROPOSED); return rc; }
    g_proposed[proposed_len] = 0;
    int new_version = -1, new_records = 0;
    bool sane = false;
    json_summary(g_proposed, proposed_len, &new_version, &new_records, &sane);
    if (!sane) { snprintf(report, cap, "refusing: %s is not a policy", SD_PROPOSED); return MAKERESULT(Module_Libnx, LibnxError_BadInput); }
    if (proposed_len > 0xFFFF) {
        snprintf(report, cap, "refusing: %llu B does not fit the msgpack uint16 size", (unsigned long long)proposed_len);
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    rc = do_backup(report, cap);
    if (R_FAILED(rc)) return rc;

    rc = mount_save(52, SAVE_ID);
    if (R_FAILED(rc)) { snprintf(report, cap, "mount (read-write) failed: 0x%x", rc); return rc; }

    u64 json_len = 0, meta_len = 0, list_len = 0;
    if (R_FAILED(read_cache(JSON_PATH, g_json, sizeof g_json, &json_len)) ||
        R_FAILED(read_cache(META_PATH, g_meta, sizeof g_meta, &meta_len)) ||
        R_FAILED(read_cache(LIST_PATH, g_list, sizeof g_list, &list_len))) {
        unmount_save();
        snprintf(report, cap, "could not read current cache; nothing changed");
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }
    if (meta_len < META_COUNT + META_RECORD || meta_count(g_meta) != 1) {
        unmount_save();
        snprintf(report, cap, "unexpected files.meta (count != 1); nothing changed");
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    const u16 old_size = (u16)(meta_size(g_meta) & 0xFFFF);
    u8 old_md5[16], old_plain[16], new_md5[16];
    memcpy(old_md5, g_meta + META_COUNT + META_DIGEST, 16);
    md5_meta_order(old_md5, old_plain);
    md5_calc(g_proposed, proposed_len, new_md5);

    char old_hex[33], new_hex[33];
    hex32(old_plain, old_hex);
    hex32(new_md5, new_hex);

    // Rewrite the cache: payload, then the two structures that describe it.
    u8 meta_new[16];
    md5_meta_order(new_md5, meta_new);
    memcpy(g_meta + META_COUNT + META_DIGEST, meta_new, 16);
    meta_set_size(g_meta, proposed_len);

    rc = patch_msgpack((const u8*)old_hex, (const u8*)new_hex, old_size, (u16)proposed_len, list_len);
    const bool msgpack_patched = R_SUCCEEDED(rc);

    rc = write_cache(JSON_PATH, g_proposed, proposed_len);
    if (R_SUCCEEDED(rc)) rc = write_cache(META_PATH, g_meta, meta_len);
    if (msgpack_patched && R_SUCCEEDED(rc)) rc = write_cache(LIST_PATH, g_list, list_len);
    if (R_SUCCEEDED(rc)) {
        FsFile file = {};
        if (R_SUCCEEDED(fsFsOpenFile(&g_fs, META_PATH, FsOpenMode_Read, &file))) {
            fsFileFlush(&file);
            fsFileClose(&file);
        }
        rc = fsFsCommit(&g_fs);
    }

    // Read back and prove the cache now serves our bytes.
    char verify[96] = "unverified";
    u8 back[MAX_FILE];
    u64 back_len = 0, meta_back = 0;
    if (R_SUCCEEDED(rc) &&
        R_SUCCEEDED(read_cache(JSON_PATH, back, sizeof back, &back_len)) &&
        R_SUCCEEDED(read_cache(META_PATH, g_meta, sizeof g_meta, &meta_back))) {
        u8 check[16], check_plain[16];
        md5_calc(back, back_len, check);
        memcpy(check_plain, g_meta + META_COUNT + META_DIGEST, 16);
        md5_meta_order(check_plain, check_plain);
        snprintf(verify, sizeof verify, "%s",
                 (back_len == proposed_len && !memcmp(check, new_md5, 16) &&
                  !memcmp(check_plain, new_md5, 16)) ? "read-back OK" : "read-back MISMATCH");
    }
    unmount_save();

    snprintf(report, cap,
        "%s\n  policy v%d, %d records, %llu B\n  md5 %s -> %s\n  files.meta %s\n  list.msgpack %s\n  verify %s",
        R_SUCCEEDED(rc) ? "applied and committed" : "write failed", new_version, new_records,
        (unsigned long long)proposed_len, old_hex, new_hex,
        R_SUCCEEDED(rc) ? "updated" : "unchanged",
        msgpack_patched ? "patched" : "NOT patched (digest/size not found)",
        verify);
    return rc;
}

// Put back everything captured by do_backup().
static Result do_restore(char* report, size_t cap) {
    Result rc = mount_save(52, SAVE_ID);
    if (R_FAILED(rc)) { snprintf(report, cap, "mount (read-write) failed: 0x%x", rc); return rc; }
    char failed[64] = "";
    int put = 0;
    for (unsigned i = 0; i < FILE_COUNT; i++) {
        u64 len = 0;
        rc = sd_read(kFiles[i].sd_path, g_proposed, sizeof g_proposed, &len);
        if (R_FAILED(rc)) { snprintf(failed, sizeof failed, "%s: no backup", kFiles[i].label); continue; }
        rc = write_cache(kFiles[i].cache_path, g_proposed, len);
        if (R_FAILED(rc)) { snprintf(failed, sizeof failed, "%s: 0x%x", kFiles[i].label, rc); continue; }
        put++;
    }
    if (put) rc = fsFsCommit(&g_fs);
    unmount_save();
    snprintf(report, cap, "restore: %d/%d files -> cache\n%s%s", put, (int)FILE_COUNT,
             failed[0] ? "failed: " : "", failed);
    return put ? rc : MAKERESULT(Module_Libnx, LibnxError_NotFound);
}

// ---------------------------------------------------------------------------
// UI
// ---------------------------------------------------------------------------
// Does the promoted root reach the pl:s database while `sdb` holds it? A
// read-only mount is the whole experiment: 0 means the lock is only a
// permission check, anything else (expected 0xe02 TargetLocked) means it is
// fs's mount mutual exclusion and no caller can bypass it. No writes.
static Result do_probe(char* report, size_t cap) {
    Result rc = mount_save(53, PROBE_SAVE_ID);
    if (R_FAILED(rc)) {
        snprintf(report, cap, "lrdb 8000000000000045\n  mount (read-only) 0x%x", rc);
        return rc;
    }
    char listing[420];
    size_t used = 0, shown = 0;
    s64 total = 0;
    FsDir dir = {};
    Result open = fsFsOpenDirectory(&g_fs, "/", FsDirOpenMode_ReadFiles | FsDirOpenMode_ReadDirs, &dir);
    if (R_SUCCEEDED(open)) {
        FsDirectoryEntry entry[16];
        open = fsDirRead(&dir, &total, 16, entry);
        const s64 read = total < 16 ? total : 16;
        for (s64 i = 0; R_SUCCEEDED(open) && i < read && shown < 6; i++) {
            used += snprintf(listing + used, sizeof listing - used, "\n  %s%s %lld B",
                entry[i].name, entry[i].type == FsDirEntryType_Dir ? "/" : "",
                (long long)entry[i].file_size);
            shown++;
        }
        fsDirClose(&dir);
    }
    unmount_save();
    snprintf(report, cap, "lrdb 8000000000000045\n  mount (read-only) ok\n  entries %lld%s",
        (long long)total, R_SUCCEEDED(open) ? listing : "  (listing failed)");
    return 0;
}

// Dump the whole lrdb filesystem to SD. Read-only: the mount is cmd 53 and
// nothing is written back. Requires `sdb` to be gone — otherwise the mount
// answers 0xe02 TargetLocked and no file is created.
#define SD_LRDB "sdmc:/switch/lrdb"

// Stream one file out in MAX_FILE chunks; lrdb is 1.7 MB, so a single buffer
// would only cover part of it.
static Result dump_one(const char* name, u64* bytes) {
    char save_path[FS_MAX_PATH];
    snprintf(save_path, sizeof save_path, "/%.200s", name);
    FsFile file = {};
    Result rc = fsFsOpenFile(&g_fs, save_path, FsOpenMode_Read, &file);
    if (R_FAILED(rc)) return rc;
    s64 size = 0;
    rc = fsFileGetSize(&file, &size);
    char sd_path[FS_MAX_PATH];
    snprintf(sd_path, sizeof sd_path, SD_LRDB "/%.200s", name);
    FILE* out = NULL;
    if (R_SUCCEEDED(rc)) {
        out = fopen(sd_path, "wb");
        if (!out) rc = MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }
    u64 done = 0;
    while (R_SUCCEEDED(rc) && size >= 0 && done < (u64)size) {
        u64 want = (u64)size - done;
        if (want > MAX_FILE) want = MAX_FILE;
        u64 got = 0;
        rc = fsFileRead(&file, (s64)done, g_scratch, want, 0, &got);
        if (R_FAILED(rc)) break;
        if (!got || fwrite(g_scratch, 1, got, out) != got) {
            rc = MAKERESULT(Module_Libnx, LibnxError_BadInput);
            break;
        }
        done += got;
    }
    if (out) { fflush(out); fclose(out); }
    fsFileClose(&file);
    *bytes = done;
    return rc;
}

static Result do_dump(char* report, size_t cap) {
    Result rc = mount_save(53, PROBE_SAVE_ID);
    if (R_FAILED(rc)) {
        snprintf(report, cap, "lrdb 8000000000000045\n  mount (read-only) 0x%x\n  nothing written", rc);
        return rc;
    }
    mkdir(SD_LRDB, 0777);
    char listing[500] = "";
    size_t used = 0;
    int files = 0, dirs = 0, failed = 0;
    u64 bytes = 0;
    FsDir dir = {};
    Result open = fsFsOpenDirectory(&g_fs, "/", FsDirOpenMode_ReadFiles | FsDirOpenMode_ReadDirs, &dir);
    if (R_SUCCEEDED(open)) {
        FsDirectoryEntry entry[32];
        s64 total = 0;
        open = fsDirRead(&dir, &total, 32, entry);
        const s64 read = total < 32 ? total : 32;
        for (s64 i = 0; R_SUCCEEDED(open) && i < read; i++) {
            if (entry[i].type == FsDirEntryType_Dir) {
                dirs++;
                if (used < sizeof listing - 48)
                    used += snprintf(listing + used, sizeof listing - used, "\n  dir %s", entry[i].name);
                continue;
            }
            u64 one = 0;
            if (R_SUCCEEDED(dump_one(entry[i].name, &one))) {
                files++; bytes += one;
                if (used < sizeof listing - 64)
                    used += snprintf(listing + used, sizeof listing - used, "\n  %s %llu B",
                        entry[i].name, (unsigned long long)one);
            } else {
                failed++;
            }
        }
        fsDirClose(&dir);
    }
    unmount_save();
    snprintf(report, cap, "lrdb -> " SD_LRDB "\n  files %d  dirs %d  failed %d\n  %llu B%s",
        files, dirs, failed, (unsigned long long)bytes, listing);
    return failed ? MAKERESULT(Module_Libnx, LibnxError_BadInput) : 0;
}

typedef enum { ModeVerify, ModeApply, ModeRestore, ModeProbe, ModeDump } Mode;

// One line per action: which mode, the result code, and the report flattened to
// a single line so the probe's 0xe02-or-0 answer can be read from SD later.
// The path is independent of SD_DIR because that directory is optional and may
// not exist; a failed append is returned so the caller can show it.
static Result log_action(Mode mode, Result rc, const char* body) {
    static const char* const names[] = {"verify", "apply", "restore", "probe-lrdb", "dump-lrdb"};
    char line[700];
    size_t used = snprintf(line, sizeof line, "%s rc=0x%x", names[mode], rc);
    for (const char* src = body; src && *src && used < sizeof line - 2; src++)
        line[used++] = (*src == '\n') ? ' ' : *src;
    line[used++] = '\n';
    line[used] = 0;
    mkdir("sdmc:/kaihen", 0777);
    mkdir(SD_LOG_DIR, 0777);
    return sd_append(SD_LOG, line, used);
}

static void draw(Mode mode, const char* title, const char* body, Result rc) {
    consoleClear();
    printf("  kaiHEN Blacklist Deployer\n");
    printf("  =========================\n\n");
    printf("   %s Verify cache\n", mode == ModeVerify ? ">" : " ");
    printf("   %s Apply from SD\n", mode == ModeApply ? ">" : " ");
    printf("   %s Restore backup\n", mode == ModeRestore ? ">" : " ");
    printf("   %s Probe lrdb (read-only)\n", mode == ModeProbe ? ">" : " ");
    printf("   %s Dump lrdb to SD\n\n", mode == ModeDump ? ">" : " ");
    printf("  D-pad select   A run   B/+ exit\n\n");
    printf("  save 8000000000010005 (bcat cache)\n");
    printf("  SD   %s\n\n", SD_PROPOSED);
    if (title) printf("  %s\n", title);
    if (body) {
        char copy[900];
        snprintf(copy, sizeof copy, "%s", body);
        for (char* line = strtok(copy, "\n"); line; line = strtok(NULL, "\n"))
            printf("    %s\n", line);
    }
    if (R_FAILED(rc)) printf("\n  result 0x%x\n", rc);
    consoleUpdate(NULL);
}

int main(void) {
    consoleInit(NULL);
    fsdevMountSdmc();
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);

    Result result = open_hen();
    Mode mode = ModeVerify;
    const char* title = NULL;
    static char body[900];
    body[0] = 0;
    draw(mode, title, body, result);

    while (appletMainLoop()) {
        padUpdate(&pad);
        const u64 down = padGetButtonsDown(&pad);
        if (down & (HidNpadButton_Plus | HidNpadButton_B)) break;
        if (down & (HidNpadButton_Up | HidNpadButton_Down)) {
            mode = (down & HidNpadButton_Down)
                ? (Mode)((mode + 1) % 5) : (Mode)((mode + 4) % 5);
            draw(mode, title, body, result);
            continue;
        }
        if (down & HidNpadButton_A) {
            if (!g_hen_ready) result = open_hen();
            body[0] = 0;
            title = "working...";
            draw(mode, title, body, result);
            if (g_hen_ready) {
                if (mode == ModeVerify) { result = do_verify(body, sizeof body); title = "verify"; }
                else if (mode == ModeApply) { result = do_apply(body, sizeof body); title = "apply"; }
                else if (mode == ModeRestore) { result = do_restore(body, sizeof body); title = "restore"; }
                else if (mode == ModeProbe) { result = do_probe(body, sizeof body); title = "probe lrdb"; }
                else { result = do_dump(body, sizeof body); title = "dump lrdb"; }
            } else {
                snprintf(body, sizeof body, "HEN session unavailable");
                title = NULL;
            }
            const Result logged = log_action(mode, result, body);
            if (R_FAILED(logged))
                snprintf(body + strlen(body), sizeof body - strlen(body), "\nlog %s failed: 0x%x", SD_LOG, logged);
            draw(mode, title, body, result);
        }
    }

    unmount_save();
    if (g_hen_ready) serviceClose(&g_hen);
    fsdevUnmountAll();
    consoleExit(NULL);
    return 0;
}
