// SPDX-License-Identifier: MIT
// redirect-manager: configures L-held launch redirects for installed
// titles. It scans /backups/<name> for dumped titles (base/program/0/exefs
// or updates/<id>/program/0/exefs, newest update preferred), packs the
// ExeFS into /kaihen/redirects/<title id>/exefs.nsp and writes
// /kaihen/redirects.cfg, one "<title id> <package>" line per enabled
// image. The title id comes from the dump's own main.npdm (ACI0). HEN
// reads the file when a launch is armed and swaps the title's CodeFS for
// the named image; the installed title's own policy still authorizes the
// process. Only the SD card is written here.
//
// Persistence uses raw fsFs calls, mirroring HEN's own SdWriter: stdio
// writes in this environment report success without landing, so the cfg
// and the packed image go through open/create/write/flush/commit with the
// fs result shown on screen when anything fails. Stdio is used only for
// reads (directory scans, stat, NPDM and record reading), which work.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <dirent.h>

#include <switch.h>

#define REDIRECTS_DIR "/kaihen/redirects"
#define PACKAGE_NAME "exefs.nsp"
#define CONFIG_PATH "/kaihen/redirects.cfg"
#define BACKUPS_DIR "/backups"
#define LAST_ARMED_PATH "/kaihen/redirect-last.txt"
#define MAX_ENTRIES 32
#define MAX_UPDATES 64
#define MAX_EXEFS_FILES 24
#define MAX_EXEFS_NAME 64
#define TITLE_LEN 16
#define PACK_CHUNK 0x40000
#define ALIGN 0x20
#define CFG_MAX 0x20000

typedef struct {
    char name[MAX_EXEFS_NAME + 1];
    u64 size;
    u64 offset; // absolute byte offset inside a .nup archive (0 for dir files)
    char path[0x400]; // full path for directory files (empty for .nup files)
} PackFile;

typedef struct {
    char name[0x40];    // /backups/<name> or .nup filename; empty for pre-packed
    char title[TITLE_LEN + 1];
    // The ids this entry is enabled for: ids[0] is the NPDM application id,
    // the rest are native program ids bound with the Y action.
    char ids[4][TITLE_LEN + 1];
    int id_count;
    char exefs[0x400];  // source ExeFS dir, or SD path to .nup when is_nup
    char package[0x400];
    bool is_nup;
    bool packed;
    bool can_pack;
    bool enabled;
} Entry;

static Entry g_entries[MAX_ENTRIES];
static int g_entry_count = 0;
static int g_cursor = 0;
static FsFileSystem g_sd_fs = {};
static bool g_sd_fs_open = false;
static char g_cfg[CFG_MAX];
static char g_read[CFG_MAX];

/// True when the first 16 characters are hex, for cfg line prefixes.
static bool starts_title_hex(const char* text) {
    return strspn(text, "0123456789abcdefABCDEF") >= TITLE_LEN;
}

static bool is_title_hex(const char* text) {
    return strnlen(text, TITLE_LEN + 1) == TITLE_LEN &&
           strspn(text, "0123456789abcdefABCDEF") == TITLE_LEN;
}

static void to_lowercase(char* text) {
    for (; *text; text++)
        if (*text >= 'A' && *text <= 'F')
            *text += 'a' - 'A';
}

static bool file_exists(const char* path) {
    struct stat info = {};
    return stat(path, &info) == 0 && S_ISREG(info.st_mode);
}

static bool dir_exists(const char* path) {
    struct stat info = {};
    return stat(path, &info) == 0 && S_ISDIR(info.st_mode);
}

// ------------------------------------------------------- raw fs persistence

/// Opens the SD card through the fs service, like HEN's own writer. The
/// filesystem is kept open for the whole run and closed on exit.
static bool sd_begin(void) {
    if (g_sd_fs_open)
        return true;
    if (R_FAILED(fsOpenSdCardFileSystem(&g_sd_fs)))
        return false;
    g_sd_fs_open = true;
    return true;
}

/// Creates every parent directory of an SD-root path, ignoring the
/// already-exists case; a real failure surfaces at the file create.
static void sd_make_parents(FsFileSystem* fs, const char* path) {
    char parent[0x400];
    snprintf(parent, sizeof(parent), "%s", path);
    for (char* separator = parent + 1; *separator; separator++) {
        if (*separator != '/')
            continue;
        *separator = '\0';
        fsFsCreateDirectory(fs, parent);
        *separator = '/';
    }
}

/// Writes one file, replacing any previous copy, and commits the SD
/// journal. The commit is what makes the write persist beyond this
/// process; HEN's writer does the same.
static Result sd_write_file(FsFileSystem* fs, const char* path, const char* data,
                            u64 size) {
    FsFile file = {};
    fsFsDeleteFile(fs, path);
    Result rc = fsFsCreateFile(fs, path, (s64)size, 0);
    if (R_FAILED(rc))
        return rc;
    rc = fsFsOpenFile(fs, path, FsOpenMode_Write, &file);
    if (R_FAILED(rc))
        return rc;
    u64 done = 0;
    while (R_SUCCEEDED(rc) && done < size) {
        const u64 wanted = size - done < PACK_CHUNK ? size - done : PACK_CHUNK;
        rc = fsFileWrite(&file, (s64)done, data + done, wanted, FsWriteOption_None);
        if (R_SUCCEEDED(rc))
            done += wanted;
    }
    if (R_SUCCEEDED(rc))
        rc = fsFileFlush(&file);
    fsFileClose(&file);
    if (R_FAILED(rc))
        return rc;
    return fsFsCommit(fs);
}

/// Reads a whole file into a caller-provided buffer. Returns false with
/// *size zero when the file is missing.
static Result sd_read_file(FsFileSystem* fs, const char* path, char* out,
                           size_t capacity, u64* size) {
    *size = 0;
    FsFile file = {};
    Result rc = fsFsOpenFile(fs, path, FsOpenMode_Read, &file);
    if (R_FAILED(rc))
        return rc;
    s64 length = 0;
    rc = fsFileGetSize(&file, &length);
    if (R_SUCCEEDED(rc) && length >= 0 && (u64)length < capacity) {
        u64 read = 0;
        rc = fsFileRead(&file, 0, out, (u64)length, FsReadOption_None, &read);
        if (R_SUCCEEDED(rc)) {
            out[read] = '\0';
            *size = read;
        }
    } else if (R_SUCCEEDED(rc)) {
        rc = MAKERESULT(1, 3); // too large
    }
    fsFileClose(&file);
    return rc;
}

// ------------------------------------------------------------------- entries

/// The application id from a dump's main.npdm: the u64 after the ACI0
/// section header. Both base and update NPDMs carry the application id.
static bool read_npdm_title(const char* exefs_dir, char* title_out) {
    char path[0x420];
    snprintf(path, sizeof(path), "%s/main.npdm", exefs_dir);
    FILE* file = fopen(path, "rb");
    if (!file)
        return false;
    unsigned char buffer[0x1000];
    const size_t length = fread(buffer, 1, sizeof(buffer), file);
    fclose(file);
    for (size_t index = 0; index + 0x18 <= length; index++) {
        if (memcmp(buffer + index, "ACI0", 4) != 0)
            continue;
        uint64_t id = 0;
        memcpy(&id, buffer + index + 0x10, sizeof(id));
        if (id) {
            snprintf(title_out, TITLE_LEN + 1, "%016llx", (unsigned long long)id);
            return true;
        }
    }
    return false;
}

static bool has_exefs_main(const char* dir) {
    char main_path[0x500];
    const int written = snprintf(main_path, sizeof(main_path), "%s/main", dir);
    return written > 0 && (size_t)written < sizeof(main_path) && file_exists(main_path);
}

static bool try_exefs_candidate(const char* candidate, char* out, size_t capacity) {
    const size_t len = strlen(candidate);
    if (len == 0 || len + 1 > capacity || !has_exefs_main(candidate))
        return false;
    memcpy(out, candidate, len + 1);
    return true;
}

/// Newest updates/<id>/(program/0/)exefs with a main, else base/(program/0/)exefs,
/// else direct exefs. Mirrors kaihen's pack_redirect.py.
static bool find_exefs(const char* backup, char* out, size_t capacity) {
    char names[MAX_UPDATES][0x20];
    uint64_t ids[MAX_UPDATES] = {};
    int count = 0;
    if (dir_exists(backup)) {
        char updates[0x140];
        snprintf(updates, sizeof(updates), "%s/updates", backup);
        if (dir_exists(updates)) {
            DIR* directory = opendir(updates);
            if (directory) {
                struct dirent* item;
                while ((item = readdir(directory)) && count < MAX_UPDATES) {
                    const size_t length = strnlen(item->d_name, sizeof(names[0]) - 1);
                    if (!length)
                        continue;
                    bool digits = true;
                    for (size_t index = 0; index < length; index++)
                        if (item->d_name[index] < '0' || item->d_name[index] > '9')
                            digits = false;
                    if (!digits)
                        continue;
                    uint64_t id = 0;
                    for (size_t index = 0; index < length; index++)
                        id = id * 10 + (uint64_t)(item->d_name[index] - '0');
                    snprintf(names[count], sizeof(names[0]), "%s", item->d_name);
                    ids[count] = id;
                    count++;
                }
                closedir(directory);
            }
        }
    }
    // Selection sort, newest update id first.
    for (int pass = 0; pass < count; pass++) {
        int best = pass;
        for (int scan = pass + 1; scan < count; scan++)
            if (ids[scan] > ids[best])
                best = scan;
        if (best == pass)
            continue;
        char name[sizeof(names[0])];
        memcpy(name, names[pass], sizeof(name));
        memcpy(names[pass], names[best], sizeof(name));
        memcpy(names[best], name, sizeof(name));
        const uint64_t id = ids[pass];
        ids[pass] = ids[best];
        ids[best] = id;
    }
    char candidate[0x500];
    for (int index = 0; index < count; index++) {
        snprintf(candidate, sizeof(candidate), "%s/updates/%s/program/0/exefs", backup, names[index]);
        if (try_exefs_candidate(candidate, out, capacity))
            return true;
        snprintf(candidate, sizeof(candidate), "%s/updates/%s/exefs", backup, names[index]);
        if (try_exefs_candidate(candidate, out, capacity))
            return true;
    }
    snprintf(candidate, sizeof(candidate), "%s/base/program/0/exefs", backup);
    if (try_exefs_candidate(candidate, out, capacity))
        return true;
    snprintf(candidate, sizeof(candidate), "%s/base/exefs", backup);
    if (try_exefs_candidate(candidate, out, capacity))
        return true;
    snprintf(candidate, sizeof(candidate), "%s/exefs", backup);
    if (try_exefs_candidate(candidate, out, capacity))
        return true;
    return try_exefs_candidate(backup, out, capacity);
}

// ----------------------------------------------------------------- the cfg

static void attach_id(Entry* entry, const char* id) {
    if (!starts_title_hex(id))
        return;
    for (int index = 0; index < entry->id_count; index++)
        if (strncmp(entry->ids[index], id, TITLE_LEN) == 0)
            return;
    if (entry->id_count >= (int)(sizeof(entry->ids) / sizeof(entry->ids[0])))
        return;
    memcpy(entry->ids[entry->id_count], id, TITLE_LEN);
    entry->ids[entry->id_count][TITLE_LEN] = '\0';
    to_lowercase(entry->ids[entry->id_count]);
    entry->id_count++;
}

/// Reads the cfg from the SD card: every line "id /package" enables the
/// entry owning that package and records which id spellings it is bound
/// to. Missing file: nothing enabled. Unreadable file: reported in the
/// status, nothing enabled.
static Result load_config(void) {
    for (int index = 0; index < g_entry_count; index++)
        g_entries[index].enabled = false;
    if (!sd_begin())
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    u64 size = 0;
    const Result rc = sd_read_file(&g_sd_fs, CONFIG_PATH, g_read, sizeof(g_read), &size);
    if (R_FAILED(rc))
        return rc == 0x202 ? 0 : rc; // a missing file simply has no entries
    for (char* line = strtok(g_read, "\n"); line; line = strtok(nullptr, "\n")) {
        size_t length = strlen(line);
        while (length && (line[length - 1] == '\r'))
            line[--length] = '\0';
        if (length < TITLE_LEN + 2 || line[TITLE_LEN] != ' ')
            continue;
        const char* package = line + TITLE_LEN + 1;
        for (int index = 0; index < g_entry_count; index++) {
            if (strcmp(package, g_entries[index].package) == 0) {
                attach_id(&g_entries[index], line);
                g_entries[index].enabled = true;
                break;
            }
        }
    }
    return 0;
}

/// Lines the cfg actually contains on disk, read back so the screen
/// itself proves whether writes persist.
static Result count_cfg_lines(int* count) {
    *count = -1;
    if (!sd_begin())
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    u64 size = 0;
    const Result rc = sd_read_file(&g_sd_fs, CONFIG_PATH, g_read, sizeof(g_read), &size);
    if (R_FAILED(rc)) {
        *count = rc == 0x202 ? 0 : -1; // missing file: zero entries
        return rc == 0x202 ? 0 : rc;
    }
    int lines = 0;
    for (u64 index = 0; index < size; index++)
        if (g_read[index] == '\n')
            lines++;
    *count = lines;
    return 0;
}

static Result save_config(void) {
    if (!sd_begin())
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    u64 offset = 0;
    for (int index = 0; index < g_entry_count; index++) {
        if (!g_entries[index].enabled)
            continue;
        for (int id = 0; id < g_entries[index].id_count; id++) {
            const int written = snprintf(g_cfg + offset, sizeof(g_cfg) - offset,
                                         "%s %s\n", g_entries[index].ids[id],
                                         g_entries[index].package);
            if (written < 0 || (u64)written >= sizeof(g_cfg) - offset)
                return MAKERESULT(1, 3);
            offset += (u64)written;
        }
    }
    return sd_write_file(&g_sd_fs, CONFIG_PATH, g_cfg, offset);
}

/// HEN's record of the last armed launch, written at every swap decision.
/// Its "title=" field is the live program id spelling the console uses.
static bool parse_last_armed(char* out) {
    FILE* file = fopen(LAST_ARMED_PATH, "rb");
    if (!file)
        return false;
    char text[0x120];
    const size_t length = fread(text, 1, sizeof(text) - 1, file);
    fclose(file);
    text[length] = '\0';
    const char* at = strstr(text, "title=");
    if (!at)
        return false;
    if (strspn(at + 6, "0123456789abcdefABCDEF") < TITLE_LEN)
        return false;
    memcpy(out, at + 6, TITLE_LEN);
    out[TITLE_LEN] = '\0';
    to_lowercase(out);
    return true;
}

static int find_entry(const char* title) {
    for (int index = 0; index < g_entry_count; index++)
        if (strcmp(g_entries[index].title, title) == 0)
            return index;
    return -1;
}

static void add_or_update(const char* title, const char* name, const char* exefs, bool is_nup) {
    int index = find_entry(title);
    Entry* entry;
    if (index < 0) {
        if (g_entry_count >= MAX_ENTRIES)
            return;
        entry = &g_entries[g_entry_count++];
        memset(entry, 0, sizeof(*entry));
        snprintf(entry->title, sizeof(entry->title), "%s", title);
        memcpy(entry->ids[0], entry->title, TITLE_LEN + 1);
        entry->id_count = 1;
        char package[0x400];
        const int written = snprintf(package, sizeof(package), "%s/%s/" PACKAGE_NAME,
                                     REDIRECTS_DIR, entry->title);
        if (written < 0 || (size_t)written >= sizeof(package)) {
            g_entry_count--;
            return;
        }
        memcpy(entry->package, package, (size_t)written + 1);
        entry->packed = file_exists(entry->package);
    } else {
        entry = &g_entries[index];
    }
    if (name)
        snprintf(entry->name, sizeof(entry->name), "%s", name);
    if (exefs) {
        snprintf(entry->exefs, sizeof(entry->exefs), "%s", exefs);
        entry->is_nup = is_nup;
        entry->can_pack = true;
    }
}

static bool has_nup_extension(const char* name) {
    const size_t len = strlen(name);
    if (len < 5)
        return false;
    const char* ext = name + len - 4;
    return ext[0] == '.' &&
           (ext[1] == 'n' || ext[1] == 'N') &&
           (ext[2] == 'u' || ext[2] == 'U') &&
           (ext[3] == 'p' || ext[3] == 'P');
}

static bool read_u32_le(const unsigned char* buf, size_t off, u32* out) {
    memcpy(out, buf + off, sizeof(*out));
    return true;
}

static bool read_u64_le(const unsigned char* buf, size_t off, u64* out) {
    memcpy(out, buf + off, sizeof(*out));
    return true;
}

static bool fs_read_exact(FsFile* file, u64 offset, void* out, u64 size) {
    u64 got = 0;
    const Result rc = fsFileRead(file, (s64)offset, out, size, FsReadOption_None, &got);
    return R_SUCCEEDED(rc) && got == size;
}

static bool parse_npdm_buffer_title(const unsigned char* buffer, size_t length, char* title_out) {
    for (size_t index = 0; index + 0x18 <= length; index++) {
        if (memcmp(buffer + index, "ACI0", 4) != 0)
            continue;
        uint64_t id = 0;
        memcpy(&id, buffer + index + 0x10, sizeof(id));
        if (id) {
            snprintf(title_out, TITLE_LEN + 1, "%016llx", (unsigned long long)id);
            return true;
        }
    }
    return false;
}

/// Parses a NUP\x01 archive's TOC\x01 via raw FsFile (native 64-bit offsets,
/// safe for >4 GiB archives) and extracts its exefs/ file entries and title id.
static bool nup_read_exefs(FsFileSystem* fs, const char* nup_path, char* title_out,
                           PackFile* files_out, unsigned* count_out) {
    if (count_out)
        *count_out = 0;
    FsFile file = {};
    if (R_FAILED(fsFsOpenFile(fs, nup_path, FsOpenMode_Read, &file)))
        return false;

    bool ok = false;
    unsigned char hdr[0x80];
    unsigned char toc_hdr[0x68];
    if (!fs_read_exact(&file, 0, hdr, sizeof(hdr)) || memcmp(hdr, "NUP\x01", 4) != 0)
        goto done;

    u64 toc_off = 0, toc_size = 0;
    read_u64_le(hdr, 0x08, &toc_off);
    read_u64_le(hdr, 0x10, &toc_size);
    if (toc_size < sizeof(toc_hdr) + 24)
        goto done;

    if (!fs_read_exact(&file, toc_off, toc_hdr, sizeof(toc_hdr)) ||
        memcmp(toc_hdr, "TOC\x01", 4) != 0)
        goto done;

    u64 dir_count = 0, file_count = 0, str_off = 0, str_size = 0, toc_title_id = 0;
    read_u64_le(toc_hdr, 0x08, &dir_count);
    read_u64_le(toc_hdr, 0x10, &file_count);
    read_u64_le(toc_hdr, 0x18, &str_off);
    read_u64_le(toc_hdr, 0x20, &str_size);
    read_u64_le(toc_hdr, 0x30, &toc_title_id);
    if (dir_count < 2 || file_count < 2 || str_off > toc_size || str_size > toc_size - str_off)
        goto done;

    const u64 dir_base = toc_off + 0x68;
    const u64 file_base = dir_base + dir_count * 24;
    const u64 total_children = dir_count + file_count - 1;
    if (total_children * 4 > str_off)
        goto done;
    const u64 child_base = toc_off + str_off - total_children * 4;
    const u64 str_base = toc_off + str_off;
    if (child_base < file_base + file_count * 80)
        goto done;

    unsigned char root_dir[24];
    if (!fs_read_exact(&file, dir_base, root_dir, sizeof(root_dir)))
        goto done;
    u32 root_first = 0, root_count = 0;
    read_u32_le(root_dir, 16, &root_first);
    read_u32_le(root_dir, 20, &root_count);

    bool found_exefs = false;
    u32 exefs_first = 0, exefs_count = 0;
    const u32 max_root_scan = root_count < 64 ? root_count : 64;
    for (u32 i = 0; i < max_root_scan; i++) {
        u32 node_idx = 0;
        if (!fs_read_exact(&file, child_base + (u64)(root_first + i) * 4, &node_idx, 4))
            break;
        if (node_idx >= dir_count)
            continue;
        unsigned char d[24];
        if (!fs_read_exact(&file, dir_base + (u64)node_idx * 24, d, sizeof(d)))
            continue;
        u32 name_off = 0, name_len = 0;
        read_u32_le(d, 8, &name_off);
        read_u32_le(d, 12, &name_len);
        if (name_len != 5 || (u64)name_off + 5 > str_size)
            continue;
        char dname[6] = {};
        if (!fs_read_exact(&file, str_base + name_off, dname, 5))
            continue;
        if (memcmp(dname, "exefs", 5) == 0) {
            read_u32_le(d, 16, &exefs_first);
            read_u32_le(d, 20, &exefs_count);
            found_exefs = true;
            break;
        }
    }
    if (!found_exefs || exefs_count < 2)
        goto done;

    unsigned count = 0;
    bool has_main = false, has_npdm = false;
    u64 npdm_off = 0, npdm_size = 0;
    for (u32 i = 0; i < exefs_count && count < MAX_EXEFS_FILES; i++) {
        u32 node_idx = 0;
        if (!fs_read_exact(&file, child_base + (u64)(exefs_first + i) * 4, &node_idx, 4))
            break;
        if (node_idx < dir_count || node_idx >= dir_count + file_count)
            continue;
        const u64 fidx = node_idx - dir_count;
        unsigned char fentry[32];
        if (!fs_read_exact(&file, file_base + fidx * 80, fentry, sizeof(fentry)))
            continue;
        u32 name_off = 0, name_len = 0;
        u64 fsize = 0, foff = 0;
        read_u32_le(fentry, 8, &name_off);
        read_u32_le(fentry, 12, &name_len);
        read_u64_le(fentry, 16, &fsize);
        read_u64_le(fentry, 24, &foff);
        if (name_len == 0 || name_len > MAX_EXEFS_NAME || (u64)name_off + name_len > str_size)
            continue;
        char fname[MAX_EXEFS_NAME + 1] = {};
        if (!fs_read_exact(&file, str_base + name_off, fname, name_len))
            continue;
        fname[name_len] = '\0';
        if (strcmp(fname, "main") == 0)
            has_main = true;
        if (strcmp(fname, "main.npdm") == 0) {
            has_npdm = true;
            npdm_off = foff;
            npdm_size = fsize;
        }
        if (files_out) {
            memset(&files_out[count], 0, sizeof(files_out[count]));
            memcpy(files_out[count].name, fname, name_len + 1);
            files_out[count].size = fsize;
            files_out[count].offset = foff;
        }
        count++;
    }
    if (!has_main || !has_npdm)
        goto done;

    if (title_out) {
        bool got_title = false;
        if (npdm_size > 0) {
            unsigned char npdm_buf[0x1000];
            const u64 to_read = npdm_size < sizeof(npdm_buf) ? npdm_size : sizeof(npdm_buf);
            if (fs_read_exact(&file, npdm_off, npdm_buf, to_read))
                got_title = parse_npdm_buffer_title(npdm_buf, (size_t)to_read, title_out);
        }
        if (!got_title && toc_title_id != 0) {
            snprintf(title_out, TITLE_LEN + 1, "%016llx", (unsigned long long)toc_title_id);
            got_title = true;
        }
        if (!got_title)
            goto done;
        to_lowercase(title_out);
    }
    if (count_out)
        *count_out = count;
    ok = true;

done:
    fsFileClose(&file);
    return ok;
}

static void scan_prepacked(void) {
    DIR* directory = opendir(REDIRECTS_DIR);
    if (!directory)
        return;
    struct dirent* item;
    while ((item = readdir(directory))) {
        if (!is_title_hex(item->d_name))
            continue;
        char title[TITLE_LEN + 1];
        snprintf(title, sizeof(title), "%s", item->d_name);
        to_lowercase(title);
        char package[0x400];
        snprintf(package, sizeof(package), "%s/%s/" PACKAGE_NAME, REDIRECTS_DIR,
                  item->d_name);
        if (file_exists(package))
            add_or_update(title, nullptr, nullptr, false);
    }
    closedir(directory);
}

static void scan_backups(void) {
    DIR* directory = opendir(BACKUPS_DIR);
    if (!directory)
        return;
    struct dirent* item;
    while ((item = readdir(directory))) {
        const size_t length = strnlen(item->d_name, 0x3f);
        if (!length || length >= 0x3f)
            continue;
        char backup[0x100];
        snprintf(backup, sizeof(backup), "%s/%s", BACKUPS_DIR, item->d_name);
        if (!dir_exists(backup))
            continue;
        char exefs[0x400];
        if (!find_exefs(backup, exefs, sizeof(exefs)))
            continue;
        char title[TITLE_LEN + 1];
        if (!read_npdm_title(exefs, title))
            continue;
        to_lowercase(title);
        add_or_update(title, item->d_name, exefs, false);
    }
    closedir(directory);
}

static void scan_nup_dir(const char* dir_path) {
    if (!sd_begin())
        return;
    DIR* directory = opendir(dir_path);
    if (!directory)
        return;
    struct dirent* item;
    while ((item = readdir(directory))) {
        if (!has_nup_extension(item->d_name))
            continue;
        char full[0x400];
        if (strcmp(dir_path, "/") == 0)
            snprintf(full, sizeof(full), "/%s", item->d_name);
        else
            snprintf(full, sizeof(full), "%s/%s", dir_path, item->d_name);
        char title[TITLE_LEN + 1];
        if (!nup_read_exefs(&g_sd_fs, full, title, nullptr, nullptr))
            continue;
        char label[0x40];
        snprintf(label, sizeof(label), "%.38s", item->d_name);
        add_or_update(title, label, full, true);
    }
    closedir(directory);
}

static void scan_nups(void) {
    static const char* const dirs[] = {"/nup", "/NUX", "/backups", "/backups/nup", "/backups/NUX", "/"};
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        scan_nup_dir(dirs[i]);
}

static void scan_all(void) {
    g_entry_count = 0;
    scan_prepacked();
    scan_backups();
    scan_nups();
    load_config();
    if (g_cursor >= g_entry_count)
        g_cursor = 0;
}

// --------------------------------------------------------------------- pack

static unsigned exefs_rank(const char* name) {
    if (strcmp(name, "rtld") == 0)
        return 0;
    if (strcmp(name, "main") == 0)
        return 1;
    if (strncmp(name, "subsdk", 6) == 0 && name[6] != '\0') {
        bool digits = true;
        for (const char* p = name + 6; *p; p++)
            if (*p < '0' || *p > '9')
                digits = false;
        if (digits)
            return 2;
    }
    if (strcmp(name, "sdk") == 0)
        return 3;
    if (strcmp(name, "main.npdm") == 0)
        return 5;
    return 4;
}

static bool exefs_before(const char* a, const char* b) {
    const unsigned ra = exefs_rank(a);
    const unsigned rb = exefs_rank(b);
    if (ra != rb)
        return ra < rb;
    if (ra == 2) {
        unsigned long na = 0, nb = 0;
        for (const char* p = a + 6; *p; p++)
            na = na * 10 + (unsigned long)(*p - '0');
        for (const char* p = b + 6; *p; p++)
            nb = nb * 10 + (unsigned long)(*p - '0');
        if (na != nb)
            return na < nb;
    }
    return strcmp(a, b) < 0;
}

/// Packs all ExeFS files (from a dump dir or directly from a .nup archive) as
/// a PFS0 image aligned to 0x20, written through raw fsFs with a commit.
static Result pack_entry(Entry* entry) {
    if (!sd_begin())
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);

    static PackFile files[MAX_EXEFS_FILES];
    unsigned count = 0;

    if (entry->is_nup) {
        if (!nup_read_exefs(&g_sd_fs, entry->exefs, nullptr, files, &count))
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    } else {
        DIR* dir = opendir(entry->exefs);
        if (!dir)
            return MAKERESULT(Module_Libnx, LibnxError_NotFound);
        struct dirent* item;
        while ((item = readdir(dir)) && count < MAX_EXEFS_FILES) {
            if (item->d_name[0] == '.')
                continue;
            const size_t nlen = strlen(item->d_name);
            if (nlen == 0 || nlen > MAX_EXEFS_NAME)
                continue;
            char full[0x400];
            snprintf(full, sizeof(full), "%s/%s", entry->exefs, item->d_name);
            struct stat info = {};
            if (stat(full, &info) != 0 || !S_ISREG(info.st_mode))
                continue;
            memset(&files[count], 0, sizeof(files[count]));
            memcpy(files[count].name, item->d_name, nlen + 1);
            files[count].size = (u64)info.st_size;
            snprintf(files[count].path, sizeof(files[count].path), "%s", full);
            count++;
        }
        closedir(dir);
    }

    if (count < 2)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);

    // Insertion sort into Loader's canonical order: rtld, main, subsdk*, sdk, ..., main.npdm.
    for (unsigned i = 1; i < count; i++) {
        PackFile key = files[i];
        unsigned j = i;
        while (j > 0 && exefs_before(key.name, files[j - 1].name)) {
            files[j] = files[j - 1];
            j--;
        }
        files[j] = key;
    }

    sd_make_parents(&g_sd_fs, entry->package);

    static unsigned char name_table[MAX_EXEFS_FILES * (MAX_EXEFS_NAME + 1)];
    u32 name_size = 0;
    for (unsigned index = 0; index < count; index++) {
        const size_t length = strlen(files[index].name) + 1;
        memcpy(name_table + name_size, files[index].name, length);
        name_size += (u32)length;
    }
    const u32 header_size = 16 + 24 * count;
    const u64 data_base = header_size + name_size;
    const u64 first_offset = ((data_base + ALIGN - 1) & ~(u64)(ALIGN - 1)) - data_base;

    static unsigned char header[16 + 24 * MAX_EXEFS_FILES];
    memset(header, 0, header_size);
    memcpy(header, "PFS0", 4);
    const u32 count_u32 = count;
    memcpy(header + 4, &count_u32, sizeof(count_u32));
    memcpy(header + 8, &name_size, sizeof(name_size));

    u64 offset = first_offset;
    u32 name_offset = 0;
    for (unsigned index = 0; index < count; index++) {
        unsigned char* slot = header + 16 + 24 * index;
        memcpy(slot + 0, &offset, sizeof(offset));
        memcpy(slot + 8, &files[index].size, sizeof(files[index].size));
        memcpy(slot + 16, &name_offset, sizeof(name_offset));
        name_offset += (u32)strlen(files[index].name) + 1;
        offset += (files[index].size + ALIGN - 1) & ~(u64)(ALIGN - 1);
    }
    u64 total = data_base + first_offset;
    for (unsigned index = 0; index < count; index++)
        total += (files[index].size + ALIGN - 1) & ~(u64)(ALIGN - 1);

    FsFile nup_src = {};
    bool nup_open = false;
    if (entry->is_nup) {
        const Result open_rc = fsFsOpenFile(&g_sd_fs, entry->exefs, FsOpenMode_Read, &nup_src);
        if (R_FAILED(open_rc))
            return open_rc;
        nup_open = true;
    }

    FsFile file = {};
    fsFsDeleteFile(&g_sd_fs, entry->package);
    Result rc = fsFsCreateFile(&g_sd_fs, entry->package, (s64)total, 0);
    if (R_FAILED(rc)) {
        if (nup_open)
            fsFileClose(&nup_src);
        return rc;
    }
    rc = fsFsOpenFile(&g_sd_fs, entry->package, FsOpenMode_Write, &file);
    if (R_FAILED(rc)) {
        if (nup_open)
            fsFileClose(&nup_src);
        return rc;
    }

    u64 done = 0;
    static const unsigned char padding[ALIGN] = {};
    if (R_SUCCEEDED(rc))
        rc = fsFileWrite(&file, (s64)done, header, header_size, FsWriteOption_None);
    if (R_SUCCEEDED(rc))
        done += header_size;
    if (R_SUCCEEDED(rc))
        rc = fsFileWrite(&file, (s64)done, name_table, name_size, FsWriteOption_None);
    if (R_SUCCEEDED(rc))
        done += name_size;
    if (R_SUCCEEDED(rc) && first_offset)
        rc = fsFileWrite(&file, (s64)done, padding, first_offset, FsWriteOption_None);
    if (R_SUCCEEDED(rc))
        done += first_offset;

    static unsigned char buffer[PACK_CHUNK];
    for (unsigned index = 0; R_SUCCEEDED(rc) && index < count; index++) {
        FILE* source = nullptr;
        if (!entry->is_nup) {
            source = fopen(files[index].path, "rb");
            if (!source) {
                rc = MAKERESULT(Module_Libnx, LibnxError_NotFound);
                break;
            }
        }
        u64 copied = 0;
        while (R_SUCCEEDED(rc) && copied < files[index].size) {
            const u64 wanted = files[index].size - copied < sizeof(buffer)
                                   ? files[index].size - copied
                                   : sizeof(buffer);
            if (entry->is_nup) {
                u64 got = 0;
                rc = fsFileRead(&nup_src, (s64)(files[index].offset + copied), buffer, wanted,
                                FsReadOption_None, &got);
                if (R_SUCCEEDED(rc) && got != wanted)
                    rc = MAKERESULT(Module_Libnx, LibnxError_NotFound);
            } else {
                const size_t got = fread(buffer, 1, wanted, source);
                if (got != wanted)
                    rc = MAKERESULT(Module_Libnx, LibnxError_NotFound);
            }
            if (R_SUCCEEDED(rc))
                rc = fsFileWrite(&file, (s64)(done + copied), buffer, wanted,
                                 FsWriteOption_None);
            if (R_SUCCEEDED(rc))
                copied += wanted;
        }
        if (source)
            fclose(source);
        if (R_SUCCEEDED(rc) && copied == files[index].size) {
            const u64 pad = ((files[index].size + ALIGN - 1) & ~(u64)(ALIGN - 1)) - files[index].size;
            if (pad)
                rc = fsFileWrite(&file, (s64)(done + files[index].size), padding, pad,
                                 FsWriteOption_None);
            done += (files[index].size + ALIGN - 1) & ~(u64)(ALIGN - 1);
        }
    }
    if (nup_open)
        fsFileClose(&nup_src);
    if (R_SUCCEEDED(rc))
        rc = fsFileFlush(&file);
    fsFileClose(&file);
    if (R_FAILED(rc))
        return rc;
    return fsFsCommit(&g_sd_fs);
}

// ----------------------------------------------------------------------- ui

static void draw(const char* status) {
    consoleClear();
    printf("  kaiHEN Redirect Manager\n");
    printf("  =======================\n\n");
    if (g_entry_count == 0) {
        printf("  No images, .nup files, or backups found.\n\n");
        printf("  Put a .nup file in /nup, /NUX, /backups, or /,\n");
        printf("  a dump in " BACKUPS_DIR "/<name> (base/program/0/exefs),\n");
        printf("  or a packed image in " REDIRECTS_DIR "/<title id>/.\n\n");
    } else {
        for (int index = 0; index < g_entry_count; index++) {
            const Entry* entry = &g_entries[index];
            printf("  %s %s %s%-10s %s", index == g_cursor ? ">" : " ",
                   entry->enabled ? "[x]" : "[ ]",
                   entry->is_nup ? "[NUP] " : "",
                   entry->name[0] ? entry->name : "image", entry->title);
            for (int id = 1; id < entry->id_count; id++)
                printf(" +%s", entry->ids[id]);
            if (entry->packed) {
                struct stat info = {};
                if (stat(entry->package, &info) == 0)
                    printf("  %lluB", (unsigned long long)info.st_size);
            } else {
                printf("  (not packed)");
            }
            printf("\n");
        }
        printf("\n  Hold L while opening the title to launch the image.\n");
        printf("  Hold R for hbmenu as before.\n");
    }
    int lines = -1;
    const Result count_rc = count_cfg_lines(&lines);
    if (lines > 0)
        printf("\n  cfg on SD: %d line%s", lines, lines == 1 ? "" : "s");
    else if (lines == 0)
        printf("\n  cfg on SD: empty");
    else
        printf("\n  cfg on SD: unreadable 0x%x", count_rc);
    printf("\n  Up/Down select   A pack (dump entries)   ZR on/off\n");
    printf("  Y bind last armed   X rescan   B/+ exit\n\n");
    if (status && status[0])
        printf("  %s\n", status);
    consoleUpdate(nullptr);
}

int main(void) {
    consoleInit(nullptr);
    fsdevMountSdmc();
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);

    char status[0x100] = {};
    scan_all();
    draw(status);

    while (appletMainLoop()) {
        padUpdate(&pad);
        const u64 down = padGetButtonsDown(&pad);

        if (down & (HidNpadButton_Plus | HidNpadButton_B))
            break;

        if (down & (HidNpadButton_Up | HidNpadButton_Down)) {
            if (g_entry_count > 0) {
                g_cursor += (down & HidNpadButton_Down) ? 1 : -1;
                if (g_cursor < 0)
                    g_cursor = g_entry_count - 1;
                if (g_cursor >= g_entry_count)
                    g_cursor = 0;
            }
            draw(status);
            continue;
        }

        if (down & HidNpadButton_X) {
            scan_all();
            snprintf(status, sizeof(status), "rescanned");
            draw(status);
            continue;
        }

        if (down & HidNpadButton_Y && g_entry_count > 0) {
            Entry* entry = &g_entries[g_cursor];
            char last[TITLE_LEN + 1];
            if (!parse_last_armed(last)) {
                snprintf(status, sizeof(status), "no armed launch recorded yet");
            } else if (strncmp(last, entry->title, TITLE_LEN) == 0) {
                snprintf(status, sizeof(status), "last armed id is the npdm id; nothing to bind");
            } else {
                // Bind the observed native program id to this entry and
                // enable it. R-arm the target game right before this.
                attach_id(entry, last);
                entry->enabled = true;
                const Result rc = save_config();
                if (R_FAILED(rc))
                    snprintf(status, sizeof(status), "could not write 0x%x", rc);
                else
                    snprintf(status, sizeof(status), "bound + enabled %s", last);
            }
            draw(status);
            continue;
        }

        if (down & HidNpadButton_ZR && g_entry_count > 0) {
            Entry* entry = &g_entries[g_cursor];
            entry->enabled = !entry->enabled;
            const Result rc = save_config();
            if (R_FAILED(rc))
                snprintf(status, sizeof(status), "could not write 0x%x", rc);
            else
                snprintf(status, sizeof(status), "%s",
                         entry->enabled ? "enabled" : "disabled");
            draw(status);
            continue;
        }

        if (down & HidNpadButton_A && g_entry_count > 0) {
            Entry* entry = &g_entries[g_cursor];
            if (entry->can_pack) {
                // A always packs a dump-backed entry, overwriting whatever
                // image is in place (a canary, or an older pack); a canary
                // occupying the path must not block the real dump.
                const Result rc = pack_entry(entry);
                if (R_FAILED(rc)) {
                    snprintf(status, sizeof(status), "pack failed 0x%x", rc);
                } else {
                    entry->packed = true;
                    entry->enabled = true;
                    const Result save_rc = save_config();
                    if (R_FAILED(save_rc))
                        snprintf(status, sizeof(status), "packed, cfg write failed 0x%x",
                                 save_rc);
                    else
                        snprintf(status, sizeof(status), "packed and enabled %s",
                                 entry->title);
                }
            } else {
                // A bare image with no dump behind it: toggle instead.
                entry->enabled = !entry->enabled;
                const Result rc = save_config();
                if (R_FAILED(rc))
                    snprintf(status, sizeof(status), "could not write 0x%x", rc);
                else
                    snprintf(status, sizeof(status), "%s",
                             entry->enabled ? "enabled" : "disabled");
            }
            draw(status);
        }
    }

    if (g_sd_fs_open) {
        fsFsClose(&g_sd_fs);
        g_sd_fs_open = false;
    }
    fsdevUnmountDevice("sdmc");
    consoleExit(nullptr);
    return 0;
}
