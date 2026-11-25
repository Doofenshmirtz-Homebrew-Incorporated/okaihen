// SPDX-License-Identifier: MIT
#include "nup.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool read_exact(FsFile* file, u64 offset, void* out, size_t size) {
    u64 done = 0;
    while (done < size) {
        const size_t chunk = (size - done) > 0x400000 ? 0x400000 : (size - done);
        u64 got = 0;
        const Result rc = nupRawFileRead(file, (s64)(offset + done),
                                         (u8*)out + done, chunk, &got);
        if (R_FAILED(rc) || got != chunk)
            return false;
        done += got;
    }
    return true;
}

static bool parse_npdm_title(const u8* buf, size_t len, u64* out_id) {
    for (size_t i = 0; i + 0x18 <= len; i++) {
        if (memcmp(buf + i, "ACI0", 4) != 0)
            continue;
        u64 id = 0;
        memcpy(&id, buf + i + 0x10, sizeof(id));
        if (id != 0) {
            *out_id = id;
            return true;
        }
    }
    return false;
}

bool nupProbe(FsFileSystem* sd, const char* path, u64* out_title_id,
              NupFileInfo* out_exefs, u32* out_exefs_count) {
    if (out_exefs_count)
        *out_exefs_count = 0;
    FsFile file = {};
    if (R_FAILED(fsFsOpenFile(sd, path, FsOpenMode_Read, &file)))
        return false;

    bool ok = false;
    u8 hdr[0x80];
    u8 toc_hdr[0x68];
    if (!read_exact(&file, 0, hdr, sizeof(hdr)) || memcmp(hdr, "NUP\x01", 4) != 0)
        goto done;

    u64 toc_off = 0, toc_size = 0;
    memcpy(&toc_off, hdr + 0x08, 8);
    memcpy(&toc_size, hdr + 0x10, 8);
    if (toc_size < sizeof(toc_hdr) + sizeof(NupDirEntry))
        goto done;

    if (!read_exact(&file, toc_off, toc_hdr, sizeof(toc_hdr)) ||
        memcmp(toc_hdr, "TOC\x01", 4) != 0)
        goto done;

    u64 dir_count = 0, file_count = 0, str_off = 0, str_size = 0, toc_title = 0;
    memcpy(&dir_count, toc_hdr + 0x08, 8);
    memcpy(&file_count, toc_hdr + 0x10, 8);
    memcpy(&str_off, toc_hdr + 0x18, 8);
    memcpy(&str_size, toc_hdr + 0x20, 8);
    memcpy(&toc_title, toc_hdr + 0x30, 8);
    if (dir_count < 2 || file_count < 2 || str_off > toc_size || str_size > toc_size - str_off)
        goto done;

    const u64 dir_base = toc_off + 0x68;
    const u64 file_base = dir_base + dir_count * sizeof(NupDirEntry);
    const u64 total_children = dir_count + file_count - 1;
    if (total_children * 4 > str_off)
        goto done;
    const u64 child_base = toc_off + str_off - total_children * 4;
    const u64 str_base = toc_off + str_off;
    if (child_base < file_base + file_count * sizeof(NupFileEntry))
        goto done;

    NupDirEntry root = {};
    if (!read_exact(&file, dir_base, &root, sizeof(root)))
        goto done;

    bool found_exefs = false;
    NupDirEntry exefs_dir = {};
    const u32 scan = root.child_count < 64 ? root.child_count : 64;
    for (u32 i = 0; i < scan; i++) {
        u32 node = 0;
        if (!read_exact(&file, child_base + (u64)(root.first_child + i) * 4, &node, 4))
            break;
        if (node >= dir_count)
            continue;
        NupDirEntry d = {};
        if (!read_exact(&file, dir_base + (u64)node * sizeof(NupDirEntry), &d, sizeof(d)))
            continue;
        if (d.name_len == 5 && (u64)d.name_off + 5 <= str_size) {
            char name[5];
            if (read_exact(&file, str_base + d.name_off, name, 5) &&
                memcmp(name, "exefs", 5) == 0) {
                exefs_dir = d;
                found_exefs = true;
                break;
            }
        }
    }
    if (!found_exefs || exefs_dir.child_count < 2)
        goto done;

    u32 count = 0;
    bool has_main = false;
    u64 npdm_off = 0, npdm_size = 0;
    for (u32 i = 0; i < exefs_dir.child_count && count < NUP_MAX_EXEFS_FILES; i++) {
        u32 node = 0;
        if (!read_exact(&file, child_base + (u64)(exefs_dir.first_child + i) * 4, &node, 4))
            break;
        if (node < dir_count || node >= dir_count + file_count)
            continue;
        NupFileEntry fe = {};
        if (!read_exact(&file, file_base + (u64)(node - dir_count) * sizeof(NupFileEntry),
                        &fe, sizeof(fe)))
            continue;
        if (fe.name_len == 0 || fe.name_len > NUP_MAX_NAME ||
            (u64)fe.name_off + fe.name_len > str_size)
            continue;
        char fname[NUP_MAX_NAME + 1] = {};
        if (!read_exact(&file, str_base + fe.name_off, fname, fe.name_len))
            continue;
        fname[fe.name_len] = '\0';
        if (strcmp(fname, "main") == 0)
            has_main = true;
        if (strcmp(fname, "main.npdm") == 0) {
            npdm_off = fe.data_off;
            npdm_size = fe.size;
        }
        if (out_exefs) {
            memset(&out_exefs[count], 0, sizeof(out_exefs[count]));
            memcpy(out_exefs[count].name, fname, fe.name_len + 1);
            out_exefs[count].size = fe.size;
            out_exefs[count].offset = fe.data_off;
        }
        count++;
    }
    if (!has_main)
        goto done;

    if (out_title_id) {
        u64 tid = 0;
        if (npdm_size > 0) {
            u8 npdm[0x1000];
            const size_t n = npdm_size < sizeof(npdm) ? (size_t)npdm_size : sizeof(npdm);
            if (read_exact(&file, npdm_off, npdm, n))
                parse_npdm_title(npdm, n, &tid);
        }
        *out_title_id = tid ? tid : toc_title;
    }
    if (out_exefs_count)
        *out_exefs_count = count;
    ok = true;

done:
    fsFileClose(&file);
    return ok;
}

Result nupOpenFull(NupArchive* nup, FsFileSystem* sd, const char* path) {
    memset(nup, 0, sizeof(*nup));
    nupSpinInit(&nup->io_lock);

    Result rc = fsFsOpenFile(sd, path, FsOpenMode_Read, &nup->file);
    if (R_FAILED(rc))
        return rc;
    nup->open = true;

    u8 hdr[0x80];
    if (!read_exact(&nup->file, 0, hdr, sizeof(hdr)) || memcmp(hdr, "NUP\x01", 4) != 0) {
        nupClose(nup);
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    memcpy(&nup->toc_off, hdr + 0x08, 8);
    memcpy(&nup->toc_size, hdr + 0x10, 8);
    if (nup->toc_size < 0x80 || nup->toc_size > 0x10000000ull) {
        nupClose(nup);
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    nup->toc_buf = (u8*)malloc((size_t)nup->toc_size);
    if (!nup->toc_buf) {
        nupClose(nup);
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }
    if (!read_exact(&nup->file, nup->toc_off, nup->toc_buf, (size_t)nup->toc_size) ||
        memcmp(nup->toc_buf, "TOC\x01", 4) != 0) {
        nupClose(nup);
        return MAKERESULT(Module_Libnx, LibnxError_IoError);
    }

    memcpy(&nup->dir_count, nup->toc_buf + 0x08, 8);
    memcpy(&nup->file_count, nup->toc_buf + 0x10, 8);
    memcpy(&nup->str_off, nup->toc_buf + 0x18, 8);
    memcpy(&nup->str_size, nup->toc_buf + 0x20, 8);
    memcpy(&nup->title_id, nup->toc_buf + 0x30, 8);

    const u64 file_rel = 0x68 + nup->dir_count * sizeof(NupDirEntry);
    const u64 total_children = nup->dir_count + nup->file_count - 1;
    if (nup->dir_count < 2 || nup->str_off > nup->toc_size ||
        nup->str_size > nup->toc_size - nup->str_off ||
        total_children * 4 > nup->str_off ||
        nup->str_off - total_children * 4 < file_rel + nup->file_count * sizeof(NupFileEntry)) {
        nupClose(nup);
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    nup->dirs = (const NupDirEntry*)(nup->toc_buf + 0x68);
    nup->files = (const NupFileEntry*)(nup->toc_buf + file_rel);
    nup->children = (const u32*)(nup->toc_buf + (nup->str_off - total_children * 4));
    nup->strings = (const char*)(nup->toc_buf + nup->str_off);

    const NupDirEntry* root = &nup->dirs[0];
    for (u32 i = 0; i < root->child_count; i++) {
        const u32 node = nup->children[root->first_child + i];
        if (node >= nup->dir_count)
            continue;
        const NupDirEntry* d = &nup->dirs[node];
        if (d->name_len == 5 && memcmp(nup->strings + d->name_off, "romfs", 5) == 0) {
            nup->romfs_dir_idx = node;
            nup->has_romfs = true;
            break;
        }
    }
    return 0;
}

void nupClose(NupArchive* nup) {
    if (nup->toc_buf) {
        free(nup->toc_buf);
        nup->toc_buf = NULL;
    }
    if (nup->open) {
        fsFileClose(&nup->file);
        nup->open = false;
    }
}

bool nupLookupRomfs(const NupArchive* nup, const char* rel_path,
                    bool* out_is_dir, u32* out_idx) {
    if (!nup || !nup->has_romfs || !rel_path)
        return false;

    const char* p = rel_path;
    while (*p == '/')
        p++;

    u32 cur_dir = nup->romfs_dir_idx;
    if (*p == '\0') {
        *out_is_dir = true;
        *out_idx = cur_dir;
        return true;
    }

    while (*p) {
        const char* slash = strchr(p, '/');
        const size_t comp_len = slash ? (size_t)(slash - p) : strlen(p);
        if (comp_len == 0) {
            p = slash + 1;
            continue;
        }
        const bool last = (!slash || slash[1] == '\0');
        const NupDirEntry* d = &nup->dirs[cur_dir];
        bool matched = false;
        for (u32 i = 0; i < d->child_count; i++) {
            const u32 node = nup->children[d->first_child + i];
            if (node < nup->dir_count) {
                const NupDirEntry* cd = &nup->dirs[node];
                if (cd->name_len == comp_len &&
                    memcmp(nup->strings + cd->name_off, p, comp_len) == 0) {
                    if (last) {
                        *out_is_dir = true;
                        *out_idx = node;
                        return true;
                    }
                    cur_dir = node;
                    matched = true;
                    break;
                }
            } else if (node < nup->dir_count + nup->file_count) {
                const u32 fidx = (u32)(node - nup->dir_count);
                const NupFileEntry* cf = &nup->files[fidx];
                if (cf->name_len == comp_len &&
                    memcmp(nup->strings + cf->name_off, p, comp_len) == 0) {
                    if (last) {
                        *out_is_dir = false;
                        *out_idx = fidx;
                        return true;
                    }
                    return false;
                }
            }
        }
        if (!matched)
            return false;
        p = slash + 1;
        while (*p == '/')
            p++;
    }
    *out_is_dir = true;
    *out_idx = cur_dir;
    return true;
}

Result nupReadFile(NupArchive* nup, u32 file_idx, s64 offset, void* dst,
                   size_t size, size_t* out_read) {
    if (out_read)
        *out_read = 0;
    if (!nup || !nup->open || file_idx >= nup->file_count || offset < 0)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);

    const NupFileEntry* fe = &nup->files[file_idx];
    if ((u64)offset >= fe->size || size == 0)
        return 0;

    u64 avail = fe->size - (u64)offset;
    u64 wanted = (u64)size < avail ? (u64)size : avail;

    nupSpinLock(&nup->io_lock);
    u64 total = 0;
    Result rc = 0;
    while (total < wanted) {
        u64 chunk = wanted - total;
        if (chunk > 0x400000)
            chunk = 0x400000;
        u64 got = 0;
        rc = nupRawFileRead(&nup->file, (s64)(fe->data_off + (u64)offset + total),
                            (u8*)dst + total, chunk, &got);
        if (R_FAILED(rc))
            break;
        total += got;
        if (got < chunk)
            break;
    }
    nupSpinUnlock(&nup->io_lock);

    if (out_read)
        *out_read = (size_t)total;
    return rc;
}

Result nupReadRaw(NupArchive* nup, u64 offset, void* dst, size_t size) {
    if (!nup || !nup->open)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    nupSpinLock(&nup->io_lock);
    const bool ok = read_exact(&nup->file, offset, dst, size);
    nupSpinUnlock(&nup->io_lock);
    return ok ? 0 : MAKERESULT(Module_Libnx, LibnxError_IoError);
}

bool nupProbeRaw(FsFileSystem* sd, const char* dir_path, u64* out_title_id,
                 NupFileInfo* out_exefs, u32* out_exefs_count) {
    if (out_exefs_count)
        *out_exefs_count = 0;
    if (!sd || !dir_path || !dir_path[0])
        return false;

    char exefs_dir[FS_MAX_PATH];
    snprintf(exefs_dir, sizeof(exefs_dir), "%s/exefs", dir_path);

    FsDir dir = {};
    if (R_FAILED(nupRawFsOpenDir(sd, exefs_dir, FsDirOpenMode_ReadFiles, &dir)))
        return false;

    bool has_main = false;
    u32 count = 0;
    u64 tid = 0;
    FsDirectoryEntry entries[32];
    while (count < NUP_MAX_EXEFS_FILES) {
        s64 got = 0;
        if (R_FAILED(nupRawDirRead(&dir, &got, entries, 32)) || got <= 0)
            break;
        for (s64 i = 0; i < got && count < NUP_MAX_EXEFS_FILES; i++) {
            const char* name = entries[i].name;
            if (!name[0] || strlen(name) > NUP_MAX_NAME)
                continue;
            if (strcmp(name, "main") == 0)
                has_main = true;
            if (strcmp(name, "main.npdm") == 0 && out_title_id) {
                char npdm_path[FS_MAX_PATH];
                snprintf(npdm_path, sizeof(npdm_path), "%s/exefs/main.npdm", dir_path);
                FsFile nf = {};
                if (R_SUCCEEDED(nupRawFsOpenFile(sd, npdm_path, FsOpenMode_Read, &nf))) {
                    u8 npdm[0x1000];
                    u64 rd = 0;
                    if (R_SUCCEEDED(nupRawFileRead(&nf, 0, npdm, sizeof(npdm), &rd)) && rd > 0)
                        parse_npdm_title(npdm, (size_t)rd, &tid);
                    serviceClose(&nf.s);
                }
            }
            if (out_exefs) {
                memset(&out_exefs[count], 0, sizeof(out_exefs[count]));
                snprintf(out_exefs[count].name, sizeof(out_exefs[count].name), "%s", name);
                out_exefs[count].size = (u64)entries[i].file_size;
                out_exefs[count].offset = 0;
            }
            count++;
        }
    }
    serviceClose(&dir.s);

    if (!has_main)
        return false;
    if (out_title_id)
        *out_title_id = tid;
    if (out_exefs_count)
        *out_exefs_count = count;
    return true;
}

Result nupOpenRaw(NupArchive* nup, FsFileSystem* sd, const char* dir_path) {
    memset(nup, 0, sizeof(*nup));
    nupSpinInit(&nup->io_lock);
    nup->is_raw = true;
    nup->raw_sd = sd;
    nup->open = true;
    snprintf(nup->raw_root, sizeof(nup->raw_root), "%s", dir_path);

    char romfs_dir[FS_MAX_PATH];
    snprintf(romfs_dir, sizeof(romfs_dir), "%s/romfs", dir_path);
    u32 etype = 0;
    nup->has_romfs = R_SUCCEEDED(nupRawFsGetEntryType(sd, romfs_dir, &etype)) && etype == 0;
    return 0;
}

Result nupReadExefs(NupArchive* nup, const NupFileInfo* fi, u64 offset, void* dst, size_t size) {
    if (!nup || !fi)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (!nup->is_raw)
        return nupReadRaw(nup, fi->offset + offset, dst, size);

    char fpath[FS_MAX_PATH];
    snprintf(fpath, sizeof(fpath), "%s/exefs/%s", nup->raw_root, fi->name);
    FsFile f = {};
    Result rc = nupRawFsOpenFile(nup->raw_sd, fpath, FsOpenMode_Read, &f);
    if (R_FAILED(rc))
        return rc;
    const bool ok = read_exact(&f, offset, dst, size);
    serviceClose(&f.s);
    return ok ? 0 : MAKERESULT(Module_Libnx, LibnxError_IoError);
}

void nupFormatRawRomPath(const NupArchive* nup, const char* rel_path, char* out, size_t out_sz) {
    const char* p = rel_path ? rel_path : "";
    while (*p == '/')
        p++;
    if (*p)
        snprintf(out, out_sz, "%s/romfs/%s", nup->raw_root, p);
    else
        snprintf(out, out_sz, "%s/romfs", nup->raw_root);
    // Strip trailing slashes (Switch FS rejects trailing '/' on non-root paths).
    size_t len = strlen(out);
    while (len > 1 && out[len - 1] == '/')
        out[--len] = '\0';
}
