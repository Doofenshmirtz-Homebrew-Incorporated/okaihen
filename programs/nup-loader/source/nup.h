// SPDX-License-Identifier: MIT
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <switch.h>

#define NUP_MAX_EXEFS_FILES 24
#define NUP_MAX_NAME 64

typedef struct {
    char name[NUP_MAX_NAME + 1];
    u64 size;
    u64 offset;
} NupFileInfo;

typedef struct {
    u32 u0;
    u32 u1;
    u32 name_off;
    u32 name_len;
    u32 first_child;
    u32 child_count;
} NupDirEntry;

typedef struct {
    u32 u0;
    u32 u1;
    u32 name_off;
    u32 name_len;
    u64 size;
    u64 data_off;
    u64 size2;
    u8 sha256[32];
    u64 reserved;
} NupFileEntry;

typedef struct {
    FsFile file;
    bool open;
    Mutex io_lock;

    u64 toc_off;
    u64 toc_size;
    u64 dir_count;
    u64 file_count;
    u64 str_off;
    u64 str_size;
    u64 title_id;

    u8* toc_buf;
    const NupDirEntry* dirs;
    const NupFileEntry* files;
    const u32* children;
    const char* strings;
    u32 romfs_dir_idx;
    bool has_romfs;
} NupArchive;

bool nupProbe(FsFileSystem* sd, const char* path, u64* out_title_id,
              NupFileInfo* out_exefs, u32* out_exefs_count);
Result nupOpenFull(NupArchive* nup, FsFileSystem* sd, const char* path);
void nupClose(NupArchive* nup);
bool nupLookupRomfs(const NupArchive* nup, const char* rel_path,
                    bool* out_is_dir, u32* out_idx);
Result nupReadFile(NupArchive* nup, u32 file_idx, s64 offset, void* dst,
                   size_t size, size_t* out_read);
Result nupReadRaw(NupArchive* nup, u64 offset, void* dst, size_t size);
