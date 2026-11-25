// SPDX-License-Identifier: MIT
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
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
    volatile int locked;
} NupSpinLock;

static inline void nupSpinInit(NupSpinLock* l) {
    __atomic_store_n(&l->locked, 0, __ATOMIC_RELAXED);
}

static inline void nupSpinLock(NupSpinLock* l) {
    while (__atomic_exchange_n(&l->locked, 1, __ATOMIC_ACQUIRE))
        svcSleepThread(1000000ULL);
}

static inline void nupSpinUnlock(NupSpinLock* l) {
    __atomic_store_n(&l->locked, 0, __ATOMIC_RELEASE);
}

// TLS-safe raw FS IPC helpers (safe to call from game-created nn::os threads
// that do not have libnx ThreadVars / __aarch64_read_tp initialized).
static inline Result nupRawFileRead(FsFile* f, s64 offset, void* dst, u64 size, u64* out_read) {
    const struct {
        u32 option;
        u32 pad;
        s64 offset;
        u64 size;
    } in = { FsReadOption_None, 0, offset, size };
    return serviceDispatchInOut(&f->s, 0, in, *out_read,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out | SfBufferAttr_HipcMapTransferAllowsNonSecure },
        .buffers = { { dst, size } });
}

static inline Result nupRawFileWrite(FsFile* f, s64 offset, const void* src, u64 size, u32 option) {
    const struct {
        u32 option;
        u32 pad;
        s64 offset;
        u64 size;
    } in = { option, 0, offset, size };
    return serviceDispatchIn(&f->s, 1, in,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In | SfBufferAttr_HipcMapTransferAllowsNonSecure },
        .buffers = { { src, size } });
}

static inline Result nupRawFsCommit(FsFileSystem* fs) {
    return serviceDispatch(&fs->s, 10);
}

static inline Result nupRawFsGetEntryType(FsFileSystem* fs, const char* path, u32* out_type) {
    char pbuf[FS_MAX_PATH];
    memset(pbuf, 0, sizeof(pbuf));
    strncpy(pbuf, path, sizeof(pbuf) - 1);
    return serviceDispatchOut(&fs->s, 7, *out_type,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_In },
        .buffers = { { pbuf, FS_MAX_PATH } });
}

static inline Result nupRawFsOpenFile(FsFileSystem* fs, const char* path, u32 mode, FsFile* out) {
    char pbuf[FS_MAX_PATH];
    memset(pbuf, 0, sizeof(pbuf));
    strncpy(pbuf, path, sizeof(pbuf) - 1);
    return serviceDispatchIn(&fs->s, 8, mode,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_In },
        .buffers = { { pbuf, FS_MAX_PATH } },
        .out_num_objects = 1,
        .out_objects = &out->s);
}

static inline Result nupRawFsOpenDir(FsFileSystem* fs, const char* path, u32 mode, FsDir* out) {
    char pbuf[FS_MAX_PATH];
    memset(pbuf, 0, sizeof(pbuf));
    strncpy(pbuf, path, sizeof(pbuf) - 1);
    return serviceDispatchIn(&fs->s, 9, mode,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_In },
        .buffers = { { pbuf, FS_MAX_PATH } },
        .out_num_objects = 1,
        .out_objects = &out->s);
}

static inline Result nupRawFileGetSize(FsFile* f, s64* out_size) {
    return serviceDispatchOut(&f->s, 4, *out_size);
}

static inline Result nupRawDirRead(FsDir* d, s64* out_cnt, FsDirectoryEntry* buf, u64 max_cnt) {
    return serviceDispatchOut(&d->s, 0, *out_cnt,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
        .buffers = { { buf, max_cnt * sizeof(FsDirectoryEntry) } });
}

static inline Result nupRawDirGetEntryCount(FsDir* d, s64* out_cnt) {
    return serviceDispatchOut(&d->s, 1, *out_cnt);
}

typedef struct {
    bool is_raw;
    FsFileSystem* raw_sd;
    char raw_root[0x300];

    FsFile file;
    bool open;
    NupSpinLock io_lock;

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
bool nupProbeRaw(FsFileSystem* sd, const char* dir_path, u64* out_title_id,
                 NupFileInfo* out_exefs, u32* out_exefs_count);
Result nupOpenFull(NupArchive* nup, FsFileSystem* sd, const char* path);
Result nupOpenRaw(NupArchive* nup, FsFileSystem* sd, const char* dir_path);
void nupClose(NupArchive* nup);
bool nupLookupRomfs(const NupArchive* nup, const char* rel_path,
                    bool* out_is_dir, u32* out_idx);
Result nupReadFile(NupArchive* nup, u32 file_idx, s64 offset, void* dst,
                   size_t size, size_t* out_read);
Result nupReadRaw(NupArchive* nup, u64 offset, void* dst, size_t size);
Result nupReadExefs(NupArchive* nup, const NupFileInfo* fi, u64 offset, void* dst, size_t size);
void nupFormatRawRomPath(const NupArchive* nup, const char* rel_path, char* out, size_t out_sz);
