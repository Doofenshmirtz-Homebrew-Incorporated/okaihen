/* SPDX-License-Identifier: ISC
 * Copyright 2026 kaiHEN contributors
 *
 * Shared in-process memory bridge mailbox (HKMEM001) published inside
 * kaiHEN's attach module (.data at offset 0x200, right after HKCPULD1 and
 * HKFPS001). Enables ro:dmnt clients to safely query, read, and write
 * game heap and alias memory that svcMapProcessMemory cannot map directly.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __SWITCH__
#include <switch/types.h>
#include <switch/kernel/svc.h>
#else
#ifndef KAIHEN_HOST_TEST_MEMINFO
#define KAIHEN_HOST_TEST_MEMINFO
typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint32_t Result;
typedef struct {
    u64 addr;
    u64 size;
    u32 type;
    u32 attr;
    u32 perm;
    u32 device_refcount;
    u32 ipc_refcount;
    u32 padding;
} MemoryInfo;
#endif
#endif

#define KAIHEN_MEM_MAGIC     0x3130304D454D4B48ull /* "HKMEM001" */
#define KAIHEN_MEM_VERSION   1u
#define KAIHEN_MEM_OFFSET    0x200u
#define KAIHEN_MEM_DATA_MAX  0xD00u /* 3328 bytes per chunk */

#define KAIHEN_MEM_FLAG_ACTIVE (1u << 0)

typedef enum {
    KaihenMemCmd_None  = 0,
    KaihenMemCmd_Query = 1, /* svcQueryMemory(address) -> mem_info, page_info */
    KaihenMemCmd_Read  = 2, /* validated copy [address, address+size) -> data */
    KaihenMemCmd_Write = 3, /* validated copy data -> [address, address+size) */
} KaihenMemCmd;

typedef struct {
    u64 magic;                   /* +0x00: KAIHEN_MEM_MAGIC */
    u32 version;                 /* +0x08: KAIHEN_MEM_VERSION */
    u32 flags;                   /* +0x0C: KAIHEN_MEM_FLAG_* */
    u32 req_seq;                 /* +0x10: client increments after filling cmd/addr/size/data */
    u32 ack_seq;                 /* +0x14: attach sets ack_seq = req_seq when done */
    u32 cmd;                     /* +0x18: KaihenMemCmd */
    u32 size;                    /* +0x1C: byte count (<= KAIHEN_MEM_DATA_MAX) */
    u64 address;                 /* +0x20: target virtual address in game process */
    Result result;               /* +0x28: 0 on success, error code otherwise */
    u32 page_info;               /* +0x2C: pageinfo from svcQueryMemory */
    MemoryInfo mem_info;         /* +0x30: 40 bytes */
    u8 reserved[0xB0 - 0x58];    /* +0x58..+0xAF: pad to 0xB0 */
    u8 data[KAIHEN_MEM_DATA_MAX];/* +0xB0..+0xDAF */
} KaihenMemMailbox;

#ifdef __cplusplus
static_assert(sizeof(MemoryInfo) == 0x28, "MemoryInfo layout");
static_assert(__builtin_offsetof(KaihenMemMailbox, data) == 0xB0, "KaihenMemMailbox::data offset");
static_assert(sizeof(KaihenMemMailbox) == 0xDB0, "KaihenMemMailbox size");
#else
_Static_assert(sizeof(MemoryInfo) == 0x28, "MemoryInfo layout");
_Static_assert(__builtin_offsetof(KaihenMemMailbox, data) == 0xB0, "KaihenMemMailbox::data offset");
_Static_assert(sizeof(KaihenMemMailbox) == 0xDB0, "KaihenMemMailbox size");
#endif
