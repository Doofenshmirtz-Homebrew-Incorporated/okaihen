/* SPDX-License-Identifier: GPL-2.0-only
 * Validated in-process memory bridge for kaiHEN's attach module.
 * Every Read/Write verifies the full [address, address + size) span via
 * svcQueryMemory before touching memory so invalid client requests return
 * BadInput instead of crashing the host game.
 */
#include "mem_bridge.h"

#include <string.h>

#ifdef __SWITCH__
#include <switch/result.h>
#define MEM_BAD_INPUT MAKERESULT(Module_Libnx, LibnxError_BadInput)
#define MEM_TYPE_UNMAPPED MemType_Unmapped
#define MEM_TYPE_IO       MemType_Io
#define MEM_TYPE_RESERVED MemType_Reserved
#define MEM_PERM_R        Perm_R
#define MEM_PERM_RW       Perm_Rw
#define MEM_PERM_X        Perm_X
#else
#define MEM_BAD_INPUT     0x00000201u
#define MEM_TYPE_UNMAPPED 0x0u
#define MEM_TYPE_IO       0x1u
#define MEM_TYPE_RESERVED 0x10u
#define MEM_PERM_R        1u
#define MEM_PERM_RW       3u
#define MEM_PERM_X        4u
#endif

static bool isSafeMemoryType(u32 type) {
    return type != MEM_TYPE_UNMAPPED &&
           type != MEM_TYPE_IO &&
           type != MEM_TYPE_RESERVED;
}

static Result validateSpan(KaihenMemQueryFn query_fn, u64 address, u32 size,
                           u32 required_perm, bool forbid_exec,
                           MemoryInfo* out_info, u32* out_page) {
    if (!query_fn || size == 0 || size > KAIHEN_MEM_DATA_MAX ||
        address > UINT64_MAX - (u64)size)
        return MEM_BAD_INPUT;

    MemoryInfo info;
    memset(&info, 0, sizeof(info));
    u32 page = 0;
    const Result rc = query_fn(&info, &page, address);
    if (out_info) *out_info = info;
    if (out_page) *out_page = page;
    if (rc != 0)
        return rc;

    if (!isSafeMemoryType(info.type))
        return MEM_BAD_INPUT;
    if ((info.perm & required_perm) != required_perm)
        return MEM_BAD_INPUT;
    if (forbid_exec && (info.perm & MEM_PERM_X) != 0)
        return MEM_BAD_INPUT;
    if (address < info.addr || (address - info.addr) + (u64)size > info.size)
        return MEM_BAD_INPUT;
    return 0;
}

void kaihenMemBridgeInit(volatile KaihenMemMailbox* box) {
    if (!box) return;
    box->version = KAIHEN_MEM_VERSION;
    box->flags   = KAIHEN_MEM_FLAG_ACTIVE;
    box->req_seq = 0;
    box->ack_seq = 0;
    box->cmd     = KaihenMemCmd_None;
    box->size    = 0;
    box->address = 0;
    box->result  = 0;
    box->page_info = 0;
    __atomic_store_n(&box->magic, KAIHEN_MEM_MAGIC, __ATOMIC_RELEASE);
}

bool kaihenMemBridgePoll(volatile KaihenMemMailbox* box, KaihenMemQueryFn query_fn) {
    if (!box || !query_fn) return false;
    const u32 req = __atomic_load_n(&box->req_seq, __ATOMIC_ACQUIRE);
    const u32 ack = __atomic_load_n(&box->ack_seq, __ATOMIC_RELAXED);
    if (req == ack)
        return false;

    const u32 cmd  = box->cmd;
    const u32 size = box->size;
    const u64 addr = box->address;
    MemoryInfo info;
    memset(&info, 0, sizeof(info));
    u32 page = 0;
    Result rc = MEM_BAD_INPUT;

    if (cmd == KaihenMemCmd_Query) {
        rc = query_fn(&info, &page, addr);
    } else if (cmd == KaihenMemCmd_Read) {
        rc = validateSpan(query_fn, addr, size, MEM_PERM_R, false, &info, &page);
        if (rc == 0) {
            const u8* src = (const u8*)(uintptr_t)addr;
            for (u32 i = 0; i < size; i++)
                box->data[i] = src[i];
        }
    } else if (cmd == KaihenMemCmd_Write) {
        rc = validateSpan(query_fn, addr, size, MEM_PERM_RW, true, &info, &page);
        if (rc == 0) {
            u8* dst = (u8*)(uintptr_t)addr;
            for (u32 i = 0; i < size; i++)
                dst[i] = box->data[i];
        }
    }

    box->result    = rc;
    box->page_info = page;
    /* Copy MemoryInfo field-by-field to keep volatile semantics clean. */
    box->mem_info.addr            = info.addr;
    box->mem_info.size            = info.size;
    box->mem_info.type            = info.type;
    box->mem_info.attr            = info.attr;
    box->mem_info.perm            = info.perm;
    box->mem_info.device_refcount = info.device_refcount;
    box->mem_info.ipc_refcount    = info.ipc_refcount;
    box->mem_info.padding         = info.padding;
    __atomic_store_n(&box->ack_seq, req, __ATOMIC_RELEASE);
    return true;
}
