/* SPDX-License-Identifier: GPL-2.0-only
 * Host unit tests for attach/source/mem_bridge.c (HKMEM001).
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "mem_bridge.h"

static uint8_t g_heap_buf[4096];
static uint8_t g_ro_buf[256];
static uint8_t g_rx_buf[256];

static Result mock_query(MemoryInfo* out_info, u32* out_page, u64 addr) {
    memset(out_info, 0, sizeof(*out_info));
    *out_page = 0;

    const u64 heap_base = (u64)(uintptr_t)g_heap_buf;
    const u64 ro_base   = (u64)(uintptr_t)g_ro_buf;
    const u64 rx_base   = (u64)(uintptr_t)g_rx_buf;

    if (addr >= heap_base && addr < heap_base + sizeof(g_heap_buf)) {
        out_info->addr = heap_base;
        out_info->size = sizeof(g_heap_buf);
        out_info->type = 5; /* MemType_Heap */
        out_info->perm = 3; /* Perm_Rw */
        return 0;
    }
    if (addr >= ro_base && addr < ro_base + sizeof(g_ro_buf)) {
        out_info->addr = ro_base;
        out_info->size = sizeof(g_ro_buf);
        out_info->type = 3; /* MemType_CodeStatic */
        out_info->perm = 1; /* Perm_R */
        return 0;
    }
    if (addr >= rx_base && addr < rx_base + sizeof(g_rx_buf)) {
        out_info->addr = rx_base;
        out_info->size = sizeof(g_rx_buf);
        out_info->type = 3;
        out_info->perm = 7; /* Perm_Rwx (must reject Write) */
        return 0;
    }
    if (addr == 0x17000000ull) {
        out_info->addr = 0x17000000ull;
        out_info->size = 0x1000;
        out_info->type = 1; /* MemType_Io (must reject) */
        out_info->perm = 3;
        return 0;
    }
    out_info->addr = addr & ~0xfffull;
    out_info->size = 0x1000;
    out_info->type = 0; /* MemType_Unmapped */
    out_info->perm = 0;
    return 0;
}

int main(void) {
    KaihenMemMailbox box;
    memset(&box, 0, sizeof(box));
    kaihenMemBridgeInit(&box);
    assert(box.magic == KAIHEN_MEM_MAGIC);
    assert(box.version == KAIHEN_MEM_VERSION);
    assert(box.flags == KAIHEN_MEM_FLAG_ACTIVE);
    assert(!kaihenMemBridgePoll(&box, mock_query));

    /* 1. Valid heap Read */
    for (size_t i = 0; i < sizeof(g_heap_buf); i++)
        g_heap_buf[i] = (uint8_t)(i * 3 + 7);
    box.cmd     = KaihenMemCmd_Read;
    box.address = (u64)(uintptr_t)(g_heap_buf + 64);
    box.size    = 256;
    box.req_seq = 1;
    assert(kaihenMemBridgePoll(&box, mock_query));
    assert(box.ack_seq == 1 && box.result == 0);
    assert(box.mem_info.type == 5 && box.mem_info.perm == 3);
    assert(memcmp(box.data, g_heap_buf + 64, 256) == 0);

    /* 2. Valid heap Write */
    memset(box.data, 0xA5, 128);
    box.cmd     = KaihenMemCmd_Write;
    box.address = (u64)(uintptr_t)(g_heap_buf + 128);
    box.size    = 128;
    box.req_seq = 2;
    assert(kaihenMemBridgePoll(&box, mock_query));
    assert(box.ack_seq == 2 && box.result == 0);
    for (size_t i = 0; i < 128; i++)
        assert(g_heap_buf[128 + i] == 0xA5);

    /* 3. Cross-region overflow rejected */
    box.cmd     = KaihenMemCmd_Read;
    box.address = (u64)(uintptr_t)(g_heap_buf + sizeof(g_heap_buf) - 16);
    box.size    = 32;
    box.req_seq = 3;
    assert(kaihenMemBridgePoll(&box, mock_query));
    assert(box.ack_seq == 3 && box.result != 0);

    /* 4. Unmapped & IO rejected */
    box.cmd     = KaihenMemCmd_Read;
    box.address = 0x17000000ull;
    box.size    = 4;
    box.req_seq = 4;
    assert(kaihenMemBridgePoll(&box, mock_query));
    assert(box.ack_seq == 4 && box.result != 0);

    box.address = 0xdead0000ull;
    box.req_seq = 5;
    assert(kaihenMemBridgePoll(&box, mock_query));
    assert(box.ack_seq == 5 && box.result != 0);

    /* 5. Read-only and executable writes rejected */
    box.cmd     = KaihenMemCmd_Write;
    box.address = (u64)(uintptr_t)g_ro_buf;
    box.size    = 4;
    box.req_seq = 6;
    assert(kaihenMemBridgePoll(&box, mock_query));
    assert(box.ack_seq == 6 && box.result != 0);

    box.address = (u64)(uintptr_t)g_rx_buf;
    box.req_seq = 7;
    assert(kaihenMemBridgePoll(&box, mock_query));
    assert(box.ack_seq == 7 && box.result != 0);

    /* 6. Query on unmapped succeeds and returns MemType_Unmapped */
    box.cmd     = KaihenMemCmd_Query;
    box.address = 0xdead0000ull;
    box.size    = 0;
    box.req_seq = 8;
    assert(kaihenMemBridgePoll(&box, mock_query));
    assert(box.ack_seq == 8 && box.result == 0 && box.mem_info.type == 0);

    /* 7. Oversize & zero-size rejected */
    box.cmd     = KaihenMemCmd_Read;
    box.address = (u64)(uintptr_t)g_heap_buf;
    box.size    = KAIHEN_MEM_DATA_MAX + 1;
    box.req_seq = 9;
    assert(kaihenMemBridgePoll(&box, mock_query));
    assert(box.ack_seq == 9 && box.result != 0);

    puts("attach mem_bridge test: PASS");
    return 0;
}
