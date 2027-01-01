// SPDX-License-Identifier: MIT
// Host ASan+UBSan regression test directly including source/standin.h (Bugs 1 & 2).
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t  s32;
typedef int64_t  s64;
typedef u32      Result;
typedef u32      Handle;

#define INVALID_HANDLE ((Handle)0)
#define CMIF_OUT_MAGIC 0x4F434653u /* "SFCO" */

static volatile u32 g_lock = 0;
static volatile u32 g_subsdk_has_vhandles = 0;
static char g_extra_sac[16][16];
static u32  g_extra_sac_count = 0;

static void spin_lock(volatile u32* lk) {
    while (__atomic_exchange_n(lk, 1u, __ATOMIC_ACQUIRE)) {}
}
static void spin_unlock(volatile u32* lk) {
    __atomic_store_n(lk, 0u, __ATOMIC_RELEASE);
}
static void rawSvcSleepThread(s64 ns) { (void)ns; }
static void* s_memset(void* p, int c, size_t n) { return memset(p, c, n); }
static size_t s_strlen(const char* s) { return strlen(s); }
static int s_strcmp(const char* a, const char* b) { return strcmp(a, b); }
static int s_strncmp(const char* a, const char* b, size_t n) { return strncmp(a, b, n); }
static u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
static void wr32(u8* p, u32 v) { memcpy(p, &v, 4); }

#include "../source/standin.h"

int main(void) {
    // 1. Bug 1: bcat:u create + first IPC must NEVER return duplicate handles!
    const Handle h_bcat = standin_create("bcat:u");
    assert(is_stood_handle(h_bcat));

    u8 msg[0x100] = {};
    wr32(msg + 0, 4u);            // CMIF Request
    wr32(msg + 4, 8u);            // raw words
    memcpy(msg + 16, "SFCI", 4);
    wr32(msg + 24, 0u);           // cmd 0
    assert(handle_stood_ipc(msg, h_bcat) == 0u);
    const Handle copy_h = rd32(msg + 12);
    const Handle move_h = rd32(msg + 16);
    assert(is_stood_handle(copy_h) && is_stood_handle(move_h));
    assert(copy_h != h_bcat);
    assert(move_h != h_bcat);
    assert(copy_h != move_h);

    // Next IPC reply on copy_h must also be well-formed (not corrupted by duplicate handle)
    memset(msg, 0, sizeof(msg));
    wr32(msg + 0, 4u);
    wr32(msg + 4, 8u);
    memcpy(msg + 16, "SFCI", 4);
    wr32(msg + 24, 1u);
    assert(handle_stood_ipc(msg, copy_h) == 0u);
    assert(rd32(msg + 12) != copy_h && rd32(msg + 12) != h_bcat && rd32(msg + 12) != move_h);

    // 2. Bug 1: two different stand-in services get distinct handles
    const Handle h_nifm = standin_create("nifm:u");
    assert(is_stood_handle(h_nifm) && h_nifm != h_bcat && h_nifm != copy_h && h_nifm != move_h);

    // 3. Bug 2: opening bcat:u 200 times reuses slot 0 and NEVER exhausts STOOD_MAX!
    Handle prev = h_nifm;
    for (int i = 0; i < 200; i++) {
        const Handle h = standin_create("bcat:u");
        assert(is_stood_handle(h) && h != prev);
        prev = h;
    }
    assert(g_stood_count == 2u);

    // 4. Up to STOOD_MAX (64) distinct denied services all succeed with distinct handles
    for (u32 i = 2; i < STOOD_MAX; i++) {
        char name[9];
        snprintf(name, sizeof(name), "svc%02u:u", i);
        const Handle h = standin_create(name);
        assert(is_stood_handle(h) && h != prev);
        prev = h;
    }
    assert(g_stood_count == STOOD_MAX);

    printf("romfs-subsdk standin_test: PASS (unique handles, slot reuse, %u services)\n", STOOD_MAX);
    return 0;
}
