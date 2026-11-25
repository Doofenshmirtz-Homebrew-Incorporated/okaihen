// SPDX-License-Identifier: MIT
#include <dirent.h>
#include <stdalign.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <switch.h>
#include <kaihen.h>

#include "elf_loader.h"
#include "hooks.h"
#include "log.h"
#include "nup.h"

#define MAX_NUP_ENTRIES 32

// Keep libnx's own heap compact (256 MiB: enough for NUP TOC + NSO staging)
// so ~5.8 GiB remains free for the launched game's heap and GPU/virtual memory.
size_t __nx_heap_size = 0x10000000;

alignas(16) u8 __nx_exception_stack[0x4000];
u64 __nx_exception_stack_size = sizeof(__nx_exception_stack);

typedef struct {
    char label[0x60];
    char path[0x400];
    u64 title_id;
    u32 exefs_count;
    bool is_raw;
} NupEntry;

static NupEntry g_entries[MAX_NUP_ENTRIES];
static int g_entry_count = 0;
static int g_cursor = 0;
static FsFileSystem g_sd = {};
static bool g_sd_open = false;
static NupArchive g_nup = {};
static ModuleSet g_mods = {};

static void fmt_addr_mod(u64 addr, char* out, size_t sz) {
    for (u32 i = 0; i < g_mods.count; i++) {
        const LoadedModule* m = &g_mods.mods[i];
        if (addr >= m->nso_base && addr < m->nso_base + m->total_size) {
            snprintf(out, sz, "%s+0x%llx", m->name, (unsigned long long)(addr - m->nso_base));
            return;
        }
    }
    snprintf(out, sz, "0x%llx", (unsigned long long)addr);
}

void __libnx_exception_handler(ThreadExceptionDump* ctx) {
    char pc_s[64], lr_s[64];
    fmt_addr_mod(ctx->pc.x, pc_s, sizeof(pc_s));
    fmt_addr_mod(ctx->lr.x, lr_s, sizeof(lr_s));
    nupLogf("!!! EXCEPTION: desc=0x%x pc=%s lr=%s sp=0x%llx far=0x%llx esr=0x%x\n",
            ctx->error_desc, pc_s, lr_s,
            (unsigned long long)ctx->sp.x,
            (unsigned long long)ctx->far.x,
            ctx->esr);
    nupLogf("  x0=%016llx x1=%016llx x2=%016llx x3=%016llx\n",
            (unsigned long long)ctx->cpu_gprs[0].x,
            (unsigned long long)ctx->cpu_gprs[1].x,
            (unsigned long long)ctx->cpu_gprs[2].x,
            (unsigned long long)ctx->cpu_gprs[3].x);
    nupLogf("  x4=%016llx x5=%016llx x6=%016llx x7=%016llx\n",
            (unsigned long long)ctx->cpu_gprs[4].x,
            (unsigned long long)ctx->cpu_gprs[5].x,
            (unsigned long long)ctx->cpu_gprs[6].x,
            (unsigned long long)ctx->cpu_gprs[7].x);
    nupLogClose();
}

static bool has_nup_ext(const char* name) {
    const size_t len = strlen(name);
    if (len < 5) return false;
    const char* ext = name + len - 4;
    return ext[0] == '.' &&
           (ext[1] == 'n' || ext[1] == 'N') &&
           (ext[2] == 'u' || ext[2] == 'U') &&
           (ext[3] == 'p' || ext[3] == 'P');
}

static bool already_listed(const char* path) {
    for (int i = 0; i < g_entry_count; i++) {
        if (strcmp(g_entries[i].path, path) == 0)
            return true;
    }
    return false;
}

static void scan_dir(const char* dir_path) {
    DIR* dir = opendir(dir_path);
    if (!dir)
        return;
    struct dirent* item;
    while ((item = readdir(dir)) && g_entry_count < MAX_NUP_ENTRIES) {
        if (item->d_name[0] == '.')
            continue;
        char full[0x400];
        if (strcmp(dir_path, "/") == 0)
            snprintf(full, sizeof(full), "/%s", item->d_name);
        else
            snprintf(full, sizeof(full), "%s/%s", dir_path, item->d_name);
        if (already_listed(full))
            continue;

        u64 tid = 0;
        u32 exefs_cnt = 0;
        bool is_raw = false;
        if (has_nup_ext(item->d_name)) {
            if (!nupProbe(&g_sd, full, &tid, NULL, &exefs_cnt))
                continue;
        } else {
            if (!nupProbeRaw(&g_sd, full, &tid, NULL, &exefs_cnt))
                continue;
            is_raw = true;
        }
        NupEntry* e = &g_entries[g_entry_count++];
        memset(e, 0, sizeof(*e));
        snprintf(e->label, sizeof(e->label), "%.54s", item->d_name);
        snprintf(e->path, sizeof(e->path), "%s", full);
        e->title_id = tid;
        e->exefs_count = exefs_cnt;
        e->is_raw = is_raw;
    }
    closedir(dir);
}

static void scan_all(void) {
    g_entry_count = 0;
    static const char* const dirs[] = {
        "/nup", "/NUX", "/backups", "/backups/nup", "/backups/NUX", "/games", "/"
    };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        scan_dir(dirs[i]);
    if (g_cursor >= g_entry_count)
        g_cursor = 0;
}

static void draw(const char* status) {
    consoleClear();
    printf("  kaiHEN NUP / Raw Game Loader (In-Process)\n");
    printf("  =========================================\n\n");
    if (g_entry_count == 0) {
        printf("  No .nup archives or unpacked game folders found.\n");
        printf("  Place .nup or <folder>/exefs+romfs in /backups, /games, /nup, /NUX, or /.\n\n");
    } else {
        for (int i = 0; i < g_entry_count; i++) {
            const NupEntry* e = &g_entries[i];
            printf("  %s [%s] %016llx  %s (%u exefs)\n",
                   i == g_cursor ? ">" : " ",
                   e->is_raw ? "RAW" : "NUP",
                   (unsigned long long)e->title_id, e->label, e->exefs_count);
        }
        printf("\n");
    }
    printf("  Up/Down select   A Launch   X rescan   B/+ exit\n\n");
    if (status && status[0])
        printf("  %s\n", status);
    consoleUpdate(NULL);
}

static u64 g_abort_holder[8] = {};
static u64 g_sdk_abort_holder[8] = {};
static alignas(16) u8 g_sdk_ex_stack[0x4000];
static alignas(16) u8 g_sdk_ex_info[0x400];

static void on_sdk_user_exception(void* info) {
    const ThreadExceptionDump* ctx = (const ThreadExceptionDump*)info;
    if (!ctx) {
        nupLogf("!!! SDK USER EXCEPTION: info=NULL\n");
        return;
    }
    char pc_s[64], lr_s[64];
    fmt_addr_mod(ctx->pc.x, pc_s, sizeof(pc_s));
    fmt_addr_mod(ctx->lr.x, lr_s, sizeof(lr_s));
    nupLogf("!!! SDK USER EXCEPTION: desc=0x%x pc=%s lr=%s sp=0x%llx far=0x%llx esr=0x%x\n",
            ctx->error_desc, pc_s, lr_s,
            (unsigned long long)ctx->sp.x,
            (unsigned long long)ctx->far.x,
            ctx->esr);
    nupLogf("  x0=%016llx x1=%016llx x2=%016llx x3=%016llx\n",
            (unsigned long long)ctx->cpu_gprs[0].x,
            (unsigned long long)ctx->cpu_gprs[1].x,
            (unsigned long long)ctx->cpu_gprs[2].x,
            (unsigned long long)ctx->cpu_gprs[3].x);
    nupLogf("  x4=%016llx x5=%016llx x6=%016llx x7=%016llx\n",
            (unsigned long long)ctx->cpu_gprs[4].x,
            (unsigned long long)ctx->cpu_gprs[5].x,
            (unsigned long long)ctx->cpu_gprs[6].x,
            (unsigned long long)ctx->cpu_gprs[7].x);
    nupLogClose();
}

extern volatile u32 g_open_file_count;
static Thread g_hb_thread;
static alignas(0x1000) u8 g_hb_stack[0x4000];

static void heartbeat_thread_fn(void* arg) {
    (void)arg;
    u32 ticks = 0;
    while (ticks < 16) {
        svcSleepThread(500000000ULL);
        if (g_open_file_count >= 30) {
            ticks++;
            nupLogf("[hb] alive #%u (open_files=%u)\n", ticks, g_open_file_count);
        }
    }
}

static void register_sdk_exception_handler(void) {
    typedef void (*SetUserExFn)(void (*)(void*), void*, size_t, void*);
    const u64 fn = elfFindSymbol(&g_mods, "_ZN2nn2os23SetUserExceptionHandlerEPFvPNS0_17UserExceptionInfoEEPvmS2_");
    if (fn) {
        ((SetUserExFn)(uintptr_t)fn)(on_sdk_user_exception, g_sdk_ex_stack, sizeof(g_sdk_ex_stack), g_sdk_ex_info);
        nupLogf("[6/6] registered nn::os::SetUserExceptionHandler\n");
    }
}

static bool looks_like_ptr(u64 v) {
    return v >= 0x8000000ULL && v < 0x8000000000ULL;
}

static void dump_abort_info(const char* tag, const void* info) {
    nupLogf("!!! %s(info=%p) lr=%p\n", tag, info, __builtin_return_address(0));
    if (!info) return;
    const u64* q = (const u64*)info;
    for (int i = 0; i < 10; i++) {
        nupLogf("  [%d] = 0x%016llx\n", i, (unsigned long long)q[i]);
    }
    // Check if any of the first 6 pointers look like C strings (condition/func/file/msg)
    for (int i = 0; i < 8; i++) {
        if (looks_like_ptr(q[i])) {
            const char* s = (const char*)(uintptr_t)q[i];
            if (s[0] >= 0x20 && s[0] < 0x7f && s[1] >= 0x20 && s[1] < 0x7f) {
                nupLogf("  str[%d] = '%.120s'\n", i, s);
            }
        }
    }
}

static void on_abort_observer(const void* info) {
    dump_abort_info("AbortObserver", info);
}

static void on_sdk_abort_observer(const void* info) {
    dump_abort_info("SdkAbortObserver", info);
}

static void register_sdk_abort_observers(void) {
    typedef void (*InitObsFn)(void*, void (*)(const void*));
    typedef void (*RegObsFn)(void*);
    const u64 init_app = elfFindSymbol(&g_mods, "_ZN2nn4diag29InitializeAbortObserverHolderEPNS0_19AbortObserverHolderEPFvRKNS0_9AbortInfoEE");
    const u64 reg_app = elfFindSymbol(&g_mods, "_ZN2nn4diag21RegisterAbortObserverEPNS0_19AbortObserverHolderE");
    const u64 init_sdk = elfFindSymbol(&g_mods, "_ZN2nn4diag32InitializeSdkAbortObserverHolderEPNS0_22SdkAbortObserverHolderEPFvRKNS0_12SdkAbortInfoEE");
    const u64 reg_sdk = elfFindSymbol(&g_mods, "_ZN2nn4diag24RegisterSdkAbortObserverEPNS0_22SdkAbortObserverHolderE");
    if (init_app && reg_app) {
        ((InitObsFn)(uintptr_t)init_app)(g_abort_holder, on_abort_observer);
        ((RegObsFn)(uintptr_t)reg_app)(g_abort_holder);
        nupLogf("[6/6] registered nn::diag::AbortObserver\n");
    }
    if (init_sdk && reg_sdk) {
        ((InitObsFn)(uintptr_t)init_sdk)(g_sdk_abort_holder, on_sdk_abort_observer);
        ((RegObsFn)(uintptr_t)reg_sdk)(g_sdk_abort_holder);
        nupLogf("[6/6] registered nn::diag::SdkAbortObserver\n");
    }
}

static void cb_notify_exception_ready(void) {
    nupLogf("[6/6] nn::init::Start -> notifyExceptionHandlerReady\n");
}

static void cb_call_initializers(void) {
    nupLogf("[6/6] nn::init::Start -> callInitializers\n");
    elfRunInitArrays(&g_mods, NULL);
    nupLogf("[6/6] callInitializers done -> entering nnMain\n");
}

static void cb_call_finalizers(void) {
    nupLogf("[6/6] nn::init::Start -> callFinalizers\n");
}

static Result launch_nup(const NupEntry* entry, bool headless) {
    nupLogInit(&g_sd, "/kaihen/nup-loader.log");
    nupLogf("=== nup-loader [build=0324-clean] (%s): %s (tid=%016llx) ===\n",
            headless ? "headless" : "ui",
            entry->path, (unsigned long long)entry->title_id);

    if (!headless) {
        consoleClear();
        printf("  Launching %s\n", entry->label);
        printf("  Title ID: %016llx\n", (unsigned long long)entry->title_id);
        printf("  Log: /kaihen/nup-loader.log\n\n");
        consoleUpdate(NULL);
    }

    Handle hen_sm = INVALID_HANDLE;
    Service ro = {}, hen = {};
    if (R_SUCCEEDED(kaihenGetRoSession(&ro)) &&
        R_SUCCEEDED(kaihenOpenHomebrewSession(&ro, &hen))) {
        henGetServiceManager(&hen, &hen_sm);
        serviceClose(&hen);
    }
    nupLogf("[1/6] hen_sm=%s\n", hen_sm != INVALID_HANDLE ? "ready" : "unavailable");
    if (!headless) {
        printf("  [1/6] HEN SM proxy: %s\n", hen_sm != INVALID_HANDLE ? "ready" : "unavailable");
        consoleUpdate(NULL);
    }

    Result rc = ldrRoInitialize();
    if (R_FAILED(rc)) {
        nupLogf("[!] ldrRoInitialize failed: 0x%x\n", rc);
        return rc;
    }

    NupFileInfo exefs[NUP_MAX_EXEFS_FILES];
    u32 exefs_count = 0;
    if (entry->is_raw) {
        if (!nupProbeRaw(&g_sd, entry->path, NULL, exefs, &exefs_count)) {
            nupLogf("[!] nupProbeRaw failed\n");
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        }
        if (!headless) { printf("  [2/6] Opening raw folder %s...\n", entry->path); consoleUpdate(NULL); }
        rc = nupOpenRaw(&g_nup, &g_sd, entry->path);
        if (R_FAILED(rc)) {
            nupLogf("[!] nupOpenRaw failed: 0x%x\n", rc);
            return rc;
        }
        nupLogf("[2/6] RAW opened: %s exefs=%u romfs=%d\n",
                entry->path, exefs_count, g_nup.has_romfs ? 1 : 0);
    } else {
        if (!nupProbe(&g_sd, entry->path, NULL, exefs, &exefs_count)) {
            nupLogf("[!] nupProbe failed\n");
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        }
        if (!headless) { printf("  [2/6] Loading NUP TOC into RAM...\n"); consoleUpdate(NULL); }
        rc = nupOpenFull(&g_nup, &g_sd, entry->path);
        if (R_FAILED(rc)) {
            nupLogf("[!] nupOpenFull failed: 0x%x\n", rc);
            return rc;
        }
        nupLogf("[2/6] TOC loaded: dirs=%llu files=%llu romfs=%d\n",
                (unsigned long long)g_nup.dir_count,
                (unsigned long long)g_nup.file_count,
                g_nup.has_romfs ? 1 : 0);
    }

    if (!headless) { printf("  [3/6] Mapping ExeFS NSOs via ldr:ro...\n"); consoleUpdate(NULL); }
    rc = elfLoadNupModules(&g_mods, &g_nup, exefs, exefs_count);
    if (R_FAILED(rc)) {
        nupLogf("[!] elfLoadNupModules failed: 0x%x\n", rc);
        nupClose(&g_nup);
        return rc;
    }

    if (!headless) { printf("  [4/6] Relocating %u modules & hooking nn::fs / nn::sm...\n", g_mods.count); consoleUpdate(NULL); }
    hooksInit(&g_nup, hen_sm);
    u32 unresolved = 0;
    rc = elfRelocateAll(&g_mods, hooksResolve, &unresolved);
    if (R_FAILED(rc)) {
        nupLogf("[!] elfRelocateAll failed: 0x%x\n", rc);
        return rc;
    }
    const u64 init_start_addr = elfFindSymbol(&g_mods, "_ZN2nn4init5StartEmmPFvvES2_S2_");
    const u64 startup_addr = elfFindSymbol(&g_mods, "nninitStartup");
    const u64 main_addr = elfFindSymbol(&g_mods, "nnMain");
    nupLogf("[4/6] reloc done: unresolved=%u nn::init::Start=%016llx nninitStartup=%016llx nnMain=%016llx\n",
            unresolved, (unsigned long long)init_start_addr,
            (unsigned long long)startup_addr, (unsigned long long)main_addr);
    if (!init_start_addr && !main_addr) {
        nupLogf("[!] entry symbol not found!\n");
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    if (!headless) {
        printf("  [5/6] Tearing down loader UI/applet & handing off...\n");
        consoleUpdate(NULL);
        nupLogf("[5/6] tearing down console/fsdev/hid/applet\n");
        svcSleepThread(300000000ULL);
        consoleExit(NULL);
        fsdevUnmountDevice("sdmc");
        hidExit();
    } else {
        nupLogf("[5/6] headless handoff (console/vi/nv/hid never initialized), closing applet\n");
    }
    appletExit();

    // Release hbloader's huge heap override back to the OS so the game's
    // virtual-address-memory / AllocateMemoryPages calls have ~8.6 GiB free!
    // Note: in libnx, sbrk(0) returns fake_heap_end (the entire 8.9 GiB override),
    // so we compute the real high-water mark from our own allocations + non-Heap blocks.
    {
        u64 heap_base = 0, heap_region_sz = 0, tot_before = 0, used_before = 0;
        svcGetInfo(&heap_base, InfoType_HeapRegionAddress, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&heap_region_sz, InfoType_HeapRegionSize, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&tot_before, InfoType_TotalMemorySize, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&used_before, InfoType_UsedMemorySize, CUR_PROCESS_HANDLE, 0);

        u64 high = heap_base;
        if (g_nup.toc_buf) {
            const u64 toc_end = (u64)(uintptr_t)g_nup.toc_buf + g_nup.toc_size;
            if (toc_end > high) high = toc_end;
        }
        for (u32 i = 0; i < g_mods.count; i++) {
            if (g_mods.mods[i].src_buf) {
                const u64 e = (u64)(uintptr_t)g_mods.mods[i].src_buf + g_mods.mods[i].total_size;
                if (e > high) high = e;
            }
            if (g_mods.mods[i].bss_buf) {
                const u64 e = (u64)(uintptr_t)g_mods.mods[i].bss_buf + g_mods.mods[i].total_size;
                if (e > high) high = e;
            }
        }
        // Also scan heap region for any non-Heap (e.g. ldr:ro Inaccessible) blocks.
        u64 cursor = heap_base;
        const u64 heap_limit = heap_base + heap_region_sz;
        for (int i = 0; i < 256 && cursor < heap_limit; i++) {
            MemoryInfo mi = {};
            u32 pi = 0;
            if (R_FAILED(svcQueryMemory(&mi, &pi, cursor)) || !mi.size)
                break;
            if (mi.type == MemType_Unmapped)
                break;
            if (mi.type != MemType_Heap && mi.addr + mi.size > high)
                high = mi.addr + mi.size;
            cursor = mi.addr + mi.size;
        }
        u64 keep = 0x10000000ull;
        if (high > heap_base) {
            keep = ((high - heap_base) + 0x400000ull + 0x1fffffull) & ~0x1fffffull;
        }
        void* shrunk_base = NULL;
        const Result shrink_rc = svcSetHeapSize(&shrunk_base, (size_t)keep);
        u64 used_after = 0;
        svcGetInfo(&used_after, InfoType_UsedMemorySize, CUR_PROCESS_HANDLE, 0);
        nupLogf("[5/6] heap shrink: heap_base=0x%llx high=0x%llx keep=0x%llx rc=0x%x used: 0x%llx -> 0x%llx (total=0x%llx)\n",
                (unsigned long long)heap_base, (unsigned long long)high,
                (unsigned long long)keep, shrink_rc,
                (unsigned long long)used_before, (unsigned long long)used_after,
                (unsigned long long)tot_before);
    }

    if (init_start_addr) {
        typedef void (*NnInitStartFn)(u64, u64, void (*)(void), void (*)(void), void (*)(void));
        const Handle main_thread = envGetMainThreadHandle();
        nupLogf("[6/6] calling nn::init::Start(thread=0x%x) @ %016llx\n",
                main_thread, (unsigned long long)init_start_addr);
        ((NnInitStartFn)(uintptr_t)init_start_addr)(
            (u64)main_thread, 0,
            cb_notify_exception_ready, cb_call_initializers, cb_call_finalizers);
        nupLogf("[6/6] nn::init::Start returned\n");
    } else {
        if (startup_addr)
            ((void (*)(void))(uintptr_t)startup_addr)();
        elfRunInitArrays(&g_mods, register_sdk_abort_observers);
        ((void (*)(void))(uintptr_t)main_addr)();
    }
    nupLogClose();
    return 0;
}

static bool try_read_autolaunch(NupEntry* out) {
    if (!g_sd_open) return false;
    FsFile f = {};
    if (R_FAILED(nupRawFsOpenFile(&g_sd, "/kaihen/autolaunch.txt", FsOpenMode_Read, &f)))
        return false;
    char buf[0x400];
    memset(buf, 0, sizeof(buf));
    u64 got = 0;
    nupRawFileRead(&f, 0, buf, sizeof(buf) - 1, &got);
    serviceClose(&f.s);
    if (!got) return false;
    // Take first non-empty line and trim whitespace
    char* p = buf;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    char* end = p;
    while (*end && *end != '\r' && *end != '\n') end++;
    while (end > p && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '/')) end--;
    *end = '\0';
    if (!p[0]) return false;

    memset(out, 0, sizeof(*out));
    snprintf(out->path, sizeof(out->path), "%s", p);
    snprintf(out->label, sizeof(out->label), "%.54s", p);
    if (has_nup_ext(p)) {
        if (!nupProbe(&g_sd, p, &out->title_id, NULL, &out->exefs_count))
            return false;
        out->is_raw = false;
        return true;
    }
    if (!nupProbeRaw(&g_sd, p, &out->title_id, NULL, &out->exefs_count))
        return false;
    out->is_raw = true;
    return true;
}

int main(void) {
    if (R_SUCCEEDED(fsOpenSdCardFileSystem(&g_sd)))
        g_sd_open = true;

    // Headless auto-launch if /kaihen/autolaunch.txt exists:
    // never touches consoleInit / vi2 / nv / hid before handing off to the game!
    NupEntry auto_entry = {};
    if (try_read_autolaunch(&auto_entry)) {
        launch_nup(&auto_entry, true);
        if (g_sd_open) fsFsClose(&g_sd);
        return 0;
    }

    consoleInit(NULL);
    fsdevMountSdmc();

    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);

    char status[0x100] = {};
    if (g_sd_open)
        scan_all();
    else
        snprintf(status, sizeof(status), "failed to open SD filesystem");
    draw(status);

    while (appletMainLoop()) {
        padUpdate(&pad);
        const u64 down = padGetButtonsDown(&pad);

        if (down & (HidNpadButton_Plus | HidNpadButton_B))
            break;

        if (down & (HidNpadButton_Up | HidNpadButton_Down)) {
            if (g_entry_count > 0) {
                g_cursor += (down & HidNpadButton_Down) ? 1 : -1;
                if (g_cursor < 0) g_cursor = g_entry_count - 1;
                if (g_cursor >= g_entry_count) g_cursor = 0;
            }
            draw(status);
            continue;
        }

        if (down & HidNpadButton_X) {
            scan_all();
            snprintf(status, sizeof(status), "rescanned (%d found)", g_entry_count);
            draw(status);
            continue;
        }

        if (down & HidNpadButton_A && g_entry_count > 0) {
            const Result rc = launch_nup(&g_entries[g_cursor], false);
            if (R_FAILED(rc)) {
                snprintf(status, sizeof(status), "launch failed: 0x%x (press any key)", rc);
                printf("\n  %s\n", status);
                consoleUpdate(NULL);
                while (appletMainLoop()) {
                    padUpdate(&pad);
                    if (padGetButtonsDown(&pad))
                        break;
                    svcSleepThread(16000000ULL);
                }
                draw(status);
            }
        }
    }

    if (g_sd_open)
        fsFsClose(&g_sd);
    fsdevUnmountDevice("sdmc");
    consoleExit(NULL);
    return 0;
}
