// SPDX-License-Identifier: MIT
#include <dirent.h>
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

typedef struct {
    char label[0x60];
    char path[0x400];
    u64 title_id;
    u32 exefs_count;
} NupEntry;

static NupEntry g_entries[MAX_NUP_ENTRIES];
static int g_entry_count = 0;
static int g_cursor = 0;
static FsFileSystem g_sd = {};
static bool g_sd_open = false;
static NupArchive g_nup = {};
static ModuleSet g_mods = {};

static bool has_nup_ext(const char* name) {
    const size_t len = strlen(name);
    if (len < 5) return false;
    const char* ext = name + len - 4;
    return ext[0] == '.' &&
           (ext[1] == 'n' || ext[1] == 'N') &&
           (ext[2] == 'u' || ext[2] == 'U') &&
           (ext[3] == 'p' || ext[3] == 'P');
}

static void scan_dir(const char* dir_path) {
    DIR* dir = opendir(dir_path);
    if (!dir)
        return;
    struct dirent* item;
    while ((item = readdir(dir)) && g_entry_count < MAX_NUP_ENTRIES) {
        if (!has_nup_ext(item->d_name))
            continue;
        char full[0x400];
        if (strcmp(dir_path, "/") == 0)
            snprintf(full, sizeof(full), "/%s", item->d_name);
        else
            snprintf(full, sizeof(full), "%s/%s", dir_path, item->d_name);
        u64 tid = 0;
        u32 exefs_cnt = 0;
        if (!nupProbe(&g_sd, full, &tid, NULL, &exefs_cnt))
            continue;
        NupEntry* e = &g_entries[g_entry_count++];
        memset(e, 0, sizeof(*e));
        snprintf(e->label, sizeof(e->label), "%.58s", item->d_name);
        snprintf(e->path, sizeof(e->path), "%s", full);
        e->title_id = tid;
        e->exefs_count = exefs_cnt;
    }
    closedir(dir);
}

static void scan_all(void) {
    g_entry_count = 0;
    static const char* const dirs[] = {"/nup", "/NUX", "/backups", "/backups/nup", "/backups/NUX", "/"};
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        scan_dir(dirs[i]);
    if (g_cursor >= g_entry_count)
        g_cursor = 0;
}

static void draw(const char* status) {
    consoleClear();
    printf("  kaiHEN NUP Loader (In-Process)\n");
    printf("  ==============================\n\n");
    if (g_entry_count == 0) {
        printf("  No .nup archives found.\n");
        printf("  Place .nup files in /nup, /NUX, /backups, or /.\n\n");
    } else {
        for (int i = 0; i < g_entry_count; i++) {
            const NupEntry* e = &g_entries[i];
            printf("  %s %016llx  %s (%u exefs)\n",
                   i == g_cursor ? ">" : " ",
                   (unsigned long long)e->title_id, e->label, e->exefs_count);
        }
        printf("\n");
    }
    printf("  Up/Down select   A Launch .nup   X rescan   B/+ exit\n\n");
    if (status && status[0])
        printf("  %s\n", status);
    consoleUpdate(NULL);
}

static void cb_notify_exception_ready(void) {
    nupLogf("[6/6] nn::init::Start -> notifyExceptionHandlerReady\n");
}

static void cb_call_initializers(void) {
    nupLogf("[6/6] nn::init::Start -> callInitializers\n");
    elfRunInitArrays(&g_mods);
    nupLogf("[6/6] callInitializers done -> entering nnMain\n");
}

static void cb_call_finalizers(void) {
    nupLogf("[6/6] nn::init::Start -> callFinalizers\n");
}

static Result launch_nup(const NupEntry* entry) {
    nupLogInit(&g_sd, "/kaihen/nup-loader.log");
    nupLogf("=== nup-loader launch: %s (tid=%016llx) ===\n",
            entry->path, (unsigned long long)entry->title_id);

    consoleClear();
    printf("  Launching %s\n", entry->label);
    printf("  Title ID: %016llx\n", (unsigned long long)entry->title_id);
    printf("  Log: /kaihen/nup-loader.log\n\n");
    consoleUpdate(NULL);

    Handle hen_sm = INVALID_HANDLE;
    Service ro = {}, hen = {};
    if (R_SUCCEEDED(kaihenGetRoSession(&ro)) &&
        R_SUCCEEDED(kaihenOpenHomebrewSession(&ro, &hen))) {
        henGetServiceManager(&hen, &hen_sm);
        serviceClose(&hen);
    }
    nupLogf("[1/6] hen_sm=%s\n", hen_sm != INVALID_HANDLE ? "ready" : "unavailable");
    printf("  [1/6] HEN SM proxy: %s\n", hen_sm != INVALID_HANDLE ? "ready" : "unavailable");
    consoleUpdate(NULL);

    Result rc = ldrRoInitialize();
    if (R_FAILED(rc)) {
        nupLogf("[!] ldrRoInitialize failed: 0x%x\n", rc);
        return rc;
    }

    NupFileInfo exefs[NUP_MAX_EXEFS_FILES];
    u32 exefs_count = 0;
    if (!nupProbe(&g_sd, entry->path, NULL, exefs, &exefs_count)) {
        nupLogf("[!] nupProbe failed\n");
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    printf("  [2/6] Loading NUP TOC into RAM...\n");
    consoleUpdate(NULL);
    rc = nupOpenFull(&g_nup, &g_sd, entry->path);
    if (R_FAILED(rc)) {
        nupLogf("[!] nupOpenFull failed: 0x%x\n", rc);
        return rc;
    }
    nupLogf("[2/6] TOC loaded: dirs=%llu files=%llu romfs=%d\n",
            (unsigned long long)g_nup.dir_count,
            (unsigned long long)g_nup.file_count,
            g_nup.has_romfs ? 1 : 0);

    printf("  [3/6] Mapping ExeFS NSOs via ldr:ro...\n");
    consoleUpdate(NULL);
    rc = elfLoadNupModules(&g_mods, &g_nup, exefs, exefs_count);
    if (R_FAILED(rc)) {
        nupLogf("[!] elfLoadNupModules failed: 0x%x\n", rc);
        nupClose(&g_nup);
        return rc;
    }

    printf("  [4/6] Relocating %u modules & hooking nn::fs / nn::sm...\n", g_mods.count);
    consoleUpdate(NULL);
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

    // Tear down loader's console/fsdev/hid/applet before handing off to game.
    // appletOE only allows one ApplicationProxy per process.
    printf("  [5/6] Tearing down loader UI/applet & handing off...\n");
    consoleUpdate(NULL);
    nupLogf("[5/6] tearing down console/fsdev/hid/applet\n");
    svcSleepThread(300000000ULL);
    consoleExit(NULL);
    fsdevUnmountDevice("sdmc");
    hidExit();
    appletExit();

    // Release hbloader's huge heap override back to the OS so the game's
    // virtual-address-memory / AllocateMemoryPages calls have ~8.6 GiB free!
    {
        u64 heap_base = 0, heap_region_sz = 0, tot_before = 0, used_before = 0;
        svcGetInfo(&heap_base, InfoType_HeapRegionAddress, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&heap_region_sz, InfoType_HeapRegionSize, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&tot_before, InfoType_TotalMemorySize, CUR_PROCESS_HANDLE, 0);
        svcGetInfo(&used_before, InfoType_UsedMemorySize, CUR_PROCESS_HANDLE, 0);

        u64 high = (u64)(uintptr_t)sbrk(0);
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
            keep = ((high - heap_base) + 0x1000000ull + 0x1fffffull) & ~0x1fffffull;
        }
        void* shrunk_base = NULL;
        const Result shrink_rc = svcSetHeapSize(&shrunk_base, (size_t)keep);
        u64 used_after = 0;
        svcGetInfo(&used_after, InfoType_UsedMemorySize, CUR_PROCESS_HANDLE, 0);
        nupLogf("[5/6] heap shrink: sbrk=%p keep=0x%llx rc=0x%x used: 0x%llx -> 0x%llx (total=0x%llx)\n",
                sbrk(0), (unsigned long long)keep, shrink_rc,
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
        elfRunInitArrays(&g_mods);
        ((void (*)(void))(uintptr_t)main_addr)();
    }
    nupLogClose();
    return 0;
}

int main(void) {
    consoleInit(NULL);
    fsdevMountSdmc();
    if (R_SUCCEEDED(fsOpenSdCardFileSystem(&g_sd)))
        g_sd_open = true;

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
            const Result rc = launch_nup(&g_entries[g_cursor]);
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
