// SPDX-License-Identifier: MIT
// system-dumper: read-only raw BIS dumper. It uses HEN's promoted FS root
// (henGetFilesystemRoot) and fsp-srv command 12, OpenBisStorage, so it reads
// the highest-privilege BIS view without writing NAND.
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <switch.h>
#include <kaihen.h>

#define BIS_USER 30
#define BIS_SYSTEM 31
#define CHUNK_SIZE 0x40000

typedef enum { CursorUser, CursorSystem, CursorCount } Cursor;

static Service g_hen = {};
static bool g_hen_ready = false;
static u8 g_buffer[CHUNK_SIZE];

static Result open_hen(void) {
    Service ro = {};
    Result rc = kaihenGetRoSession(&ro);
    if (R_FAILED(rc))
        return rc;
    rc = kaihenOpenHomebrewSession(&ro, &g_hen);
    if (R_SUCCEEDED(rc))
        g_hen_ready = true;
    return rc;
}

static Result dump_bis(u32 bis_id) {
    Handle root_handle = INVALID_HANDLE;
    Result rc = henGetFilesystemRoot(&g_hen, &root_handle);
    if (R_FAILED(rc))
        return rc;

    Service root = {};
    serviceCreate(&root, root_handle);
    FsStorage storage = {};
    rc = serviceDispatchIn(&root, 12, bis_id,
        .out_num_objects = 1,
        .out_objects = &storage.s,
    );
    if (R_FAILED(rc)) {
        serviceClose(&root);
        return rc;
    }

    s64 size = 0;
    rc = fsStorageGetSize(&storage, &size);
    if (R_FAILED(rc) || size <= 0) {
        fsStorageClose(&storage);
        serviceClose(&root);
        return R_FAILED(rc) ? rc : MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    char path[64];
    snprintf(path, sizeof(path), "/kaihen/system-dump/bis%u.bin", bis_id);
    mkdir("/kaihen", 0777);
    mkdir("/kaihen/system-dump", 0777);
    FILE* file = fopen(path, "wb");
    if (!file) {
        fsStorageClose(&storage);
        serviceClose(&root);
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    }

    consoleClear();
    printf("  Dumping BIS %u\n", bis_id);
    printf("  size: %lld bytes\n", (long long)size);
    printf("  to:   %s\n\n", path);
    consoleUpdate(NULL);

    s64 offset = 0;
    while (offset < size) {
        const s64 remaining = size - offset;
        const u64 wanted = remaining < CHUNK_SIZE ? (u64)remaining : CHUNK_SIZE;
        rc = fsStorageRead(&storage, offset, g_buffer, wanted);
        if (R_FAILED(rc)) {
            fclose(file);
            fsStorageClose(&storage);
            serviceClose(&root);
            return rc;
        }
        if (fwrite(g_buffer, 1, wanted, file) != wanted) {
            fclose(file);
            fsStorageClose(&storage);
            serviceClose(&root);
            return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
        }
        offset += wanted;
        if ((offset & 0x3ffffff) == 0 || offset == size) {
            printf("  %lld / %lld MB\n", (long long)(offset >> 20), (long long)(size >> 20));
            consoleUpdate(NULL);
        }
    }

    fflush(file);
    fclose(file);
    fsStorageClose(&storage);
    serviceClose(&root);
    return 0;
}

static void draw(Cursor cursor, Result result) {
    consoleClear();
    printf("  kaiHEN System Dumper\n");
    printf("  ====================\n\n");
    printf("   %s Dump BIS 30 (USER)\n", cursor == CursorUser ? ">" : " ");
    printf("   %s Dump BIS 31 (SYSTEM)\n\n", cursor == CursorSystem ? ">" : " ");
    printf("  D-pad select   A dump   B/+ exit\n\n");
    printf("  Writes /kaihen/system-dump/bis<id>.bin on SD.\n");
    printf("  Reads NAND only; never writes it.\n");
    if (R_FAILED(result))
        printf("\n  last result: 0x%x\n", result);
    consoleUpdate(NULL);
}

int main(void) {
    consoleInit(NULL);
    fsdevMountSdmc();
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);

    Result result = open_hen();
    Cursor cursor = CursorUser;
    draw(cursor, result);

    while (appletMainLoop()) {
        padUpdate(&pad);
        const u64 down = padGetButtonsDown(&pad);
        if (down & (HidNpadButton_Plus | HidNpadButton_B))
            break;
        if (down & (HidNpadButton_Up | HidNpadButton_Down)) {
            cursor = (down & HidNpadButton_Down) ? CursorSystem : CursorUser;
            draw(cursor, result);
            continue;
        }
        if (down & HidNpadButton_A) {
            if (!g_hen_ready)
                result = open_hen();
            if (g_hen_ready)
                result = dump_bis(cursor == CursorUser ? BIS_USER : BIS_SYSTEM);
            draw(cursor, result);
        }
    }

    if (g_hen_ready)
        serviceClose(&g_hen);
    consoleExit(NULL);
    return 0;
}
