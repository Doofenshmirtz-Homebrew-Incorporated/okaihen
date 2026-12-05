// SPDX-License-Identifier: ISC
// Copyright 2026 kaiHEN contributors
//
// In-process .nro payload loader (see include/kaihen/plugin_payload.h).
#include "kaihen/plugin_payload.h"

#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <switch/nro.h>

static bool s_ro_ready = false;

Result kaihenPayloadRoInitialize(void) {
    if (s_ro_ready)
        return 0;
    const Result rc = ldrRoInitialize();
    if (R_SUCCEEDED(rc))
        s_ro_ready = true;
    return rc;
}

static size_t pageAlign(size_t size) {
    return (size + 0xfff) & ~(size_t)0xfff;
}

Result kaihenPayloadLoad(KaihenPayload *out, const char *nro_path) {
    if (!out || !nro_path || !nro_path[0])
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    memset(out, 0, sizeof(*out));

    Result rc = kaihenPayloadRoInitialize();
    if (R_FAILED(rc))
        return rc; /* ldr:ro did not resolve through the SM proxy */

    FILE *file = fopen(nro_path, "rb");
    if (!file)
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);

    NroHeader header = {};
    if (fread(&header, 1, sizeof(header), file) != sizeof(header) ||
        header.magic != NROHEADER_MAGIC) {
        fclose(file);
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    /* The image is mapped from the caller's own heap pages: read the whole
     * file into one page-aligned buffer and keep it until UnloadNro. */
    const size_t nro_size = pageAlign(header.size ? header.size : 1);
    void *nro_buffer = memalign(0x1000, nro_size);
    if (!nro_buffer) {
        fclose(file);
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }
    memset(nro_buffer, 0, nro_size);
    rewind(file);
    if (fread(nro_buffer, 1, header.size, file) != header.size) {
        free(nro_buffer);
        fclose(file);
        return MAKERESULT(Module_Libnx, LibnxError_IoError);
    }
    fclose(file);

    void *bss_buffer = NULL;
    const size_t bss_size = pageAlign(header.bss_size ? header.bss_size : 1);
    if (bss_size) {
        bss_buffer = memalign(0x1000, bss_size);
        if (!bss_buffer) {
            free(nro_buffer);
            return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
        }
        memset(bss_buffer, 0, bss_size);
    }

    u64 base = 0;
    rc = ldrRoLoadNro(&base, (u64)(uintptr_t)nro_buffer, nro_size,
                      (u64)(uintptr_t)bss_buffer, bss_size);
    if (R_FAILED(rc)) {
        free(nro_buffer);
        free(bss_buffer);
        return rc;
    }

    out->base = base;
    out->nro_buffer = nro_buffer;
    out->nro_size = nro_size;
    out->bss_buffer = bss_buffer;
    out->bss_size = bss_size;
    out->loaded = true;
    return 0;
}

KaihenPayloadEntry kaihenPayloadEntry(const KaihenPayload *payload) {
    if (!payload || !payload->loaded)
        return NULL;
    /* .text begins at segment 0's offset; elf2nro places crt0's _start
     * there, exactly as hbloader enters a homebrew NRO. */
    return (KaihenPayloadEntry)(uintptr_t)payload->base;
}

Result kaihenPayloadCall(KaihenPayload *payload, KaihenPayloadHost *host) {
    const KaihenPayloadEntry entry = kaihenPayloadEntry(payload);
    if (!entry)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    /* hbloader calling convention: x0 = pointer to a NULL-terminated
     * args array. argv[0] reaches the payload's main as argv[0]. */
    void *args[2] = { host, NULL };
    entry(args);
    return 0;
}

Result kaihenPayloadUnload(KaihenPayload *payload) {
    if (!payload || !payload->loaded)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);

    /* The payload's registered teardown MUST have returned already: this
     * host thread must not execute mapped payload code afterwards. */
    const Result rc = ldrRoUnloadNro(payload->base);
    /* While the image stays mapped, RO owns its source pages: returning them
     * to the heap would corrupt it. Keep the payload loaded instead. */
    if (R_FAILED(rc))
        return rc;
    free(payload->nro_buffer);
    free(payload->bss_buffer);
    memset(payload, 0, sizeof(*payload));
    return rc;
}
