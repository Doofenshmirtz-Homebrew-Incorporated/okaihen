/* SPDX-License-Identifier: ISC
 * Copyright 2026 kaiHEN contributors
 *
 * In-process .nro module hot-reload for kaiHEN plugins.
 *
 * A plugin that wants no-reboot code updates splits in two:
 *   - a thin permanent host .nso (boot-launched, owns the HEN handoff
 *     sessions and the plugin settings service), and
 *   - a reloadable payload .nro containing the actual logic.
 *
 * The host loads the payload with ldr:ro (LoadNro maps the caller's own
 * heap pages as executable code), calls its entry like hbloader does, and
 * unloads it after the payload's registered teardown returned. The
 * process, its pid, its HEN table entry and every boot-granted session
 * survive; only the payload code is swapped.
 *
 * Safety rules (see docs/REPORT-plugin-hot-reload-feasibility.md):
 *   - the host code that calls UnloadNro must NOT live in the payload;
 *   - the payload must join its threads and stop its services in its
 *     teardown before returning;
 *   - the .nro/.bss buffers must stay allocated until UnloadNro completes,
 *     because the fork's ro maps the client's backing pages directly.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <switch.h>

#ifdef __cplusplus
extern "C" {
#endif

/// The payload ABI understood by both sides. A payload checks
/// host->abi_version and refuses to run on an unknown major.
#define KAIHEN_PAYLOAD_ABI_VERSION 1

/// The prefix of a plugin-defined host API. A plugin extends this struct
/// after this header; the payload casts the pointer it receives.
typedef struct {
    u32 abi_version;                                  ///< KAIHEN_PAYLOAD_ABI_VERSION
    /// The payload calls this once, from its entry, with the function the
    /// host must invoke (on the host's own thread) to stop the payload.
    void (*register_teardown)(void (*teardown)(void *context), void *context);
} KaihenPayloadHost;

/// One loaded payload image. Owned by the host; treat as opaque.
typedef struct {
    u64 base;           ///< mapped code base (also the entry address)
    void *nro_buffer;   ///< page-aligned backing buffer (must stay alive)
    size_t nro_size;
    void *bss_buffer;   ///< page-aligned bss backing (must stay alive)
    size_t bss_size;
    bool loaded;
} KaihenPayload;

/// One-time ldr:ro initialization (called internally; idempotent).
Result kaihenPayloadRoInitialize(void);

/// Reads nro_path from the SD card into a page-aligned heap buffer,
/// validates the NRO header, allocates the bss, and LoadNro's the image.
/// out->nro_buffer/out->bss_buffer stay owned by the instance until
/// kaihenPayloadUnload.
Result kaihenPayloadLoad(KaihenPayload *out, const char *nro_path);

/// The payload's entrypoint (mapped base; hbloader calling convention:
/// x0 = pointer to a NULL-terminated args array).
typedef void (*KaihenPayloadEntry)(void **args);

/// Returns the entry for a loaded payload, or NULL when not loaded.
KaihenPayloadEntry kaihenPayloadEntry(const KaihenPayload *payload);

/// Calls the payload entry with [host, NULL], exactly as hbloader calls a
/// homebrew NRO. The payload's crt0 runs its constructors and main.
Result kaihenPayloadCall(KaihenPayload *payload, KaihenPayloadHost *host);

/// Unmaps the payload. The host MUST have called the payload's registered
/// teardown and observed its return before this. Frees the buffers. When RO
/// cannot unmap it, the payload stays loaded and keeps its buffers.
Result kaihenPayloadUnload(KaihenPayload *payload);

#ifdef __cplusplus
}
#endif
