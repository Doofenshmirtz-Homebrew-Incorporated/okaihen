/* SPDX-License-Identifier: GPL-2.0-only */
/* Read-only Switch 2 nvgem:cd (INvGemCoreDump) GPU crash status helper.
 * Verified wire contract (nvservices 0x6240..0x6320, HEN-STEP4-SURFACES.md):
 *   cmd 0: init   -> s32 status
 *   cmd 1: record -> { s32 status, u32 pad, u64 record_id }
 *   cmd 3: size   -> { s32 status, u32 pad, u64 avail_bytes }
 *   status == -22 means no GPU core dump is pending.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t open_rc;
    uint32_t init_rc;
    int32_t  init_status;
    uint32_t record_rc;
    int32_t  record_status;
    uint64_t record_id;
    uint32_t size_rc;
    int32_t  size_status;
    uint64_t avail_bytes;
} KaihenNvGemStatus;

/* Formats a human-readable --- nvgem:cd --- block into out (NUL-terminated).
 * Returns the number of bytes written (excluding NUL). */
size_t kaihenNvGemFormatStatus(const KaihenNvGemStatus* st, char* out, size_t out_sz);

/* True when a real GPU core dump record is present. */
bool kaihenNvGemHasDump(const KaihenNvGemStatus* st);

#if defined(__SWITCH__) && !defined(KAIHEN_HOST_TEST)
#include <switch.h>
/* Queries an already-opened nvgem:cd session (does not close it). Strictly read-only. */
void kaihenNvGemQuerySession(Service* cd, KaihenNvGemStatus* out);
#endif

#ifdef __cplusplus
}
#endif
