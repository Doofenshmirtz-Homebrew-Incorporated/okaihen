/* SPDX-License-Identifier: GPL-2.0-only */
#include "nvgem_cd.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

bool kaihenNvGemHasDump(const KaihenNvGemStatus* st) {
    if (!st) return false;
    return st->open_rc == 0u && st->record_rc == 0u && st->record_status == 0 &&
           (st->record_id != 0u || (st->size_rc == 0u && st->size_status == 0 && st->avail_bytes > 0u));
}

size_t kaihenNvGemFormatStatus(const KaihenNvGemStatus* st, char* out, size_t out_sz) {
    if (!st || !out || out_sz == 0)
        return 0;
    int n = 0;
    if (st->open_rc != 0u) {
        n = snprintf(out, out_sz,
                     "\n--- nvgem:cd ---\nstatus: unavailable (open rc=0x%08x)\n",
                     st->open_rc);
    } else if (st->record_rc == 0u && st->record_status == -22) {
        n = snprintf(out, out_sz,
                     "\n--- nvgem:cd ---\nstatus: no GPU core dump pending (init=%d record=-22)\n",
                     st->init_status);
    } else {
        n = snprintf(out, out_sz,
                     "\n--- nvgem:cd ---\n"
                     "init:   rc=0x%08x status=%d\n"
                     "record: rc=0x%08x status=%d id=0x%016" PRIx64 "\n"
                     "size:   rc=0x%08x status=%d bytes=%" PRIu64 "\n",
                     st->init_rc, st->init_status,
                     st->record_rc, st->record_status, st->record_id,
                     st->size_rc, st->size_status, st->avail_bytes);
    }
    if (n <= 0) {
        out[0] = '\0';
        return 0;
    }
    const size_t wrote = (size_t)n;
    return wrote >= out_sz ? (out_sz - 1u) : wrote;
}

#if defined(__SWITCH__) && !defined(KAIHEN_HOST_TEST)
void kaihenNvGemQuerySession(Service* cd, KaihenNvGemStatus* out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!cd || !serviceIsActive(cd)) {
        out->open_rc = MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
        return;
    }
    out->init_status = -1;
    out->record_status = -1;
    out->size_status = -1;

    out->init_rc = (uint32_t)serviceDispatchOut(cd, 0, out->init_status);

    struct {
        int32_t  status;
        uint32_t pad;
        uint64_t value;
    } rec = { -1, 0, 0 }, sz = { -1, 0, 0 };

    out->record_rc = (uint32_t)serviceDispatchOut(cd, 1, rec);
    out->record_status = rec.status;
    out->record_id = rec.value;

    out->size_rc = (uint32_t)serviceDispatchOut(cd, 3, sz);
    out->size_status = sz.status;
    out->avail_bytes = sz.value;
}
#endif
