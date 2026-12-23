// SPDX-License-Identifier: MIT
#include "erpt_client.h"

#include <stdio.h>
#include <string.h>
#include <kaihen.h>

static Result open_via_proxy(Service* sm_proxy, const char* name, Service* out) {
    const SmServiceName enc = smEncodeName(name);
    Handle h = INVALID_HANDLE;
    const Result rc = serviceDispatchIn(
        sm_proxy, 1 /* GetServiceHandle */, enc,
        .out_handle_attrs = { SfOutHandleAttr_HipcMove },
        .out_handles = &h);
    if (R_SUCCEEDED(rc))
        serviceCreate(out, h);
    return rc;
}

Result erptClientInit(ErptClient* c) {
    memset(c, 0, sizeof(*c));

    Service ro = {};
    Result rc = kaihenGetRoSession(&ro);
    if (R_FAILED(rc)) return rc;

    rc = kaihenOpenHomebrewSession(&ro, &c->hen);
    if (R_FAILED(rc)) return rc;

    Handle sm_h = INVALID_HANDLE;
    rc = henGetServiceManager(&c->hen, &sm_h);
    if (R_FAILED(rc)) {
        serviceClose(&c->hen);
        return rc;
    }
    serviceCreate(&c->sm_proxy, sm_h);

    rc = open_via_proxy(&c->sm_proxy, "erpt:r", &c->erpt_root);
    if (R_FAILED(rc)) {
        serviceClose(&c->sm_proxy);
        serviceClose(&c->hen);
        return rc;
    }
    c->initialized = true;
    return 0;
}

void erptClientExit(ErptClient* c) {
    if (!c->initialized) return;
    serviceClose(&c->erpt_root);
    serviceClose(&c->sm_proxy);
    serviceClose(&c->hen);
    memset(c, 0, sizeof(*c));
}

// erpt:r root cmd 1 -> ReportManager; manager cmd 0 (u32 filter, out 0x15e8 attr 0x6).
Result erptClientListReports(ErptClient* c, u32 filter, ErptReportList* out_list) {
    if (!c->initialized || !out_list)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    memset(out_list, 0, sizeof(*out_list));

    Service mgr = {};
    Result rc = serviceDispatch(&c->erpt_root, 1,
        .out_num_objects = 1,
        .out_objects = &mgr);
    if (R_FAILED(rc)) return rc;

    rc = serviceDispatchIn(&mgr, 0, filter,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
        .buffers = {{ out_list, sizeof(*out_list) }});
    serviceClose(&mgr);
    if (R_SUCCEEDED(rc) && out_list->count > ERPT_MAX_REPORTS)
        out_list->count = ERPT_MAX_REPORTS;
    return rc;
}

// erpt:r root cmd 0 -> ReportReader; cmd 0 Open(20B), cmd 5 GetSize->s64,
// cmd 1 Read(attr 0x6)->u32 actual, cmd 4 Close.
Result erptClientReadReport(ErptClient* c, const ErptId* id,
                            u8* out_buf, size_t max_size, size_t* out_size) {
    if (!c->initialized || !id || !out_buf || !out_size || max_size == 0)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    *out_size = 0;

    Service rdr = {};
    Result rc = serviceDispatch(&c->erpt_root, 0,
        .out_num_objects = 1,
        .out_objects = &rdr);
    if (R_FAILED(rc)) return rc;

    rc = serviceDispatchIn(&rdr, 0, *id);
    if (R_FAILED(rc)) {
        serviceClose(&rdr);
        return rc;
    }

    s64 total_size = 0;
    rc = serviceDispatchOut(&rdr, 5, total_size);
    if (R_SUCCEEDED(rc) && total_size > 0) {
        size_t wanted = (size_t)total_size;
        if (wanted > max_size)
            wanted = max_size;

        size_t offset = 0;
        while (offset < wanted) {
            const size_t chunk = (wanted - offset > 0x10000) ? 0x10000 : (wanted - offset);
            u32 actual = 0;
            rc = serviceDispatchOut(&rdr, 1, actual,
                .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
                .buffers = {{ out_buf + offset, chunk }});
            if (R_FAILED(rc) || actual == 0)
                break;
            offset += actual;
        }
        *out_size = offset;
    }

    serviceDispatch(&rdr, 4); // Close
    serviceClose(&rdr);
    return rc;
}

Result erptClientListAttachments(ErptClient* c, const ErptId* report_id,
                                 u8 out_records[ERPT_MAX_ATTACHMENTS][ERPT_ATTACHMENT_SIZE],
                                 u32* out_count) {
    if (!c->initialized || !report_id || !out_records || !out_count)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    *out_count = 0;
    memset(out_records, 0, ERPT_MAX_ATTACHMENTS * ERPT_ATTACHMENT_SIZE);

    Service mgr = {};
    Result rc = serviceDispatch(&c->erpt_root, 1,
        .out_num_objects = 1,
        .out_objects = &mgr);
    if (R_FAILED(rc)) return rc;

    u32 count = 0;
    rc = serviceDispatchInOut(&mgr, 6, *report_id, count,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
        .buffers = {{ out_records, ERPT_MAX_ATTACHMENTS * ERPT_ATTACHMENT_SIZE }});
    serviceClose(&mgr);
    if (R_SUCCEEDED(rc))
        *out_count = (count > ERPT_MAX_ATTACHMENTS) ? ERPT_MAX_ATTACHMENTS : count;
    return rc;
}

// erpt:r root cmd 2 -> IAttachment; cmd 0 Open(20B), cmd 5 GetSize->s64,
// cmd 1 Read(attr 0x6)->u32 actual, cmd 4 Close. Never calls cmd 2 UpdateFlags.
Result erptClientDumpAttachment(ErptClient* c, const ErptId* id, FILE* out_file,
                                s64* out_reported_size, size_t* out_written) {
    if (!c->initialized || !id || !out_file)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (out_reported_size) *out_reported_size = 0;
    if (out_written) *out_written = 0;

    Service ardr = {};
    Result rc = serviceDispatch(&c->erpt_root, 2,
        .out_num_objects = 1,
        .out_objects = &ardr);
    if (R_FAILED(rc)) return rc;

    rc = serviceDispatchIn(&ardr, 0, *id);
    if (R_FAILED(rc)) {
        serviceClose(&ardr);
        return rc;
    }

    s64 total_size = 0;
    Result size_rc = serviceDispatchOut(&ardr, 5, total_size);
    if (R_SUCCEEDED(size_rc) && out_reported_size)
        *out_reported_size = total_size;

    static u8 chunk_buf[0x10000];
    const size_t max_cap = 16u * 1024u * 1024u;
    const size_t limit = (R_SUCCEEDED(size_rc) && total_size > 0 && (u64)total_size < max_cap)
                             ? (size_t)total_size
                             : max_cap;

    size_t written = 0;
    Result read_rc = 0;
    while (written < limit) {
        const size_t rem = limit - written;
        const size_t want = rem > sizeof(chunk_buf) ? sizeof(chunk_buf) : rem;
        u32 actual = 0;
        read_rc = serviceDispatchOut(&ardr, 1, actual,
            .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
            .buffers = {{ chunk_buf, want }});
        if (R_FAILED(read_rc) || actual == 0)
            break;
        const size_t to_write = actual > want ? want : actual;
        if (fwrite(chunk_buf, 1, to_write, out_file) != to_write) {
            read_rc = MAKERESULT(Module_Libnx, LibnxError_IoError);
            break;
        }
        written += to_write;
    }

    serviceDispatch(&ardr, 4); // Close
    serviceClose(&ardr);
    if (out_written) *out_written = written;
    return read_rc;
}

void erptAttachmentExtractName(const u8 rec[ERPT_ATTACHMENT_SIZE], char out[40]) {
    out[0] = '\0';
    size_t best_pos = 0;
    size_t best_len = 0;
    size_t i = ERPT_ID_SIZE;
    while (i < ERPT_ATTACHMENT_SIZE) {
        if (rec[i] >= 0x20 && rec[i] <= 0x7e) {
            size_t start = i;
            while (i < ERPT_ATTACHMENT_SIZE && rec[i] >= 0x20 && rec[i] <= 0x7e)
                i++;
            size_t len = i - start;
            if (len > best_len) {
                best_pos = start;
                best_len = len;
            }
        } else {
            i++;
        }
    }
    if (best_len < 2)
        return;
    if (best_len >= 40)
        best_len = 39;
    memcpy(out, rec + best_pos, best_len);
    out[best_len] = '\0';
    while (best_len > 0 && out[best_len - 1] == ' ')
        out[--best_len] = '\0';
}

void erptFormatId(const ErptId* id, char out[48]) {
    const u8* b = id->bytes;
    // UUID-shaped formatting matching erpt.md (%08x-%04x-%04x-%02x%02x-%04x%08x).
    u32 p0 = 0, p5 = 0;
    u16 p1 = 0, p2 = 0, p4 = 0;
    memcpy(&p0, b + 0, 4);
    memcpy(&p1, b + 4, 2);
    memcpy(&p2, b + 6, 2);
    memcpy(&p4, b + 10, 2);
    memcpy(&p5, b + 12, 4);
    snprintf(out, 48, "%08x-%04x-%04x-%02x%02x-%04x%08x",
             p0, p1, p2, b[8], b[9], p4, p5);
}
