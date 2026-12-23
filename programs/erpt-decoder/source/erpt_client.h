// SPDX-License-Identifier: MIT
// Read-only Switch 2 erpt:r client over kaiHEN's FS SM proxy.
// Wire contracts verified from ns2research/research/modules/erpt.md and
// HANDOVER-EUPLD-ECLCT.md (never mutates or deletes NAND ERPT reports).
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <switch.h>

#define ERPT_ID_SIZE            20
#define ERPT_MAX_REPORTS        50
#define ERPT_RECORD_SIZE        0x70
#define ERPT_LIST_BUF_SIZE      0x15e8
#define ERPT_MAX_ATTACHMENTS    10
#define ERPT_ATTACHMENT_SIZE    60

typedef struct {
    u8 bytes[ERPT_ID_SIZE];
} ErptId;

// Exact 0x70-byte report list record (erpt.md / HANDOVER-EUPLD-ECLCT.md).
typedef struct {
    u32 type;
    ErptId id;
    u32 flags;
    u8 tail[ERPT_RECORD_SIZE - 0x1c];
} ErptReportRecord;

_Static_assert(sizeof(ErptReportRecord) == ERPT_RECORD_SIZE, "ErptReportRecord must be 0x70 bytes");

typedef struct {
    u32 count;
    u32 reserved;
    ErptReportRecord records[ERPT_MAX_REPORTS];
} ErptReportList;

_Static_assert(sizeof(ErptReportList) == ERPT_LIST_BUF_SIZE, "ErptReportList must be 0x15e8 bytes");

typedef struct {
    Service hen;
    Service sm_proxy;
    Service erpt_root;
    bool initialized;
} ErptClient;

Result erptClientInit(ErptClient* c);
void erptClientExit(ErptClient* c);

// Lists reports (filter=2 returns all).
Result erptClientListReports(ErptClient* c, u32 filter, ErptReportList* out_list);

// Reads full report payload into caller-allocated buffer (up to max_size).
Result erptClientReadReport(ErptClient* c, const ErptId* id,
                            u8* out_buf, size_t max_size, size_t* out_size);

// Lists attachment records (up to 10 x 60 bytes) for a report.
Result erptClientListAttachments(ErptClient* c, const ErptId* report_id,
                                 u8 out_records[ERPT_MAX_ATTACHMENTS][ERPT_ATTACHMENT_SIZE],
                                 u32* out_count);

// Streams a single attachment payload via erpt:r root cmd 2 (IAttachment)
// directly to out_file in 64 KiB chunks. Strictly read-only (cmds 0/5/1/4).
Result erptClientDumpAttachment(ErptClient* c, const ErptId* id, FILE* out_file,
                                s64* out_reported_size, size_t* out_written);

// Extracts the best printable ASCII name from a 60-byte attachment record tail.
void erptAttachmentExtractName(const u8 rec[ERPT_ATTACHMENT_SIZE], char out[40]);

void erptFormatId(const ErptId* id, char out[48]);
