// SPDX-License-Identifier: GPL-2.0-only
#include "auto_erpt.hpp"

#include <cstdio>
#include <cstring>
#include <new>

#include "../../common/erpt_decode.h"
#include "../../common/nvgem_cd.h"
#include "../../common/sd_writer.hpp"
#include "log.hpp"

namespace {

constexpr size_t WorkerStackSize = 0x8000;
constexpr int WorkerPriority = 0x35; // Low priority so games/HEN IPC stay responsive.
constexpr size_t ErptIdSize = 20;
constexpr size_t ErptMaxReports = 50;
constexpr size_t ErptRecordSize = 0x70;
constexpr size_t ErptMaxReportBytes = 256 * 1024;
constexpr size_t ErptOutputCapacity = 16 * 1024;
constexpr size_t ErptMaxAttachments = 10;
constexpr size_t ErptAttachmentRecordSize = 60;
/// Commands of erpt:r's root: a reader of one report, or of one attachment.
constexpr u32 OpenReportCommand = 0;
constexpr u32 OpenAttachmentCommand = 2;
/// The attachment in which kaiHEN's creport files its record (../creport).
constexpr char CrashReportName[] = "crash-report.txt";
constexpr char CrashReportHeading[] = "\n--- crash-report.txt ---\n";
constexpr char LastCrashPath[] = "/kaihen/logs/last_crash.txt";

struct ErptId {
    u8 bytes[ErptIdSize];
};

struct ErptReportRecord {
    u32 type;
    ErptId id;
    u32 flags;
    u8 tail[ErptRecordSize - 0x1c];
};
static_assert(sizeof(ErptReportRecord) == ErptRecordSize);

struct ErptReportList {
    u32 count;
    u32 reserved;
    ErptReportRecord records[ErptMaxReports];
};
static_assert(sizeof(ErptReportList) == 0x15e8);

void formatReportId(const ErptId& id, char out[48]) {
    const u8* b = id.bytes;
    u32 p0 = 0, p5 = 0;
    u16 p1 = 0, p2 = 0, p4 = 0;
    std::memcpy(&p0, b + 0, 4);
    std::memcpy(&p1, b + 4, 2);
    std::memcpy(&p2, b + 6, 2);
    std::memcpy(&p4, b + 10, 2);
    std::memcpy(&p5, b + 12, 4);
    std::snprintf(out, 48, "%08x-%04x-%04x-%02x%02x-%04x%08x",
                  p0, p1, p2, b[8], b[9], p4, p5);
}

Result listReports(Service* erpt_root, ErptReportList* out_list) {
    std::memset(out_list, 0, sizeof(*out_list));
    Service mgr = {};
    Result rc = serviceDispatch(erpt_root, 1,
        .out_num_objects = 1,
        .out_objects = &mgr);
    if (R_FAILED(rc)) return rc;

    const u32 filter = 2; // all reports
    rc = serviceDispatchIn(&mgr, 0, filter,
        .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_Out},
        .buffers = {{out_list, sizeof(*out_list)}});
    serviceClose(&mgr);
    if (R_SUCCEEDED(rc) && out_list->count > ErptMaxReports)
        out_list->count = ErptMaxReports;
    return rc;
}

/// Reads a report, or an attachment: both readers have the same commands.
Result readReport(Service* erpt_root, const ErptId& id,
                  u8* out_buf, size_t max_size, size_t* out_size,
                  u32 open_command = OpenReportCommand) {
    *out_size = 0;
    Service rdr = {};
    Result rc = serviceDispatch(erpt_root, open_command,
        .out_num_objects = 1,
        .out_objects = &rdr);
    if (R_FAILED(rc)) return rc;

    rc = serviceDispatchIn(&rdr, 0, id);
    if (R_FAILED(rc)) {
        serviceClose(&rdr);
        return rc;
    }

    s64 total_size = 0;
    rc = serviceDispatchOut(&rdr, 5, total_size);
    if (R_SUCCEEDED(rc) && total_size > 0) {
        size_t wanted = static_cast<size_t>(total_size);
        if (wanted > max_size) wanted = max_size;
        size_t offset = 0;
        while (offset < wanted) {
            const size_t chunk = (wanted - offset > 0x10000) ? 0x10000 : (wanted - offset);
            u32 actual = 0;
            rc = serviceDispatchOut(&rdr, 1, actual,
                .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_Out},
                .buffers = {{out_buf + offset, chunk}});
            if (R_FAILED(rc) || actual == 0) break;
            offset += actual;
        }
        *out_size = offset;
    }
    serviceDispatch(&rdr, 4); // Close (strictly read-only, never deletes).
    serviceClose(&rdr);
    return rc;
}

/// Finds the record that kaiHEN's creport attached to a report. It replaces
/// the registers and backtrace that the system's creport puts in the report.
bool findCrashReport(Service* erpt_root, const ErptId& report, ErptId* out) {
    Service mgr = {};
    if (R_FAILED(serviceDispatch(erpt_root, 1,
            .out_num_objects = 1,
            .out_objects = &mgr)))
        return false;
    // A record starts with the attachment's ID; its name is further on.
    u8 records[ErptMaxAttachments][ErptAttachmentRecordSize] = {};
    u32 count = 0;
    const Result rc = serviceDispatchInOut(&mgr, 6, report, count,
        .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_Out},
        .buffers = {{records, sizeof(records)}});
    serviceClose(&mgr);
    if (R_FAILED(rc)) return false;
    for (u32 i = 0; i < count && i < ErptMaxAttachments; i++) {
        for (size_t at = ErptIdSize;
             at + sizeof(CrashReportName) <= ErptAttachmentRecordSize; at++) {
            if (std::memcmp(records[i] + at, CrashReportName,
                            sizeof(CrashReportName) - 1) == 0) {
                std::memcpy(out->bytes, records[i], ErptIdSize);
                return true;
            }
        }
    }
    return false;
}

/// Writes last_crash.txt: the decoded report, creport's record (into @p buffer),
/// and an optional read-only nvgem:cd GPU core-dump status tail.
bool writeLastCrash(Handle fs_root, Service* erpt_root, SmProxy& sm_proxy,
                    const ErptId& report, const char* text, size_t length, u8* buffer) {
    size_t record_size = 0;
    ErptId attachment = {};
    if (!findCrashReport(erpt_root, report, &attachment) ||
        R_FAILED(readReport(erpt_root, attachment, buffer, ErptMaxReportBytes,
                            &record_size, OpenAttachmentCommand)))
        record_size = 0;

    char gpu_tail[256] = {};
    size_t gpu_tail_len = 0;
    {
        KaihenNvGemStatus gst = {};
        Handle cd_handle = INVALID_HANDLE;
        const Result orc = sm_proxy.openService("nvgem:cd", &cd_handle);
        if (R_SUCCEEDED(orc) && cd_handle != INVALID_HANDLE) {
            Service cd = {};
            serviceCreate(&cd, cd_handle);
            kaihenNvGemQuerySession(&cd, &gst);
            serviceClose(&cd);
        } else {
            gst.open_rc = static_cast<uint32_t>(orc);
        }
        gpu_tail_len = kaihenNvGemFormatStatus(&gst, gpu_tail, sizeof(gpu_tail));
    }

    const size_t heading = record_size ? sizeof(CrashReportHeading) - 1 : 0;
    SdWriter writer;
    Result rc = writer.begin(fs_root, LastCrashPath, length + heading + record_size + gpu_tail_len);
    if (R_SUCCEEDED(rc)) rc = writer.write(text, length);
    if (R_SUCCEEDED(rc) && record_size) rc = writer.write(CrashReportHeading, heading);
    if (R_SUCCEEDED(rc) && record_size) rc = writer.write(buffer, record_size);
    if (R_SUCCEEDED(rc) && gpu_tail_len) rc = writer.write(gpu_tail, gpu_tail_len);
    if (R_SUCCEEDED(rc)) rc = writer.finish();
    return R_SUCCEEDED(rc);
}

} // namespace

AutoErpt::~AutoErpt() {
    stop();
}

void AutoErpt::triggerCheck() {
    if (!ready_ || fs_root_ == INVALID_HANDLE) return;
    if (busy_) {
        pending_recheck_ = true;
        return;
    }
    finished_.store(false, std::memory_order_relaxed);
    Result rc = threadCreate(&thread_, threadMain, this, nullptr,
                             WorkerStackSize, WorkerPriority, -2);
    if (R_SUCCEEDED(rc)) {
        rc = threadStart(&thread_);
        if (R_FAILED(rc)) threadClose(&thread_);
    }
    if (R_SUCCEEDED(rc)) {
        busy_ = true;
    }
}

void AutoErpt::step() {
    if (!busy_ || !finished_.load(std::memory_order_acquire))
        return;
    threadWaitForExit(&thread_);
    threadClose(&thread_);
    busy_ = false;
    if (pending_recheck_) {
        pending_recheck_ = false;
        triggerCheck();
    }
}

void AutoErpt::stop() {
    pending_recheck_ = false;
    if (!busy_) return;
    threadWaitForExit(&thread_);
    threadClose(&thread_);
    busy_ = false;
}

void AutoErpt::threadMain(void* arg) {
    auto* self = static_cast<AutoErpt*>(arg);
    self->runOnce();
    self->finished_.store(true, std::memory_order_release);
}

void AutoErpt::runOnce() {
    Handle erpt_handle = INVALID_HANDLE;
    if (R_FAILED(sm_proxy_.openService("erpt:r", &erpt_handle)))
        return;
    Service erpt_root = {};
    serviceCreate(&erpt_root, erpt_handle);

    auto* list = new (std::nothrow) ErptReportList;
    auto* report_buf = new (std::nothrow) u8[ErptMaxReportBytes];
    if (!list || !report_buf) {
        delete list;
        delete[] report_buf;
        serviceClose(&erpt_root);
        return;
    }

    if (R_SUCCEEDED(listReports(&erpt_root, list))) {
        const bool baseline = !baseline_captured_;
        baseline_captured_ = true;
        // Find the newest crash by timestamp (falling back to highest index).
        size_t best_idx = 0;
        u64 best_ts = 0;
        KaihenErptSummary best_summary = {};
        size_t best_size = 0;
        bool found_any = false;

        // Scan up to the last 16 records or all records to find the newest timestamp.
        for (u32 i = 0; i < list->count; i++) {
            size_t sz = 0;
            if (R_FAILED(readReport(&erpt_root, list->records[i].id,
                                    report_buf, ErptMaxReportBytes, &sz)) ||
                sz == 0)
                continue;
            KaihenErptSummary sum = {};
            if (!kaihenErptDecode(report_buf, sz, nullptr, 0, nullptr, &sum) ||
                !kaihenErptIsCrash(&sum))
                continue;
            const u64 ts = sum.timestamp_net ? sum.timestamp_net : sum.timestamp_user;
            if (!found_any || ts > best_ts || (ts == best_ts && i > best_idx)) {
                found_any = true;
                best_idx = i;
                best_ts = ts;
                best_summary = sum;
                best_size = sz;
            }
        }

        if (found_any) {
            const ErptId& newest_id = list->records[best_idx].id;
            const bool changed = !has_last_id_ ||
                std::memcmp(last_id_, newest_id.bytes, ErptIdSize) != 0 ||
                best_ts > last_timestamp_;

            if (baseline) {
                // The last crash from before HEN started.
                std::memcpy(last_id_, newest_id.bytes, ErptIdSize);
                has_last_id_ = true;
                last_timestamp_ = best_ts;
                char id_str[48] = {};
                formatReportId(newest_id, id_str);
                auto* text = new (std::nothrow) char[ErptOutputCapacity];
                if (text) {
                    const size_t len = kaihenErptFormatSummary(
                        &best_summary, id_str, text, ErptOutputCapacity);
                    if (len > 0)
                        writeLastCrash(fs_root_, &erpt_root, sm_proxy_, newest_id, text, len, report_buf);
                    delete[] text;
                }
            } else if (changed) {
                std::memcpy(last_id_, newest_id.bytes, ErptIdSize);
                has_last_id_ = true;
                last_timestamp_ = best_ts;
                // Re-read the winning report for full field dump if needed.
                size_t sz = best_size;
                if (best_idx + 1 != list->count)
                    (void)readReport(&erpt_root, newest_id, report_buf, ErptMaxReportBytes, &sz);

                char id_str[48] = {};
                formatReportId(newest_id, id_str);
                auto* text = new (std::nothrow) char[ErptOutputCapacity];
                if (text) {
                    size_t len = kaihenErptFormatSummary(
                        &best_summary, id_str, text, ErptOutputCapacity);
                    if (len + 64 < ErptOutputCapacity && sz > 0) {
                        const int hdr = std::snprintf(
                            text + len, ErptOutputCapacity - len,
                            "\n--- Raw Decoded Fields (%zu B) ---\n", sz);
                        if (hdr > 0 && len + static_cast<size_t>(hdr) < ErptOutputCapacity) {
                            len += static_cast<size_t>(hdr);
                            size_t fields_len = 0;
                            KaihenErptSummary ignored = {};
                            kaihenErptDecode(report_buf, sz, text + len,
                                             ErptOutputCapacity - len, &fields_len, &ignored);
                            len += fields_len;
                        }
                    }
                    if (writeLastCrash(fs_root_, &erpt_root, sm_proxy_, newest_id, text, len, report_buf)) {
                        hen::logWrite("auto-erpt: decoded %s (%s) -> %s",
                                      best_summary.error_code[0] ? best_summary.error_code : "?",
                                      best_summary.program_id[0] ? best_summary.program_id : "?",
                                      LastCrashPath);
                    }
                    delete[] text;
                }
            }
        }
    }

    delete list;
    delete[] report_buf;
    serviceClose(&erpt_root);
}
