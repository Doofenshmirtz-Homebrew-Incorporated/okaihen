/* SPDX-License-Identifier: MIT
 * Lightweight MessagePack decoder for Switch 2 ERPT crash reports.
 * Shared between HEN's off-main-thread AutoErpt watcher and host unit tests.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char error_code[32];
    char program_id[32];
    char thread_name[48];
    uint64_t timestamp_user;
    uint64_t timestamp_net;
    uint64_t mapped_base;
    bool has_mapped_base;
    uint64_t regs[38];
    size_t reg_count;
    uint64_t backtrace[32];
    size_t backtrace_count;
    uint32_t abort_type;
    bool has_abort_type;
    bool abort_flag;
    bool crash_flag;
    uint64_t gpu_fault_addr;
    bool has_gpu_fault;
} KaihenErptSummary;

/**
 * @brief Decodes a raw ERPT MessagePack report stream into @p summary and
 *        optionally appends formatted field lines + AArch64 registers into
 *        @p out_buf (NUL-terminated, truncated cleanly at @p out_cap - 1).
 */
bool kaihenErptDecode(const uint8_t* data, size_t size,
                      char* out_buf, size_t out_cap, size_t* out_len,
                      KaihenErptSummary* summary);

/**
 * @brief Whether the report is of a crash. The system also files reports of
 *        errors that end no program, such as a failed play log upload.
 */
static inline bool kaihenErptIsCrash(const KaihenErptSummary* sum) {
    return sum->crash_flag || sum->abort_flag || sum->reg_count > 0;
}

/**
 * @brief Formats a concise header + AArch64 register/backtrace summary into
 *        @p out_buf. Returns bytes written (excluding NUL).
 */
size_t kaihenErptFormatSummary(const KaihenErptSummary* sum,
                               const char* report_id_str,
                               char* out_buf, size_t out_cap);

#ifdef __cplusplus
}
#endif
