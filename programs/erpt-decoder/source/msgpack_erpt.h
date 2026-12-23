// SPDX-License-Identifier: MIT
// Lightweight MessagePack decoder for Switch 2 ERPT report payloads, with
// field-ID dictionary from ns2research/evidence/modules/erpt/fields.csv.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <switch.h>

typedef struct {
    char error_code[32];
    char program_id[32];
    char thread_name[48];
    u64 timestamp_user;
    u64 timestamp_net;
    u64 mapped_base;
    bool has_mapped_base;
    u64 regs[38];
    size_t reg_count;
    u64 backtrace[32];
    size_t backtrace_count;
    u32 abort_type;
    bool has_abort_type;
    bool abort_flag;
    bool crash_flag;
    u64 gpu_fault_addr;
    bool has_gpu_fault;
} ErptCrashSummary;

// Decodes a raw ERPT MessagePack report stream into human-readable text in
// @p out_file and fills @p summary with extracted crash highlights.
bool erptDecodeMsgpackReport(const u8* data, size_t size,
                             FILE* out_file, ErptCrashSummary* summary);
