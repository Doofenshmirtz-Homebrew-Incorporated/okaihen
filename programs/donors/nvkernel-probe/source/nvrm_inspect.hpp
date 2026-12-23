// SPDX-License-Identifier: GPL-2.0-only
// Strictly read-only inspector for nvkernel's PA 0x082000000..0x083400000
// normal GPU reserved RAM (NVRM header, state table, rings, firmware/data regions).
#pragma once

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <switch.h>

namespace nvrm_inspect {

using AppendFn = void (*)(const char*);
using FlushFn = void (*)();

inline bool isPrintableAscii(u8 c) {
    return c >= 0x20 && c <= 0x7e;
}

inline void dumpU64Range(AppendFn append, const char* title, u64 va, u64 pa, size_t count_u64) {
    char line[256];
    std::snprintf(line, sizeof(line), "\n[%s (PA 0x%09llx, %zu qwords)]\n",
                  title, static_cast<unsigned long long>(pa), count_u64);
    append(line);

    const volatile u64* p = reinterpret_cast<const volatile u64*>(va);
    for (size_t i = 0; i < count_u64; i += 4) {
        u64 w[4] = {};
        size_t n = (count_u64 - i < 4) ? (count_u64 - i) : 4;
        for (size_t j = 0; j < n; j++)
            w[j] = p[i + j];

        char ascii[33] = {};
        for (size_t j = 0; j < n * 8; j++) {
            u8 b = static_cast<u8>((w[j / 8] >> ((j % 8) * 8)) & 0xffu);
            ascii[j] = isPrintableAscii(b) ? static_cast<char>(b) : '.';
        }
        std::snprintf(line, sizeof(line),
                      "  +%03zx: %016llx %016llx %016llx %016llx  |%s|\n",
                      i * 8,
                      static_cast<unsigned long long>(w[0]),
                      static_cast<unsigned long long>(w[1]),
                      static_cast<unsigned long long>(w[2]),
                      static_cast<unsigned long long>(w[3]),
                      ascii);
        append(line);
    }
}

inline void scanAsciiStrings(AppendFn append, const char* label, u64 va, size_t byte_len,
                             size_t min_len, size_t max_hits) {
    char line[256];
    const volatile u8* p = reinterpret_cast<const volatile u8*>(va);
    size_t hits = 0;
    size_t run = 0;
    size_t start = 0;
    char cur[65] = {};

    std::snprintf(line, sizeof(line), "  strings(%s, scan=0x%zx):", label, byte_len);
    append(line);

    for (size_t i = 0; i < byte_len && hits < max_hits; i++) {
        u8 c = p[i];
        if (isPrintableAscii(c)) {
            if (run == 0)
                start = i;
            if (run < 64)
                cur[run] = static_cast<char>(c);
            run++;
        } else {
            if (run >= min_len) {
                cur[run < 64 ? run : 64] = '\0';
                std::snprintf(line, sizeof(line), " [+0x%zx:\"%s\"]", start, cur);
                append(line);
                hits++;
            }
            run = 0;
        }
    }
    if (hits == 0)
        append(" (none)");
    append("\n");
}

inline void inspectReservedRam(u64 va_rsvd, u64 sz_rsvd, AppendFn append, FlushFn flush) {
    if (va_rsvd == 0 || sz_rsvd < 0x10a3000ULL)
        return;

    // 1. Full 0xb8-byte "NVRM" header at PA 0x083090000 (24 qwords = 0xc0 bytes).
    dumpU64Range(append, "NVRM Header @ +0x1090000", va_rsvd + 0x1090000ULL, 0x083090000ULL, 24);
    flush();

    // 2. First 16 qwords of PA 0x083091000 (0x2000B buffer pointed to by NVRM word 1) + strings.
    dumpU64Range(append, "NVRM Target @ +0x1091000", va_rsvd + 0x1091000ULL, 0x083091000ULL, 16);
    scanAsciiStrings(append, "83091000", va_rsvd + 0x1091000ULL, 0x2000, 6, 8);
    flush();

    // 3. First 16 qwords of PA 0x082000000 (boot/state table) + PA 0x082042000 (ring descs).
    dumpU64Range(append, "State Table @ +0x0000000", va_rsvd + 0x0000000ULL, 0x082000000ULL, 16);
    dumpU64Range(append, "Ring Descs @ +0x0042000", va_rsvd + 0x0042000ULL, 0x082042000ULL, 12);
    flush();

    // 4. First 8 qwords + ASCII string scan of 256 KiB (0x83050000) & 64 KiB (0x83093000).
    dumpU64Range(append, "Region 256K @ +0x1050000", va_rsvd + 0x1050000ULL, 0x083050000ULL, 8);
    scanAsciiStrings(append, "83050000", va_rsvd + 0x1050000ULL, 0x40000, 7, 8);
    dumpU64Range(append, "Region 64K @ +0x1093000", va_rsvd + 0x1093000ULL, 0x083093000ULL, 8);
    scanAsciiStrings(append, "83093000", va_rsvd + 0x1093000ULL, 0x10000, 7, 8);
    flush();

    // 5. Occupancy summary of the 16 MiB reserved pool (PA 0x082050000..0x08304ffff, 256 x 64 KiB).
    u32 non_empty_64k = 0;
    u32 first_nz_idx = 0xffffffffu;
    u32 last_nz_idx = 0;
    for (u32 blk = 0; blk < 256; blk++) {
        const volatile u64* p = reinterpret_cast<const volatile u64*>(
            va_rsvd + 0x0050000ULL + static_cast<u64>(blk) * 0x10000ULL);
        bool any = false;
        for (u32 w = 0; w < 64; w++) { // sample 64 strided qwords across each 64 KiB block
            if (p[w * 128] != 0) {
                any = true;
                break;
            }
        }
        if (any) {
            non_empty_64k++;
            if (first_nz_idx == 0xffffffffu)
                first_nz_idx = blk;
            last_nz_idx = blk;
        }
    }
    char line[192];
    std::snprintf(line, sizeof(line),
                  "\n[16 MiB Pool Occupancy @ PA 0x082050000..0x08304ffff]\n"
                  "  non_empty_64k=%u/256 first_blk=%u last_blk=%u\n",
                  non_empty_64k, first_nz_idx == 0xffffffffu ? 0u : first_nz_idx, last_nz_idx);
    append(line);
    flush();
}

} // namespace nvrm_inspect
