// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <switch/types.h>

namespace nvkernel_el1_dma {

using AppendFn = void (*)(const char*);
using FlushFn = void (*)();

struct Bar0VAs {
    u64 uflush_17070000;
    u64 pfb_17100000;
    u64 pltcg_17140000;
    u64 ltcs_cbc_1717e000;
};

// Strictly read-only EL1 SVC 0x81/0x82 edge-case matrix + proven safe
// read-only BAR0 status reads across nvkernel's 4 KAC MMIO pages.
void probeEl1DmaAndBar0(u64 va_rsvd, const Bar0VAs& bar0,
                        AppendFn append, FlushFn flush);

} // namespace nvkernel_el1_dma
