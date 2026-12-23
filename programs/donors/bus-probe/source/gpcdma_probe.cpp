// SPDX-License-Identifier: GPL-2.0-only
// Strictly read-only Tegra GPCDMA channel register probe under Bus KAC
// (040000000000000a). Reads the 10 channel register offsets statically proven
// in SystemDump/Bus (0x13044, 0x14870, 0x17954..0x17c10) across channels 0..3
// (PA 0x02610000..0x02640000). Zero MMIO writes; zero live SMMU device attach.
#include "gpcdma_probe.hpp"

#include <cstdint>
#include <switch.h>

namespace {

constexpr u64 kGpcdmaChannels[4] = {
    0x02610000ULL,
    0x02620000ULL,
    0x02630000ULL,
    0x02640000ULL,
};

u32 rd32(u64 base, u32 off) {
    return *reinterpret_cast<const volatile u32*>(base + off);
}

} // namespace

void probeBusGpcdmaReadOnly(BusProbeLineFn add_line) {
    add_line("%s", "");
    add_line("[GPCDMA Read-Only Channel Snapshot (PA 0x02610000..0x02640000, zero writes)]");

    for (u32 ch = 0; ch < 4; ch++) {
        u64 va = 0, out_sz = 0;
        const Result qrc = svcQueryMemoryMapping(&va, &out_sz, kGpcdmaChannels[ch], 0x1000ULL);
        if (R_FAILED(qrc) || va == 0 || out_sz < 0x30ULL) {
            add_line("  ch%u PA=0x%09llx qrc=0x%08x VA=0x%016llx sz=0x%llx (skip)",
                     ch, static_cast<unsigned long long>(kGpcdmaChannels[ch]),
                     static_cast<unsigned>(qrc),
                     static_cast<unsigned long long>(va),
                     static_cast<unsigned long long>(out_sz));
            continue;
        }

        MemoryInfo mi = {};
        u32 pi = 0;
        const Result mrc = svcQueryMemory(&mi, &pi, va);
        if (R_FAILED(mrc) || (mi.type & 0xffu) == MemType_Unmapped || (mi.perm & Perm_R) == 0) {
            add_line("  ch%u PA=0x%09llx unreadable mrc=0x%08x t=%u perm=0x%x",
                     ch, static_cast<unsigned long long>(kGpcdmaChannels[ch]),
                     static_cast<unsigned>(mrc), mi.type & 0xffu, mi.perm);
            continue;
        }

        const u32 csr      = rd32(va, 0x00);
        const u32 status   = rd32(va, 0x04);
        const u32 csre     = rd32(va, 0x08);
        const u32 src_ptr  = rd32(va, 0x0c);
        const u32 dst_ptr  = rd32(va, 0x10);
        const u32 hi_addr  = rd32(va, 0x14);
        const u32 mc_seq   = rd32(va, 0x18);
        const u32 mmio_seq = rd32(va, 0x1c);
        const u32 wcount   = rd32(va, 0x20);
        const u32 xfer     = rd32(va, 0x28);

        add_line("  ch%u (0x%08llx) CSR=%08x STA=%08x(busy=%u) CSRE=%08x SRC=%08x DST=%08x",
                 ch, static_cast<unsigned long long>(kGpcdmaChannels[ch]),
                 csr, status, (status >> 31) & 1u, csre, src_ptr, dst_ptr);
        add_line("      HI=%08x MC_SEQ=%08x MMIO_SEQ=%08x WCNT=%08x XFER=%08x",
                 hi_addr, mc_seq, mmio_seq, wcount, xfer);
    }

    // Isolated (zero-device) DevAS creation matching Bus 0x15694 (base=0, size=4 GiB).
    // Never attaches live DeviceName 0x02 so stock Bus GPCDMA is unaffected.
    Handle das = INVALID_HANDLE;
    const Result drc = svcCreateDeviceAddressSpace(&das, 0ULL, 0x100000000ULL);
    Result arc = 0xffffffffu;
    if (R_SUCCEEDED(drc) && das != INVALID_HANDLE) {
        arc = svcAttachDeviceAddressSpace(0xffffffffu, das);
        svcCloseHandle(das);
    }
    add_line("  isolated_das(0, 4GiB): create=0x%08x attach(0xffffffff)=0x%08x",
             static_cast<unsigned>(drc), static_cast<unsigned>(arc));
}
