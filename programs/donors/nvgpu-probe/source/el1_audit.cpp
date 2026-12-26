// SPDX-License-Identifier: GPL-2.0-only
// Strictly read-only / self-isolated EL1 boundary checks under nvservices KAC.
// Never attaches any live hardware SMMU device; never writes GPU BAR0.
#include "el1_audit.hpp"

#include <cstdint>
#include <cstdio>

extern "C" {
Result svcNvSetMemoryAttr80(u64 va, u64 size, u32 mask, u32 value);
Result svcNvMap84(Handle h, u64 va, u64 size);
Result svcNvUnmap85(Handle h, u64 va, u64 size);
}

asm(
    ".section .text.svcNvSetMemoryAttr80, \"ax\", %progbits\n"
    ".global svcNvSetMemoryAttr80\n"
    ".type svcNvSetMemoryAttr80, %function\n"
    "svcNvSetMemoryAttr80:\n"
    "    svc #0x80\n"
    "    ret\n"
    ".size svcNvSetMemoryAttr80, .-svcNvSetMemoryAttr80\n"

    ".section .text.svcNvMap84, \"ax\", %progbits\n"
    ".global svcNvMap84\n"
    ".type svcNvMap84, %function\n"
    "svcNvMap84:\n"
    "    svc #0x84\n"
    "    ret\n"
    ".size svcNvMap84, .-svcNvMap84\n"

    ".section .text.svcNvUnmap85, \"ax\", %progbits\n"
    ".global svcNvUnmap85\n"
    ".type svcNvUnmap85, %function\n"
    "svcNvUnmap85:\n"
    "    svc #0x85\n"
    "    ret\n"
    ".size svcNvUnmap85, .-svcNvUnmap85\n"

    ".section .text.svcNvQueryPhysicalExtent81, \"ax\", %progbits\n"
    ".global svcNvQueryPhysicalExtent81\n"
    ".type svcNvQueryPhysicalExtent81, %function\n"
    "svcNvQueryPhysicalExtent81:\n"
    "    svc #0x81\n"
    "    ret\n"
    ".size svcNvQueryPhysicalExtent81, .-svcNvQueryPhysicalExtent81\n"

    ".section .text.svcNvReleasePhysicalExtent82, \"ax\", %progbits\n"
    ".global svcNvReleasePhysicalExtent82\n"
    ".type svcNvReleasePhysicalExtent82, %function\n"
    "svcNvReleasePhysicalExtent82:\n"
    "    svc #0x82\n"
    "    ret\n"
    ".size svcNvReleasePhysicalExtent82, .-svcNvReleasePhysicalExtent82\n"
    ".previous\n"
);

namespace nvgpu_audit {
namespace {

alignas(0x1000) u8 g_isolated_page[0x1000] = {};

} // namespace

void probeDevAsIsolated(AppendFn append) {
    char line[256];
    append("\n[Isolated DevAS Audit (SVC 0x56/0x57/0x59/0x5a/0x5c, zero live devices)]\n");

    Handle das = INVALID_HANDLE;
    // Exact 4 GiB DevAS size from nvservices .data 0x232e20.
    const Result crc = svcCreateDeviceAddressSpace(&das, 0ULL, 0x100000000ULL);
    std::snprintf(line, sizeof(line), "  svcCreateDeviceAddressSpace(0, 4GiB) rc=0x%08x h=0x%x\n",
                  crc, das);
    append(line);
    if (R_FAILED(crc) || das == INVALID_HANDLE)
        return;

    // Invalid device verifies SVC 0x57 is KAC-permitted without touching any SMMU stream.
    const Result bad_att = svcAttachDeviceAddressSpace(0xffffffffULL, das);
    std::snprintf(line, sizeof(line), "  svcAttachDeviceAddressSpace(0xffffffff) rc=0x%08x\n", bad_att);
    append(line);

    g_isolated_page[0] = 0x5a;
    const u64 pva = reinterpret_cast<u64>(g_isolated_page);
    MemoryInfo mi0 = {}, mi1 = {}, mi2 = {};
    u32 pi = 0;
    svcQueryMemory(&mi0, &pi, pva);

    // SVC 0x59 MapDeviceAddressSpaceByForce (RO) + SVC 0x5c Unmap on unattached DAS.
    const Result r59 = svcMapDeviceAddressSpaceByForce(
        das, CUR_PROCESS_HANDLE, pva, 0x1000ULL, 0x00400000ULL, Perm_R);
    svcQueryMemory(&mi1, &pi, pva);
    const Result r5c_a = R_SUCCEEDED(r59)
        ? svcUnmapDeviceAddressSpace(das, CUR_PROCESS_HANDLE, pva, 0x1000ULL, 0x00400000ULL)
        : 0xffffffffu;
    svcQueryMemory(&mi2, &pi, pva);
    std::snprintf(line, sizeof(line),
                  "  svc59(ByForce RO, dva=0x400000) rc=0x%08x attr(0x%x->0x%x->0x%x) unmap=0x%08x\n",
                  r59, mi0.attr, mi1.attr, mi2.attr, r5c_a);
    append(line);

    // SVC 0x5a MapDeviceAddressSpaceAligned (matching low 22 bits per host1x.md).
    const u64 aligned_dva = 0x00800000ULL | (pva & 0x3fffffULL);
    const Result r5a = svcMapDeviceAddressSpaceAligned(
        das, CUR_PROCESS_HANDLE, pva, 0x1000ULL, aligned_dva, Perm_R);
    const Result r5c_b = R_SUCCEEDED(r5a)
        ? svcUnmapDeviceAddressSpace(das, CUR_PROCESS_HANDLE, pva, 0x1000ULL, aligned_dva)
        : 0xffffffffu;
    std::snprintf(line, sizeof(line),
                  "  svc5a(Aligned RO, dva=0x%llx) rc=0x%08x unmap=0x%08x\n",
                  static_cast<unsigned long long>(aligned_dva), r5a, r5c_b);
    append(line);

    svcCloseHandle(das);
}

void probeSwitch2Svcs80_84_85(u64 free_va_64k, AppendFn append) {
    char line[256];
    append("\n[Switch 2 Private SVCs 0x80 / 0x84 / 0x85 Audit]\n");

    const u64 pva = reinterpret_cast<u64>(g_isolated_page);
    MemoryInfo mi0 = {}, mi1 = {}, mi2 = {};
    u32 pi = 0;
    svcQueryMemory(&mi0, &pi, pva);
    const Result r80_set = svcNvSetMemoryAttr80(pva, 0x1000ULL, 0x20u, 0x20u);
    svcQueryMemory(&mi1, &pi, pva);
    const Result r80_clr = R_SUCCEEDED(r80_set)
        ? svcNvSetMemoryAttr80(pva, 0x1000ULL, 0x20u, 0x0u)
        : 0xffffffffu;
    svcQueryMemory(&mi2, &pi, pva);
    std::snprintf(line, sizeof(line),
                  "  svc80(mask=0x20 on BSS): set=0x%08x clr=0x%08x attr(0x%x->0x%x->0x%x)\n",
                  r80_set, r80_clr, mi0.attr, mi1.attr, mi2.attr);
    append(line);

    if (free_va_64k == 0) {
        append("  svc84/85 skipped: no 64 KiB aligned free VA\n");
        return;
    }

    const Result r84_inv = svcNvMap84(INVALID_HANDLE, free_va_64k, 0x10000ULL);
    const Result r84_proc = svcNvMap84(CUR_PROCESS_HANDLE, free_va_64k, 0x10000ULL);
    std::snprintf(line, sizeof(line),
                  "  svc84(INVALID, va=0x%llx, 64K)=0x%08x  svc84(SELF_PROC)=0x%08x\n",
                  static_cast<unsigned long long>(free_va_64k), r84_inv, r84_proc);
    append(line);

    // Test SVC 0x84/0x85 with a freshly created 64 KiB TransferMemory handle.
    TransferMemory tm = {};
    const Result tm_rc = tmemCreate(&tm, 0x10000u, Perm_Rw);
    if (R_SUCCEEDED(tm_rc)) {
        const Result r84_tm = svcNvMap84(tm.handle, free_va_64k, 0x10000ULL);
        MemoryInfo qm = {};
        u32 qpi = 0;
        Result qrc = svcQueryMemory(&qm, &qpi, free_va_64k);
        const Result r85_tm = R_SUCCEEDED(r84_tm)
            ? svcNvUnmap85(tm.handle, free_va_64k, 0x10000ULL)
            : 0xffffffffu;
        std::snprintf(line, sizeof(line),
                      "  svc84(TransferMem 64K)=0x%08x query=0x%08x(type=%u perm=%u attr=0x%x) svc85=0x%08x\n",
                      r84_tm, qrc, qm.type & 0xffu, qm.perm, qm.attr, r85_tm);
        append(line);
        tmemClose(&tm);
    } else {
        std::snprintf(line, sizeof(line), "  tmemCreate(64K) failed: 0x%08x\n", tm_rc);
        append(line);
    }
}

void probeGpuBar0Proven(u64 va_bar0, AppendFn append) {
    char line[768];
    const volatile u32* bar0 = reinterpret_cast<const volatile u32*>(va_bar0);

    // Proven always-on NV_PMC + nvkernel/nvservices-proven pure-read BAR0 offsets:
    //   nvservices 0xe2f94 (+0x0224fc), 0x972c4 (+0x100cbc), 0xec148 (+0x1fa854).
    // Never touch PGRAPH (0x40xxxx) while ELPG may gate it.
    const u32 boot0   = bar0[0x000000 / 4];
    const u32 boot1   = bar0[0x000004 / 4];
    const u32 boot42  = bar0[0x000108 / 4];
    const u32 enable  = bar0[0x000200 / 4];
    const u32 ptop_fc = bar0[0x0224fc / 4];
    const u32 mmu_c80 = bar0[0x100c80 / 4];
    const u32 mmu_cb8 = bar0[0x100cb8 / 4];
    const u32 mmu_cbc = bar0[0x100cbc / 4];
    const u32 ltc_46c = bar0[0x14046c / 4];
    const u32 ltc_66c = bar0[0x14066c / 4];
    const u32 ltc_86c = bar0[0x14086c / 4];
    const u32 ltc_a6c = bar0[0x140a6c / 4];
    const u32 cmd_26c = bar0[0x17e26c / 4];
    const u32 wpr_854 = bar0[0x1fa854 / 4];

    std::snprintf(line, sizeof(line),
                  "\n[GPU BAR0 Proven Read-Only Probe (PA 0x017000000)]\n"
                  "  NV_PMC_BOOT_0    (+0x000000) = 0x%08x\n"
                  "  NV_PMC_BOOT_1    (+0x000004) = 0x%08x\n"
                  "  NV_PMC_BOOT_42   (+0x000108) = 0x%08x\n"
                  "  NV_PMC_ENABLE    (+0x000200) = 0x%08x\n"
                  "  NV_PTOP_24fc     (+0x0224fc) = 0x%08x\n"
                  "  PFB_MMU_c80/cb8  (+0x100c80) = 0x%08x / 0x%08x\n"
                  "  PFB_MMU_cbc      (+0x100cbc) = 0x%08x\n"
                  "  PLTCG_st_46c..a6c(+0x140x6c) = %08x %08x %08x %08x\n"
                  "  NVK_cmd_26c      (+0x17e26c) = 0x%08x\n"
                  "  PFB_WPR_1fa854   (+0x1fa854) = 0x%08x\n",
                  boot0, boot1, boot42, enable, ptop_fc,
                  mmu_c80, mmu_cb8, mmu_cbc,
                  ltc_46c, ltc_66c, ltc_86c, ltc_a6c,
                  cmd_26c, wpr_854);
    append(line);

    // Proven read-only NV_PTOP_DEVICE_INFO2 table at BAR0 +0x022800
    // (nvservices 0xe2f94..0xe3034: version=(ptop_fc&0xf)==2, count=(ptop_fc>>20)).
    if (ptop_fc != 0xffffffffu && (ptop_fc & 0xffff0000u) != 0xbadf0000u &&
        (ptop_fc & 0xfu) == 2u) {
        u32 cnt = ptop_fc >> 20;
        if (cnt > 64u)
            cnt = 64u;
        std::snprintf(line, sizeof(line),
                      "  NV_PTOP_DEVICE_INFO2 (+0x022800, count=%u):\n", cnt);
        append(line);
        for (u32 i = 0; i < cnt; i += 4u) {
            char row[160];
            int off = std::snprintf(row, sizeof(row), "    [%02u] +0x%06x:",
                                    i, 0x022800u + i * 4u);
            for (u32 j = 0; j < 4u && (i + j) < cnt && off > 0 &&
                            static_cast<size_t>(off) < sizeof(row) - 12u; j++) {
                const u32 v = bar0[(0x022800u + (i + j) * 4u) / 4u];
                off += std::snprintf(row + off, sizeof(row) - static_cast<size_t>(off),
                                     " %08x", v);
            }
            if (off > 0 && static_cast<size_t>(off) < sizeof(row) - 2u) {
                row[off++] = '\n';
                row[off] = '\0';
            }
            append(row);
        }
    }
}

} // namespace nvgpu_audit
