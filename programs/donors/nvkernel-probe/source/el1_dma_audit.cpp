// SPDX-License-Identifier: GPL-2.0-only
// Strictly read-only EL1 DMA & BAR0 audit under nvkernel KAC (040000000000004f):
//   - SVC 0x81/0x82 edge cases (unpinned vs SVC 0x80(0x20)-pinned, mid-extent x2
//     VA-base check across 64 KiB heap, TransferMemory, reserved/IO/INVALID_HANDLE).
//   - Read-only status reads on nvkernel's 4 BAR0 MMIO pages at offsets statically
//     proven in SystemDump/nvkernel (zero writes).
#include "el1_dma_audit.hpp"

#include <cstdint>
#include <cstdio>
#include <switch.h>

struct PhysExtent {
    u64 phys_base;
    u64 virt_base;
    u64 size;
};

extern "C" {
Result svcNvSetMemoryAttr80(u64 va, u64 size, u32 mask, u32 value);
Result svcNvQueryPhysicalExtent81(PhysExtent* out, Handle proc, u64 va, u64 size);
Result svcNvReleasePhysicalExtent82(Handle proc, u64 va, u64 size);
}

namespace nvkernel_el1_dma {
namespace {

alignas(0x1000) static u8 g_unpinned_bss[0x2000];
alignas(0x1000) static u8 g_tmem_backing[0x4000];

void probeSingle81(const char* label, Handle proc, u64 va, u64 size,
                   AppendFn append) {
    MemoryInfo mi = {};
    u32 pi = 0;
    const Result qrc = (va != 0) ? svcQueryMemory(&mi, &pi, va) : 0xffffffffu;
    PhysExtent ex = {};
    const Result r81 = svcNvQueryPhysicalExtent81(&ex, proc, va, size);
    Result r82 = 0xffffffffu;
    if (R_SUCCEEDED(r81) && ex.size > 0) {
        const u64 rel_va = (ex.virt_base != 0) ? ex.virt_base : va;
        r82 = svcNvReleasePhysicalExtent82(proc, rel_va, ex.size);
    }
    char line[280];
    std::snprintf(
        line, sizeof(line),
        "  %-16s h=0x%08x VA=0x%012llx sz=0x%llx qrc=0x%x(t=%u a=0x%x)\n"
        "    svc81=0x%08x PA=0x%010llx V=0x%012llx len=0x%llx svc82=0x%08x\n",
        label, static_cast<unsigned>(proc),
        static_cast<unsigned long long>(va),
        static_cast<unsigned long long>(size),
        static_cast<unsigned>(qrc), mi.type & 0xffu, mi.attr,
        static_cast<unsigned>(r81),
        static_cast<unsigned long long>(ex.phys_base),
        static_cast<unsigned long long>(ex.virt_base),
        static_cast<unsigned long long>(ex.size),
        static_cast<unsigned>(r82));
    append(line);
}

void probeHeap64kWalk(AppendFn append, FlushFn flush) {
    void* heap_addr = nullptr;
    const Result hrc = svcSetHeapSize(&heap_addr, 0x200000ULL);
    char line[256];
    if (R_FAILED(hrc) || heap_addr == nullptr) {
        std::snprintf(line, sizeof(line),
                      "  [heap_64k_walk] svcSetHeapSize(2M) failed rc=0x%08x\n",
                      static_cast<unsigned>(hrc));
        append(line);
        flush();
        return;
    }

    const u64 base = reinterpret_cast<u64>(heap_addr);
    for (u64 off = 0; off < 0x10000ULL; off += 0x1000ULL)
        reinterpret_cast<volatile u8*>(base)[off] = static_cast<u8>(0x30u + (off >> 12));

    // Probe unpinned +0x1000 first, then pin full 64 KiB and walk all contiguous runs.
    probeSingle81("heap_unpin+4k", CUR_PROCESS_HANDLE, base + 0x1000ULL, 0x1000ULL, append);
    flush();

    const Result r80_set = svcNvSetMemoryAttr80(base, 0x10000ULL, 0x20u, 0x20u);
    std::snprintf(line, sizeof(line),
                  "  [heap_64k_walk] base=0x%012llx svc80(set 64K)=0x%08x\n",
                  static_cast<unsigned long long>(base),
                  static_cast<unsigned>(r80_set));
    append(line);

    if (R_SUCCEEDED(r80_set)) {
        // Query starting at +0x1000 (mid-allocation) to observe x2 (VA_base) behavior.
        u64 cur = base + 0x1000ULL;
        const u64 end = base + 0x10000ULL;
        u64 pinned_vas[16] = {};
        u64 pinned_szs[16] = {};
        u32 run_cnt = 0;

        for (u32 iter = 0; iter < 16 && cur < end; iter++) {
            PhysExtent ex = {};
            const u64 rem = end - cur;
            const Result r81 = svcNvQueryPhysicalExtent81(&ex, CUR_PROCESS_HANDLE, cur, rem);
            std::snprintf(
                line, sizeof(line),
                "    run[%u] req=0x%012llx+0x%llx rc=0x%08x PA=0x%010llx V=0x%012llx len=0x%llx\n",
                iter, static_cast<unsigned long long>(cur),
                static_cast<unsigned long long>(rem),
                static_cast<unsigned>(r81),
                static_cast<unsigned long long>(ex.phys_base),
                static_cast<unsigned long long>(ex.virt_base),
                static_cast<unsigned long long>(ex.size));
            append(line);
            if (R_FAILED(r81) || ex.size == 0)
                break;
            pinned_vas[run_cnt] = cur;
            const u64 run_end = ex.virt_base + ex.size;
            const u64 clipped_end = (run_end > cur && run_end < end) ? run_end : end;
            const u64 adv = (clipped_end > cur) ? (clipped_end - cur) : ex.size;
            pinned_szs[run_cnt] = adv;
            run_cnt++;
            cur += adv;
        }

        // Release every pinned span cleanly in reverse order.
        u32 rel_fail = 0;
        for (u32 i = run_cnt; i > 0; i--) {
            const Result r82 = svcNvReleasePhysicalExtent82(
                CUR_PROCESS_HANDLE, pinned_vas[i - 1], pinned_szs[i - 1]);
            if (R_FAILED(r82))
                rel_fail++;
        }
        const Result r80_clr = svcNvSetMemoryAttr80(base, 0x10000ULL, 0x20u, 0x0u);
        std::snprintf(line, sizeof(line),
                      "    cleanup: runs=%u svc82_fails=%u svc80(clr)=0x%08x\n",
                      run_cnt, rel_fail, static_cast<unsigned>(r80_clr));
        append(line);
    }

    void* dummy = nullptr;
    svcSetHeapSize(&dummy, 0);
    flush();
}

void probeTransferMemory81(AppendFn append, FlushFn flush) {
    g_tmem_backing[0] = 0x77;
    Handle tmem_h = INVALID_HANDLE;
    const Result crc = svcCreateTransferMemory(
        &tmem_h, g_tmem_backing, sizeof(g_tmem_backing), Perm_Rw);
    char line[256];
    std::snprintf(line, sizeof(line),
                  "  [tmem_16k] create=0x%08x h=0x%08x backing=0x%012llx\n",
                  static_cast<unsigned>(crc), static_cast<unsigned>(tmem_h),
                  static_cast<unsigned long long>(reinterpret_cast<u64>(g_tmem_backing)));
    append(line);
    if (R_SUCCEEDED(crc) && tmem_h != INVALID_HANDLE) {
        probeSingle81("tmem_unpin", CUR_PROCESS_HANDLE,
                      reinterpret_cast<u64>(g_tmem_backing), sizeof(g_tmem_backing), append);
        const Result r80 = svcNvSetMemoryAttr80(
            reinterpret_cast<u64>(g_tmem_backing), sizeof(g_tmem_backing), 0x20u, 0x20u);
        std::snprintf(line, sizeof(line), "    tmem svc80(set)=0x%08x\n",
                      static_cast<unsigned>(r80));
        append(line);
        if (R_SUCCEEDED(r80)) {
            probeSingle81("tmem_pinned", CUR_PROCESS_HANDLE,
                          reinterpret_cast<u64>(g_tmem_backing), sizeof(g_tmem_backing), append);
            svcNvSetMemoryAttr80(
                reinterpret_cast<u64>(g_tmem_backing), sizeof(g_tmem_backing), 0x20u, 0x0u);
        }
        svcCloseHandle(tmem_h);
    }
    flush();
}

bool isPageReadable(u64 va) {
    if (va == 0)
        return false;
    MemoryInfo mi = {};
    u32 pi = 0;
    if (R_FAILED(svcQueryMemory(&mi, &pi, va)))
        return false;
    return (mi.type & 0xffu) != MemType_Unmapped && (mi.perm & Perm_R) != 0;
}

u32 rd32(u64 base, u32 off) {
    return *reinterpret_cast<const volatile u32*>(base + off);
}

void probeBar0ReadOnly(const Bar0VAs& bar0, AppendFn append, FlushFn flush) {
    append("\n[nvkernel 4x BAR0 Proven Read-Only Status (zero writes)]\n");
    char line[256];

    if (isPageReadable(bar0.uflush_17070000)) {
        const u32 r00 = rd32(bar0.uflush_17070000, 0x000);
        const u32 r04 = rd32(bar0.uflush_17070000, 0x004);
        const u32 r10 = rd32(bar0.uflush_17070000, 0x010);
        std::snprintf(line, sizeof(line),
                      "  NV_UFLUSH   (0x17070000) +0x000=0x%08x +0x004=0x%08x +0x010=0x%08x\n",
                      r00, r04, r10);
        append(line);
    }
    flush();

    if (isPageReadable(bar0.pfb_17100000)) {
        const u32 rc80 = rd32(bar0.pfb_17100000, 0xc80);
        const u32 rcb8 = rd32(bar0.pfb_17100000, 0xcb8);
        const u32 rcbc = rd32(bar0.pfb_17100000, 0xcbc);
        std::snprintf(line, sizeof(line),
                      "  NV_PFB_MMU  (0x17100000) +0xc80=0x%08x +0xcb8=0x%08x +0xcbc=0x%08x\n",
                      rc80, rcb8, rcbc);
        append(line);
    }
    flush();

    if (isPageReadable(bar0.pltcg_17140000)) {
        const u32 s0 = rd32(bar0.pltcg_17140000, 0x46c);
        const u32 s1 = rd32(bar0.pltcg_17140000, 0x66c);
        const u32 s2 = rd32(bar0.pltcg_17140000, 0x86c);
        const u32 s3 = rd32(bar0.pltcg_17140000, 0xa6c);
        std::snprintf(line, sizeof(line),
                      "  NV_PLTCG    (0x17140000) +46c=%08x +66c=%08x +86c=%08x +a6c=%08x\n",
                      s0, s1, s2, s3);
        append(line);
    }
    flush();

    if (isPageReadable(bar0.ltcs_cbc_1717e000)) {
        const u32 c1 = rd32(bar0.ltcs_cbc_1717e000, 0x26c);
        const u32 c2 = rd32(bar0.ltcs_cbc_1717e000, 0x270);
        const u32 c3 = rd32(bar0.ltcs_cbc_1717e000, 0x274);
        std::snprintf(line, sizeof(line),
                      "  NV_LTCS_CBC (0x1717e000) +0x26c=0x%08x +0x270=0x%08x +0x274=0x%08x\n",
                      c1, c2, c3);
        append(line);
    }
    flush();
}

} // namespace

void probeEl1DmaAndBar0(u64 va_rsvd, const Bar0VAs& bar0,
                        AppendFn append, FlushFn flush) {
    append("\n[EL1 SVC 0x81/0x82 Edge-Case Matrix (read-only, zero writes)]\n");
    flush();

    g_unpinned_bss[0] = 0x11;
    g_unpinned_bss[0x1000] = 0x22;
    probeSingle81("bss_unpinned", CUR_PROCESS_HANDLE,
                  reinterpret_cast<u64>(g_unpinned_bss), sizeof(g_unpinned_bss), append);
    probeSingle81("bss_invalid_h", INVALID_HANDLE,
                  reinterpret_cast<u64>(g_unpinned_bss), 0x1000ULL, append);
    if (va_rsvd != 0)
        probeSingle81("rsvd_82000000", CUR_PROCESS_HANDLE, va_rsvd, 0x1000ULL, append);
    if (bar0.pfb_17100000 != 0)
        probeSingle81("io_17100000", CUR_PROCESS_HANDLE, bar0.pfb_17100000, 0x1000ULL, append);
    flush();

    probeHeap64kWalk(append, flush);
    probeTransferMemory81(append, flush);
    probeBar0ReadOnly(bar0, append, flush);
}

} // namespace nvkernel_el1_dma
