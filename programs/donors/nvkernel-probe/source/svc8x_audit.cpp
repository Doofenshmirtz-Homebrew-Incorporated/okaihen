// SPDX-License-Identifier: GPL-2.0-only
// Strictly read-only / self-isolated probes under nvkernel KAC:
//   - RemoteRegion (GetInfo ids 29..33) and SVC 0x84/0x85 mapping candidates.
//   - GPU-attribute/pin/queries (SVC 0x80/0x81/0x82) on a fresh 0x84 mapping.
//   - SVC 0x90/0x91 MapInsecurePhysicalMemory read-only checks.
#include "svc8x_audit.hpp"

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
Result svcKernelMapRemote84(Handle process, u64 address, u64 size);
Result svcKernelUnmapRemote85(Handle process, u64 address, u64 size);
}

asm(
    ".section .text.svcKernelMapRemote84, \"ax\", %progbits\n"
    ".global svcKernelMapRemote84\n"
    ".type svcKernelMapRemote84, %function\n"
    "svcKernelMapRemote84:\n"
    "    svc #0x84\n"
    "    ret\n"
    ".size svcKernelMapRemote84, .-svcKernelMapRemote84\n"

    ".section .text.svcKernelUnmapRemote85, \"ax\", %progbits\n"
    ".global svcKernelUnmapRemote85\n"
    ".type svcKernelUnmapRemote85, %function\n"
    "svcKernelUnmapRemote85:\n"
    "    svc #0x85\n"
    "    ret\n"
    ".size svcKernelUnmapRemote85, .-svcKernelUnmapRemote85\n"
    ".previous\n"
);

namespace nvkernel_audit {
namespace {

bool findFreeAligned(u64 base, u64 size, u64 align, u64 need, u64* out) {
    if (size == 0 || out == nullptr)
        return false;
    u64 end = base + size;
    if (end < base)
        end = ~0ULL;
    u64 cur = (base + align - 1) & ~(align - 1);
    for (u32 iter = 0; iter < 4096 && cur + need <= end; iter++) {
        MemoryInfo mi = {};
        u32 pi = 0;
        if (R_FAILED(svcQueryMemory(&mi, &pi, cur)))
            return false;
        const u64 rs = mi.addr > cur ? mi.addr : cur;
        u64 re = mi.addr + mi.size;
        if (re < mi.addr || re > end)
            re = end;
        if ((mi.type & 0xffu) == MemType_Unmapped && re > rs) {
            const u64 cand = (rs + align - 1) & ~(align - 1);
            if (cand + need <= re) {
                *out = cand;
                return true;
            }
        }
        const u64 next = mi.addr + mi.size;
        if (next <= cur)
            break;
        cur = (next + align - 1) & ~(align - 1);
    }
    return false;
}

void logInfo(const char* name, u32 id, AppendFn append) {
    u64 val = 0;
    const Result rc = svcGetInfo(&val, id, CUR_PROCESS_HANDLE, 0);
    char line[160];
    std::snprintf(line, sizeof(line), "  %-20s id=%2u rc=0x%08x val=0x%016llx\n",
                  name, id, rc, static_cast<unsigned long long>(val));
    append(line);
}

void tryMapRemote(const char* label, u64 base, u64 size, AppendFn append) {
    char line[320];
    u64 va = 0;
    if (!findFreeAligned(base, size, 0x10000ULL, 0x10000ULL, &va)) {
        std::snprintf(line, sizeof(line),
                      "  [%s] no free 64K-aligned VA (base=0x%016llx size=0x%llx)\n",
                      label, static_cast<unsigned long long>(base),
                      static_cast<unsigned long long>(size));
        append(line);
        return;
    }

    const Result mrc = svcKernelMapRemote84(CUR_PROCESS_HANDLE, va, 0x10000ULL);
    MemoryInfo mi0 = {}, mi1 = {};
    u32 pi = 0;
    const Result q0 = svcQueryMemory(&mi0, &pi, va);
    std::snprintf(line, sizeof(line),
                  "  [%s] svc84(self, va=0x%016llx, 64K)=0x%08x query=0x%08x type=%u perm=%u attr=0x%x\n",
                  label, static_cast<unsigned long long>(va), mrc, q0,
                  mi0.type & 0xffu, mi0.perm, mi0.attr);
    append(line);
    if (R_FAILED(mrc))
        return;

    if (R_SUCCEEDED(q0) && (mi0.type & 0xffu) != MemType_Unmapped) {
        const volatile u64* p = reinterpret_cast<const volatile u64*>(va);
        const u64 qword = p[0];
        std::snprintf(line, sizeof(line),
                      "    read-only first qword=0x%016llx (no write performed)\n",
                      static_cast<unsigned long long>(qword));
        append(line);

        const Result r80a = svcNvSetMemoryAttr80(va, 0x10000ULL, 0x20u, 0x20u);
        MemoryInfo mi_attr = {};
        const Result q_attr = svcQueryMemory(&mi_attr, &pi, va);
        PhysExtent ex = {};
        const Result r81 = svcNvQueryPhysicalExtent81(&ex, CUR_PROCESS_HANDLE, va, 0x10000ULL);
        Result r82 = 0xffffffffu;
        if (R_SUCCEEDED(r81) && ex.size > 0)
            r82 = svcNvReleasePhysicalExtent82(CUR_PROCESS_HANDLE, va, ex.size);
        Result r80c = 0xffffffffu;
        if (R_SUCCEEDED(r80a))
            r80c = svcNvSetMemoryAttr80(va, 0x10000ULL, 0x20u, 0x0u);
        std::snprintf(line, sizeof(line),
                      "    svc80(set)=0x%08x attr=0x%x query=0x%08x svc81=0x%08x PA=0x%010llx V=0x%016llx len=0x%llx\n"
                      "    svc82=0x%08x svc80(clr)=0x%08x\n",
                      r80a, mi_attr.attr, q_attr, r81,
                      static_cast<unsigned long long>(ex.phys_base),
                      static_cast<unsigned long long>(ex.virt_base),
                      static_cast<unsigned long long>(ex.size), r82, r80c);
        append(line);
    }

    const Result urc = svcKernelUnmapRemote85(CUR_PROCESS_HANDLE, va, 0x10000ULL);
    const Result q1 = svcQueryMemory(&mi1, &pi, va);
    std::snprintf(line, sizeof(line),
                  "    svc85(self, va=0x%016llx, 64K)=0x%08x query=0x%08x type=%u perm=%u\n",
                  static_cast<unsigned long long>(va), urc, q1,
                  mi1.type & 0xffu, mi1.perm);
    append(line);
}

void tryInsecureMap(const char* label, u64 base, u64 size, AppendFn append) {
    char line[320];
    u64 va = 0;
    if (!findFreeAligned(base, size, 0x1000ULL, 0x1000ULL, &va)) {
        std::snprintf(line, sizeof(line), "  [%s] no free 4K VA\n", label);
        append(line);
        return;
    }
    const Result mrc = svcMapInsecurePhysicalMemory(reinterpret_cast<void*>(va), 0x1000ULL);
    MemoryInfo mi = {};
    u32 pi = 0;
    const Result qrc = svcQueryMemory(&mi, &pi, va);
    std::snprintf(line, sizeof(line),
                  "  [%s] svc90(va=0x%016llx, 4K)=0x%08x query=0x%08x type=%u perm=%u attr=0x%x\n",
                  label, static_cast<unsigned long long>(va), mrc, qrc,
                  mi.type & 0xffu, mi.perm, mi.attr);
    append(line);
    if (R_SUCCEEDED(mrc)) {
        if (R_SUCCEEDED(qrc) && (mi.type & 0xffu) != MemType_Unmapped &&
            (mi.perm & Perm_R) != 0) {
            const volatile u64* p = reinterpret_cast<const volatile u64*>(va);
            std::snprintf(line, sizeof(line),
                          "    read-only first qword=0x%016llx (no write performed)\n",
                          static_cast<unsigned long long>(p[0]));
            append(line);
        }
        const Result urc = svcUnmapInsecurePhysicalMemory(reinterpret_cast<void*>(va), 0x1000ULL);
        const Result q1 = svcQueryMemory(&mi, &pi, va);
        std::snprintf(line, sizeof(line),
                      "    svc91=0x%08x query=0x%08x type=%u\n", urc, q1, mi.type & 0xffu);
        append(line);
    }
}

} // namespace

void probeRemoteMemoryAudit(AppendFn append, FlushFn flush) {
    char line[320];
    append("\n[SVC 0x84/0x85 Remote-Region & SVC 0x90/0x91 Audit]\n");
    logInfo("AslrRegionAddress", InfoType_AslrRegionAddress, append);
    logInfo("AslrRegionSize", InfoType_AslrRegionSize, append);
    logInfo("AliasRegionAddress", 2, append);
    logInfo("AliasRegionSize", 3, append);
    logInfo("HeapRegionAddress", 4, append);
    logInfo("HeapRegionSize", 5, append);
    logInfo("RemoteRegionAddress", 29, append);
    logInfo("RemoteRegionSize", 30, append);
    logInfo("RemoteMemoryUsage", 31, append);
    logInfo("RemoteMemoryUsagePeak", 32, append);
    logInfo("ProcessPageSize", 33, append);
    logInfo("Region37Address", 37, append);
    logInfo("Region38Size", 38, append);
    flush();

    u64 aslr = 0, aslr_sz = 0, alias = 0, alias_sz = 0, remote = 0, remote_sz = 0;
    u64 reg37 = 0, reg37_sz = 0;
    svcGetInfo(&aslr, InfoType_AslrRegionAddress, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&aslr_sz, InfoType_AslrRegionSize, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&alias, 2, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&alias_sz, 3, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&remote, 29, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&remote_sz, 30, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&reg37, 37, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&reg37_sz, 38, CUR_PROCESS_HANDLE, 0);
    std::snprintf(line, sizeof(line),
                  "  regions: aslr=0x%016llx+0x%llx alias=0x%016llx+0x%llx remote=0x%016llx+0x%llx reg37=0x%016llx+0x%llx\n",
                  static_cast<unsigned long long>(aslr),
                  static_cast<unsigned long long>(aslr_sz),
                  static_cast<unsigned long long>(alias),
                  static_cast<unsigned long long>(alias_sz),
                  static_cast<unsigned long long>(remote),
                  static_cast<unsigned long long>(remote_sz),
                  static_cast<unsigned long long>(reg37),
                  static_cast<unsigned long long>(reg37_sz));
    append(line);
    flush();

    tryMapRemote("remote", remote, remote_sz, append);
    flush();
    if (reg37_sz > 0) {
        tryMapRemote("reg37", reg37, reg37_sz, append);
        flush();
    }
    tryMapRemote("alias", alias, alias_sz, append);
    flush();
    tryMapRemote("aslr", aslr, aslr_sz, append);
    flush();

    append("\n[SVC 0x90/0x91 MapInsecurePhysicalMemory Audit]\n");
    flush();
    tryInsecureMap("remote", remote, remote_sz, append);
    flush();
    tryInsecureMap("alias", alias, alias_sz, append);
    flush();
    tryInsecureMap("aslr", aslr, aslr_sz, append);
    flush();
}

} // namespace nvkernel_audit
