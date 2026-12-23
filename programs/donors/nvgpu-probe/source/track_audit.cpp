// SPDX-License-Identifier: GPL-2.0-only
// Strictly read-only / self-isolated EL1 boundary checks under nvservices KAC.
// Never attaches any live hardware SMMU device; never writes GPU BAR0.
#include "track_audit.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>

extern "C" {
Result svcNvMap84(Handle h, u64 va, u64 size);
Result svcNvUnmap85(Handle h, u64 va, u64 size);
}

namespace nvgpu_audit {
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

void tryMapRemoteRegion(const char* label, u64 base, u64 size, AppendFn append) {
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

    const Result mrc = svcNvMap84(CUR_PROCESS_HANDLE, va, 0x10000ULL);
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

    if (R_SUCCEEDED(q0) && (mi0.type & 0xffu) != MemType_Unmapped &&
        (mi0.perm & Perm_Rw) == Perm_Rw) {
        volatile u64* p = reinterpret_cast<volatile u64*>(va);
        const u64 old = *p;
        const u64 pattern = 0x544553544d52454dULL;
        *p = pattern;
        __sync_synchronize();
        const u64 rb = *p;
        __sync_synchronize();
        *p = old;
        std::snprintf(line, sizeof(line),
                      "    rw test: old=0x%016llx wrote=0x%016llx read=0x%016llx%s\n",
                      static_cast<unsigned long long>(old),
                      static_cast<unsigned long long>(pattern),
                      static_cast<unsigned long long>(rb),
                      rb == pattern ? " OK" : " MISMATCH");
        append(line);
    }

    const Result urc = svcNvUnmap85(CUR_PROCESS_HANDLE, va, 0x10000ULL);
    const Result q1 = svcQueryMemory(&mi1, &pi, va);
    std::snprintf(line, sizeof(line),
                  "    svc85(self, va=0x%016llx, 64K)=0x%08x query=0x%08x type=%u perm=%u\n",
                  static_cast<unsigned long long>(va), urc, q1,
                  mi1.type & 0xffu, mi1.perm);
    append(line);
}

void logInfo(const char* name, u32 id, AppendFn append) {
    u64 val = 0;
    const Result rc = svcGetInfo(&val, id, CUR_PROCESS_HANDLE, 0);
    char line[160];
    std::snprintf(line, sizeof(line), "  %-20s id=%2u rc=0x%08x val=0x%016llx\n",
                  name, id, rc, static_cast<unsigned long long>(val));
    append(line);
}

} // namespace

void probeRemoteRegionSvcs(AppendFn append) {
    char line[256];
    append("\n[SVC 0x84/0x85 Remote-Region & Region Layout Audit]\n");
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

    tryMapRemoteRegion("remote", remote, remote_sz, append);
    if (reg37_sz > 0)
        tryMapRemoteRegion("reg37", reg37, reg37_sz, append);
    tryMapRemoteRegion("alias", alias, alias_sz, append);
    tryMapRemoteRegion("aslr", aslr, aslr_sz, append);
}

void probeSmmuOptionAudit(AppendFn append) {
    char line[256];
    alignas(0x1000) static u8 page[0x1000] = {};
    page[0] = 0x5a;
    const u64 pva = reinterpret_cast<u64>(page);

    append("\n[Isolated DevAS SVC 0x59/0x5a option & geometry audit]\n");

    struct Geo { u64 base; u64 size; };
    const Geo geos[] = {
        { 0x0ULL, 0x100000000ULL },
        { 0x0ULL, 0x400000000ULL },
        { 0x0ULL, 0x1000000000ULL },
        { 0x0ULL, 0x10000000000ULL },
        { 0x80000000ULL, 0x70000000ULL },
        { 0x100000000ULL, 0x100000000ULL },
        { 0x0ULL, 0x1001ULL },
    };
    for (const auto& geo : geos) {
        Handle das = INVALID_HANDLE;
        const Result rc = svcCreateDeviceAddressSpace(&das, geo.base, geo.size);
        if (R_SUCCEEDED(rc) && das != INVALID_HANDLE)
            svcCloseHandle(das);
        std::snprintf(line, sizeof(line),
                      "  createDAS(base=0x%llx,size=0x%llx)=0x%08x%s\n",
                      static_cast<unsigned long long>(geo.base),
                      static_cast<unsigned long long>(geo.size), rc,
                      R_SUCCEEDED(rc) ? " OK" : "");
        append(line);
    }

    Handle das = INVALID_HANDLE;
    Result crc = svcCreateDeviceAddressSpace(&das, 0ULL, 0x100000000ULL);
    if (R_FAILED(crc) || das == INVALID_HANDLE) {
        std::snprintf(line, sizeof(line), "  isolated DAS create failed rc=0x%08x\n", crc);
        append(line);
        return;
    }

    struct OptTest { bool aligned; u32 option; };
    const OptTest tests[] = {
        { false, 0x00001 }, { false, 0x00003 },
        { false, 0x10001 }, { false, 0x10003 },
        { false, 0x20001 }, { false, 0x40001 },
        { false, 0x80001 }, { false, 0x100001 },
        { false, 0x20000001 },
        { true,  0x00001 }, { true,  0x00003 },
        { true,  0x10001 }, { true,  0x10003 },
        { true,  0x20001 },
    };

    u32 idx = 0;
    for (const auto& t : tests) {
        // host1x requires process VA and device VA to share low 22 bits.
        const u64 low = pva & 0x3fffffULL;
        const u64 dva = (static_cast<u64>(idx) + 1ULL) * 0x400000ULL | low;
        Result mrc;
        if (t.aligned) {
            mrc = svcMapDeviceAddressSpaceAligned(
                das, CUR_PROCESS_HANDLE, pva, 0x1000ULL, dva, t.option);
        } else {
            mrc = svcMapDeviceAddressSpaceByForce(
                das, CUR_PROCESS_HANDLE, pva, 0x1000ULL, dva, t.option);
        }
        MemoryInfo mi = {};
        u32 pi = 0;
        (void)svcQueryMemory(&mi, &pi, pva);
        Result urc = 0;
        if (R_SUCCEEDED(mrc)) {
            urc = svcUnmapDeviceAddressSpace(
                das, CUR_PROCESS_HANDLE, pva, 0x1000ULL, dva);
        }
        std::snprintf(line, sizeof(line),
                      "  %s opt=0x%08x dva=0x%010llx map=0x%08x attr=0x%x unmap=0x%08x\n",
                      t.aligned ? "aligned" : "byforce", t.option,
                      static_cast<unsigned long long>(dva), mrc, mi.attr, urc);
        append(line);
        idx++;
    }
    svcCloseHandle(das);
}

} // namespace nvgpu_audit
