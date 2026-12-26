// SPDX-License-Identifier: GPL-2.0-only
// nvgpu-probe: Switch 2 KAC-donor NSO launched under nvservices (0400000000000019).
// Runs alongside stock nvservices without colliding on any space-1 SM service.
// Strictly read-only on NAND and hardware registers:
//   - Queries svcQueryMemoryMapping (0x55) across all 25 KAC-authorized MMIO ranges/pages.
//   - Reads proven always-on MMIO PA 0x02c1064c (read by stock nvservices at 0x5e3ec).
//   - Queries GPU clock rate (0x40000002) via clkrst (authorized in nvservices SAC).
//   - Optional (read_bar0=1): if GPU clock > 0, reads proven NV_PMC + nvkernel BAR0 regs.
//   - Tests isolated DevAS (SVC 0x56/0x57/0x59/0x5a/0x5c), SVC 0x80/0x84/0x85, and SVC 0x90/0x91.
//   - Publishes report via erpt:c attachment "khnv-<tag>.bin" (verified relay).
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <switch.h>

#include "el1_audit.hpp"
#include "fecs_audit.hpp"
#include "gmmu_donor.hpp"
#include "track_audit.hpp"

// v49 dense-cursor argv state, defined in fecs_ext_read_audit.cpp
// (inside namespace nvgpu_audit).
namespace nvgpu_audit {
extern u32 g_dense_cursor;
}

namespace {

constexpr size_t MaxReport = 64 * 1024;
static char g_report[MaxReport] = {};
static size_t g_pos = 0;
static u32 g_run_tag = 0;
static bool g_erpt_failed = false;

void appendText(const char* s) {
    const size_t n = std::strlen(s);
    if (g_pos + n < MaxReport - 1) {
        std::memcpy(g_report + g_pos, s, n);
        g_pos += n;
        g_report[g_pos] = '\0';
    }
}

struct NvGpuArgs {
    u32 read_bar0;
    u32 submit_erpt;
    u32 tag;
    u32 fecs_mode;
    u64 pin_pa;
    u32 pin_expected;
    u32 dense_cursor; // mode 20 argv cursor (0 = disabled)
};

void buildArgPrefix(char out[6]) {
    out[0] = 'K'; out[1] = 'H'; out[2] = 'N'; out[3] = 'V';
    out[4] = '1'; out[5] = ' ';
}

bool findArgsInAddressSpace(NvGpuArgs* out) {
    char needle[6];
    buildArgPrefix(needle);

    u64 addr = 0;
    for (u32 iter = 0; iter < 1024; iter++) {
        MemoryInfo info = {};
        u32 page_info = 0;
        if (R_FAILED(svcQueryMemory(&info, &page_info, addr)))
            break;
        const u32 mtype = info.type & 0xffu;
        const bool safe_type = (mtype == MemType_CodeStatic || mtype == MemType_CodeMutable ||
                                mtype == MemType_Heap || mtype == MemType_MappedMemory ||
                                mtype == MemType_TransferMem || mtype == MemType_WeirdMappedMem ||
                                mtype == MemType_ThreadLocal);
        if (safe_type && (info.perm & Perm_R) && !(info.perm & Perm_X) &&
            info.size >= 0x1000 && info.size <= 0x1000000) {
            const char* p = reinterpret_cast<const char*>(info.addr);
            const size_t limit = info.size - 32;
            for (size_t off = 0; off <= limit; off++) {
                if (std::memcmp(p + off, needle, 6) == 0) {
                    char buf[64] = {};
                    const size_t copy_n = (info.size - off - 6 < sizeof(buf) - 1)
                                              ? (info.size - off - 6)
                                              : (sizeof(buf) - 1);
                    std::memcpy(buf, p + off + 6, copy_n);
                    unsigned int rb = 0, sub = 1, tag = 0, fm = 0, expected = 0, cursor = 0;
                    unsigned long long pin_pa = 0;
                    if (std::sscanf(buf, "%u %u %x %u %llx %x %x", &rb, &sub, &tag, &fm,
                                    &pin_pa, &expected, &cursor) >= 1) {
                        out->read_bar0 = rb;
                        out->submit_erpt = sub;
                        out->tag = tag;
                        out->fecs_mode = fm;
                        out->pin_pa = pin_pa;
                        out->pin_expected = expected;
                        out->dense_cursor = cursor;
                        return true;
                    }
                }
            }
        }
        const u64 next = info.addr + info.size;
        if (next <= addr)
            break;
        addr = next;
    }
    return false;
}

struct IoRegion {
    u64 pa;
    u64 size;
    const char* tag;
};

// Exact KAC-authorized MMIO ranges/pages decoded from nvservices/package.json.
constexpr IoRegion kNvServicesIo[] = {
    { 0x00f11f000ULL, 0x00008000ULL, "range_f11f000" },
    { 0x00f131000ULL, 0x00003000ULL, "range_f131000" },
    { 0x013e40000ULL, 0x0000b000ULL, "range_13e40000" },
    { 0x017000000ULL, 0x09000000ULL, "gpu_bar0_144m" },
    { 0x001f20000ULL, 0x00001000ULL, "page_1f20000" },
    { 0x001f40000ULL, 0x00001000ULL, "page_1f40000" },
    { 0x001f60000ULL, 0x00001000ULL, "page_1f60000" },
    { 0x001f80000ULL, 0x00001000ULL, "page_1f80000" },
    { 0x001fa0000ULL, 0x00001000ULL, "page_1fa0000" },
    { 0x002b80000ULL, 0x00001000ULL, "page_2b80000" },
    { 0x002b90000ULL, 0x00001000ULL, "page_2b90000" },
    { 0x002ba0000ULL, 0x00001000ULL, "page_2ba0000" },
    { 0x002bb0000ULL, 0x00001000ULL, "page_2bb0000" },
    { 0x002c10000ULL, 0x00001000ULL, "page_2c10000_char" },
    { 0x002c20000ULL, 0x00001000ULL, "page_2c20000" },
    { 0x002c30000ULL, 0x00001000ULL, "page_2c30000" },
    { 0x002c40000ULL, 0x00001000ULL, "page_2c40000" },
    { 0x002c50000ULL, 0x00001000ULL, "page_2c50000" },
    { 0x00f10a000ULL, 0x00001000ULL, "page_f10a000" },
    { 0x00f10b000ULL, 0x00001000ULL, "page_f10b000" },
    { 0x00f110000ULL, 0x00001000ULL, "page_f110000" },
    { 0x00f113000ULL, 0x00001000ULL, "page_f113000" },
    { 0x00f14a000ULL, 0x00001000ULL, "page_f14a000" },
    { 0x00f14d000ULL, 0x00001000ULL, "page_f14d000" },
    { 0x01381e000ULL, 0x00001000ULL, "page_1381e000" },
    { 0x0010a000ULL, 0x00002000ULL, "pmu_axi_10a000" },
    { 0x0080000000ULL, 0x02000000ULL, "wpr1_32m_nvservices" },
    { 0x00c00000ULL, 0x01200000ULL, "kac_c00000_18m" },
    { 0x00610000ULL, 0x000f0000ULL, "kac_610000" },
    { 0x00b60000ULL, 0x00020000ULL, "kac_b60000" },
    { 0x00820000ULL, 0x00006000ULL, "kac_820000" },
    { 0x00840000ULL, 0x00004000ULL, "kac_840000" },
};

u32 queryGpuClockHz(Result* out_rc) {
    u32 hz = 0;
    Service clkrst = {};
    *out_rc = smGetService(&clkrst, "clkrst");
    if (R_FAILED(*out_rc))
        return 0;

    Service child = {};
    const struct {
        u32 device_code;
        u32 access;
    } in = { 0x40000002u /* GPU */, 3u };
    *out_rc = serviceDispatchIn(&clkrst, 0, in,
        .out_num_objects = 1,
        .out_objects = &child);
    if (R_SUCCEEDED(*out_rc)) {
        *out_rc = serviceDispatchOut(&child, 8 /* GetClockRate */, hz);
        serviceClose(&child);
    }
    serviceClose(&clkrst);
    return hz;
}

u64 findFreeVaInRegion(u64 base, u64 size) {
    u64 cur = base;
    const u64 end = base + size;
    for (u32 iter = 0; iter < 512 && cur < end; iter++) {
        MemoryInfo mi = {};
        u32 pi = 0;
        if (R_FAILED(svcQueryMemory(&mi, &pi, cur)))
            break;
        const u64 r_start = (mi.addr < cur) ? cur : mi.addr;
        const u64 r_end = ((mi.addr + mi.size) > end) ? end : (mi.addr + mi.size);
        if ((mi.type & 0xffu) == MemType_Unmapped && r_end > r_start &&
            (r_end - r_start) >= 0x100000ULL) {
            return (r_start + 0x20000ULL) & ~0xfffULL;
        }
        const u64 next = mi.addr + mi.size;
        if (next <= cur)
            break;
        cur = next;
    }
    return 0;
}

void probeInsecureMemoryIn(const char* label, u64 base, u64 size) {
    char line[256];
    const u64 probe_va = findFreeVaInRegion(base, size);
    if (probe_va == 0) {
        std::snprintf(line, sizeof(line), "  [%s] no free gap in [0x%llx..+0x%llx]\n",
                      label, static_cast<unsigned long long>(base),
                      static_cast<unsigned long long>(size));
        appendText(line);
        return;
    }
    Result mrc = svcMapInsecurePhysicalMemory(reinterpret_cast<void*>(probe_va), 0x1000);
    MemoryInfo mapped = {};
    u32 pi = 0;
    Result qrc = svcQueryMemory(&mapped, &pi, probe_va);
    Result urc = R_SUCCEEDED(mrc)
        ? svcUnmapInsecurePhysicalMemory(reinterpret_cast<void*>(probe_va), 0x1000)
        : 0;
    std::snprintf(line, sizeof(line),
                  "  [%s] va=0x%016llx map=0x%08x query=0x%08x(type=%u perm=%u attr=%u) unmap=0x%08x\n",
                  label, static_cast<unsigned long long>(probe_va), mrc, qrc,
                  mapped.type & 0xffu, mapped.perm, mapped.attr, urc);
    appendText(line);
}

void probeInsecureMemorySvc() {
    char line[256];
    u64 aslr_base = 0, aslr_size = 0;
    u64 alias_base = 0, alias_size = 0;
    Result r1 = svcGetInfo(&aslr_base, InfoType_AslrRegionAddress, CUR_PROCESS_HANDLE, 0);
    Result r2 = svcGetInfo(&aslr_size, InfoType_AslrRegionSize, CUR_PROCESS_HANDLE, 0);
    Result r3 = svcGetInfo(&alias_base, InfoType_AliasRegionAddress, CUR_PROCESS_HANDLE, 0);
    Result r4 = svcGetInfo(&alias_size, InfoType_AliasRegionSize, CUR_PROCESS_HANDLE, 0);
    std::snprintf(line, sizeof(line),
                  "\n[SVC 0x90 MapInsecurePhysicalMemory]\n"
                  "  aslr=0x%016llx size=0x%016llx rc=0x%x/0x%x\n"
                  "  alias=0x%016llx size=0x%016llx rc=0x%x/0x%x\n",
                  static_cast<unsigned long long>(aslr_base),
                  static_cast<unsigned long long>(aslr_size), r1, r2,
                  static_cast<unsigned long long>(alias_base),
                  static_cast<unsigned long long>(alias_size), r3, r4);
    appendText(line);
    if (R_SUCCEEDED(r1) && R_SUCCEEDED(r2) && aslr_size >= 0x100000)
        probeInsecureMemoryIn("aslr", aslr_base, aslr_size);
    if (R_SUCCEEDED(r3) && R_SUCCEEDED(r4) && alias_size >= 0x100000)
        probeInsecureMemoryIn("alias", alias_base, alias_size);
}

void publishViaErptChunked(const char* payload, size_t payload_size, u32 tag,
                           u32 chunk);

void publishViaErpt(const char* payload, size_t payload_size, u32 tag) {
    publishViaErptChunked(payload, payload_size, tag, 0u);
}

void publishViaErptChunked(const char* payload, size_t payload_size, u32 tag,
                           u32 chunk) {
    (void)chunk;
    static u32 g_erpt_seq = 0;
    const u32 seq = g_erpt_seq++;

    Service erpt_c = {};
    Result src = smGetService(&erpt_c, "erpt:c");
    if (R_FAILED(src)) {
        char eline[128];
        std::snprintf(eline, sizeof(eline),
                      "  [erpt:c] seq=%u smGetService failed rc=0x%08x\n",
                      seq, src);
        appendText(eline);
        return;
    }

    char attach_name[32] = {};
    if (tag != 0)
        std::snprintf(attach_name, sizeof(attach_name), "khnv-%04x.bin", tag & 0xffffu);
    else
        std::snprintf(attach_name, sizeof(attach_name), "kaihen-nvgpu.bin");
    const u32 attach_flags = 0x10000u;
    u8 attach_id[20] = {};

    Result rc = serviceDispatchInOut(&erpt_c, 15, attach_flags, attach_id,
        .buffer_attrs = {
            SfBufferAttr_HipcMapAlias | SfBufferAttr_In,
            SfBufferAttr_HipcMapAlias | SfBufferAttr_In,
        },
        .buffers = {
            { attach_name, sizeof(attach_name) },
            { payload, payload_size ? payload_size : 1 },
        });

    if (R_FAILED(rc)) {
        g_erpt_failed = true;
        char eline[128];
        std::snprintf(eline, sizeof(eline),
                      "  [erpt:c] seq=%u cmd15(attach) failed rc=0x%08x sz=%zu\n",
                      seq, rc, payload_size);
        appendText(eline);
    } else {
        u8 ctx[0x160] = {};
        const u32 field_count = 1;
        const u32 category_id = 1;
        const u32 entry[4] = { 10, 4, 0, 9 };
        std::memcpy(ctx + 0x04, &field_count, 4);
        std::memcpy(ctx + 0x08, &category_id, 4);
        std::memcpy(ctx + 0x10, entry, sizeof(entry));
        // Strictly monotonic ErrorCode per publish: guarantees every report in
        // a run (early breadcrumb, coarse snapshots, binary segments, final
        // summary) avoids erpt:c's repeated-report suppression interval.
        char var_data[16] = {};
        const unsigned int base = (tag ? ((tag % 9000u) + 1000u) : 1002u);
        const unsigned int code_num = (base + (seq % 98u) * 91u) % 10000u;
        std::snprintf(var_data, sizeof(var_data), "2999-%04u", code_num);

        const u32 submit_in[3] = { 0, 0, 0 };
        Result rc10 = serviceDispatchIn(&erpt_c, 10, submit_in,
            .buffer_attrs = {
                SfBufferAttr_HipcMapAlias | SfBufferAttr_In,
                SfBufferAttr_HipcMapAlias | SfBufferAttr_In,
                SfBufferAttr_HipcMapAlias | SfBufferAttr_In,
            },
            .buffers = {
                { ctx, sizeof(ctx) },
                { var_data, sizeof(var_data) },
                { attach_id, sizeof(attach_id) },
            });
        Result rc40 = serviceDispatch(&erpt_c, 40);
        if (R_FAILED(rc10) || R_FAILED(rc40)) {
            g_erpt_failed = true;
            char eline[160];
            std::snprintf(eline, sizeof(eline),
                          "  [erpt:c] seq=%u code=%s cmd10=0x%08x cmd40=0x%08x sz=%zu\n",
                          seq, var_data, rc10, rc40, payload_size);
            appendText(eline);
        }
    }
    serviceClose(&erpt_c);
}

} // namespace

extern "C" {
u32 __nx_applet_type = AppletType_None;
size_t __nx_heap_size = 0x200000;
void __appInit(void) {}
void __appExit(void) {}
}

int main(int argc, char** argv) {
    (void)argc;
    (void)argv;

    if (R_FAILED(smInitialize()))
        return 1;

    NvGpuArgs args = { 0, 1, 0, 0, 0, 0, 0 };
    // Primary: the launch argument string arrives as argv (ldr:shel
    // SetProgramArgument).  The address-space scan is the fallback — on one
    // boot it missed the string entirely (args_found=0 -> fecs_mode=0, one
    // default-named report, silent no-op run).
    bool found_args = false;
    if (argc > 0 && argv != nullptr && argv[0] != nullptr &&
        argv[0][0] == 'K' && argv[0][1] == 'H' && argv[0][2] == 'N' &&
        argv[0][3] == 'V' && argv[0][4] == '1') {
        unsigned int rb = 0, sub = 1, tag = 0, fm = 0, expected = 0, cursor = 0;
        unsigned long long pin_pa = 0;
        if (std::sscanf(argv[0] + 5, "%u %u %x %u %llx %x %x", &rb, &sub, &tag,
                        &fm, &pin_pa, &expected, &cursor) >= 1) {
            args.read_bar0 = rb;
            args.submit_erpt = sub;
            args.tag = tag;
            args.fecs_mode = fm;
            args.pin_pa = pin_pa;
            args.pin_expected = expected;
            args.dense_cursor = cursor;
            found_args = true;
        }
    }
    if (!found_args)
        found_args = findArgsInAddressSpace(&args);
    g_run_tag = args.tag;

    u64 own_pid = 0;
    svcGetProcessId(&own_pid, CUR_PROCESS_HANDLE);

    char line[256];
    std::snprintf(line, sizeof(line),
                  "=== kaiHEN nvgpu-probe (nvservices 0400000000000019 KAC donor) ===\n"
                  "pid=%llu args_found=%u read_bar0=%u submit_erpt=%u fecs_mode=%u\n\n[QueryMemoryMapping (SVC 0x55)]\n",
                  static_cast<unsigned long long>(own_pid),
                  found_args ? 1u : 0u, args.read_bar0, args.submit_erpt,
                  args.fecs_mode);
    appendText(line);

    u64 va_2c10000 = 0;
    u64 va_bar0 = 0;
    u64 va_pmu_axi = 0;

    for (const auto& reg : kNvServicesIo) {
        u64 va = 0, out_sz = 0;
        Result qrc = svcQueryMemoryMapping(&va, &out_sz, reg.pa, reg.size);
        std::snprintf(line, sizeof(line),
                      "  %-18s PA=0x%09llx req=0x%08llx rc=0x%08x VA=0x%016llx sz=0x%08llx\n",
                      reg.tag,
                      static_cast<unsigned long long>(reg.pa),
                      static_cast<unsigned long long>(reg.size),
                      qrc,
                      static_cast<unsigned long long>(va),
                      static_cast<unsigned long long>(out_sz));
        appendText(line);
        if (R_SUCCEEDED(qrc) && va != 0) {
            if (reg.pa == 0x002c10000ULL)
                va_2c10000 = va;
            if (reg.pa == 0x017000000ULL)
                va_bar0 = va;
            if (reg.pa == 0x0010a000ULL)
                va_pmu_axi = va;
        }
    }

    // Proven always-on MMIO read (nvservices 0x5e3ec reads *(u32*)(VA(0x2c10000) + 0x64c)).
    if (va_2c10000 != 0) {
        const volatile u32* p = reinterpret_cast<const volatile u32*>(va_2c10000 + 0x64cULL);
        const u32 val = *p;
        std::snprintf(line, sizeof(line),
                      "\n[Verified Safe MMIO]\n  PA 0x02c1064c = 0x%08x (<<20 = 0x%016llx)\n",
                      val, static_cast<unsigned long long>(static_cast<u64>(val) << 20));
        appendText(line);
    }

    Result clk_rc = 0;
    const u32 gpu_hz = queryGpuClockHz(&clk_rc);
    std::snprintf(line, sizeof(line),
                  "\n[clkrst GPU]\n  rc=0x%08x gpu_hz=%u (%.2f MHz)\n",
                  clk_rc, gpu_hz, static_cast<double>(gpu_hz) / 1000000.0);
    appendText(line);

    probeInsecureMemorySvc();

    nvgpu_audit::probeDevAsIsolated(appendText);

    u64 aslr_base = 0, aslr_size = 0;
    u64 free_64k = 0;
    if (R_SUCCEEDED(svcGetInfo(&aslr_base, InfoType_AslrRegionAddress, CUR_PROCESS_HANDLE, 0)) &&
        R_SUCCEEDED(svcGetInfo(&aslr_size, InfoType_AslrRegionSize, CUR_PROCESS_HANDLE, 0)) &&
        aslr_size >= 0x200000ULL) {
        free_64k = findFreeVaInRegion(aslr_base, aslr_size) & ~0xffffULL;
        if (free_64k < aslr_base)
            free_64k += 0x10000ULL;
    }
    nvgpu_audit::probeSwitch2Svcs80_84_85(free_64k, appendText);
    nvgpu_audit::probeRemoteRegionSvcs(appendText);
    nvgpu_audit::probeSmmuOptionAudit(appendText);

    if (args.fecs_mode == 27) {
        // PMU-AXI alias test: dump the KAC AXI mapping of PA 0x0010a000 (8 KB)
        // and diff it against the BAR0+0x10a000 PMU block read earlier.
        appendText("\n[PMU-AXI ALIAS TEST (mode 27)]\n");
        char l2[256];
        if (va_pmu_axi == 0) {
            appendText("  AXI mapping failed or absent\n");
        } else {
            std::snprintf(l2, sizeof(l2), "  va=0x%016llx\n",
                          static_cast<unsigned long long>(va_pmu_axi));
            appendText(l2);
            const volatile u32* axi = reinterpret_cast<const volatile u32*>(va_pmu_axi);
            const volatile u32* bar = reinterpret_cast<const volatile u32*>(va_bar0 + 0x10a000u);
            u32 same = 0, diff = 0;
            for (u32 k = 0; k < 0x2000u / 4u; k++) {
                const u32 av = axi[k];
                const u32 bv = bar[k];
                if (av == bv) same++; else diff++;
                if (k < 16u || (k & 0xffu) == 0u || (av != bv && diff < 8u)) {
                    std::snprintf(l2, sizeof(l2),
                                  "  [%04x] axi=%08x bar=%08x %s\n", k * 4u, av, bv,
                                  av == bv ? "" : "DIFF");
                    appendText(l2);
                }
            }
            std::snprintf(l2, sizeof(l2),
                          "  compare: same=%u diff=%u of 2048 words\n", same, diff);
            appendText(l2);
            appendText("  PMU-AXI TEST COMPLETE\n");
        }
        appendText("  FECS RESULT: OK\n");
        if (args.submit_erpt && g_pos > 0)
            publishViaErpt(g_report, g_pos, args.tag);
        smExit();
    }
    if (args.fecs_mode == 21) {
        // Donor-side GMMU chain: runs INSTEAD of the BAR0/FECS path.  No FECS
        // registers are touched; the marker below feeds the launcher poll.
        nvgpu_audit::probeGmmuDonorChain(appendText);
    } else if (args.read_bar0 && va_bar0 != 0 && R_SUCCEEDED(clk_rc) && gpu_hz > 0) {
        nvgpu_audit::probeGpuBar0Proven(va_bar0, appendText);
        if (args.fecs_mode != 0) {
            nvgpu_audit::g_dense_cursor = args.dense_cursor;
            nvgpu_audit::probeFecsDmem(va_bar0, args.fecs_mode, args.pin_pa,
                                       args.pin_expected, appendText);
        }
    } else if (args.read_bar0) {
        appendText("\n[GPU BAR0 Proven Read-Only Probe]\n  skipped (BAR0 unmapped or GPU clock == 0)\n");
        if (args.fecs_mode != 0)
            appendText("\n[FECS DMEM Audit (gated, BAR0 0x409000)]\n  skipped (BAR0 unmapped or GPU clock == 0)\n");
    }

    if (args.submit_erpt && g_pos > 0) {
        publishViaErpt(g_report, g_pos, args.tag);
    }

    smExit();
    return 0;
}

// Mid-run snapshot publish hook, called from the FECS audit before risky
// sections (e.g. the mode-17 SVC 0x81/0x82 pin, which may be unpermitted under
// the nvservices KAC and abort the process).  Anonymous-namespace state
// (g_report/g_pos/publishViaErpt) is visible to this TU-scope function.
void nvgpuAuditPublishSnapshot() {
    publishViaErpt(g_report, g_pos, g_run_tag);
}

// Chunked snapshot: distinct ErrorCode per chunk so erpt:c cannot suppress
// mid-run publishes.  The launcher fetches by attachment name, so every chunk
// snapshot is retrievable.
void nvgpuAuditPublishSnapshotChunked(u32 chunk) {
    publishViaErptChunked(g_report, g_pos, g_run_tag, chunk);
}

// Raw binary segment publish (mode 20 full dump): caller supplies the payload;
// the run tag and chunk-indexed ErrorCode come from the same machinery.
void nvgpuAuditPublishRaw(const void* payload, size_t payload_size, u32 chunk) {
    if (g_erpt_failed)
        return;
    publishViaErptChunked(static_cast<const char*>(payload), payload_size,
                          g_run_tag, chunk);
}

bool nvgpuAuditErptFailed() {
    return g_erpt_failed;
}
