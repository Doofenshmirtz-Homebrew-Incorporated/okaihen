// SPDX-License-Identifier: GPL-2.0-only
// tsec-probe: Switch 2 KAC-donor NSO launched under tsec.autogen
// (040000000000008d) via HenHomebrewCommand_LaunchDonorProgram. It runs
// alongside the stock tsec sysmodule and reports strictly read-only
// reconnaissance of that title's kernel-access surface through the srepo:u
// cmd 13005 logger shared memory (zero NAND writes, no erpt:c -- tsec's SAC
// has neither erpt:c nor fsp-srv).
//
// Evidence for the probed surface (all offline, no hardware state changed):
//   ns2research/research/modules/tsec.autogen.md
//   ns2research/evidence/modules/tsec.autogen/package.json (NPDM aci)
// tsec.autogen SAC: tsec:m (register), fatal:u, host1x, lm, psc:m, spl:nv,
// srepo:u. KAC MapIoOrNormalRange: PA 0x15500000 (0x3000, TSEC reg aperture)
// and PA 0x80d00000 (0x100000, reserved carveout, normal memory).
//
// Strictly read-only: queries SVC 0x55 mappings, dereferences only the normal
// RAM carveout, reads tsec:m cmd 3 (active-backend flag, u8 inline output) and
// merely confirms reachability of host1x / spl:nv / psc:m / fatal:u / lm. It
// never issues tsec:m cmd 0/4/5/6/7, host1x device activation, or any spl:nv
// secure-monitor command, all of which mutate hardware or backend state.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <switch.h>

#include "../../../../common/srepo_text_relay.hpp"

namespace {

constexpr size_t MaxReport = 12 * 1024;
char g_report[MaxReport] = {};
size_t g_pos = 0;
SrepoTextRelay g_relay;

void appendText(const char* s) {
    const size_t n = std::strlen(s);
    if (g_pos + n < MaxReport - 1) {
        std::memcpy(g_report + g_pos, s, n);
        g_pos += n;
        g_report[g_pos] = '\0';
    }
}

void flushRelay() {
    g_relay.flush(g_report, g_pos);
}

// Parses an optional "KHNT1 <tag_hex>" argument that the launching NRO plants
// via ldr:shel SetProgramArgument, so the relay tag matches across the pair.
uint32_t findRunTag(uint32_t fallback) {
    static const char needle[6] = { 'K', 'H', 'N', 'T', '1', ' ' };
    u64 addr = 0;
    for (u32 iter = 0; iter < 512; iter++) {
        MemoryInfo info = {};
        u32 page_info = 0;
        if (R_FAILED(svcQueryMemory(&info, &page_info, addr)))
            break;
        const u32 mtype = info.type & 0xffu;
        const bool safe_type = (mtype == MemType_CodeStatic || mtype == MemType_CodeMutable ||
                                mtype == MemType_Heap || mtype == MemType_MappedMemory ||
                                mtype == MemType_TransferMem);
        if (safe_type && (info.perm & Perm_R) && !(info.perm & Perm_X) &&
            info.size >= 0x1000 && info.size <= 0x40000) {
            const char* p = reinterpret_cast<const char*>(info.addr);
            const size_t limit = info.size - sizeof(needle) - 1;
            for (size_t off = 0; off <= limit; off++) {
                if (std::memcmp(p + off, needle, sizeof(needle)) == 0) {
                    unsigned int tag = 0;
                    char buf[24] = {};
                    const size_t copy_n = (info.size - off - sizeof(needle) < sizeof(buf) - 1)
                                              ? (info.size - off - sizeof(needle))
                                              : (sizeof(buf) - 1);
                    std::memcpy(buf, p + off + sizeof(needle), copy_n);
                    if (std::sscanf(buf, "%x", &tag) == 1)
                        return tag;
                }
            }
        }
        const u64 next = info.addr + info.size;
        if (next <= addr)
            break;
        addr = next;
    }
    return fallback;
}

struct IoRegion {
    u64 pa;
    u64 size;
    bool normal_ram; ///< true = ordinary reserved RAM (safe to dereference).
    const char* tag;
};

// From the tsec.autogen NPDM kernel_access MapIoOrNormalRange descriptors.
constexpr IoRegion kTsecIo[] = {
    { 0x015500000ULL, 0x00003000ULL, false, "tsec_reg_3p" },
    { 0x080d00000ULL, 0x00100000ULL, true,  "rsvd_carveout_1m" },
};

// Opens a SAC-declared service (register access still lets a donor connect to
// the already-registered stock instance) and reports only the Result, closing
// immediately. No command is dispatched: reachability only, no side effects.
void probeServiceReachable(const char* name) {
    char line[128];
    Service svc = {};
    Result rc = smGetService(&svc, name);
    std::snprintf(line, sizeof(line), "  %-10s open=0x%08x\n", name, rc);
    appendText(line);
    if (R_SUCCEEDED(rc))
        serviceClose(&svc);
}

} // namespace

extern "C" {
alignas(0x1000) static char g_static_heap[0x10000];
extern char* fake_heap_start;
extern char* fake_heap_end;
u32 __nx_applet_type = AppletType_None;
void __libnx_initheap(void) {
    fake_heap_start = g_static_heap;
    fake_heap_end = g_static_heap + sizeof(g_static_heap);
}
void __appInit(void) {}
void __appExit(void) {}
}

int main(int argc, char** argv) {
    NX_IGNORE_ARG(argc);
    NX_IGNORE_ARG(argv);

    if (R_FAILED(smInitialize()))
        return 1;

    const uint32_t tag = findRunTag(0x3000u);
    g_relay.open(tag);

    u64 own_pid = 0;
    svcGetProcessId(&own_pid, CUR_PROCESS_HANDLE);

    char line[256];
    std::snprintf(line, sizeof(line),
                  "=== kaiHEN tsec-probe (tsec.autogen 040000000000008d KAC donor) ===\n"
                  "pid=%llu tag=%04x slots=%zu\n\n[SVC 0x55 QueryMemoryMapping]\n",
                  static_cast<unsigned long long>(own_pid), tag & 0xffffu, g_relay.numSlots());
    appendText(line);
    flushRelay();

    for (const auto& reg : kTsecIo) {
        u64 va = 0, out_sz = 0;
        Result qrc = svcQueryMemoryMapping(&va, &out_sz, reg.pa, reg.size);
        std::snprintf(line, sizeof(line),
                      "  %-18s PA=0x%09llx rc=0x%08x VA=0x%016llx sz=0x%08llx\n",
                      reg.tag, static_cast<unsigned long long>(reg.pa), qrc,
                      static_cast<unsigned long long>(va),
                      static_cast<unsigned long long>(out_sz));
        appendText(line);

        // Query MemoryInfo only; never dereference IO MMIO or the 0x80d00000
        // carveout. A CPU read of it caused a fatal SError and SoC lockup.
        if (R_SUCCEEDED(qrc) && va != 0) {
            MemoryInfo mi = {};
            u32 page_info = 0;
            const Result mrc = svcQueryMemory(&mi, &page_info, va);
            std::snprintf(line, sizeof(line),
                          "    mem: rc=0x%08x type=0x%x attr=0x%x perm=0x%x\n",
                          mrc, mi.type, mi.attr, mi.perm);
            appendText(line);
        }
    }
    flushRelay();

    // tsec:m cmd 3: read active-backend flag (u8 inline output, no payload in),
    // the only strictly read-only command in the interface.
    appendText("\n[tsec:m read-only]\n");
    Service tsec = {};
    Result trc = smGetService(&tsec, "tsec:m");
    std::snprintf(line, sizeof(line), "  tsec:m     open=0x%08x\n", trc);
    appendText(line);
    if (R_SUCCEEDED(trc)) {
        u8 active = 0;
        Result c3 = serviceDispatchOut(&tsec, 3, active);
        std::snprintf(line, sizeof(line), "  tsec:m     cmd3(active)=0x%08x active=%u\n", c3, active);
        appendText(line);
        serviceClose(&tsec);
    }

    appendText("\n[SAC reachability (no commands issued)]\n");
    probeServiceReachable("host1x");
    probeServiceReachable("spl:nv");
    probeServiceReachable("psc:m");
    probeServiceReachable("fatal:u");
    probeServiceReachable("lm");

    appendText("\n=== DONE ===\n");
    flushRelay();

    // Complete the text-ready handshake so the NRO writes the report to SD.
    if (g_relay.active()) {
        if (g_relay.signalTextReady())
            g_relay.finishDone();
    }
    g_relay.close();

    smExit();
    return 0;
}
