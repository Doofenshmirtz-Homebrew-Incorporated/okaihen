// SPDX-License-Identifier: GPL-2.0-only
// ptm-probe: Switch 2 KAC-donor NSO launched under ptm.prod (0400000000000010).
// Runs alongside stock ptm.prod without colliding on its 11 registered services.
// Reports strictly read-only reconnaissance in RAM via srepo:u cmd 13005
// (zero NAND writes):
//   - SVC 0x55 QueryMemoryMapping + svcQueryMemory on ptm.prod's 2 KAC regions:
//     soctherm (PA 0x00d280000, 0x2000, RO IO) and tachometer (PA 0x0039c0000, 0x1000, RW IO).
//   - SAC open reachability across ptm.prod's declared connect services.
//   - Read-only pm:bm cmd 0 (GetBootMode).
//   - Read-only set:cal (cmds 1, 12, 75), soctherm_ro (0x00d280000 RO) readback,
//     i2c sensors (tmp451, max17050, max77851), and psm cmd 17/27 snapshot.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <switch.h>

#include "../../../../common/srepo_text_relay.hpp"
#include "telemetry.hpp"

namespace {

constexpr size_t MaxReport = 24 * 1024;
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

uint32_t findRunTag(uint32_t fallback) {
    static const char needle[5] = { 'K', 'H', 'P', '1', ' ' };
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
            const size_t limit = info.size - 6;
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

struct MappingRegion {
    u64 pa;
    u64 size;
    const char* tag;
};

// Exact ptm.prod KAC kernel_access: 1 MapRange (RO IO) + 1 MapIoPage (RW IO).
constexpr MappingRegion kPtmMappings[] = {
    { 0x00d280000ULL, 0x00002000ULL, "soctherm_ro" },
    { 0x0039c0000ULL, 0x00001000ULL, "pwm_tachometer" },
};

constexpr const char* kPtmSacConnects[] = {
    "bpc", "bpmpmr:m", "clkrst", "dt", "erpt:c", "fatal:u",
    "gpio", "hshl:set", "hshl:sys", "i2c", "ins:r", "lm",
    "pinmux", "pm:bm", "psc:m", "psm", "pwm", "rtc",
    "set:cal", "set:sys", "time:su", "usb:pm",
};

void probeOpenRaw(const char* name) {
    char line[128];
    Handle h = INVALID_HANDLE;
    const Result rc = smGetServiceOriginal(&h, smEncodeName(name));
    std::snprintf(line, sizeof(line), "  %-10s open=0x%08x\n", name, rc);
    appendText(line);
    if (R_SUCCEEDED(rc) && h != INVALID_HANDLE)
        svcCloseHandle(h);
}

void probePmBm() {
    char line[128];
    appendText("\n[pm:bm read-only GetBootMode (cmd 0)]\n");
    Service pmbm = {};
    const Result orc = smGetService(&pmbm, "pm:bm");
    if (R_FAILED(orc)) {
        std::snprintf(line, sizeof(line), "  pm:bm open=0x%08x\n", orc);
        appendText(line);
        return;
    }
    u32 mode = 0xffffffffu;
    const Result crc = serviceDispatchOut(&pmbm, 0, mode);
    std::snprintf(line, sizeof(line), "  pm:bm cmd0 rc=0x%08x boot_mode=%u\n", crc, mode);
    appendText(line);
    serviceClose(&pmbm);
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

    const uint32_t tag = findRunTag(0x5000u);
    g_relay.open(tag);

    u64 own_pid = 0;
    svcGetProcessId(&own_pid, CUR_PROCESS_HANDLE);

    char line[256];
    std::snprintf(line, sizeof(line),
                  "=== kaiHEN ptm-probe (ptm.prod 0400000000000010 KAC donor) ===\n"
                  "pid=%llu tag=%04x slots=%zu\n\n[SVC 0x55 QueryMemoryMapping (metadata only)]\n",
                  static_cast<unsigned long long>(own_pid), tag & 0xffffu, g_relay.numSlots());
    appendText(line);
    flushRelay();

    u64 soctherm_va = 0, soctherm_sz = 0;
    u32 soctherm_perm = 0;

    for (const auto& reg : kPtmMappings) {
        u64 va = 0, out_sz = 0;
        const Result qrc = svcQueryMemoryMapping(&va, &out_sz, reg.pa, reg.size);
        std::snprintf(line, sizeof(line),
                      "  %-16s PA=0x%09llx req=0x%06llx rc=0x%08x VA=0x%016llx sz=0x%llx\n",
                      reg.tag, static_cast<unsigned long long>(reg.pa),
                      static_cast<unsigned long long>(reg.size), qrc,
                      static_cast<unsigned long long>(va),
                      static_cast<unsigned long long>(out_sz));
        appendText(line);

        if (R_SUCCEEDED(qrc) && va != 0) {
            MemoryInfo mi = {};
            u32 page_info = 0;
            const Result mrc = svcQueryMemory(&mi, &page_info, va);
            std::snprintf(line, sizeof(line),
                          "    mem: rc=0x%08x type=0x%x attr=0x%x perm=0x%x\n",
                          mrc, mi.type, mi.attr, mi.perm);
            appendText(line);
            if (R_SUCCEEDED(mrc) && reg.pa == 0x00d280000ULL) {
                soctherm_va = va;
                soctherm_sz = out_sz;
                soctherm_perm = mi.perm;
            }
        }
    }
    flushRelay();

    appendText("\n[SAC reachability (no commands issued)]\n");
    for (const char* name : kPtmSacConnects)
        probeOpenRaw(name);
    flushRelay();

    probePmBm();
    ptm_telemetry::probeSetCal(appendText);
    flushRelay();

    ptm_telemetry::probePsmSnapshot(appendText);
    flushRelay();

    ptm_telemetry::probeI2cSensors(appendText);
    flushRelay();

    // Flush IPC telemetry before touching soctherm_ro RO MMIO so prior data is preserved.
    ptm_telemetry::probeSocthermRo(soctherm_va, soctherm_sz, soctherm_perm, appendText);

    appendText("\n=== DONE ===\n");
    flushRelay();

    if (g_relay.active()) {
        if (g_relay.signalTextReady())
            g_relay.finishDone();
    }
    g_relay.close();

    smExit();
    return 0;
}
