// SPDX-License-Identifier: GPL-2.0-only
// host1x-probe: Switch 2 KAC-donor NSO launched under host1x (0400000000000065).
// Runs alongside stock host1x without colliding on its registered service.
// Reports strictly read-only reconnaissance in RAM via srepo:u cmd 13005
// (zero NAND writes, zero MMIO or carveout CPU dereferences):
//   - SVC 0x55 QueryMemoryMapping + svcQueryMemory over all 5 host1x KAC ranges
//     (0x13e00000, 0x15340000, 0x15480000, 0x154c0000, 0x80c00000).
//   - SAC open reachability (clkrst, fatal:u, psc:m, spl:nv, host1x).
//   - Read-only clkrst cmd 8 GetClockRate on host1x's 7 clock device codes.
//   - Read-only spl:nv GetConfig (cmd 1) sweep across selectors 0..63, cmd 3
//     (IsDevelopment), and cmd 5 selector 0x20 (24B pointer buffer).
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <switch.h>

#include "../../../../common/srepo_text_relay.hpp"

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
    static const char needle[6] = { 'K', 'H', 'H', '1', ' ', '\0' };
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
                if (std::memcmp(p + off, needle, 5) == 0) {
                    unsigned int tag = 0;
                    char buf[24] = {};
                    const size_t copy_n = (info.size - off - 5 < sizeof(buf) - 1)
                                              ? (info.size - off - 5)
                                              : (sizeof(buf) - 1);
                    std::memcpy(buf, p + off + 5, copy_n);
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

// Exact host1x KAC kernel_access: 5 MapRange descriptors (4 IO, 1 Normal).
constexpr MappingRegion kHost1xRanges[] = {
    { 0x013e00000ULL, 0x00005000ULL, "host1x_main" },
    { 0x015340000ULL, 0x0000f000ULL, "vic_reg" },
    { 0x015480000ULL, 0x00005000ULL, "nvdec_reg" },
    { 0x0154c0000ULL, 0x00003000ULL, "nvjpg_enc_reg" },
    { 0x080c00000ULL, 0x00100000ULL, "rsvd_carveout_1m" },
};

// Clock device codes from ns2research/research/modules/host1x.md.
constexpr u32 kHost1xClocks[] = {
    0x4000042eu,
    0x40000459u,
    0x400004a7u,
    0x40000453u,
    0x4000049au,
    0x40000499u,
    0x40000428u,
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

void probeClocks() {
    char line[160];
    appendText("\n[clkrst read-only GetClockRate (host1x device codes)]\n");
    Service clkrst = {};
    const Result orc = smGetService(&clkrst, "clkrst");
    if (R_FAILED(orc)) {
        std::snprintf(line, sizeof(line), "  clkrst open failed: 0x%08x\n", orc);
        appendText(line);
        return;
    }

    for (u32 code : kHost1xClocks) {
        struct {
            u32 device_code;
            u32 access;
        } in = { code, 3u };
        Service sess = {};
        const Result crc = serviceDispatchIn(&clkrst, 0, in,
            .out_num_objects = 1,
            .out_objects = &sess);
        if (R_FAILED(crc)) {
            std::snprintf(line, sizeof(line), "  clk 0x%08x open=0x%08x\n", code, crc);
            appendText(line);
            continue;
        }
        u32 hz = 0;
        const Result grc = serviceDispatchOut(&sess, 8, hz);
        std::snprintf(line, sizeof(line), "  clk 0x%08x rc=0x%08x hz=%u (%.2f MHz)\n",
                      code, grc, hz, static_cast<double>(hz) / 1000000.0);
        appendText(line);
        serviceClose(&sess);
    }
    serviceClose(&clkrst);
}

const char* splConfigName(u32 sel) {
    switch (sel) {
    case 1:    return "DisableProgramVerification";
    case 2:    return "DramId";
    case 3:    return "SecurityEngineIrqNumber";
    case 4:    return "Version";
    case 5:    return "HardwareType";
    case 6:    return "IsRetail";
    case 7:    return "IsRecoveryBoot";
    case 8:    return "DeviceId";
    case 9:    return "BootReason";
    case 10:   return "MemoryArrange";
    case 11:   return "IsDebugMode";
    case 12:   return "KernelMemoryConfiguration";
    case 13:   return "IsChargerHiZModeEnabled";
    case 14:   return "IsKiosk";
    case 15:   return "NewHardwareType";
    case 16:   return "NewKeyGeneration";
    case 17:   return "Package2Hash";
    case 0x15: return "Switch2FeatureFlags(host1x)";
    default:   return "Unknown";
    }
}

void probeSplNv() {
    char line[256];
    appendText("\n[spl:nv read-only GetConfig (cmd 1) sweep 0..63]\n");
    Service spl = {};
    const Result orc = smGetService(&spl, "spl:nv");
    if (R_FAILED(orc)) {
        std::snprintf(line, sizeof(line), "  spl:nv open failed: 0x%08x\n", orc);
        appendText(line);
        return;
    }

    // Verified wire contract (ns2research/evidence/modules/host1x/native-replay.json):
    // CMIF cmd 1: u32 selector -> u64 value.
    u32 ok_count = 0;
    u32 err_counts[8] = {};
    Result err_codes[8] = {};
    u32 err_kinds = 0;

    for (u32 sel = 0; sel < 64; sel++) {
        u64 val = 0;
        const Result rc = serviceDispatchInOut(&spl, 1, sel, val);
        if (R_SUCCEEDED(rc)) {
            ok_count++;
            if (sel == 0x15u) {
                std::snprintf(line, sizeof(line),
                              "  sel=%2u (0x%02x) %-28s val=0x%016llx bit10=%u\n",
                              sel, sel, splConfigName(sel),
                              static_cast<unsigned long long>(val),
                              static_cast<unsigned>((val >> 10) & 1u));
            } else {
                std::snprintf(line, sizeof(line),
                              "  sel=%2u (0x%02x) %-28s val=0x%016llx (%llu)\n",
                              sel, sel, splConfigName(sel),
                              static_cast<unsigned long long>(val),
                              static_cast<unsigned long long>(val));
            }
            appendText(line);
        } else {
            bool matched = false;
            for (u32 i = 0; i < err_kinds; i++) {
                if (err_codes[i] == rc) {
                    err_counts[i]++;
                    matched = true;
                    break;
                }
            }
            if (!matched && err_kinds < 8) {
                err_codes[err_kinds] = rc;
                err_counts[err_kinds] = 1;
                err_kinds++;
            }
        }
    }
    std::snprintf(line, sizeof(line), "  summary: %u/64 OK", ok_count);
    appendText(line);
    for (u32 i = 0; i < err_kinds; i++) {
        std::snprintf(line, sizeof(line), "  err[0x%08x]=%u", err_codes[i], err_counts[i]);
        appendText(line);
    }
    appendText("\n");

    // Read-only spl:nv cmd 3 (IsDevelopment: 0B in -> u8 out).
    u8 is_dev = 0xffu;
    const Result drc = serviceDispatchOut(&spl, 3, is_dev);
    std::snprintf(line, sizeof(line), "  cmd3 (IsDevelopment): rc=0x%08x val=%u\n", drc, is_dev);
    appendText(line);

    // Read-only spl:nv cmd 5 selector 0x20 (sdcard.md:364: u32 -> 24B C-buf 0x0a).
    u8 buf24[24] = {};
    const u32 sel20 = 0x20u;
    const Result c5rc = serviceDispatchIn(&spl, 5, sel20,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_Out },
        .buffers = {{ buf24, sizeof(buf24) }});
    std::snprintf(line, sizeof(line), "  cmd5 (sel=0x20, 24B C-buf): rc=0x%08x", c5rc);
    appendText(line);
    if (R_SUCCEEDED(c5rc)) {
        appendText(" hex=");
        for (size_t i = 0; i < sizeof(buf24); i++) {
            std::snprintf(line, sizeof(line), "%02x", buf24[i]);
            appendText(line);
        }
    }
    appendText("\n");

    serviceClose(&spl);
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

    const uint32_t tag = findRunTag(0x4000u);
    g_relay.open(tag);

    u64 own_pid = 0;
    svcGetProcessId(&own_pid, CUR_PROCESS_HANDLE);

    char line[256];
    std::snprintf(line, sizeof(line),
                  "=== kaiHEN host1x-probe (host1x 0400000000000065 KAC donor) ===\n"
                  "pid=%llu tag=%04x slots=%zu\n\n[SVC 0x55 QueryMemoryMapping (metadata only)]\n",
                  static_cast<unsigned long long>(own_pid), tag & 0xffffu, g_relay.numSlots());
    appendText(line);
    flushRelay();

    for (const auto& reg : kHost1xRanges) {
        u64 va = 0, out_sz = 0;
        const Result qrc = svcQueryMemoryMapping(&va, &out_sz, reg.pa, reg.size);
        std::snprintf(line, sizeof(line),
                      "  %-18s PA=0x%09llx req=0x%06llx rc=0x%08x VA=0x%016llx sz=0x%llx\n",
                      reg.tag, static_cast<unsigned long long>(reg.pa),
                      static_cast<unsigned long long>(reg.size), qrc,
                      static_cast<unsigned long long>(va),
                      static_cast<unsigned long long>(out_sz));
        appendText(line);

        // Query MemoryInfo only; never dereference IO MMIO or the 0x80c00000
        // carveout from CPU (MC/GSC firewall can raise fatal SError).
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

    appendText("\n[SAC reachability (no commands issued)]\n");
    probeOpenRaw("clkrst");
    probeOpenRaw("fatal:u");
    probeOpenRaw("psc:m");
    probeOpenRaw("spl:nv");
    probeOpenRaw("host1x");

    probeClocks();
    flushRelay();

    probeSplNv();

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
