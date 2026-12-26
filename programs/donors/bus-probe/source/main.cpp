// SPDX-License-Identifier: GPL-2.0-only
// bus-probe: Switch 2 KAC-donor NSO launched under Bus (040000000000000a).
// Runs alongside stock Bus without colliding on its eight registered services.
// Reports strictly read-only reconnaissance through the unused NPDM-permitted
// "led" service in native service space 1 (Bus SAC has neither fsp-srv nor
// erpt:c). No NAND writes and no hardware-mutating register writes:
//   - SVC 0x55 QueryMemoryMapping over all 27 KAC-authorized MMIO ranges/pages.
//   - Safe read-only pinmux register reads at Bus's own 14 register offsets.
//   - SVC 0x4e ReadWriteRegister with mask=0 (read-only, no write) on PMC/MC.
//   - Exposes a text report as CMIF lines on "led" for gpu-cmpt-probe.
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <switch.h>
#include <switch/arm/counter.h>
#include <cmif_server.hpp>

#include "../../../../common/bus_probe_protocol.h"
#include "dt_probe.hpp"
#include "gpcdma_probe.hpp"

namespace {

constexpr size_t MaxLines = BUS_PROBE_MAX_LINES;
constexpr size_t LineLen = BUS_PROBE_LINE_MAX;
static char g_lines[MaxLines][LineLen] = {};
static size_t g_line_count = 0;
static u64 g_pid = 0;

void addLine(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
void addLine(const char* fmt, ...) {
    if (g_line_count >= MaxLines)
        return;
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(g_lines[g_line_count], LineLen, fmt, args);
    va_end(args);
    g_lines[g_line_count][LineLen - 1] = '\0';
    g_line_count++;
}

void addBlankLine() {
    addLine("%s", "");
}

struct MappingRegion {
    u64 pa;
    u64 size;
    const char* tag;
};

// Exact Bus KAC kernel_access: 3 MapRange + 24 MapIoPage descriptors.
constexpr MappingRegion kBusMappings[] = {
    { 0x02200000ULL, 0x00004000ULL, "gpio_security" },
    { 0x02210000ULL, 0x00004000ULL, "gpio_main" },
    { 0x0c6d0000ULL, 0x00002000ULL, "range_c6d0000" },
    { 0x02437000ULL, 0x00001000ULL, "page_2437000" },
    { 0x02438000ULL, 0x00001000ULL, "page_2438000" },
    { 0x0243d000ULL, 0x00001000ULL, "page_243d000" },
    { 0x02448000ULL, 0x00001000ULL, "page_2448000" },
    { 0x0244f000ULL, 0x00001000ULL, "page_244f000" },
    { 0x02610000ULL, 0x00001000ULL, "page_2610000" },
    { 0x02620000ULL, 0x00001000ULL, "page_2620000" },
    { 0x02630000ULL, 0x00001000ULL, "page_2630000" },
    { 0x02640000ULL, 0x00001000ULL, "page_2640000" },
    { 0x03180000ULL, 0x00001000ULL, "page_3180000" },
    { 0x03190000ULL, 0x00001000ULL, "page_3190000" },
    { 0x031a0000ULL, 0x00001000ULL, "page_31a0000" },
    { 0x031b0000ULL, 0x00001000ULL, "page_31b0000" },
    { 0x031c0000ULL, 0x00001000ULL, "page_31c0000" },
    { 0x03210000ULL, 0x00001000ULL, "page_3210000" },
    { 0x032c0000ULL, 0x00001000ULL, "page_32c0000" },
    { 0x032d0000ULL, 0x00001000ULL, "page_32d0000" },
    { 0x0c240000ULL, 0x00001000ULL, "page_c240000" },
    { 0x0c250000ULL, 0x00001000ULL, "page_c250000" },
    { 0x0c260000ULL, 0x00001000ULL, "page_c260000" },
    { 0x0c2f0000ULL, 0x00001000ULL, "gpio_aon_security" },
    { 0x0c2f1000ULL, 0x00001000ULL, "gpio_aon_main" },
    { 0x0c301000ULL, 0x00001000ULL, "pinmux_aon_c301000" },
    { 0x0c370000ULL, 0x00001000ULL, "pmc_wake_c370000" },
};

struct PinmuxRegister {
    u64 pa;
    u32 offset;
    const char* tag;
};

// Bus's pinmux table 0x50b48: 14 records of {physical page base, offset}.
constexpr PinmuxRegister kPinmuxRegisters[] = {
    { 0x0c301000ULL, 0x058, "pinmux[0]" },
    { 0x0244f000ULL, 0x000, "pinmux[1]" },
    { 0x02438000ULL, 0x008, "pinmux[2]" },
    { 0x02438000ULL, 0x030, "pinmux[3]" },
    { 0x02438000ULL, 0x028, "pinmux[4]" },
    { 0x02438000ULL, 0x020, "pinmux[5]" },
    { 0x02438000ULL, 0x018, "pinmux[6]" },
    { 0x0243d000ULL, 0x060, "pinmux[7]" },
    { 0x02437000ULL, 0x010, "pinmux[8]" },
    { 0x02437000ULL, 0x018, "pinmux[9]" },
    { 0x0c301000ULL, 0x128, "pinmux[10]" },
    { 0x0c301000ULL, 0x148, "pinmux[11]" },
    { 0x0244f000ULL, 0x008, "pinmux[12]" },
    { 0x02448000ULL, 0x038, "pinmux[13]" },
};

struct RrwRegister {
    u64 pa;
    const char* tag;
};

// Read-only svcReadWriteRegister probes (mask=0 explicitly performs no write).
constexpr RrwRegister kRrwProbes[] = {
    { 0x0c360000ULL + 0x000ULL, "pmc_cntrl" },
    { 0x0c360000ULL + 0x014ULL, "pmc_wake_status" },
    { 0x0c360000ULL + 0x038ULL, "pmc_pwrgate_status" },
    { 0x0c360000ULL + 0x168ULL, "pmc_wake2_status" },
    { 0x0c360000ULL + 0x1b4ULL, "pmc_rst_status" },
    { 0x0c360000ULL + 0x2c0ULL, "pmc_sticky_bits" },
    { 0x0c370000ULL + 0x014ULL, "pmc_wake_page_014" },
    { 0x02c00000ULL + 0x050ULL, "mc_sid_050" },
    { 0x02c10000ULL + 0x050ULL, "mc_broadcast_050" },
    { 0x20000000ULL + 0x000ULL, "car_base_000" },
    { 0x20000000ULL + 0x010ULL, "car_base_010" },
    { 0x20010000ULL + 0x000ULL, "car_clk_10000" },
    { 0x20100000ULL + 0x000ULL, "car_rst_100000" },
    { 0x0d230000ULL + 0x000ULL, "actmon_glb_000" },
    { 0x0d230000ULL + 0x080ULL, "actmon_dev_080" },
    { 0x03c00000ULL + 0x000ULL, "hsp_top0_000" },
    { 0x0d000000ULL + 0x000ULL, "bpmp_base_000" },
};

u32 readPinmux(const PinmuxRegister& reg, Result* out_qrc, u64* out_va) {
    u64 va = 0, out_sz = 0;
    const Result qrc = svcQueryMemoryMapping(&va, &out_sz, reg.pa, 0x1000ULL);
    *out_qrc = qrc;
    *out_va = va;
    if (R_FAILED(qrc) || va == 0 || reg.offset + sizeof(u32) > out_sz)
        return 0;
    return *reinterpret_cast<const volatile u32*>(va + reg.offset);
}

void buildReport(u64 pid) {
    g_line_count = 0;
    addLine("=== kaiHEN bus-probe (Bus 040000000000000a KAC donor) ===");
    addLine("pid=%llu service=%s space=%u max_lines=%u",
            static_cast<unsigned long long>(pid), BUS_PROBE_SERVICE_NAME,
            static_cast<unsigned>(BUS_PROBE_SERVICE_SPACE),
            static_cast<unsigned>(MaxLines));
    addBlankLine();
    addLine("[KAC MMIO QueryMemoryMapping (SVC 0x55)]");

    for (const auto& reg : kBusMappings) {
        u64 va = 0, out_sz = 0;
        const Result rc = svcQueryMemoryMapping(&va, &out_sz, reg.pa, reg.size);
        addLine("  %-19s PA=0x%09llx req=0x%06llx rc=0x%08x VA=0x%016llx sz=0x%llx",
                reg.tag, static_cast<unsigned long long>(reg.pa),
                static_cast<unsigned long long>(reg.size),
                static_cast<unsigned>(rc),
                static_cast<unsigned long long>(va),
                static_cast<unsigned long long>(out_sz));
    }

    addBlankLine();
    addLine("[Pinmux safe read-only MMIO]");
    for (const auto& reg : kPinmuxRegisters) {
        Result qrc = 0;
        u64 va = 0;
        const u32 val = readPinmux(reg, &qrc, &va);
        addLine("  %-11s PA=0x%09llx+0x%03x qrc=0x%08x VA=0x%016llx val=0x%08x",
                reg.tag, static_cast<unsigned long long>(reg.pa),
                static_cast<unsigned>(reg.offset), static_cast<unsigned>(qrc),
                static_cast<unsigned long long>(va), val);
    }

    addBlankLine();
    addLine("[SVC 0x4e ReadWriteRegister mask=0 read-only]");
    for (const auto& reg : kRrwProbes) {
        u32 val = 0xdeadbeefu;
        const Result rc = svcReadWriteRegister(&val, reg.pa, 0, 0);
        addLine("  %-22s PA=0x%09llx rc=0x%08x val=0x%08x",
                reg.tag, static_cast<unsigned long long>(reg.pa),
                static_cast<unsigned>(rc), val);
    }

    probeBusSacAndDt(addLine);
    probeBusGpcdmaReadOnly(addLine);
}

bool serveSession(bool* out_exit) {
    void* msg = armGetTls();
    const ounce::CmifRequest req = ounce::parseRequest(msg);
    if (req.hipc.meta.type == CmifCommandType_Close) {
        ounce::closeRequestHandles(req);
        return false;
    }

    if (ounce::isQueryPointerBufferSize(req)) {
        const u16 ptr_sz = 0;
        ounce::writeReply(msg, 0, &ptr_sz, sizeof(ptr_sz));
        return true;
    }

    Result reply_rc = MAKERESULT(Module_Libnx, LibnxError_BadInput);
    u8 reply_buf[sizeof(BusProbeLine)] = {};
    size_t reply_size = 0;

    if (req.valid && req.hipc.meta.type == CmifCommandType_Request) {
        switch (req.command_id) {
        case BusProbeCmd_Ping: {
            BusProbePing ping = {};
            ping.magic = BUS_PROBE_MAGIC;
            ping.version = BUS_PROBE_VERSION;
            ping.process_id = g_pid;
            ping.line_count = static_cast<u32>(g_line_count);
            std::memcpy(reply_buf, &ping, sizeof(ping));
            reply_rc = 0;
            reply_size = sizeof(ping);
            break;
        }

        case BusProbeCmd_GetLine:
            if (req.data_size >= sizeof(u32)) {
                u32 index = 0;
                std::memcpy(&index, req.data, sizeof(index));
                BusProbeLine line = {};
                line.index = index;
                line.total = static_cast<u32>(g_line_count);
                if (index < g_line_count)
                    std::snprintf(line.text, sizeof(line.text), "%s", g_lines[index]);
                std::memcpy(reply_buf, &line, sizeof(line));
                reply_rc = 0;
                reply_size = sizeof(line);
            }
            break;

        case BusProbeCmd_Exit:
            reply_rc = 0;
            *out_exit = true;
            break;

        default:
            reply_rc = MAKERESULT(Module_Libnx, LibnxError_NotFound);
            break;
        }
    }

    ounce::closeRequestHandles(req);
    ounce::writeReply(msg, reply_rc, reply_size ? reply_buf : nullptr, reply_size);
    return true;
}

} // namespace

extern "C" {
u32 __nx_applet_type = AppletType_None;
size_t __nx_heap_size = 0x200000;
void __appInit(void) {}
void __appExit(void) {}
}

int main(int argc, char** argv) {
    NX_IGNORE_ARG(argc);
    NX_IGNORE_ARG(argv);

    svcGetProcessId(&g_pid, CUR_PROCESS_HANDLE);

    Result rc = smInitialize();
    if (R_FAILED(rc))
        return static_cast<int>(rc);

    buildReport(g_pid);

    Handle port = INVALID_HANDLE;
    const Result reg_rc = smRegisterServiceInSpace(
        &port, BUS_PROBE_SERVICE_SPACE, smEncodeName(BUS_PROBE_SERVICE_NAME), false, 4);
    if (R_FAILED(reg_rc)) {
        smExit();
        return static_cast<int>(reg_rc);
    }
    addLine("service: %s registered in space %u rc=0x%08x",
            BUS_PROBE_SERVICE_NAME,
            static_cast<unsigned>(BUS_PROBE_SERVICE_SPACE),
            static_cast<unsigned>(reg_rc));

    Handle sessions[4] = {INVALID_HANDLE, INVALID_HANDLE, INVALID_HANDLE, INVALID_HANDLE};
    bool should_exit = false;
    const u64 deadline = armGetSystemTick() + armNsToTicks(60000000000ULL);

    while (!should_exit) {
        Handle wait_list[5] = {};
        s32 count = 0;
        wait_list[count++] = port;
        s32 sess_map[5] = {-1, -1, -1, -1, -1};
        for (s32 i = 0; i < 4; i++) {
            if (sessions[i] != INVALID_HANDLE) {
                sess_map[count] = i;
                wait_list[count++] = sessions[i];
            }
        }

        const u64 now = armGetSystemTick();
        if (now >= deadline)
            break;
        const u64 timeout_ns = armTicksToNs(deadline - now);

        s32 idx = -1;
        rc = svcWaitSynchronization(&idx, wait_list, count, timeout_ns);
        if (rc == KERNELRESULT(TimedOut))
            break;
        if (R_FAILED(rc) || idx < 0 || idx >= count)
            continue;

        if (idx == 0) {
            Handle s = INVALID_HANDLE;
            if (R_SUCCEEDED(svcAcceptSession(&s, port))) {
                bool placed = false;
                for (s32 i = 0; i < 4; i++) {
                    if (sessions[i] == INVALID_HANDLE) {
                        sessions[i] = s;
                        placed = true;
                        break;
                    }
                }
                if (!placed)
                    svcCloseHandle(s);
            }
        } else {
            const s32 slot = sess_map[idx];
            Handle s = sessions[slot];
            s32 dummy = 0;
            const Result rrc = svcReplyAndReceive(&dummy, &s, 1, INVALID_HANDLE, 0);
            if (R_SUCCEEDED(rrc)) {
                if (serveSession(&should_exit)) {
                    svcReplyAndReceive(&dummy, nullptr, 0, s, 0);
                } else {
                    svcCloseHandle(s);
                    sessions[slot] = INVALID_HANDLE;
                    should_exit = true;
                }
            } else {
                svcCloseHandle(s);
                sessions[slot] = INVALID_HANDLE;
                should_exit = true;
            }
        }
    }

    for (s32 i = 0; i < 4; i++) {
        if (sessions[i] != INVALID_HANDLE)
            svcCloseHandle(sessions[i]);
    }
    smUnregisterServiceInSpace(BUS_PROBE_SERVICE_SPACE, smEncodeName(BUS_PROBE_SERVICE_NAME));
    svcCloseHandle(port);
    smExit();
    return 0;
}
