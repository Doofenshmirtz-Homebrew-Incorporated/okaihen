// SPDX-License-Identifier: GPL-2.0-only
// pcie-probe: Switch 2 KAC-donor NSO launched under pcie (040000000000001d).
// Strictly read-only metadata probe over all 17 PCIe KAC MMIO descriptors
// (4 MapRange including 0x56600000 8 MiB + 13 MapIoPage) and SAC open checks.
// Zero CPU MMIO dereferences, zero NAND writes.
// Attempts to register pcie:log in space 1 (if unused by stock pcie) or falls
// back to space 2 for 15 seconds so stock pcie is never disturbed.
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <switch.h>
#include <switch/arm/counter.h>
#include <cmif_server.hpp>

#include "../../../../common/pcie_probe_protocol.h"

namespace {

constexpr size_t MaxLines = PCIE_PROBE_MAX_LINES;
constexpr size_t LineLen = PCIE_PROBE_LINE_MAX;
static char g_lines[MaxLines][LineLen] = {};
static size_t g_line_count = 0;
static u64 g_pid = 0;
static u32 g_reg_space = 0;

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

struct MappingRegion {
    u64 pa;
    u64 size;
    const char* tag;
};

// Exact pcie KAC kernel_access: 4 MapRange + 13 MapIoPage (all IO RW).
constexpr MappingRegion kPcieMappings[] = {
    { 0x014100000ULL, 0x00011000ULL, "pcie_c1_ctrl" },
    { 0x014120000ULL, 0x00011000ULL, "pcie_c2_ctrl" },
    { 0x014140000ULL, 0x00011000ULL, "pcie_c3_ctrl" },
    { 0x056600000ULL, 0x00800000ULL, "pcie_range_8m" },
    { 0x003e10000ULL, 0x00001000ULL, "p2u_03e10000" },
    { 0x003e20000ULL, 0x00001000ULL, "p2u_03e20000" },
    { 0x003e30000ULL, 0x00001000ULL, "p2u_03e30000" },
    { 0x003e80000ULL, 0x00001000ULL, "p2u_03e80000" },
    { 0x030000000ULL, 0x00001000ULL, "cfg_30000000" },
    { 0x030040000ULL, 0x00001000ULL, "cfg_30040000" },
    { 0x030080000ULL, 0x00001000ULL, "cfg_30080000" },
    { 0x032000000ULL, 0x00001000ULL, "cfg_32000000" },
    { 0x032040000ULL, 0x00001000ULL, "cfg_32040000" },
    { 0x032080000ULL, 0x00001000ULL, "cfg_32080000" },
    { 0x034000000ULL, 0x00001000ULL, "cfg_34000000" },
    { 0x034040000ULL, 0x00001000ULL, "cfg_34040000" },
    { 0x034080000ULL, 0x00001000ULL, "cfg_34080000" },
};

constexpr const char* kPcieSacConnects[] = {
    "clkrst", "dt", "fatal:u", "gpio", "pinmux", "psc:m", "rgltr", "set:sys",
};

void buildReport(u64 pid) {
    g_line_count = 0;
    addLine("=== kaiHEN pcie-probe (pcie 040000000000001d KAC donor) ===");
    addLine("pid=%llu mappings=17 irqs=99", static_cast<unsigned long long>(pid));
    addLine("%s", "");
    addLine("[SVC 0x55 QueryMemoryMapping (metadata only)]");

    for (const auto& reg : kPcieMappings) {
        u64 va = 0, out_sz = 0;
        const Result qrc = svcQueryMemoryMapping(&va, &out_sz, reg.pa, reg.size);
        u32 mtype = 0, mperm = 0;
        if (R_SUCCEEDED(qrc) && va != 0) {
            MemoryInfo mi = {};
            u32 page_info = 0;
            if (R_SUCCEEDED(svcQueryMemory(&mi, &page_info, va))) {
                mtype = mi.type;
                mperm = mi.perm;
            }
        }
        addLine("  %-15s PA=0x%09llx req=0x%06llx rc=0x%08x VA=0x%016llx sz=0x%llx t=%x p=%x",
                reg.tag, static_cast<unsigned long long>(reg.pa),
                static_cast<unsigned long long>(reg.size),
                static_cast<unsigned>(qrc),
                static_cast<unsigned long long>(va),
                static_cast<unsigned long long>(out_sz), mtype, mperm);
    }

    addLine("%s", "");
    addLine("[SAC reachability (no commands issued)]");
    for (const char* name : kPcieSacConnects) {
        Handle h = INVALID_HANDLE;
        const Result rc = smGetServiceOriginal(&h, smEncodeName(name));
        addLine("  %-10s open=0x%08x", name, static_cast<unsigned>(rc));
        if (R_SUCCEEDED(rc) && h != INVALID_HANDLE)
            svcCloseHandle(h);
    }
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
    u8 reply_buf[sizeof(PcieProbeLine)] = {};
    size_t reply_size = 0;

    if (req.valid && req.hipc.meta.type == CmifCommandType_Request) {
        switch (req.command_id) {
        case PcieProbeCmd_Ping: {
            PcieProbePing ping = {};
            ping.magic = PCIE_PROBE_MAGIC;
            ping.version = PCIE_PROBE_VERSION;
            ping.process_id = g_pid;
            ping.line_count = static_cast<u32>(g_line_count);
            ping.registered_space = g_reg_space;
            std::memcpy(reply_buf, &ping, sizeof(ping));
            reply_rc = 0;
            reply_size = sizeof(ping);
            break;
        }
        case PcieProbeCmd_GetLine:
            if (req.data_size >= sizeof(u32)) {
                u32 index = 0;
                std::memcpy(&index, req.data, sizeof(index));
                PcieProbeLine line = {};
                line.index = index;
                line.total = static_cast<u32>(g_line_count);
                if (index < g_line_count)
                    std::snprintf(line.text, sizeof(line.text), "%s", g_lines[index]);
                std::memcpy(reply_buf, &line, sizeof(line));
                reply_rc = 0;
                reply_size = sizeof(line);
            }
            break;
        case PcieProbeCmd_Exit:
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
size_t __nx_heap_size = 0x100000;
void __appInit(void) {}
void __appExit(void) {}
}

int main(int argc, char** argv) {
    NX_IGNORE_ARG(argc);
    NX_IGNORE_ARG(argv);

    svcGetProcessId(&g_pid, CUR_PROCESS_HANDLE);
    if (R_FAILED(smInitialize()))
        return 1;

    buildReport(g_pid);

    Handle port = INVALID_HANDLE;
    Result reg_rc = smRegisterServiceInSpace(
        &port, 1u, smEncodeName(PCIE_PROBE_SERVICE_NAME), false, 4);
    if (R_SUCCEEDED(reg_rc)) {
        g_reg_space = 1u;
    } else {
        reg_rc = smRegisterServiceInSpace(
            &port, 2u, smEncodeName(PCIE_PROBE_SERVICE_NAME), false, 4);
        if (R_SUCCEEDED(reg_rc))
            g_reg_space = 2u;
    }
    if (R_FAILED(reg_rc)) {
        smExit();
        return static_cast<int>(reg_rc);
    }
    addLine("service: %s registered in space %u rc=0x%08x",
            PCIE_PROBE_SERVICE_NAME, static_cast<unsigned>(g_reg_space),
            static_cast<unsigned>(reg_rc));

    Handle sessions[4] = {INVALID_HANDLE, INVALID_HANDLE, INVALID_HANDLE, INVALID_HANDLE};
    bool should_exit = false;
    const u64 timeout_s = (g_reg_space == 1u) ? 60ULL : 15ULL;
    const u64 deadline = armGetSystemTick() + armNsToTicks(timeout_s * 1000000000ULL);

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
        s32 idx = -1;
        const Result wrc = svcWaitSynchronization(&idx, wait_list, count, armTicksToNs(deadline - now));
        if (wrc == KERNELRESULT(TimedOut))
            break;
        if (R_FAILED(wrc) || idx < 0 || idx >= count)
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
    smUnregisterServiceInSpace(g_reg_space, smEncodeName(PCIE_PROBE_SERVICE_NAME));
    svcCloseHandle(port);
    smExit();
    return 0;
}
