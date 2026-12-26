// SPDX-License-Identifier: MIT
// usb.gen2 (0400000000000006) KAC donor probe: maps the fuse-block grant the
// static RE found (fuse block PA 0x03810000; usb.gen2 reads FUSE SKU_CALIB_0
// 0x038101f0 and FUSE USB_CALIB_EXT_0 0x03810350 at startup 0x9e0c4) and dumps
// whatever the kernel actually grants, read-only. Two-stage to survive faults:
//   stage 1 (buildReport): SVC 0x55 extent map + SVC 0x4e mask=0 probes only —
//           no fuse reads. The launcher fetches and saves this to SD first.
//   stage 2 (UsbProbeCmd_DumpFuse, only after the stage-1 fetch): FUSE APB
//           clock gate flip via clkrst (cmd 0 on 0x40000428, acc=3 — the same
//           one-bit flip the host module performs around its own fuse reads),
//           fuse_sz-bounded dump, cmd 1 restore. A fault here cannot take the
//           stage-1 evidence with it.
// Reports over the gpio (fallback led) report channel. No NAND writes.
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <switch.h>
#include <switch/arm/counter.h>
#include <cmif_server.hpp>

#include "../../../../common/usb_probe_protocol.h"

namespace {

static const char* g_service_name = USB_PROBE_SERVICE_NAME;
static u64 g_pid = 0;

static char g_lines[USB_PROBE_MAX_LINES][USB_PROBE_LINE_MAX];
static u32 g_line_count = 0;
static u32 g_dropped = 0;
static u64 g_fuse_va = 0;
static u64 g_fuse_sz = 0;

static void addLine(const char* fmt, ...) {
    if (g_line_count >= USB_PROBE_MAX_LINES) {
        g_dropped++;
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_lines[g_line_count], USB_PROBE_LINE_MAX, fmt, ap);
    va_end(ap);
    g_line_count++;
}

static void addBlankLine() {
    addLine("");
}

struct MappingQuery {
    u64 pa;
    u64 size;
    const char* tag;
};

// SVC 0x55 extent map for the fuse-block grant (0x801c08 3f-word = 0x1c08 in
// 8K units with the 0x800000 flag = PA 0x03810000, read-only?) + neighbors.
constexpr MappingQuery kFuseQueries[] = {
    { 0x03810000ULL, 0x1000ULL, "fuse_3810000_4k" },
    { 0x03810000ULL, 0x2000ULL, "fuse_3810000_8k" },
    { 0x03810000ULL, 0x3000ULL, "fuse_3810000_12k" },
    { 0x03810000ULL, 0x4000ULL, "fuse_3810000_16k" },
    { 0x0380f000ULL, 0x1000ULL, "fuse_380f000_below" },
    { 0x03811000ULL, 0x1000ULL, "fuse_3811000_above" },
    { 0x03812000ULL, 0x1000ULL, "fuse_3812000_above2" },
    { 0x03814000ULL, 0x1000ULL, "fuse_3814000_above4" },
};

constexpr MappingQuery kUsbQueries[] = {
    { 0x03520000ULL, 0x1000ULL, "usb_3520000" },
    { 0x03530000ULL, 0x1000ULL, "usb_3530000" },
    { 0x03540000ULL, 0x1000ULL, "usb_3540000" },
    { 0x03550000ULL, 0x1000ULL, "usb_3550000" },
    { 0x03558000ULL, 0x1000ULL, "usb_3558000" },
    { 0x03600000ULL, 0x1000ULL, "usb_3600000" },
    { 0x03610000ULL, 0x40000ULL, "usb_3610000_256k" },
    { 0x03650000ULL, 0x2000ULL, "usb_3650000_8k" },
    { 0x02d02000ULL, 0x2000ULL, "usb_2d02000_8k" },
};

struct RrwProbe {
    u64 pa;
    const char* tag;
};

constexpr RrwProbe kRrwProbes[] = {
    { 0x03810000ULL, "fuse_base_000" },
    { 0x038101f0ULL, "fuse_SKU_CALIB_0" },
    { 0x03810350ULL, "fuse_USB_CALIB_EXT_0" },
    { 0x03810004ULL, "fuse_base_004" },
};

void buildReport(u64 pid) {
    g_line_count = 0;
    g_dropped = 0;
    addLine("=== kaiHEN usb-probe (usb.gen2 0400000000000006 KAC donor) ===");
    addLine("pid=%llu service=%s space=%u max_lines=%u",
            static_cast<unsigned long long>(pid), g_service_name,
            static_cast<unsigned>(USB_PROBE_SERVICE_SPACE),
            static_cast<unsigned>(USB_PROBE_MAX_LINES));
    addBlankLine();

    addLine("[KAC MMIO QueryMemoryMapping (SVC 0x55)]");
    g_fuse_va = 0;
    g_fuse_sz = 0;
    for (const auto& q : kFuseQueries) {
        u64 va = 0, out_sz = 0;
        const Result rc = svcQueryMemoryMapping(&va, &out_sz, q.pa, q.size);
        addLine("  %-22s PA=0x%08llx req=0x%06llx rc=0x%08x VA=0x%016llx sz=0x%llx",
                q.tag, static_cast<unsigned long long>(q.pa),
                static_cast<unsigned long long>(q.size),
                static_cast<unsigned>(rc),
                static_cast<unsigned long long>(va),
                static_cast<unsigned long long>(out_sz));
        if (q.pa == 0x03810000ULL && R_SUCCEEDED(rc) && va != 0) {
            g_fuse_va = va;
            g_fuse_sz = out_sz;
        }
    }
    for (const auto& q : kUsbQueries) {
        u64 va = 0, out_sz = 0;
        const Result rc = svcQueryMemoryMapping(&va, &out_sz, q.pa, q.size);
        addLine("  %-22s PA=0x%08llx req=0x%06llx rc=0x%08x VA=0x%016llx sz=0x%llx",
                q.tag, static_cast<unsigned long long>(q.pa),
                static_cast<unsigned long long>(q.size),
                static_cast<unsigned>(rc),
                static_cast<unsigned long long>(va),
                static_cast<unsigned long long>(out_sz));
    }

    addBlankLine();
    // Fuse dump is DEFERRED to UsbProbeCmd_DumpFuse (stage 2, after the
    // launcher has fetched and saved this stage-1 report) so a fault in the
    // clocked read cannot take the stage-1 evidence with it.
    if (g_fuse_va != 0 && g_fuse_sz >= 16) {
        addLine("[Fuse block] mapped VA 0x%016llx granted sz=0x%llx — dump deferred to stage 2 (DumpFuse)",
                static_cast<unsigned long long>(g_fuse_va),
                static_cast<unsigned long long>(g_fuse_sz));
    } else {
        addLine("[Fuse block] 0x03810000 did not map or grant < 16 bytes — no stage 2 possible");
    }

    addBlankLine();
    addLine("[SVC 0x4e ReadWriteRegister mask=0 read-only (fuse block)]");
    for (const auto& reg : kRrwProbes) {
        u32 val = 0xdeadbeefu;
        const Result rc = svcReadWriteRegister(&val, reg.pa, 0, 0);
        addLine("  %-22s PA=0x%08llx rc=0x%08x val=0x%08x",
                reg.tag, static_cast<unsigned long long>(reg.pa),
                static_cast<unsigned>(rc), val);
    }

    addBlankLine();
    addLine("lines=%u dropped=%u", g_line_count, g_dropped);
    addLine("=== usb-probe stage 1 complete ===");
}

// Stage 2: FUSE clock gate flip then a fuse_sz-bounded dump, then restore.
void dumpFuseClocked() {
    if (g_fuse_va == 0 || g_fuse_sz < 16) {
        addLine("[stage2] fuse block not mapped in stage 1 — skipping");
        return;
    }
    addLine("[stage2] clocked fuse dump: VA 0x%016llx granted sz=0x%llx",
            static_cast<unsigned long long>(g_fuse_va),
            static_cast<unsigned long long>(g_fuse_sz));
    u64 dump_bytes = g_fuse_sz < 0x1000ULL ? g_fuse_sz : 0x1000ULL;
    dump_bytes &= ~15ULL;

    Service clkrst = {};
    Service fuse_sess = {};
    bool clocked = false;
    struct { u64 w0; u32 w2; } st6 = { 0, 0 };
    Result orc = smGetService(&clkrst, "clkrst");
    if (R_SUCCEEDED(orc)) {
        const struct { u32 code; u32 access; } in = { 0x40000428u, 3u };
        orc = serviceDispatchIn(&clkrst, 0, in,
            .out_num_objects = 1, .out_objects = &fuse_sess);
    }
    if (R_SUCCEEDED(orc)) {
        Result r6 = serviceDispatchOut(&fuse_sess, 6, st6);
        addLine("  [fuse-clock] baseline st6=[%016llx,%08x](rc=%x)",
                static_cast<unsigned long long>(st6.w0), st6.w2, r6);
        const Result r0 = serviceDispatch(&fuse_sess, 0);
        svcSleepThread(2000ULL);
        st6.w0 = 0; st6.w2 = 0;
        r6 = serviceDispatchOut(&fuse_sess, 6, st6);
        clocked = R_SUCCEEDED(r0) && ((st6.w0 >> 32) & 0xffu) != 0u;
        addLine("  [fuse-clock] cmd0 rc=%x st6=[%016llx,%08x](rc=%x) clk_enb=%u %s",
                r0, static_cast<unsigned long long>(st6.w0), st6.w2, r6,
                (unsigned)((st6.w0 >> 32) & 0xffu),
                clocked ? "ON" : "DID NOT FLIP — dump skipped");
    } else {
        addLine("  [fuse-clock] clkrst/FUSE session open failed rc=%x — dump skipped", orc);
    }
    if (!clocked) {
        if (fuse_sess.session != INVALID_HANDLE) serviceClose(&fuse_sess);
        if (clkrst.session != INVALID_HANDLE) serviceClose(&clkrst);
        addLine("[stage2] gate did not flip — no reads performed");
        return;
    }

    for (u64 w = 0; w + 4 <= dump_bytes / 4ULL; w += 4) {
        const u32 v0 = *reinterpret_cast<const volatile u32*>(g_fuse_va + w * 4 + 0);
        const u32 v1 = *reinterpret_cast<const volatile u32*>(g_fuse_va + w * 4 + 4);
        const u32 v2 = *reinterpret_cast<const volatile u32*>(g_fuse_va + w * 4 + 8);
        const u32 v3 = *reinterpret_cast<const volatile u32*>(g_fuse_va + w * 4 + 12);
        addLine("  fuse+%03llx: %08x %08x %08x %08x",
                static_cast<unsigned long long>(w * 4), v0, v1, v2, v3);
    }
    if (dump_bytes >= 0x360ULL) {
        const u32 sku_calib = *reinterpret_cast<const volatile u32*>(g_fuse_va + 0x1f0);
        const u32 usb_calib_ext = *reinterpret_cast<const volatile u32*>(g_fuse_va + 0x350);
        addLine("  SKU_CALIB_0 (0x038101f0) = 0x%08x (4-bit fields bits 7-10)", sku_calib);
        addLine("  USB_CALIB_EXT_0 (0x03810350) = 0x%08x (4-bit fields bits 5-8/9-12)", usb_calib_ext);
    }

    const Result r1 = serviceDispatch(&fuse_sess, 1);
    svcSleepThread(2000ULL);
    st6.w0 = 0; st6.w2 = 0;
    const Result r6 = serviceDispatchOut(&fuse_sess, 6, st6);
    addLine("  [fuse-clock] restore cmd1 rc=%x st6=[%016llx,%08x](rc=%x)",
            r1, static_cast<unsigned long long>(st6.w0), st6.w2, r6);
    serviceClose(&fuse_sess);
    serviceClose(&clkrst);
    addLine("=== usb-probe stage 2 complete ===");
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
    u8 reply_buf[sizeof(UsbProbeLine)] = {};
    size_t reply_size = 0;

    if (req.valid && req.hipc.meta.type == CmifCommandType_Request) {
        switch (req.command_id) {
        case UsbProbeCmd_Ping: {
            UsbProbePing ping = {};
            ping.magic = USB_PROBE_MAGIC;
            ping.version = USB_PROBE_VERSION;
            ping.process_id = g_pid;
            ping.line_count = static_cast<u32>(g_line_count);
            std::memcpy(reply_buf, &ping, sizeof(ping));
            reply_rc = 0;
            reply_size = sizeof(ping);
            break;
        }

        case UsbProbeCmd_GetLine:
            if (req.data_size >= sizeof(u32)) {
                u32 index = 0;
                std::memcpy(&index, req.data, sizeof(index));
                UsbProbeLine line = {};
                line.index = index;
                line.total = static_cast<u32>(g_line_count);
                if (index < g_line_count)
                    std::snprintf(line.text, sizeof(line.text), "%s", g_lines[index]);
                std::memcpy(reply_buf, &line, sizeof(line));
                reply_rc = 0;
                reply_size = sizeof(line);
            }
            break;

        case UsbProbeCmd_DumpFuse:
            dumpFuseClocked();
            reply_rc = 0;
            reply_size = 0;
            break;

        case UsbProbeCmd_Exit:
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
    // usb.gen2's SAC permits registering only its own usb:* names (0x80 flag);
    // gpio/clkrst/dt/... are connect-only, and led is absent. Try the own
    // names least likely to be functionally consumed first. sm registration
    // of an already-registered name fails cleanly, so this is collision-safe.
    static const char* const kNames[] = {
        "usb:obsv", "usb:pm", "usb:dock", "usb:ds", "usb:hs", "gpio", "led",
    };
    Result reg_rc = 0;
    for (const char* name : kNames) {
        reg_rc = smRegisterServiceInSpace(
            &port, USB_PROBE_SERVICE_SPACE, smEncodeName(name), false, 4);
        if (R_SUCCEEDED(reg_rc)) {
            g_service_name = name;
            break;
        }
    }
    if (R_FAILED(reg_rc)) {
        smExit();
        return static_cast<int>(reg_rc);
    }
    addLine("service: %s registered in space %u rc=0x%08x",
            g_service_name,
            static_cast<unsigned>(USB_PROBE_SERVICE_SPACE),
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
    smUnregisterServiceInSpace(USB_PROBE_SERVICE_SPACE, smEncodeName(g_service_name));
    svcCloseHandle(port);
    smExit();
    return 0;
}
