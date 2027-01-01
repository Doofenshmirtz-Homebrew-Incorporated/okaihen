// SPDX-License-Identifier: GPL-2.0-only
// am-helper: Switch 2 KAC-donor NSO launched under am (0400000000000023).
// Dual mode (100% backward-compatible with donor-ctl):
//   - No args (or KHAM1 <tag> 1): resident space-2 appletAE server exposing
//     Ping (0), SetProcessActivity (1), Exit (2), PulseProcessActivity (3).
//     A KHAM1-launched instance self-exits after 60 s of IPC silence.
//   - KHAM1 <tag> 0: one-shot read-only recon via srepo:u RAM relay (zero NAND
//     writes, no SdCard fs_access needed): verifies smRegisterServiceInSpace(2,
//     "appletAE"), KAC SVCs 0x4f/0x48, 24 AM SAC connects, spl: GetConfig, and
//     apm:sys cmd 8, then cleanly unregisters appletAE and exits.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <switch.h>
#include <cmif_server.hpp>

#include "../../../../common/srepo_text_relay.hpp"
#include "../../../../common/am_helper_protocol.h"

namespace {

struct AmArgs {
    bool has_kham = false;
    u32 tag = 0x6000u;
    u32 resident = 1u;
};

constexpr size_t MaxReport = 16 * 1024;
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

void findArgs(AmArgs* out) {
    static const char needle[6] = { 'K', 'H', 'A', 'M', '1', ' ' };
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
            const size_t limit = info.size - sizeof(needle);
            for (size_t off = 0; off <= limit; off++) {
                if (std::memcmp(p + off, needle, sizeof(needle)) == 0) {
                    char buf[48] = {};
                    const size_t copy_n = (info.size - off - sizeof(needle) < sizeof(buf) - 1)
                                              ? (info.size - off - sizeof(needle))
                                              : (sizeof(buf) - 1);
                    std::memcpy(buf, p + off + sizeof(needle), copy_n);
                    unsigned int tag = 0, resident = 0;
                    const int n = std::sscanf(buf, "%x %u", &tag, &resident);
                    if (n >= 1) {
                        out->has_kham = true;
                        out->tag = tag & 0xffffu;
                        out->resident = (n >= 2) ? resident : 0u;
                        return;
                    }
                }
            }
        }
        const u64 next = info.addr + info.size;
        if (next <= addr)
            break;
        addr = next;
    }
}

constexpr const char* kAmSacConnects[] = {
    "adraw:m", "apm:am", "apm:sys", "caps:sc", "caps2:r", "erpt:c",
    "fatal:p", "fatal:u", "fsp-srv", "gsv:m", "hid:sys", "lm",
    "ns:am2", "ns:su", "nvdrv:s", "nvgem:c", "nvgem:cd", "omm",
    "ovln:snd", "pm:bm", "prepo:s", "set:cal", "set:sys", "spl:",
    "spsm", "vi2:m2",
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

// Read-only probe of Switch 2 SM's TIPC GetServiceHandle (cmd 1) space-2 wire
// layout {u32 space_set, SmServiceName name}, run on a FRESH, disposable
// svcConnectToNamedPort("sm:") session so a malformed request cannot touch
// FS's master_ SM session (which SM closes for all homebrew on a bad request).
// Tests "ldr:ro" (RO registers it in spaces 1 and 2) and "appletAE" (this
// donor registers it in space 2). Logs the exact Result and closes everything.
void probeDisposableSmSpace2() {
    struct SpaceGet {
        u32 space_set;
        SmServiceName name;
    };
    static_assert(sizeof(SpaceGet) == 12, "space-2 GetServiceHandle is 12 bytes");

    appendText("\n[disposable-sm: TIPC GetServiceHandle space-2 probe]\n");
    char line[128];

    Handle sm_h = INVALID_HANDLE;
    const Result crc = svcConnectToNamedPort(&sm_h, "sm:");
    if (R_FAILED(crc) || sm_h == INVALID_HANDLE) {
        std::snprintf(line, sizeof(line), "  connect sm:=0x%08x (skipped)\n", crc);
        appendText(line);
        return;
    }

    TipcService sm = {};
    tipcCreate(&sm, sm_h);
    const Result rrc = tipcDispatch(&sm, 0 /* RegisterClient */, .in_send_pid = true);
    std::snprintf(line, sizeof(line), "  RegisterClient=0x%08x\n", rrc);
    appendText(line);

    static const char* const kNames[] = { "ldr:ro", AM_HELPER_SERVICE_NAME };
    for (const char* name : kNames) {
        SpaceGet in = { AM_HELPER_SPACE, smEncodeName(name) };
        Handle out = INVALID_HANDLE;
        const Result grc = tipcDispatchIn(&sm, 1 /* GetServiceHandle */, in,
            .out_handle_attrs = { SfOutHandleAttr_HipcMove },
            .out_handles = &out);
        std::snprintf(line, sizeof(line), "  GetServiceHandle(space=2,\"%s\")=0x%08x handle=0x%x\n",
                      name, grc, out);
        appendText(line);
        if (R_SUCCEEDED(grc) && out != INVALID_HANDLE)
            svcCloseHandle(out);
    }

    tipcClose(&sm);
}

void runRecon(u64 own_pid, Result reg_rc, u32 tag) {
    char line[256];
    std::snprintf(line, sizeof(line),
                  "=== kaiHEN am-helper (am 0400000000000023 KAC donor) ===\n"
                  "pid=%llu tag=%04x slots=%zu\n"
                  "reg_appletAE_space2=0x%08x\n",
                  static_cast<unsigned long long>(own_pid), tag & 0xffffu,
                  g_relay.numSlots(), reg_rc);
    appendText(line);

    // Non-destructive KAC SVC checks: invalid handle / zero size verify KAC bit
    // without pausing any process or mapping any memory.
    const Result rc_4f = svcSetProcessActivity(INVALID_HANDLE, ProcessActivity_Runnable);
    const Result rc_48 = svcMapPhysicalMemoryUnsafe(nullptr, 0);
    std::snprintf(line, sizeof(line),
                  "\n[KAC SVC checks (no-op invalid args)]\n"
                  "  svcSetProcessActivity(INVALID)=0x%08x (expect 0xe401 InvalidHandle)\n"
                  "  svcMapPhysicalMemoryUnsafe(0,0)=0x%08x\n",
                  rc_4f, rc_48);
    appendText(line);
    flushRelay();

    appendText("\n[SAC reachability (no commands issued)]\n");
    for (const char* name : kAmSacConnects)
        probeOpenRaw(name);
    flushRelay();

    // Read-only spl: GetConfig on key hardware selectors + cmd 3 IsDevelopment.
    appendText("\n[spl: read-only GetConfig]\n");
    Service spl = {};
    const Result spl_orc = smGetService(&spl, "spl:");
    if (R_SUCCEEDED(spl_orc)) {
        static constexpr u32 kSels[] = { 1, 2, 4, 5, 6, 7, 9, 10, 11, 12, 14, 15, 16, 0x15 };
        for (u32 sel : kSels) {
            u64 val = 0;
            const Result crc = serviceDispatchInOut(&spl, 1, sel, val);
            std::snprintf(line, sizeof(line), "  sel=%2u (0x%02x) rc=0x%08x val=0x%016llx\n",
                          sel, sel, crc, static_cast<unsigned long long>(val));
            appendText(line);
        }
        u8 is_dev = 0xffu;
        const Result drc = serviceDispatchOut(&spl, 3, is_dev);
        std::snprintf(line, sizeof(line), "  cmd3 (IsDevelopment) rc=0x%08x val=%u\n", drc, is_dev);
        appendText(line);
        serviceClose(&spl);
    } else {
        std::snprintf(line, sizeof(line), "  spl: open=0x%08x\n", spl_orc);
        appendText(line);
    }

    // Read-only apm:sys cmd 8 (GetCurrentPerformanceMode, ptm.prod.md:107).
    appendText("\n[apm:sys cmd 8 (GetCurrentPerformanceMode)]\n");
    Service apm_sys = {};
    const Result apm_orc = smGetService(&apm_sys, "apm:sys");
    if (R_SUCCEEDED(apm_orc)) {
        u32 mode = 0xffffffffu;
        const Result mrc = serviceDispatchOut(&apm_sys, 8, mode);
        std::snprintf(line, sizeof(line), "  apm:sys cmd8 rc=0x%08x mode=%u\n", mrc, mode);
        appendText(line);
        serviceClose(&apm_sys);
    } else {
        std::snprintf(line, sizeof(line), "  apm:sys open=0x%08x\n", apm_orc);
        appendText(line);
    }

    probeDisposableSmSpace2();

    appendText("\n=== DONE ===\n");
    flushRelay();
}

// Tracks a paused target handle per client session so a crashed/disconnected
// client can never leave an application permanently frozen.
void resumeTrackedProcess(Handle* tracked) {
    if (*tracked != INVALID_HANDLE) {
        (void)svcSetProcessActivity(*tracked, ProcessActivity_Runnable);
        svcCloseHandle(*tracked);
        *tracked = INVALID_HANDLE;
    }
}

bool serveSession(u64 own_pid, Handle* tracked_paused, bool* out_exit) {
    void* msg = armGetTls();
    const ounce::CmifRequest req = ounce::parseRequest(msg);
    if (req.hipc.meta.type == CmifCommandType_Close) {
        resumeTrackedProcess(tracked_paused);
        ounce::closeRequestHandles(req);
        return false;
    }

    if (ounce::isQueryPointerBufferSize(req)) {
        const u16 ptr_sz = 0;
        ounce::writeReply(msg, 0, &ptr_sz, sizeof(ptr_sz));
        return true;
    }

    Result reply_rc = MAKERESULT(Module_Libnx, LibnxError_BadInput);
    AmHelperPingReply ping = {};
    AmHelperPulseReply pulse = {};
    const void* reply_data = nullptr;
    size_t reply_size = 0;

    bool keep_copy0 = false;
    if (req.valid && req.hipc.meta.type == CmifCommandType_Request) {
        switch (req.command_id) {
        case AmHelperCmd_Ping:
            ping.magic = AM_HELPER_MAGIC;
            ping.process_id = own_pid;
            reply_rc = 0;
            reply_data = &ping;
            reply_size = sizeof(ping);
            break;

        case AmHelperCmd_SetProcessActivity:
            if (req.data_size >= sizeof(u32) && req.hipc.meta.num_copy_handles == 1) {
                u32 paused = 0;
                std::memcpy(&paused, req.data, sizeof(paused));
                const Handle proc = req.hipc.data.copy_handles[0];
                reply_rc = svcSetProcessActivity(
                    proc, paused ? ProcessActivity_Paused : ProcessActivity_Runnable);
                if (R_SUCCEEDED(reply_rc)) {
                    if (paused) {
                        if (*tracked_paused != INVALID_HANDLE)
                            svcCloseHandle(*tracked_paused);
                        *tracked_paused = proc;
                        keep_copy0 = true;
                    } else if (*tracked_paused != INVALID_HANDLE) {
                        svcCloseHandle(*tracked_paused);
                        *tracked_paused = INVALID_HANDLE;
                    }
                }
            }
            break;

        case AmHelperCmd_PulseProcessActivity:
            // Pause the target, sleep, then unconditionally resume it. am-helper
            // runs in its own process, so a target that froze itself cannot stop
            // this handler from resuming it: no deadlock.
            if (req.data_size >= sizeof(u32) && req.hipc.meta.num_copy_handles == 1) {
                u32 duration_ms = 0;
                std::memcpy(&duration_ms, req.data, sizeof(duration_ms));
                if (duration_ms < AM_HELPER_PULSE_MIN_MS) duration_ms = AM_HELPER_PULSE_MIN_MS;
                if (duration_ms > AM_HELPER_PULSE_MAX_MS) duration_ms = AM_HELPER_PULSE_MAX_MS;
                const Handle proc = req.hipc.data.copy_handles[0];
                const u64 t0 = armGetSystemTick();
                pulse.pause_rc = svcSetProcessActivity(proc, ProcessActivity_Paused);
                if (R_SUCCEEDED(pulse.pause_rc))
                    svcSleepThread(static_cast<u64>(duration_ms) * 1000000ULL);
                pulse.resume_rc = svcSetProcessActivity(proc, ProcessActivity_Runnable);
                pulse.elapsed_ns = armTicksToNs(armGetSystemTick() - t0);
                reply_rc = R_SUCCEEDED(pulse.pause_rc) ? pulse.resume_rc : pulse.pause_rc;
                reply_data = &pulse;
                reply_size = sizeof(pulse);
            }
            break;

        case AmHelperCmd_Exit:
            reply_rc = 0;
            *out_exit = true;
            break;

        default:
            reply_rc = MAKERESULT(Module_Libnx, LibnxError_NotFound);
            break;
        }
    }

    if (!keep_copy0) {
        ounce::closeRequestHandles(req);
    } else {
        for (u32 i = 1; i < req.hipc.meta.num_copy_handles; i++)
            svcCloseHandle(req.hipc.data.copy_handles[i]);
        for (u32 i = 0; i < req.hipc.meta.num_move_handles; i++)
            svcCloseHandle(req.hipc.data.move_handles[i]);
    }
    ounce::writeReply(msg, reply_rc, reply_size ? reply_data : nullptr, reply_size);
    return true;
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

    u64 own_pid = 0;
    svcGetProcessId(&own_pid, CUR_PROCESS_HANDLE);

    Result rc = smInitialize();
    if (R_FAILED(rc))
        return static_cast<int>(rc);

    AmArgs args = {};
    findArgs(&args);

    Handle port = INVALID_HANDLE;
    const Result reg_rc = smRegisterServiceInSpace(
        &port, AM_HELPER_SPACE, smEncodeName(AM_HELPER_SERVICE_NAME), false, 4);

    if (args.has_kham) {
        g_relay.open(args.tag);
        runRecon(own_pid, reg_rc, args.tag);
        if (g_relay.active()) {
            if (g_relay.signalTextReady())
                g_relay.finishDone();
        }
        g_relay.close();

        if (!args.resident) {
            if (R_SUCCEEDED(reg_rc)) {
                smUnregisterServiceInSpace(AM_HELPER_SPACE, smEncodeName(AM_HELPER_SERVICE_NAME));
                svcCloseHandle(port);
            }
            smExit();
            return 0;
        }
    }

    if (R_FAILED(reg_rc)) {
        smExit();
        return static_cast<int>(reg_rc);
    }

    Handle sessions[4] = {INVALID_HANDLE, INVALID_HANDLE, INVALID_HANDLE, INVALID_HANDLE};
    Handle paused_targets[4] = {INVALID_HANDLE, INVALID_HANDLE, INVALID_HANDLE, INVALID_HANDLE};
    bool should_exit = false;

    // A KHAM1-launched test instance frees itself after 60 s of IPC silence so
    // an orphaned donor (client died before AmHelperCmd_Exit) never stays
    // resident. A bare launch (donor-ctl) keeps the infinite resident wait.
    const u64 idle_timeout = args.has_kham ? 60000000000ULL : UINT64_MAX;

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

        s32 idx = -1;
        rc = svcWaitSynchronization(&idx, wait_list, count, idle_timeout);
        if (rc == KERNELRESULT(TimedOut))
            break; // only reachable in KHAM1 mode (idle_timeout is finite there)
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
            Result rrc = svcReplyAndReceive(&dummy, &s, 1, INVALID_HANDLE, 0);
            if (R_SUCCEEDED(rrc)) {
                if (serveSession(own_pid, &paused_targets[slot], &should_exit)) {
                    svcReplyAndReceive(&dummy, nullptr, 0, s, 0);
                } else {
                    resumeTrackedProcess(&paused_targets[slot]);
                    svcCloseHandle(s);
                    sessions[slot] = INVALID_HANDLE;
                }
            } else {
                resumeTrackedProcess(&paused_targets[slot]);
                svcCloseHandle(s);
                sessions[slot] = INVALID_HANDLE;
            }
        }
    }

    for (s32 i = 0; i < 4; i++) {
        resumeTrackedProcess(&paused_targets[i]);
        if (sessions[i] != INVALID_HANDLE)
            svcCloseHandle(sessions[i]);
    }
    smUnregisterServiceInSpace(AM_HELPER_SPACE, smEncodeName(AM_HELPER_SERVICE_NAME));
    svcCloseHandle(port);
    smExit();
    return 0;
}
