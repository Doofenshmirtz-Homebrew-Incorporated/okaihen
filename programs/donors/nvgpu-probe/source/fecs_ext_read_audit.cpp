// SPDX-License-Identifier: GPL-2.0-only
// FECS method 0x67 external-read audit (mode 10).
//
// FECS microcode handler 0x36a1 (method 0x67) builds an external address from
// MAILBOX4 (low 32 bits) and METHOD_DATA[7:0] (address bits 32..39), selects
// the MEM_TARGET class from METHOD_DATA[31:30] (0=VRAM, 2=sysmem coherent,
// 3=sysmem non-coherent), calls helper 0x509 (xdld, data port0, size 4 B) into
// D[0x900], then writes the 32-bit result to MAILBOX1 and status (1=ok, 2=gate)
// to MAILBOX0. Handler 0x3666 (method 0x68) sets the D[0xdec] gate only when
// (METHOD_DATA & 0x1ffff) == 0xde02 and D[0x200] == 0, then reports status in
// MAILBOX0; mode 10 enables it before the reads and clears it afterwards.
// Read-only on external memory; all mailboxes/host-int restored.
#include "fecs_common.hpp"

namespace nvgpu_audit {

using namespace fecs;

namespace {

constexpr u32 kMethodIdExtRead = 0x67u;
constexpr u32 kMethodIdGate = 0x68u;
constexpr u32 kGateEnableArg = 0xde02u;

struct ExtReadCase {
    const char* name;
    u32 method_arg;
    u32 addr_low32;
    u32 expected;
};

// METHOD_DATA[31:30] selects MEM_TARGET in helper 0x509:
//   0 -> 0x80000002 (local FB / VRAM)
//   2 -> 0x80000004 (coherent sysmem)
//   3 -> 0x80000003 (non-coherent sysmem)
// METHOD_DATA[7:0] is address bits 32..39 (zero for PA 0x082000184).
constexpr ExtReadCase kCases[] = {
    { "vram-target2",    0x00000000u, kExternalTestAddr, kExternalTestExpected },
    { "syscoh-target4",  0x80000000u, kExternalTestAddr, kExternalTestExpected },
    { "sysncoh-target3", 0xC0000000u, kExternalTestAddr, kExternalTestExpected },
};

} // namespace

void probeFecsExternalReadMethod(u64 va_bar0, AppendFn append) {
    char line[1024];
    append("\n[FECS External Read via Method 0x67 (mode 10, helper 0x509 xdld, BAR0 0x409000)]\n");
    if (va_bar0 == 0) {
        append("  skipped: BAR0 unmapped\n  FECS RESULT: NOT OK (BAR0 unmapped)\n");
        return;
    }

    MemoryInfo mi = {};
    u32 pi = 0;
    const Result qrc = svcQueryMemory(&mi, &pi, va_bar0);
    const bool readable = R_SUCCEEDED(qrc) && ((mi.perm & Perm_R) != 0);
    const bool writable = readable && ((mi.perm & Perm_Rw) == Perm_Rw);
    std::snprintf(line, sizeof(line),
                  "  mode=10 va=0x%016llx query_rc=0x%08x type=%u perm=0x%x readable=%u writable=%u\n",
                  static_cast<unsigned long long>(va_bar0), qrc,
                  mi.type & 0xffu, mi.perm, readable ? 1u : 0u, writable ? 1u : 0u);
    append(line);
    if (!readable) {
        append("  aborting before register access: BAR0 VA not confirmed readable\n"
               "  FECS RESULT: NOT OK (BAR0 VA not readable)\n");
        return;
    }

    Port port = { reinterpret_cast<volatile u32*>(va_bar0), append };
    const u32 cpuctl = port.read(kFecsCpuctl, "FECS CPUCTL");
    const u32 hwcfg = port.read(kFecsHwcfg, "FECS HWCFG");
    const u32 hwcfg2 = port.read(kFecsHwcfg2, "FECS HWCFG2");
    const u32 fs = port.read(kFecsFs, "FECS FS");
    const u32 sctl = port.read(kFecsSctl, "FECS SCTL");
    const u32 imem_plm = port.read(kFecsImemPlm, "FECS IMEM_PRIV_LEVEL_MASK");
    const u32 dmem_plm = port.read(kFecsDmemPlm, "FECS DMEM_PRIV_LEVEL_MASK");
    const u32 dmactl = port.read(kFecsDmactl, "FECS DMACTL");
    const u32 mem_base = port.read(kFecsMemBase, "FECS MEMIF MEM_BASE");
    const u32 mem_target = port.read(kFecsMemTarget, "FECS MEMIF MEM_TARGET initial");
    const u32 mem_a38 = port.read(kFecsMemA38, "FECS MEMIF +0xa38");
    const u32 mem_a3c = port.read(kFecsMemA3c, "FECS MEMIF +0xa3c");
    const u32 intr = port.read(kFecsIntr, "FECS INTR status");
    const u32 intr_en = port.read(kFecsIntrEn, "FECS INTR_EN status");
    const u32 ctx_signal = port.read(kFecsCtxSignal, "FECS CTXCTL SIGNAL");
    const u32 hostint_before = port.read(kFecsHostIntStatus, "FECS HOST_INT_STATUS initial");
    const u32 hostint_enable = port.read(kFecsHostIntEnable, "FECS HOST_INT_ENABLE initial");
    const u32 mailbox0_old = port.read(kFecsMailbox0, "FECS MAILBOX0 initial");
    const u32 mailbox1_old = port.read(kFecsMailbox1, "FECS MAILBOX1 initial");
    const u32 mailbox2_old = port.read(kFecsMailbox2, "FECS MAILBOX2 initial");
    const u32 mailbox4_old = port.read(kFecsMailbox4, "FECS MAILBOX4 initial");
    const u32 mailbox6_old = port.read(kFecsMailbox6, "FECS MAILBOX6 initial");

    const u32 dmem_bytes = ((hwcfg >> 9) & 0x1ffu) << 8;
    const u32 num_gpcs = fs & 0x1fu;
    const bool halted = (cpuctl & (1u << 4)) != 0;
    const bool fs_ok = (num_gpcs >= 1u && num_gpcs <= 3u);
    const bool fatal = (hwcfg == 0xffffffffu || hwcfg == 0);
    const bool geometry_ok = !fatal && dmem_bytes >= 0x904u;
    const bool preflight_ok = !fatal && geometry_ok && fs_ok && !halted && writable;

    std::snprintf(line, sizeof(line),
                  "  cpuctl=0x%08x halted=%u hwcfg=0x%08x hwcfg2=0x%08x dmem_bytes=0x%x fs=0x%08x gpcs=%u fs_ok=%u\n"
                  "  sctl=0x%08x imem_plm=0x%08x dmem_plm=0x%08x dmactl=0x%08x\n"
                  "  memif initial: mem_base=0x%08x mem_target=0x%08x a38=0x%08x a3c=0x%08x\n"
                  "  intr=0x%08x intr_en=0x%08x ctx_signal=0x%08x host_int_enable=0x%08x host_int_status=0x%08x\n"
                  "  mailboxes initial: mb0=0x%08x mb1=0x%08x mb2=0x%08x mb4=0x%08x mb6=0x%08x\n"
                  "  target: 4B read from PA 0x%08x into D[0x900] -> MAILBOX1, expected 0x%08x\n",
                  cpuctl, halted ? 1u : 0u, hwcfg, hwcfg2, dmem_bytes, fs, num_gpcs, fs_ok ? 1u : 0u,
                  sctl, imem_plm, dmem_plm, dmactl,
                  mem_base, mem_target, mem_a38, mem_a3c,
                  intr, intr_en, ctx_signal, hostint_enable, hostint_before,
                  mailbox0_old, mailbox1_old, mailbox2_old, mailbox4_old, mailbox6_old,
                  kExternalTestAddr, kExternalTestExpected);
    append(line);

    bool enable_written = false;
    bool int_masked = false;
    bool mailbox_touched = false;
    bool mailbox_selftest_ok = false;
    bool gate_attempted = false;
    bool gate_opened = false;
    bool gate_closed = false;
    bool gate_closed_verified = false;
    bool external_read_ok = false;
    bool mailbox_restored = false;
    bool enable_restored = false;
    bool status_clean = false;
    size_t matched_case = 0;
    u32 matched_value = 0;
    u32 last_status = 0;
    u32 last_result = 0;

    if (preflight_ok && hostint_before == 0u) {
        enable_written = true;
        port.write(kFecsHostIntEnable, 0u, "HOST_INT_ENABLE mask (0)");
        const u32 en_rb = port.read(kFecsHostIntEnable, "HOST_INT_ENABLE readback");
        int_masked = ((en_rb & kFecsHostEnableWritableMask) == 0u);
        std::snprintf(line, sizeof(line),
                      "  interrupt mask: readback=0x%08x writable_mask=0x%08x %s\n",
                      en_rb, kFecsHostEnableWritableMask, int_masked ? "OK" : "FAIL");
        append(line);
        if (!int_masked) {
            append("  writable interrupt-enable bits did not clear; aborting before method 0x67\n");
            port.write(kFecsHostIntEnable, hostint_enable, "HOST_INT_ENABLE restore initial");
            enable_restored =
                (port.read(kFecsHostIntEnable, "HOST_INT_ENABLE restore readback") == hostint_enable);
        } else {
            mailbox_touched = true;

            // Verify mailbox4 (address low32) and mailbox1 (result) are writable
            // and readable from PL0 before trusting the method result.
            port.write(kFecsMailbox4, kCases[0].addr_low32, "MAILBOX4 write self-test");
            const u32 mb4_rb = port.read(kFecsMailbox4, "MAILBOX4 readback self-test");
            port.write(kFecsMailbox1, kMailboxSentinel, "MAILBOX1 write self-test");
            const u32 mb1_rb = port.read(kFecsMailbox1, "MAILBOX1 readback self-test");
            mailbox_selftest_ok = (mb4_rb == kCases[0].addr_low32 && mb1_rb == kMailboxSentinel);
            std::snprintf(line, sizeof(line),
                          "  mailbox write self-test: mb4=0x%08x(want 0x%08x) mb1=0x%08x(want 0x%08x) %s\n",
                          mb4_rb, kCases[0].addr_low32, mb1_rb, kMailboxSentinel,
                          mailbox_selftest_ok ? "OK" : "FAIL");
            append(line);

            if (mailbox_selftest_ok) {
                // Open the D[0xdec] gate with method 0x68 (handler 0x3666):
                // required arg (mask 0x1ffff) == 0xde02 and D[0x200] == 0.
                gate_attempted = true;
                port.write(kFecsMailbox0, 0u, "MAILBOX0 = 0 before method 0x68");
                port.write(kFecsMethodData, kGateEnableArg, "METHOD_DATA gate key 0xde02");
                port.write(kFecsMethodPush, kMethodIdGate, "METHOD_PUSH method 0x68 gate enable");
                u32 gate_status = 0, gate_tries = 0;
                const bool gate_seen = pollRegChanged(port, kFecsMailbox0, 0u, &gate_status,
                                                      &gate_tries);
                gate_opened = gate_seen && (gate_status == 1u);
                std::snprintf(line, sizeof(line),
                              "  gate enable method 0x68 arg=0x%08x: status=0x%08x(tries=%u/%u) %s\n",
                              kGateEnableArg, gate_status, gate_tries, kPollTries,
                              gate_opened ? "OK" : "FAIL");
                append(line);
                if (!gate_opened) {
                    if (gate_seen && gate_status == 2u) {
                        append("    method 0x68 rejected key (arg mismatch or D[0x200]!=0); D[0xdec] left 0\n");
                    } else if (!gate_seen) {
                        append("    method 0x68 status timeout (MAILBOX0 stayed 0)\n");
                    }
                }

                if (gate_opened) {
                    for (size_t i = 0; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
                        const ExtReadCase& tc = kCases[i];
                        port.write(kFecsMailbox4, tc.addr_low32, "MAILBOX4 = external addr low32");
                        port.write(kFecsMailbox1, kMailboxSentinel, "MAILBOX1 = result sentinel");
                        port.write(kFecsMailbox0, 0u, "MAILBOX0 = 0 before method 0x67");
                        port.write(kFecsMethodData, tc.method_arg, "METHOD_DATA method 0x67 arg");
                        port.write(kFecsMethodPush, kMethodIdExtRead, "METHOD_PUSH method 0x67");

                        u32 status = 0, status_tries = 0;
                        const bool status_seen =
                            pollRegChanged(port, kFecsMailbox0, 0u, &status, &status_tries);
                        const u32 result = port.read(kFecsMailbox1, "MAILBOX1 result");
                        const bool match = status_seen && (status == 1u) && (result == tc.expected);
                        std::snprintf(line, sizeof(line),
                                      "  case[%u] %s: arg=0x%08x addr_lo=0x%08x status=0x%08x(tries=%u/%u) result=0x%08x expected=0x%08x %s\n",
                                      static_cast<unsigned>(i), tc.name, tc.method_arg,
                                      tc.addr_low32, status, status_tries, kPollTries, result,
                                      tc.expected, match ? "MATCH" : "MISMATCH");
                        append(line);
                        if (status_seen && status == 2u) {
                            append("    method 0x67 gate returned status 2 (D[0xdec]==0 or D[0x200]!=0); no external load attempted\n");
                        } else if (!status_seen) {
                            append("    method 0x67 status timeout (MAILBOX0 stayed 0)\n");
                        }
                        last_status = status;
                        last_result = result;
                        if (match && !external_read_ok) {
                            external_read_ok = true;
                            matched_case = i;
                            matched_value = result;
                        }
                    }

                    if (external_read_ok) {
                        std::snprintf(line, sizeof(line),
                                      "  external read result: MATCH case[%u] value=0x%08x (PA 0x082000184)\n",
                                      static_cast<unsigned>(matched_case), matched_value);
                        append(line);
                    } else {
                        std::snprintf(line, sizeof(line),
                                      "  external read result: NO MATCH (last status=0x%08x result=0x%08x)\n",
                                      last_status, last_result);
                        append(line);
                    }
                }

                // Close/clear the gate with method 0x68 arg=0 (arg mismatch ->
                // handler stores D[0xdec]=0 and reports status 2).
                port.write(kFecsMailbox0, 0u, "MAILBOX0 = 0 before method 0x68 disable");
                port.write(kFecsMethodData, 0u, "METHOD_DATA gate disable arg=0");
                port.write(kFecsMethodPush, kMethodIdGate, "METHOD_PUSH method 0x68 gate disable");
                u32 close_status = 0, close_tries = 0;
                const bool close_seen = pollRegChanged(port, kFecsMailbox0, 0u, &close_status,
                                                       &close_tries);
                gate_closed = close_seen && (close_status == 2u);
                std::snprintf(line, sizeof(line),
                              "  gate disable method 0x68 arg=0: status=0x%08x(tries=%u/%u) %s\n",
                              close_status, close_tries, kPollTries,
                              gate_closed ? "OK (D[0xdec]=0)" : "FAIL");
                append(line);

                if (gate_opened && gate_closed) {
                    // Verify method 0x67 is gated again after the disable call.
                    port.write(kFecsMailbox4, kCases[0].addr_low32, "MAILBOX4 = addr for gate check");
                    port.write(kFecsMailbox1, kMailboxSentinel, "MAILBOX1 = sentinel for gate check");
                    port.write(kFecsMailbox0, 0u, "MAILBOX0 = 0 before method 0x67 gate check");
                    port.write(kFecsMethodData, 0u, "METHOD_DATA method 0x67 arg for gate check");
                    port.write(kFecsMethodPush, kMethodIdExtRead, "METHOD_PUSH method 0x67 gate check");
                    u32 chk_status = 0, chk_tries = 0;
                    const bool chk_seen = pollRegChanged(port, kFecsMailbox0, 0u, &chk_status,
                                                         &chk_tries);
                    const u32 chk_result = port.read(kFecsMailbox1, "MAILBOX1 gate check result");
                    gate_closed_verified =
                        chk_seen && (chk_status == 2u) && (chk_result == kMailboxSentinel);
                    std::snprintf(line, sizeof(line),
                                  "  post-disable method 0x67 check: status=0x%08x(tries=%u/%u) result=0x%08x %s\n",
                                  chk_status, chk_tries, kPollTries, chk_result,
                                  gate_closed_verified ? "OK (status 2, result untouched)" : "FAIL");
                    append(line);
                }
            } else {
                append("  mailbox self-test failed; method 0x67 skipped\n");
            }

            // Restore all mailboxes.
            port.write(kFecsMailbox6, mailbox6_old, "MAILBOX6 restore initial value");
            const u32 mb6_rr = port.read(kFecsMailbox6, "MAILBOX6 restore readback");
            port.write(kFecsMailbox4, mailbox4_old, "MAILBOX4 restore initial value");
            const u32 mb4_rr = port.read(kFecsMailbox4, "MAILBOX4 restore readback");
            port.write(kFecsMailbox2, mailbox2_old, "MAILBOX2 restore initial value");
            const u32 mb2_rr = port.read(kFecsMailbox2, "MAILBOX2 restore readback");
            port.write(kFecsMailbox1, mailbox1_old, "MAILBOX1 restore initial value");
            const u32 mb1_rr = port.read(kFecsMailbox1, "MAILBOX1 restore readback");
            port.write(kFecsMailbox0, mailbox0_old, "MAILBOX0 restore initial value");
            const u32 mb0_rr = port.read(kFecsMailbox0, "MAILBOX0 restore readback");
            mailbox_restored = (mb6_rr == mailbox6_old && mb4_rr == mailbox4_old &&
                                mb2_rr == mailbox2_old && mb1_rr == mailbox1_old &&
                                mb0_rr == mailbox0_old);
            std::snprintf(line, sizeof(line),
                          "  mailbox restore: mb0=0x%08x(want 0x%08x) mb1=0x%08x(want 0x%08x) mb2=0x%08x(want 0x%08x) mb4=0x%08x(want 0x%08x) mb6=0x%08x(want 0x%08x) %s\n",
                          mb0_rr, mailbox0_old, mb1_rr, mailbox1_old, mb2_rr, mailbox2_old,
                          mb4_rr, mailbox4_old, mb6_rr, mailbox6_old,
                          mailbox_restored ? "OK" : "MISMATCH");
            append(line);

            const u32 st_after = port.read(kFecsHostIntStatus, "HOST_INT_STATUS after method 0x67");
            if (st_after != 0u) {
                port.write(kFecsHostIntClear, st_after, "HOST_INT_CLEAR post-method status");
                for (u32 i = 1; i <= kPollTries; i++) {
                    if (port.readRaw(kFecsHostIntStatus) == 0u)
                        break;
                    svcSleepThread(1000000ULL);
                }
                const u32 st_clear = port.read(kFecsHostIntStatus, "HOST_INT_STATUS after clear");
                std::snprintf(line, sizeof(line),
                              "  post-method interrupt clear: status=0x%08x %s\n",
                              st_clear, st_clear == 0u ? "OK" : "FAIL");
                append(line);
            }
        }
    } else if (!preflight_ok) {
        append("  mode 10 skipped: prerequisite failed\n");
    } else {
        append("  mode 10 skipped: HOST_INT_STATUS initially nonzero\n");
    }

    if (enable_written && !enable_restored && (port.readRaw(kFecsHostIntStatus) & 1u) == 0u) {
        port.write(kFecsHostIntEnable, hostint_enable, "HOST_INT_ENABLE restore initial");
        enable_restored =
            (port.read(kFecsHostIntEnable, "HOST_INT_ENABLE restore readback") == hostint_enable);
    }
    if (!mailbox_touched) {
        mailbox_restored = true;
    }

    const u32 hostint_final = port.read(kFecsHostIntStatus, "FECS HOST_INT_STATUS final");
    status_clean = (hostint_final == hostint_before);

    const bool gate_restore_ok = gate_closed && (!gate_opened || gate_closed_verified);
    const bool overall_ok =
        preflight_ok && int_masked && mailbox_selftest_ok && gate_opened && external_read_ok &&
        gate_restore_ok && mailbox_restored && enable_restored && status_clean;
    std::snprintf(line, sizeof(line),
                  "  [FECS SUMMARY mode=10]\n"
                  "    preflight=%s\n"
                  "    host_int_mask=%s\n"
                  "    mailbox_write_selftest=%s\n"
                  "    method_0x68_gate_enable=%s\n"
                  "    method_0x67_external_read=%s\n"
                  "    gate_disable_restore=%s\n"
                  "    mailbox_restore=%s\n"
                  "    host_int_enable_restore=%s\n"
                  "    host_int_status_clean=%s\n"
                  "  FECS RESULT: %s\n",
                  preflight_ok ? "OK" : "FAIL",
                  checkWord(enable_written, int_masked),
                  checkWord(int_masked, mailbox_selftest_ok),
                  checkWord(gate_attempted, gate_opened),
                  checkWord(gate_opened, external_read_ok),
                  checkWord(gate_attempted, gate_restore_ok),
                  mailbox_restored ? "OK" : "FAIL",
                  checkWord(enable_written, enable_restored),
                  status_clean ? "OK" : "FAIL",
                  overall_ok ? "OK" : "NOT OK");
    append(line);
}

} // namespace nvgpu_audit
