// SPDX-License-Identifier: GPL-2.0-only
// FECS external memory interface probe (mode 9, and mode 28 for the DMA ports
// that mode 9 did not try): tests whether a host-driven
// DMATRF data load can read external memory after selecting the FECS MEMIF
// target (MEM_TARGET +0x409a20, mirroring FECS helper 0x509) and the DMATRF
// SEC field. Only reads external memory; observation is via method 0x8b ->
// MAILBOX2 (D[0xd84]).
#include "fecs_common.hpp"

namespace nvgpu_audit {

using namespace fecs;

namespace {

constexpr u32 kLeaveTarget = 0xffffffffu;
// MEM_TARGET values written by the FECS microcode helper 0x509 before xdld:
// bit31 set plus target 2 = local FB, 3 = sysmem non-coherent, 4 = sysmem
// coherent; 1 = virtual (not exercised here).
constexpr u32 kMemTargetVram = 0x80000002u;
constexpr u32 kMemTargetSysNonCoh = 0x80000003u;
constexpr u32 kMemTargetSysCoh = 0x80000004u;
// Target 1 (virtual) as the helper's target_sel=1 path writes it. Never tried
// on the host path; method 0x67 reads with it were dead (D12 v8).
constexpr u32 kMemTargetVirtual = 0x80000000u;

struct XferCase {
    const char* name;
    u32 port;
    u32 sec;          // DMATRFCMD.SEC (bits 3:2)
    u32 mem_target;   // kLeaveTarget = do not touch MEM_TARGET
};

// Ordered to try the most likely configuration first; stops at the first match
// (still restoring all state). ALL cases use the same external address and
// expected word.
constexpr XferCase kCases[] = {
    { "sec3-port0-vram",     0u, 3u, kMemTargetVram },
    { "sec2-port0-vram",     0u, 2u, kMemTargetVram },
    { "sec1-port0-vram",     0u, 1u, kMemTargetVram },
    { "sec0-port0-vram",     0u, 0u, kMemTargetVram },
    { "sec3-port0-syscoh",   0u, 3u, kMemTargetSysCoh },
    { "sec3-port0-sysncoh",  0u, 3u, kMemTargetSysNonCoh },
    { "sec3-port0-init-target", 0u, 3u, kLeaveTarget },
    { "sec3-port1-vram",     1u, 3u, kMemTargetVram },
    { "sec3-port2-vram",     2u, 3u, kMemTargetVram },
    { "sec3-port3-vram",     3u, 3u, kMemTargetVram },
};

// Mode 28: DMA ports 5-7 x SEC 3..0 x every target. Targets that did not stall
// in mode 9 come first; VRAM and the untested virtual target come last, so a
// stall there (which aborts the rest) cannot hide the safer cases. Every case
// runs, so all matches are logged.
constexpr XferCase kAllPortCases[] = {
#define KFX_PORT(p)                                                              \
    { "sec3-port" #p "-init", p, 3u, kLeaveTarget },                             \
    { "sec2-port" #p "-init", p, 2u, kLeaveTarget },                             \
    { "sec1-port" #p "-init", p, 1u, kLeaveTarget },                             \
    { "sec0-port" #p "-init", p, 0u, kLeaveTarget },                             \
    { "sec3-port" #p "-sysncoh", p, 3u, kMemTargetSysNonCoh },                   \
    { "sec2-port" #p "-sysncoh", p, 2u, kMemTargetSysNonCoh },                   \
    { "sec1-port" #p "-sysncoh", p, 1u, kMemTargetSysNonCoh },                   \
    { "sec0-port" #p "-sysncoh", p, 0u, kMemTargetSysNonCoh },                   \
    { "sec3-port" #p "-syscoh", p, 3u, kMemTargetSysCoh },                       \
    { "sec2-port" #p "-syscoh", p, 2u, kMemTargetSysCoh },                       \
    { "sec1-port" #p "-syscoh", p, 1u, kMemTargetSysCoh },                       \
    { "sec0-port" #p "-syscoh", p, 0u, kMemTargetSysCoh },
    KFX_PORT(5u) KFX_PORT(6u) KFX_PORT(7u)
#undef KFX_PORT
#define KFX_LATE(p, t, tn)                                                       \
    { "sec3-port" #p "-" tn, p, 3u, t }, { "sec2-port" #p "-" tn, p, 2u, t },    \
    { "sec1-port" #p "-" tn, p, 1u, t }, { "sec0-port" #p "-" tn, p, 0u, t },
    KFX_LATE(5u, kMemTargetVram, "vram") KFX_LATE(6u, kMemTargetVram, "vram")
    KFX_LATE(7u, kMemTargetVram, "vram")
    KFX_LATE(5u, kMemTargetVirtual, "virt") KFX_LATE(6u, kMemTargetVirtual, "virt")
    KFX_LATE(7u, kMemTargetVirtual, "virt")
#undef KFX_LATE
};

void quietAppend(const char*) {}

} // namespace

void probeFecsExternalTarget(u64 va_bar0, u32 mode, AppendFn append) {
    char line[1024];
    const bool all_ports = (mode == 28);
    const XferCase* cases = all_ports ? kAllPortCases : kCases;
    const size_t case_count = all_ports ? sizeof(kAllPortCases) / sizeof(kAllPortCases[0])
                                        : sizeof(kCases) / sizeof(kCases[0]);
    u32 match_count = 0;
    append(all_ports
        ? "\n[FECS DMA Port Sweep (mode 28, ports 5-7 x SEC 0-3 x all targets, BAR0 0x409000)]\n"
        : "\n[FECS External Target/SEC Data-Load Test (mode 9, MEM_TARGET + DMATRF, BAR0 0x409000)]\n");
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
                  "  mode=%u va=0x%016llx query_rc=0x%08x type=%u perm=0x%x readable=%u writable=%u\n",
                  mode, static_cast<unsigned long long>(va_bar0), qrc,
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
    const u32 xfer_status_initial = port.read(kFecsXferStatus, "FECS XFER_STATUS initial");
    const u32 dmatrf_base_old = port.read(kFecsDmatrfBase, "FECS DMATRFBASE initial");
    const u32 dmatrf_base1_old = port.read(kFecsDmatrfBase1, "FECS DMATRFBASE1 initial");
    const u32 dmatrf_moffs_old = port.read(kFecsDmatrfMoffs, "FECS DMATRFMOFFS initial");
    const u32 dmatrf_cmd_old = port.read(kFecsDmatrfCmd, "FECS DMATRFCMD initial");
    const u32 dmatrf_fboffs_old = port.read(kFecsDmatrfFboffs, "FECS DMATRFFBOFFS initial");
    const u32 mem_base = port.read(kFecsMemBase, "FECS MEMIF MEM_BASE");
    const u32 mem_arb_ptr = port.read(kFecsMemArbPtr, "FECS MEMIF ARB_CTX_PTR");
    const u32 mem_arb_cmd = port.read(kFecsMemArbCmd, "FECS MEMIF ARB_CTX_CMD");
    const u32 mem_target_old = port.read(kFecsMemTarget, "FECS MEMIF MEM_TARGET initial");
    const u32 mem_arb_adr = port.read(kFecsMemArbAdr, "FECS MEMIF ARB_CTX_ADR");
    const u32 mem_a2c = port.read(kFecsMemA2c, "FECS MEMIF +0xa2c");
    const u32 mem_a38 = port.read(kFecsMemA38, "FECS MEMIF +0xa38");
    const u32 mem_a3c = port.read(kFecsMemA3c, "FECS MEMIF +0xa3c");
    const u32 intr = port.read(kFecsIntr, "FECS INTR status");
    const u32 intr_en = port.read(kFecsIntrEn, "FECS INTR_EN status");
    const u32 ctx_signal = port.read(kFecsCtxSignal, "FECS CTXCTL SIGNAL");
    const u32 hostint_before = port.read(kFecsHostIntStatus, "FECS HOST_INT_STATUS initial");
    const u32 hostint_enable = port.read(kFecsHostIntEnable, "FECS HOST_INT_ENABLE initial");
    const u32 mailbox0_old = port.read(kFecsMailbox0, "FECS MAILBOX0 initial");
    const u32 mailbox2_old = port.read(kFecsMailbox2, "FECS MAILBOX2 initial");
    const u32 mailbox6_old = port.read(kFecsMailbox6, "FECS MAILBOX6 initial");

    const u32 dmem_bytes = ((hwcfg >> 9) & 0x1ffu) << 8;
    const u32 num_gpcs = fs & 0x1fu;
    const bool halted = (cpuctl & (1u << 4)) != 0;
    const bool fs_ok = (num_gpcs >= 1u && num_gpcs <= 3u);
    const bool fatal = (hwcfg == 0xffffffffu || hwcfg == 0);
    const bool geometry_ok = !fatal && dmem_bytes >= (kOracleAddr + 4u);
    const bool preflight_ok = !fatal && geometry_ok && fs_ok && !halted && writable;

    std::snprintf(line, sizeof(line),
                  "  cpuctl=0x%08x halted=%u hwcfg=0x%08x hwcfg2=0x%08x dmem_bytes=0x%x fs=0x%08x gpcs=%u fs_ok=%u\n"
                  "  sctl=0x%08x imem_plm=0x%08x dmem_plm=0x%08x dmactl=0x%08x\n"
                  "  dmatrf initial: base=0x%08x base1=0x%08x moffs=0x%08x cmd=0x%08x fboffs=0x%08x xfer_status=0x%08x\n"
                  "  memif initial: mem_base=0x%08x arb_ptr=0x%08x arb_cmd=0x%08x mem_target=0x%08x arb_adr=0x%08x a2c=0x%08x a38=0x%08x a3c=0x%08x\n"
                  "  intr=0x%08x intr_en=0x%08x ctx_signal=0x%08x host_int_enable=0x%08x host_int_status=0x%08x\n"
                  "  target: data-load 4B from external PA 0x%08x -> D[0x%04x], expected 0x%08x\n",
                  cpuctl, halted ? 1u : 0u, hwcfg, hwcfg2, dmem_bytes, fs, num_gpcs, fs_ok ? 1u : 0u,
                  sctl, imem_plm, dmem_plm, dmactl,
                  dmatrf_base_old, dmatrf_base1_old, dmatrf_moffs_old, dmatrf_cmd_old,
                  dmatrf_fboffs_old, xfer_status_initial,
                  mem_base, mem_arb_ptr, mem_arb_cmd, mem_target_old, mem_arb_adr, mem_a2c, mem_a38,
                  mem_a3c, intr, intr_en, ctx_signal, hostint_enable, hostint_before,
                  kExternalTestAddr, kOracleAddr, kExternalTestExpected);
    append(line);

    bool enable_written = false;
    bool int_masked = false;
    bool orig_read_ok = false;
    bool orig_domain_ok = false;
    bool dmatrf_configured = false;
    bool external_load_ok = false;
    bool observed_change = false;
    bool d84_restore_ok = true;
    bool mem_target_restored = true;
    bool dmatrf_regs_restored = false;
    bool enable_restored = false;
    bool mailbox_restored = false;
    bool status_clean = false;
    bool mailbox_touched = false;
    bool stuck_abort = false;
    u32 orig_d84 = 0;
    size_t matched_case = 0;
    u32 matched_value = 0;
    size_t changed_case = 0;
    u32 changed_value = 0;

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
            append("  writable interrupt-enable bits did not clear; aborting before DMATRF\n");
            port.write(kFecsHostIntEnable, hostint_enable, "HOST_INT_ENABLE restore initial");
            enable_restored =
                (port.read(kFecsHostIntEnable, "HOST_INT_ENABLE restore readback") == hostint_enable);
        } else {
            mailbox_touched = true;
            u32 orig_tries = 0;
            orig_read_ok = readD84(port, append, "original", &orig_d84, &orig_tries);
            orig_domain_ok = orig_read_ok && (orig_d84 <= 1u);
            if (orig_read_ok && !orig_domain_ok) {
                std::snprintf(line, sizeof(line),
                              "  original D[0xd84]=0x%08x outside 0x8a 0/1 domain; skipping DMATRF\n",
                              orig_d84);
                append(line);
            }

            if (orig_domain_ok) {
                if (dmatrf_base1_old != 0u) {
                    port.write(kFecsDmatrfBase1, 0u, "DMATRFBASE1 = 0 for test");
                    port.read(kFecsDmatrfBase1, "DMATRFBASE1 test readback");
                }

                const u32 ext_base = kExternalTestAddr >> 8;
                const u32 ext_off = kExternalTestAddr & 0xffu;

                // Mode 28 runs 60 cases: per-register lines would overflow the
                // 64 KiB report, so only each case's summary line is logged.
                const AppendFn case_append = all_ports ? quietAppend : append;
                port.setVerbose(!all_ports);
                for (size_t i = 0; i < case_count; i++) {
                    if ((external_load_ok && !all_ports) || stuck_abort)
                        break;
                    const XferCase& tc = cases[i];

                    if (i > 0 || observed_change) {
                        d84_restore_ok =
                            writeD84Flag(port, case_append, orig_d84, "reset D[0xd84]") && d84_restore_ok;
                    }

                    if (tc.mem_target != kLeaveTarget) {
                        port.write(kFecsMemTarget, tc.mem_target, "MEM_TARGET set for test");
                        const u32 mt_rb = port.read(kFecsMemTarget, "MEM_TARGET readback");
                        if (mt_rb != tc.mem_target) {
                            std::snprintf(line, sizeof(line),
                                          "  MEM_TARGET readback 0x%08x != written 0x%08x (continuing)\n",
                                          mt_rb, tc.mem_target);
                            append(line);
                        }
                    }

                    port.write(kFecsDmatrfBase, ext_base, "DMATRFBASE = ext_addr >> 8");
                    port.write(kFecsDmatrfFboffs, ext_off, "DMATRFFBOFFS = ext_addr & 0xff");
                    port.write(kFecsDmatrfMoffs, kOracleAddr, "DMATRFMOFFS = local D[0xd84]");
                    const u32 cmd = ((tc.port & 7u) << 12) | ((tc.sec & 3u) << 2);
                    char cnote[96];
                    std::snprintf(cnote, sizeof(cnote),
                                  "DMATRFCMD %s port%u sec%u data-load 4B (0x%04x)",
                                  tc.name, tc.port, tc.sec, cmd);
                    port.write(kFecsDmatrfCmd, cmd, cnote);
                    dmatrf_configured = true;

                    bool cmd_idle = false;
                    for (u32 poll = 0; poll < 100u; poll++) {
                        const u32 cmd_now = port.readRaw(kFecsDmatrfCmd);
                        if ((cmd_now & 2u) != 0u) {
                            cmd_idle = true;
                            break;
                        }
                        svcSleepThread(1000000ULL);
                    }
                    svcSleepThread(1000000ULL);
                    const u32 cmd_after = port.read(kFecsDmatrfCmd, "DMATRFCMD after wait");
                    const u32 xs_after = port.read(kFecsXferStatus, "XFER_STATUS after wait");
                    const u32 pending_loads = (xs_after >> 24) & 7u;
                    const u32 pending_stores = (xs_after >> 16) & 7u;
                    const bool busy = (xs_after & 2u) != 0u;
                    const bool stalled = !cmd_idle || pending_loads != 0u || pending_stores != 0u;

                    u32 val = 0, tries = 0;
                    const bool read_ok = readD84(port, case_append, tc.name, &val, &tries);
                    const bool match = read_ok && (val == kExternalTestExpected);
                    const bool changed = read_ok && (val != orig_d84);
                    std::snprintf(line, sizeof(line),
                                  "  case[%u] %s: got=0x%08x expected=0x%08x changed=%s %s\n"
                                  "    cmd_after=0x%08x idle=%s xfer_status=0x%08x busy=%s loads=%u stores=%u\n",
                                  static_cast<unsigned>(i), tc.name, val, kExternalTestExpected,
                                  changed ? "YES" : "NO", match ? "MATCH" : "MISMATCH",
                                  cmd_after, cmd_idle ? "1" : "0", xs_after, busy ? "1" : "0",
                                  pending_loads, pending_stores);
                    append(line);

                    if (match) {
                        match_count++;
                        if (!external_load_ok)
                            matched_case = i;
                        external_load_ok = true;
                        matched_value = val;
                    } else if (changed && !observed_change) {
                        observed_change = true;
                        changed_case = i;
                        changed_value = val;
                    }

                    if (tc.mem_target != kLeaveTarget) {
                        port.write(kFecsMemTarget, mem_target_old, "MEM_TARGET restore initial");
                        const u32 mtb = port.read(kFecsMemTarget, "MEM_TARGET restore readback");
                        if (mtb != mem_target_old) {
                            mem_target_restored = false;
                            std::snprintf(line, sizeof(line),
                                          "  MEM_TARGET restore mismatch got=0x%08x want=0x%08x\n",
                                          mtb, mem_target_old);
                            append(line);
                        }
                    }

                    d84_restore_ok =
                        writeD84Flag(port, case_append, orig_d84, "restore after test") && d84_restore_ok;

                    if (stalled) {
                        stuck_abort = true;
                        std::snprintf(line, sizeof(line),
                                      "  case[%u] stalled the xfer queue (cmd_idle=%u loads=%u stores=%u); aborting remaining cases\n",
                                      static_cast<unsigned>(i), cmd_idle ? 1u : 0u,
                                      pending_loads, pending_stores);
                        append(line);
                    }
                }
                port.setVerbose(true);

                if (external_load_ok) {
                    std::snprintf(line, sizeof(line),
                                  "  external load result: MATCH case[%u] got=0x%08x (set D[0xd84] from PA 0x%08x); %u of %u cases matched\n",
                                  static_cast<unsigned>(matched_case), matched_value,
                                  kExternalTestAddr, match_count, static_cast<unsigned>(case_count));
                    append(line);
                } else if (observed_change) {
                    std::snprintf(line, sizeof(line),
                                  "  external load result: NO EXPECTED MATCH; first changed case[%u] value=0x%08x\n",
                                  static_cast<unsigned>(changed_case), changed_value);
                    append(line);
                } else {
                    append("  external load result: NO MATCH / NO VISIBLE CHANGE\n");
                }

                // Ensure final state is restored.
                port.write(kFecsDmatrfBase, dmatrf_base_old, "DMATRFBASE restore initial");
                const u32 base_rb = port.read(kFecsDmatrfBase, "DMATRFBASE restore readback");
                port.write(kFecsDmatrfMoffs, dmatrf_moffs_old, "DMATRFMOFFS restore initial");
                const u32 moffs_rb = port.read(kFecsDmatrfMoffs, "DMATRFMOFFS restore readback");
                port.write(kFecsDmatrfFboffs, dmatrf_fboffs_old, "DMATRFFBOFFS restore initial");
                const u32 fboffs_rb =
                    port.read(kFecsDmatrfFboffs, "DMATRFFBOFFS restore readback");
                port.write(kFecsDmatrfBase1, dmatrf_base1_old, "DMATRFBASE1 restore initial");
                const u32 base1_rb = port.read(kFecsDmatrfBase1, "DMATRFBASE1 restore readback");
                dmatrf_regs_restored = (base_rb == dmatrf_base_old &&
                                        moffs_rb == dmatrf_moffs_old &&
                                        fboffs_rb == dmatrf_fboffs_old &&
                                        base1_rb == dmatrf_base1_old);
                std::snprintf(line, sizeof(line),
                              "  DMATRF regs restore: base=0x%08x(want 0x%08x) base1=0x%08x(want 0x%08x) moffs=0x%08x(want 0x%08x) fboffs=0x%08x(want 0x%08x) %s\n",
                              base_rb, dmatrf_base_old, base1_rb, dmatrf_base1_old,
                              moffs_rb, dmatrf_moffs_old, fboffs_rb, dmatrf_fboffs_old,
                              dmatrf_regs_restored ? "OK" : "MISMATCH");
                append(line);

                const u32 mt_final = port.read(kFecsMemTarget, "FECS MEM_TARGET final");
                if (mt_final != mem_target_old) {
                    mem_target_restored = false;
                    std::snprintf(line, sizeof(line),
                                  "  WARNING: MEM_TARGET final 0x%08x != initial 0x%08x\n",
                                  mt_final, mem_target_old);
                    append(line);
                }
            }

            const u32 st_after = port.read(kFecsHostIntStatus, "HOST_INT_STATUS after DMATRF");
            if (st_after != 0u) {
                port.write(kFecsHostIntClear, st_after, "HOST_INT_CLEAR post-DMATRF status");
                for (u32 i = 1; i <= kPollTries; i++) {
                    if (port.readRaw(kFecsHostIntStatus) == 0u)
                        break;
                    svcSleepThread(1000000ULL);
                }
                const u32 st_clear = port.read(kFecsHostIntStatus, "HOST_INT_STATUS after clear");
                std::snprintf(line, sizeof(line),
                              "  post-DMATRF interrupt clear: status=0x%08x %s\n",
                              st_clear, st_clear == 0u ? "OK" : "FAIL");
                append(line);
            }
        }
    } else if (!preflight_ok) {
        append("  skipped: prerequisite failed\n");
    } else {
        append("  skipped: HOST_INT_STATUS initially nonzero\n");
    }

    if (enable_written && !enable_restored && (port.readRaw(kFecsHostIntStatus) & 1u) == 0u) {
        port.write(kFecsHostIntEnable, hostint_enable, "HOST_INT_ENABLE restore initial");
        enable_restored =
            (port.read(kFecsHostIntEnable, "HOST_INT_ENABLE restore readback") == hostint_enable);
    }
    if (mailbox_touched) {
        port.write(kFecsMailbox6, mailbox6_old, "MAILBOX6 restore initial value");
        const u32 mb6_rb = port.read(kFecsMailbox6, "MAILBOX6 restore readback");
        port.write(kFecsMailbox2, mailbox2_old, "MAILBOX2 restore initial value");
        const u32 mb2_rb = port.read(kFecsMailbox2, "MAILBOX2 restore readback");
        port.write(kFecsMailbox0, mailbox0_old, "MAILBOX0 restore initial value");
        const u32 mb0_rb = port.read(kFecsMailbox0, "MAILBOX0 restore readback");
        mailbox_restored = (mb6_rb == mailbox6_old && mb2_rb == mailbox2_old &&
                            mb0_rb == mailbox0_old);
        std::snprintf(line, sizeof(line),
                      "  mailbox restore: mailbox6=0x%08x(want 0x%08x) mailbox2=0x%08x(want 0x%08x) mailbox0=0x%08x(want 0x%08x) %s\n",
                      mb6_rb, mailbox6_old, mb2_rb, mailbox2_old, mb0_rb, mailbox0_old,
                      mailbox_restored ? "OK" : "MISMATCH");
        append(line);
    } else {
        mailbox_restored = true;
    }

    const u32 hostint_final = port.read(kFecsHostIntStatus, "FECS HOST_INT_STATUS final");
    status_clean = (hostint_final == hostint_before);

    const bool overall_ok =
        preflight_ok && int_masked && orig_read_ok && orig_domain_ok && dmatrf_configured &&
        external_load_ok && d84_restore_ok && mem_target_restored &&
        dmatrf_regs_restored && enable_restored && mailbox_restored && status_clean;
    std::snprintf(line, sizeof(line),
                  "  [FECS SUMMARY mode=%u]\n"
                  "    preflight=%s\n"
                  "    host_int_mask=%s\n"
                  "    original_D84_read=%s\n"
                  "    DMATRF_configured=%s\n"
                  "    external_load_0x082000184=%s%s\n"
                  "    D84_restore=%s\n"
                  "    MEM_TARGET_restore=%s\n"
                  "    DMATRF_regs_restore=%s\n"
                  "    host_int_enable_restore=%s\n"
                  "    mailbox_restore=%s\n"
                  "    host_int_status_clean=%s\n"
                  "  FECS RESULT: %s\n",
                  mode, preflight_ok ? "OK" : "FAIL",
                  checkWord(enable_written, int_masked),
                  checkWord(int_masked, orig_read_ok && orig_domain_ok),
                  checkWord(orig_domain_ok, dmatrf_configured),
                  external_load_ok ? "OK" : "FAIL",
                  observed_change && !external_load_ok ? " (value changed, unexpected)" : "",
                  checkWord(dmatrf_configured, d84_restore_ok),
                  checkWord(dmatrf_configured, mem_target_restored),
                  checkWord(dmatrf_configured, dmatrf_regs_restored),
                  checkWord(enable_written, enable_restored),
                  mailbox_restored ? "OK" : "FAIL",
                  status_clean ? "OK" : "FAIL",
                  overall_ok ? "OK" : "NOT OK");
    append(line);
}

} // namespace nvgpu_audit
