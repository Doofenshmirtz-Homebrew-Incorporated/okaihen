// SPDX-License-Identifier: GPL-2.0-only
// Gated FECS DMEM access validation (modes 1-3).
#include "fecs_common.hpp"
#include <cstring>

namespace nvgpu_audit {
namespace {

using namespace fecs;

bool pollDmemValue(const Port& port, u32 addr, u32 flags, u32 expected,
                   u32* out_value, u32* out_tries) {
    for (u32 i = 1; i <= kPollTries; i++) {
        const u32 value = port.dmemReadRaw(addr, flags);
        if (value == expected) {
            *out_value = value;
            *out_tries = i;
            return true;
        }
        svcSleepThread(1000000ULL);
    }
    *out_value = port.dmemReadRaw(addr, flags);
    *out_tries = kPollTries;
    return false;
}

} // namespace

void probeFecsDmem(u64 va_bar0, u32 mode, u64 custom_pa, u32 custom_expected,
                   AppendFn append) {
    char line[320];
    append("\n[FECS DMEM Audit (gated, BAR0 0x409000)]\n");

    if (mode == 4) {
        probeFecsMethodQueue(va_bar0, append);
        return;
    }
    if (mode == 5) {
        probeFecsMethodErrorPath(va_bar0, append);
        return;
    }
    if (mode == 6) {
        probeFecsMethodDmemWrite(va_bar0, append);
        return;
    }
    if (mode == 7) {
        probeFecsMethodReturnHijack(va_bar0, append);
        return;
    }
    if (mode == 8) {
        probeFecsExternalLoad(va_bar0, append);
        return;
    }
    if (mode == 9 || mode == 28) {
        probeFecsExternalTarget(va_bar0, mode, append);
        return;
    }
    if (mode == 10) {
        probeFecsExternalReadMethod(va_bar0, 10, 0, 0, append);
        return;
    }
    if (mode == 11) {
        probeFecsExternalReadMethod(va_bar0, 11, custom_pa, custom_expected, append);
        return;
    }
    if (mode == 16) {
        probeFecsExternalReadMethod(va_bar0, 16, 0, 0, append);
        return;
    }
    if (mode == 17) {
        probeFecsExternalReadMethod(va_bar0, 17, 0, 0, append);
        return;
    }
    if (mode == 18) {
        probeFecsExternalReadMethod(va_bar0, 18, 0, 0, append);
        return;
    }
    if (mode == 19) {
        probeFecsExternalReadMethod(va_bar0, 19, 0, 0, append);
        return;
    }
    if (mode == 20) {
        probeFecsExternalReadMethod(va_bar0, 20, 0, 0, append);
        return;
    }
    if (mode == 22) {
        probeFecsExternalReadMethod(va_bar0, 22, 0, 0, append);
        return;
    }
    if (mode == 25) {
        // BAR0 falcon/RISC-V status scan: pure MMIO reads (no FECS gate, no
        // methods). Offsets are limited to ones nvservices' generic falcon
        // code reads itself (23.0.1 .text 0xcfb24..0xd2bdc); it keeps separate
        // falcon and RISC-V bases per engine. FECS is the known-good reference.
        // SEC2 comes from the KAC range table only: nvservices has no accessor
        // for it, so it is scanned last.
        append("\n[BAR0 FALCON/RISC-V STATUS SCAN v2 (mode 25, read-only MMIO)]\n");
        Port port = { reinterpret_cast<volatile u32*>(va_bar0), append };
        port.setVerbose(false);
        struct Reg { u32 off; const char* name; };
        static const Reg kFalconRegs[] = {
            { 0x0f4u, "HWCFG2" }, { 0x100u, "CPUCTL" },
            { 0x108u, "HWCFG1" }, { 0x240u, "SCTL" },
        };
        static const Reg kRiscvRegs[] = {
            { 0x388u, "CPUCTL" }, { 0x65cu, "BR_RETCODE" }, { 0x668u, "BCR_CTRL" },
        };
        static const struct { const char* name; u32 falcon; u32 riscv; } kEngines[] = {
            { "FECS",  0x409000u, 0u },
            { "GPCCS", 0x41a000u, 0u },
            { "PMU",   0x10a000u, 0x10b000u },
            { "GSP",   0x110000u, 0x111000u },
            { "SEC2",  0x840000u, 0x841000u },
        };
        char line[320];
        for (const auto& e : kEngines) {
            std::snprintf(line, sizeof(line), "  %s falcon @0x%06x\n", e.name, e.falcon);
            append(line);
            for (const auto& r : kFalconRegs) {
                std::snprintf(line, sizeof(line), "    +0x%03x %-10s = 0x%08x\n",
                              r.off, r.name, port.readRaw(e.falcon + r.off));
                append(line);
            }
            if (e.riscv == 0u)
                continue;
            std::snprintf(line, sizeof(line), "  %s riscv  @0x%06x\n", e.name, e.riscv);
            append(line);
            for (const auto& r : kRiscvRegs) {
                std::snprintf(line, sizeof(line), "    +0x%03x %-10s = 0x%08x\n",
                              r.off, r.name, port.readRaw(e.riscv + r.off));
                append(line);
            }
        }
        append("  [PTOP DEVICE_INFO2 table, 96 entries @+0x22800]\n");
        for (u32 e = 0; e < 96u; e++) {
            const u32 base = 0x22800u + e * 16u;
            const u32 a = port.read(base, "ptop e0");
            const u32 b = port.read(base + 4u, "ptop e1");
            const u32 c = port.read(base + 8u, "ptop e2");
            const u32 d = port.read(base + 12u, "ptop e3");
            if (a == 0u && b == 0u && c == 0u && d == 0u)
                continue;
            std::snprintf(line, sizeof(line), "    [%02u] %08x %08x %08x %08x\n",
                          e, a, b, c, d);
            append(line);
        }
        append("  BAR0 FALCON SCAN COMPLETE\n");
        append("  FECS RESULT: OK\n");
        return;
    }
    if (mode == 26) {
        // PMU deep register map: full word scan of BAR0 [0x10a000..0x10b000)
        // and [0x503000..0x503800). Pure MMIO reads, no gate.
        append("\n[PMU DEEP REGISTER MAP (mode 26, read-only MMIO)]\n");
        Port port = { reinterpret_cast<volatile u32*>(va_bar0), append };
        port.setVerbose(false);
        char line[320];
        // v3 (32c14a6f→): MASKED scan. The unmasked 1024-reg sweep is believed
        // to have hit read-to-clear IRQ-status registers of the LIVE PMU and
        // triggered the 2162-0002 nvservices SDK abort at teardown. Skip all
        // read-sensitive ranges; keep the safe config/state regions.
        static const u32 kRanges[] = { 0x10a000u };
        static const u32 kSizes[] = { 0x1000u };
        static const u32 kSkip[][2] = {
            { 0x0170u, 0x02ffu },  // IRQ mask/status arrays + live counters
            { 0x0600u, 0x07ffu },  // tick/clock + 0x78x-0x7fc status group
            { 0x0870u, 0x09ffu },  // mailbox/IRQ status group
            { 0x0b00u, 0x0b6fu },  // mask group
            { 0x0e60u, 0x0fffu },  // 0x0f00 mask tail
        };
        for (size_t i = 0; i < 1u; i++) {
            const u32 b = kRanges[i];
            const u32 n = kSizes[i] / 4u;
            std::snprintf(line, sizeof(line), "  block 0x%06x (%u words, masked scan):\n", b, n);
            append(line);
            for (u32 k = 0; k < n; k++) {
                const u32 off = k * 4u;
                bool skip = false;
                for (size_t q = 0; q < sizeof(kSkip) / sizeof(kSkip[0]); q++)
                    if (off >= kSkip[q][0] && off <= kSkip[q][1]) { skip = true; break; }
                if (skip)
                    continue;
                const u32 v = port.read(b + off, "deep map reg");
                if (((off / 4u) & 7u) == 0u) {
                    std::snprintf(line, sizeof(line), "    +%04x:", off);
                }
                const size_t l = std::strlen(line);
                std::snprintf(line + l, sizeof(line) - l, " %08x", v);
                if (((off / 4u) & 7u) == 7u) {
                    std::snprintf(line + std::strlen(line),
                                  sizeof(line) - std::strlen(line), "\n");
                    append(line);
                }
            }
            if ((n & 7u) != 0u) {
                std::snprintf(line + std::strlen(line),
                              sizeof(line) - std::strlen(line), "\n");
                append(line);
            }
        }
        append("  PMU DEEP MAP COMPLETE\n");
        append("  FECS RESULT: OK\n");
        return;
    }
    if (mode == 31) {
        probeGspMem(va_bar0, append);
        return;
    }
    if (mode == 32) {
        probeGspScheduler(va_bar0, append);
        return;
    }
    if (mode == 33) {
        probeGspQueueMemory(va_bar0, append);
        return;
    }
    if (mode == 23) {
        probeFecsExternalReadMethod(va_bar0, 23, 0, 0, append);
        return;
    }
    if (mode == 24) {
        probeFecsExternalReadMethod(va_bar0, 24, 0, 0, append);
        return;
    }
    if (mode == 12) {
        probeFecsExternalWriteMethod(va_bar0, 0, 0, false, append);
        return;
    }
    if (mode == 13) {
        probeFecsExternalWriteMethod(va_bar0, custom_pa, custom_expected, false, append);
        return;
    }
    if (mode == 14) {
        // Window #2 store probe: target a READABLE data block from the D16 sweep
        // (0xd7800000 read 0x00000000; the big zero-data region 0xd7800000..0xd7ed0000).
        // Run FECS-D15 first (two-phase unbind) so FECS is in the no-context state.
        probeFecsExternalWriteMethod(va_bar0, 0xd7800000ull, 0, false, append);
        return;
    }
    if (mode == 15) {
        probeFecsExternalWriteMethod(va_bar0, 0, 0, true, append);
        return;
    }
    if (mode == 29 || mode == 30) {
        // Unbind (two-phase, like D15) is allowed so the load runs in the
        // no-context state FECS's boot load used.
        probeFecsExternalWriteMethod(va_bar0, 0, 0, true, append, mode);
        return;
    }

    if (mode == 0 || va_bar0 == 0) {
        append("  skipped: fecs_mode=0 or BAR0 unmapped\n"
               "  FECS RESULT: NOT OK (disabled or BAR0 unmapped)\n");
        return;
    }
    if (mode > 19) {
        append("  skipped: unsupported fecs_mode (allowed 1..19)\n"
               "  FECS RESULT: NOT OK (unsupported mode)\n");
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
    const u32 dmemc_orig = port.read(kFecsDmemc0, "FECS DMEMC0 initial");
    const u32 hostint_before = port.read(kFecsHostIntStatus, "FECS HOST_INT_STATUS initial");
    const u32 hostint_enable = port.read(kFecsHostIntEnable, "FECS HOST_INT_ENABLE");
    if (mode == 1) {
        port.read(kFecsMemBase, "FECS MEMIF MEM_BASE");
        port.read(kFecsMemArbPtr, "FECS MEMIF ARB_CTX_PTR");
        port.read(kFecsMemArbCmd, "FECS MEMIF ARB_CTX_CMD");
        port.read(kFecsMemTarget, "FECS MEMIF MEM_TARGET");
        port.read(kFecsMemA38, "FECS MEMIF +0xa38");
        port.read(kFecsMemA3c, "FECS MEMIF +0xa3c");
        port.read(kFecsCurrentCtx, "FECS CURRENT_CTX");
        port.read(kFecsNewCtx, "FECS NEW_CTX");
        port.read(kFecsCtxSignal, "FECS CTXCTL SIGNAL");
        port.read(kFecsXferStatus, "FECS XFER_STATUS");
        logGpuMmuPgraphSnapshot(port, "mode1-preflight", append);
    }

    const u32 imem_blocks = hwcfg & 0x1ffu;
    const u32 dmem_blocks = (hwcfg >> 9) & 0x1ffu;
    const u32 dmem_bytes = dmem_blocks << 8;
    const u32 num_gpcs = fs & 0x1fu;
    const bool halted = (cpuctl & (1u << 4)) != 0;
    // The FECS tables at 0x1548/0x154c/0x1550 are indexed by FS.num_available_gpcs
    // and only have room for three entries before the canary at 0x156c.
    const bool fs_ok = (num_gpcs >= 1u && num_gpcs <= 3u);
    std::snprintf(line, sizeof(line),
                  "  cpuctl=0x%08x halted=%u hwcfg=0x%08x hwcfg2=0x%08x imem_blocks=0x%x dmem_blocks=0x%x dmem_bytes=0x%x\n"
                  "  fs=0x%08x available_gpcs=%u fs_ok=%u host_int_enable=0x%08x host_int_status=0x%08x\n",
                  cpuctl, halted ? 1u : 0u, hwcfg, hwcfg2, imem_blocks, dmem_blocks, dmem_bytes,
                  fs, num_gpcs, fs_ok ? 1u : 0u, hostint_enable, hostint_before);
    append(line);

    const bool fatal = (hwcfg == 0xffffffffu || hwcfg == 0);
    if (fatal) {
        append("  preflight failed: FECS HWCFG not plausible; no DMEM access attempted\n");
    }

    const bool geometry_ok = !fatal && dmem_bytes >= (kScratchAddr + 4u);
    if (!fatal && !geometry_ok) {
        std::snprintf(line, sizeof(line),
                      "  DMEM geometry 0x%x is below scratch end 0x%x; writes disabled\n",
                      dmem_bytes, kScratchAddr + 4u);
        append(line);
    }

    bool oracle_noinc = false;
    bool oracle_incr = false;
    bool oracle_ok = false;
    u32 dmem_read_flags = 0;
    u32 baseline = 0;

    if (!fatal) {
        // Diagnostics: read DMEMD before writing DMEMC, then test no-flag and
        // AINCR address selection with DMEMC readback and explicit dsb barriers.
        baseline = port.read(kFecsDmemd0, "DMEMD0 baseline (no DMEMC write)");

        port.write(kFecsDmemc0, 0x00000000u, "DMEMC0 sel D[0x0000] flags=0");
        const u32 rb_sel0 = port.read(kFecsDmemc0, "DMEMC0 readback sel0");
        const u32 stamp0_noinc = port.read(kFecsDmemd0, "DMEMD0 D[0x0000] flags=0");

        port.write(kFecsDmemc0, 0x00000004u, "DMEMC0 sel D[0x0004] flags=0");
        const u32 rb_sel4 = port.read(kFecsDmemc0, "DMEMC0 readback sel4");
        const u32 stamp4_noinc = port.read(kFecsDmemd0, "DMEMD0 D[0x0004] flags=0");

        port.write(kFecsDmemc0, kDmemcAincr, "DMEMC0 sel D[0x0000] AINCR");
        const u32 rb_aincr = port.read(kFecsDmemc0, "DMEMC0 readback AINCR sel");
        const u32 stamp0_incr = port.read(kFecsDmemd0, "DMEMD0 D[0x0000] AINCR first");
        const u32 rb_aincr_after = port.read(kFecsDmemc0, "DMEMC0 readback after AINCR read");
        const u32 stamp4_incr = port.read(kFecsDmemd0, "DMEMD0 D[0x0004] AINCR second");

        oracle_noinc = (stamp0_noinc == kBuildStampWord0 && stamp4_noinc == kBuildStampWord1);
        oracle_incr = (stamp0_incr == kBuildStampWord0 && stamp4_incr == kBuildStampWord1);
        oracle_ok = oracle_noinc || oracle_incr;
        dmem_read_flags = oracle_noinc ? 0u : (oracle_incr ? kDmemcAincr : 0u);

        std::snprintf(line, sizeof(line),
                      "  dmem diag: baseline=0x%08x noinc[sel0_rb=0x%08x D0=0x%08x sel4_rb=0x%08x D4=0x%08x]\n"
                      "             aincr[sel_rb=0x%08x D0=0x%08x rb_after=0x%08x D4=0x%08x]\n"
                      "             expect D0=0x%08x D4=0x%08x\n"
                      "  oracle: noinc=%s aincr=%s chosen_read=%s\n",
                      baseline, rb_sel0, stamp0_noinc, rb_sel4, stamp4_noinc,
                      rb_aincr, stamp0_incr, rb_aincr_after, stamp4_incr,
                      kBuildStampWord0, kBuildStampWord1,
                      oracle_noinc ? "OK" : "FAIL",
                      oracle_incr ? "OK" : "FAIL",
                      oracle_noinc ? "flags=0" : (oracle_incr ? "AINCR" : "none"));
        append(line);
    }

    const bool preflight_ok = !fatal && geometry_ok && fs_ok && !halted && oracle_ok;
    if (!fatal && !preflight_ok) {
        append("  preflight not OK; direct/method tests will be skipped\n");
    }

    u32 scratch_old = 0;
    u32 index_old = 0;
    bool have_state = false;
    bool direct_attempted = false;
    bool direct_write_ok = false;
    bool direct_restore_ok = false;
    bool method_attempted = false;
    bool method_write_ok = false;
    bool rollback_ok = false;

    if (mode >= 2) {
        if (!writable || !preflight_ok) {
            append("  mode>=2 skipped: prerequisite failed (writable/preflight)\n");
        } else {
            direct_attempted = true;
            scratch_old = port.dmemRead(kScratchAddr, dmem_read_flags, "DMEM scratch original");
            index_old = port.dmemRead(kIndexRegAddr, dmem_read_flags, "DMEM index original");
            have_state = true;

            const u32 direct_pattern =
                (scratch_old == kDirectPattern) ? (kDirectPattern ^ 0xffffffffu) : kDirectPattern;
            std::snprintf(line, sizeof(line),
                          "  scratch D[0x%04x] original=0x%08x index D[0x%04x] original=0x%08x (target index 0x%x)\n",
                          kScratchAddr, scratch_old, kIndexRegAddr, index_old, kScratchIndex);
            append(line);

            port.dmemWrite(kScratchAddr, direct_pattern, "direct DMEMD write pattern");
            const u32 direct_rb = port.dmemRead(kScratchAddr, dmem_read_flags, "direct DMEMD readback");
            direct_write_ok = (direct_rb == direct_pattern);
            std::snprintf(line, sizeof(line),
                          "  direct DMEMD write/readback: expected=0x%08x got=0x%08x %s\n",
                          direct_pattern, direct_rb, direct_write_ok ? "OK" : "MISMATCH");
            append(line);

            port.dmemWrite(kScratchAddr, scratch_old, "direct DMEMD restore original");
            const u32 restore_rb = port.dmemRead(kScratchAddr, dmem_read_flags, "direct DMEMD restore readback");
            direct_restore_ok = (restore_rb == scratch_old);
            std::snprintf(line, sizeof(line),
                          "  direct DMEMD restore: expected=0x%08x got=0x%08x %s\n",
                          scratch_old, restore_rb, direct_restore_ok ? "OK" : "MISMATCH");
            append(line);
        }
    }

    if (mode >= 3) {
        if (!writable || !preflight_ok || !have_state ||
            !direct_write_ok || !direct_restore_ok || halted) {
            append("  mode>=3 skipped: prerequisite failed (direct port/restore/preflight or FECS halted)\n");
        } else {
            method_attempted = true;
            port.dmemWrite(kIndexRegAddr, kScratchIndex, "preload D[0xe4c] index");
            const u32 idx_rb = port.dmemRead(kIndexRegAddr, dmem_read_flags, "index preload readback");
            std::snprintf(line, sizeof(line),
                          "  index preload D[0x%04x]=0x%08x readback=0x%08x %s\n",
                          kIndexRegAddr, kScratchIndex, idx_rb,
                          idx_rb == kScratchIndex ? "OK" : "MISMATCH");
            append(line);

            if (idx_rb == kScratchIndex) {
                const u32 method_pattern =
                    (scratch_old == kMethodPattern) ? (kMethodPattern ^ 0xffffffffu) : kMethodPattern;
                port.write(kFecsMethodData, method_pattern, "METHOD_DATA method arg");
                port.write(kFecsMethodPush, kMethodIdWrite, "METHOD_PUSH method 0x2f");
                const u32 hostint_mid = port.read(kFecsHostIntStatus, "FECS HOST_INT_STATUS after push");

                u32 got = 0;
                u32 tries = 0;
                method_write_ok = pollDmemValue(port, kScratchAddr, dmem_read_flags,
                                                method_pattern, &got, &tries);
                std::snprintf(line, sizeof(line),
                              "  method 0x2f write poll: tries=%u/%u D[0x%04x]=0x%08x expected=0x%08x %s\n"
                              "  host_int_status before=0x%08x after_push=0x%08x\n",
                              tries, kPollTries, kScratchAddr, got, method_pattern,
                              method_write_ok ? "OK" : "TIMEOUT/MISMATCH",
                              hostint_before, hostint_mid);
                append(line);

                const u32 idx_after = port.dmemRead(kIndexRegAddr, dmem_read_flags, "index after method 0x2f");
                std::snprintf(line, sizeof(line),
                              "  index after method 0x2f: 0x%08x (expected 0x%08x) %s\n",
                              idx_after, kScratchIndex,
                              idx_after == kScratchIndex ? "OK" : "CHANGED");
                append(line);
            }

            // Always roll back through the direct port that mode 2 just proved.
            port.dmemWrite(kScratchAddr, scratch_old, "rollback scratch via direct DMEMD");
            const u32 scratch_rb = port.dmemRead(kScratchAddr, dmem_read_flags, "rollback scratch readback");
            port.dmemWrite(kIndexRegAddr, index_old, "rollback D[0xe4c] via direct DMEMD");
            const u32 index_rb = port.dmemRead(kIndexRegAddr, dmem_read_flags, "rollback index readback");
            rollback_ok = (scratch_rb == scratch_old && index_rb == index_old);
            std::snprintf(line, sizeof(line),
                          "  method rollback: scratch=0x%08x (want 0x%08x) index=0x%08x (want 0x%08x) %s\n",
                          scratch_rb, scratch_old, index_rb, index_old,
                          rollback_ok ? "OK" : "MISMATCH");
            append(line);
        }
    }

    bool hostint_unchanged = true;
    if (!fatal) {
        if (have_state && mode < 3) {
            const u32 scratch_final = port.dmemRead(kScratchAddr, dmem_read_flags, "final scratch verification");
            const u32 index_final = port.dmemRead(kIndexRegAddr, dmem_read_flags, "final index verification");
            const bool final_ok = (scratch_final == scratch_old && index_final == index_old);
            rollback_ok = direct_restore_ok && final_ok;
            std::snprintf(line, sizeof(line),
                          "  final rollback verification: scratch=0x%08x (orig 0x%08x) index=0x%08x (orig 0x%08x) %s\n",
                          scratch_final, scratch_old, index_final, index_old,
                          final_ok ? "OK" : "MISMATCH");
            append(line);
        }

        port.write(kFecsDmemc0, dmemc_orig, "restore FECS DMEMC0 initial value");
        const u32 dmemc_rb = port.read(kFecsDmemc0, "FECS DMEMC0 restore readback");
        const u32 hostint_final = port.read(kFecsHostIntStatus, "FECS HOST_INT_STATUS final");
        hostint_unchanged = (hostint_final == hostint_before);
        if (!hostint_unchanged) {
            std::snprintf(line, sizeof(line),
                          "  WARNING: host_int_status changed 0x%08x -> 0x%08x (no clear performed)\n",
                          hostint_before, hostint_final);
            append(line);
        }
        if (dmemc_rb != dmemc_orig) {
            std::snprintf(line, sizeof(line),
                          "  WARNING: DMEMC0 restore readback 0x%08x != original 0x%08x\n",
                          dmemc_rb, dmemc_orig);
            append(line);
        }
    }

    const bool overall_ok =
        preflight_ok && hostint_unchanged &&
        (mode < 2 || (direct_attempted && direct_write_ok && direct_restore_ok && rollback_ok)) &&
        (mode < 3 || (method_attempted && method_write_ok && rollback_ok));

    std::snprintf(line, sizeof(line),
                  "  [FECS SUMMARY mode=%u]\n"
                  "    preflight=%s\n"
                  "    direct_write=%s\n"
                  "    direct_restore=%s\n"
                  "    method_0x2f=%s\n"
                  "    rollback=%s\n"
                  "    host_int_status_unchanged=%s\n"
                  "  FECS RESULT: %s\n",
                  mode,
                  preflight_ok ? "OK" : "FAIL",
                  checkWord(direct_attempted, direct_write_ok),
                  checkWord(direct_attempted, direct_restore_ok),
                  checkWord(method_attempted, method_write_ok),
                  checkWord(mode >= 2 && have_state, rollback_ok),
                  hostint_unchanged ? "OK" : "FAIL",
                  overall_ok ? "OK" : "NOT OK");
    append(line);
}

} // namespace nvgpu_audit
