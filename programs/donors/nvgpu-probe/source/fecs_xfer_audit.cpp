// SPDX-License-Identifier: GPL-2.0-only
// FECS external memory interface probe (mode 8): host-driven DMATRF data load
// from a known GPU carveout physical address into D[0xd84], observed through
// method 0x8b -> MAILBOX2. No external memory writes are performed.
#include "fecs_common.hpp"

namespace nvgpu_audit {

using namespace fecs;

void probeFecsExternalLoad(u64 va_bar0, AppendFn append) {
    char line[640];
    append("\n[FECS External Data-Load Test (mode 8, DMATRF port0, BAR0 0x409000)]\n");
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
                  "  mode=8 va=0x%016llx query_rc=0x%08x type=%u perm=0x%x readable=%u writable=%u\n",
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
    const u32 fs = port.read(kFecsFs, "FECS FS");
    const u32 sctl = port.read(kFecsSctl, "FECS SCTL");
    const u32 imem_plm = port.read(kFecsImemPlm, "FECS IMEM_PRIV_LEVEL_MASK");
    const u32 dmem_plm = port.read(kFecsDmemPlm, "FECS DMEM_PRIV_LEVEL_MASK");
    const u32 dmactl = port.read(kFecsDmactl, "FECS DMACTL");
    const u32 hostint_before = port.read(kFecsHostIntStatus, "FECS HOST_INT_STATUS initial");
    const u32 hostint_enable = port.read(kFecsHostIntEnable, "FECS HOST_INT_ENABLE initial");
    const u32 mailbox0_old = port.read(kFecsMailbox0, "FECS MAILBOX0 initial");
    const u32 mailbox2_old = port.read(kFecsMailbox2, "FECS MAILBOX2 initial");
    const u32 mailbox6_old = port.read(kFecsMailbox6, "FECS MAILBOX6 initial");
    const u32 dmatrf_base_old = port.read(kFecsDmatrfBase, "FECS DMATRFBASE initial");
    const u32 dmatrf_moffs_old = port.read(kFecsDmatrfMoffs, "FECS DMATRFMOFFS initial");
    const u32 dmatrf_cmd_old = port.read(kFecsDmatrfCmd, "FECS DMATRFCMD initial");
    const u32 dmatrf_fboffs_old = port.read(kFecsDmatrfFboffs, "FECS DMATRFFBOFFS initial");

    const u32 dmem_bytes = ((hwcfg >> 9) & 0x1ffu) << 8;
    const u32 num_gpcs = fs & 0x1fu;
    const bool halted = (cpuctl & (1u << 4)) != 0;
    const bool fs_ok = (num_gpcs >= 1u && num_gpcs <= 3u);
    const bool fatal = (hwcfg == 0xffffffffu || hwcfg == 0);
    const bool geometry_ok = !fatal && dmem_bytes >= (kScratchAddr + 4u);
    const bool preflight_ok = !fatal && geometry_ok && fs_ok && !halted && writable;

    // Use the same value (0xd84) in both DMATRFMOFFS and DMATRFFBOFFS and pick
    // an external address congruent to 0xd84 mod 0x100, so either register
    // mapping (local vs external offset) resolves to local D[0xd84] and the
    // known carveout word at kExternalTestAddr.
    const u32 ext_base = (kExternalTestAddr - kOracleAddr) >> 8;
    const u32 ext_off = kOracleAddr;
    std::snprintf(line, sizeof(line),
                  "  cpuctl=0x%08x halted=%u hwcfg=0x%08x dmem_bytes=0x%x fs=0x%08x gpcs=%u fs_ok=%u\n"
                  "  sctl=0x%08x imem_plm=0x%08x dmem_plm=0x%08x dmactl=0x%08x\n"
                  "  host_int_enable=0x%08x host_int_status=0x%08x mailbox0=0x%08x mailbox2=0x%08x mailbox6=0x%08x\n"
                  "  dmatrf initial: base=0x%08x moffs=0x%08x cmd=0x%08x fboffs=0x%08x\n"
                  "  target: data-load 4B from external PA 0x%08x (base=0x%08x off=0x%x) -> D[0x%04x]=0x%08x\n",
                  cpuctl, halted ? 1u : 0u, hwcfg, dmem_bytes, fs, num_gpcs, fs_ok ? 1u : 0u,
                  sctl, imem_plm, dmem_plm, dmactl,
                  hostint_enable, hostint_before, mailbox0_old, mailbox2_old, mailbox6_old,
                  dmatrf_base_old, dmatrf_moffs_old, dmatrf_cmd_old, dmatrf_fboffs_old,
                  kExternalTestAddr, ext_base, ext_off, kOracleAddr, kExternalTestExpected);
    append(line);

    bool enable_written = false;
    bool int_masked = false;
    bool orig_read_ok = false;
    bool orig_domain_ok = false;
    bool dmatrf_configured = false;
    bool external_load_ok = false;
    bool d84_restore_ok = false;
    bool dmatrf_regs_restored = false;
    bool enable_restored = false;
    bool mailbox_restored = false;
    bool status_clean = false;
    bool mailbox_touched = false;
    u32 orig_d84 = 0;
    u32 load_value = 0;
    u32 matched_port = 0xffffffffu;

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
                static const u32 kPorts[] = { 0u, 2u, 3u, 4u, 1u };
                for (u32 pi_idx = 0; pi_idx < sizeof(kPorts) / sizeof(kPorts[0]); pi_idx++) {
                    const u32 portnum = kPorts[pi_idx];
                    const u32 cmd = (portnum & 7u) << 12; // data load, size=4B, port
                    port.write(kFecsDmatrfBase, ext_base, "DMATRFBASE = external address >> 8");
                    port.write(kFecsDmatrfFboffs, ext_off, "DMATRFFBOFFS = external address low byte");
                    port.write(kFecsDmatrfMoffs, kOracleAddr, "DMATRFMOFFS = local D[0xd84]");
                    char cnote[64];
                    std::snprintf(cnote, sizeof(cnote),
                                  "DMATRFCMD data-load port%u size=4B (0x%04x)", portnum, cmd);
                    port.write(kFecsDmatrfCmd, cmd, cnote);
                    dmatrf_configured = true;
                    svcSleepThread(10000000ULL);
                    const u32 cmd_after = port.read(kFecsDmatrfCmd, "DMATRFCMD after 10 ms");
                    std::snprintf(line, sizeof(line),
                                  "  port%u DMATRFCMD readback after wait: 0x%08x\n",
                                  portnum, cmd_after);
                    append(line);

                    u32 val = 0, tries = 0;
                    const bool read_ok = readD84(port, append, "after DMATRF load", &val, &tries);
                    load_value = val;
                    const bool match = read_ok && (val == kExternalTestExpected);
                    std::snprintf(line, sizeof(line),
                                  "  port%u DMATRF load: got=0x%08x expected=0x%08x %s\n",
                                  portnum, val, kExternalTestExpected,
                                  match ? "OK" : "MISMATCH/TIMEOUT");
                    append(line);
                    if (match) {
                        external_load_ok = true;
                        matched_port = portnum;
                        break;
                    }

                    // Restore D[0xd84] to the original 0/1 value before the
                    // next port attempt (and keep the baseline consistent).
                    port.write(kFecsMethodData, orig_d84, "METHOD_DATA orig for 0x8a reset");
                    port.write(kFecsMethodPush, kMethodIdFlagWrite,
                               "METHOD_PUSH method 0x8a reset D[0xd84]");
                    svcSleepThread(1000000ULL);
                }

                std::snprintf(line, sizeof(line),
                              "  DMATRF load summary: match=%s port=%u last=0x%08x expected=0x%08x\n",
                              external_load_ok ? "YES" : "NO",
                              external_load_ok ? matched_port : 0xffffffffu,
                              load_value, kExternalTestExpected);
                append(line);

                // Restore D[0xd84] through method 0x8a (original is 0 or 1).
                port.write(kFecsMethodData, orig_d84, "METHOD_DATA orig for 0x8a restore");
                port.write(kFecsMethodPush, kMethodIdFlagWrite,
                           "METHOD_PUSH method 0x8a restore D[0xd84]");
                svcSleepThread(1000000ULL);
                u32 rb = 0, rt = 0;
                const bool rb_ok = readD84(port, append, "after 0x8a restore", &rb, &rt);
                d84_restore_ok = rb_ok && (rb == orig_d84);
                std::snprintf(line, sizeof(line),
                              "  D[0xd84] restore expected=0x%08x got=0x%08x %s\n",
                              orig_d84, rb, d84_restore_ok ? "OK" : "MISMATCH");
                append(line);

                // Restore DMATRF address registers only; do not write DMATRFCMD back
                // because restoring a command value could launch a new transfer.
                port.write(kFecsDmatrfBase, dmatrf_base_old, "DMATRFBASE restore initial");
                const u32 base_rb = port.read(kFecsDmatrfBase, "DMATRFBASE restore readback");
                port.write(kFecsDmatrfMoffs, dmatrf_moffs_old, "DMATRFMOFFS restore initial");
                const u32 moffs_rb = port.read(kFecsDmatrfMoffs, "DMATRFMOFFS restore readback");
                port.write(kFecsDmatrfFboffs, dmatrf_fboffs_old, "DMATRFFBOFFS restore initial");
                const u32 fboffs_rb =
                    port.read(kFecsDmatrfFboffs, "DMATRFFBOFFS restore readback");
                dmatrf_regs_restored = (base_rb == dmatrf_base_old &&
                                        moffs_rb == dmatrf_moffs_old &&
                                        fboffs_rb == dmatrf_fboffs_old);
                std::snprintf(line, sizeof(line),
                              "  DMATRF regs restore: base=0x%08x(want 0x%08x) moffs=0x%08x(want 0x%08x) fboffs=0x%08x(want 0x%08x) %s\n",
                              base_rb, dmatrf_base_old, moffs_rb, dmatrf_moffs_old,
                              fboffs_rb, dmatrf_fboffs_old,
                              dmatrf_regs_restored ? "OK" : "MISMATCH");
                append(line);
            }

            // Handle any host interrupt status asserted by the DMATRF attempt
            // before restoring the interrupt mask.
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
        append("  mode 8 skipped: prerequisite failed\n");
    } else {
        append("  mode 8 skipped: HOST_INT_STATUS initially nonzero\n");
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
        external_load_ok && d84_restore_ok && dmatrf_regs_restored && enable_restored &&
        mailbox_restored && status_clean;
    std::snprintf(line, sizeof(line),
                  "  [FECS SUMMARY mode=8]\n"
                  "    preflight=%s\n"
                  "    host_int_mask=%s\n"
                  "    original_D84_read=%s\n"
                  "    DMATRF_configured=%s\n"
                  "    external_load_0x082000000=%s\n"
                  "    D84_restore=%s\n"
                  "    DMATRF_regs_restore=%s\n"
                  "    host_int_enable_restore=%s\n"
                  "    mailbox_restore=%s\n"
                  "    host_int_status_clean=%s\n"
                  "  FECS RESULT: %s\n",
                  preflight_ok ? "OK" : "FAIL",
                  int_masked ? "OK" : "FAIL",
                  checkWord(int_masked, orig_read_ok),
                  checkWord(orig_domain_ok, dmatrf_configured),
                  checkWord(dmatrf_configured, external_load_ok),
                  checkWord(dmatrf_configured, d84_restore_ok),
                  checkWord(dmatrf_configured, dmatrf_regs_restored),
                  checkWord(enable_written, enable_restored),
                  mailbox_restored ? "OK" : "FAIL",
                  status_clean ? "OK" : "FAIL",
                  overall_ok ? "OK" : "NOT OK");
    append(line);
}

} // namespace nvgpu_audit
