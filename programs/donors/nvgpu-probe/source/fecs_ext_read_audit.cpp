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
#include "el1_audit.hpp"
#include <cstring>

// Defined in main.cpp: mid-run snapshot publish (crash-proofing for mode 17).
void nvgpuAuditPublishSnapshot();
// Chunked snapshot with a distinct ErrorCode per chunk (erpt dedup bypass).
void nvgpuAuditPublishSnapshotChunked(u32 chunk);
bool nvgpuAuditErptFailed();

namespace nvgpu_audit {

namespace {

// Mode-17 pinned page: CPU-owned, pinned via SVC 0x80/0x81 so the FECS view of
// Application DRAM can be checked against CPU-written, cache-cleaned content.
alignas(0x1000) u8 g_ccPinPage[0x1000];

inline void ccDcCivac(void* addr) {
    asm volatile("dc civac, %0" :: "r"(addr) : "memory");
}

inline void ccDsbSy() {
    asm volatile("dsb sy" ::: "memory");
}

} // namespace

using namespace fecs;

// v49 dense-cursor: argv cursor for mode 20 (0 = disabled). Set by main.cpp
// from the launch args ("KHNV1 rb 1 tag 20 0 0 <cursor>"); the launcher
// re-launches with the donor's reported next block until remaining==0.
u32 g_dense_cursor = 0u;

namespace {

constexpr u32 kMethodIdExtRead = 0x67u;
constexpr u32 kMethodIdGate = 0x68u;
constexpr u32 kGateEnableArg = 0xde02u;
// D[0x200] is a boot-time byte flag (0/1) set from PRI register 0x820434 bit0;
// the 32-bit word at D[0x200] is 0x00000001 in the firmware image (neighbor
// bytes are zero). Clearing it lets method 0x68 accept the 0xde02 key.
constexpr u32 kGateFlagAddr = 0x200u;
constexpr u32 kGateFlagRestore = 1u;

struct ExtReadCase {
    const char* name;
    u32 method_arg;
    u32 addr_low32;
    u32 expected;
    bool has_expected;
};

// METHOD_DATA[31:30] selects MEM_TARGET in helper 0x509:
//   0 -> 0x80000002 (local FB / VRAM)
//   2 -> 0x80000004 (coherent sysmem)
//   3 -> 0x80000003 (non-coherent sysmem)
// METHOD_DATA[7:0] is address bits 32..39 (PA >> 32).
// Runs 3..7 proved all three physical target selectors (0, 2, 3) stall inside
// helper 0x509's busy-poll loop (XFER_STATUS=0x01000012, loads_pending=1) when
// targeting the 0x082000000..0x083400000 NVRM carveout while CURRENT_CTX.VALID=0.
// This run first tests the live CURRENT_CTX and ARB_CTX_PTR instance-block PAs
// (+0x200, matching FECS helper 0x4968) to isolate carveout restrictions from
// unbound-arbiter / PGRAPH state, while logging GA10F HUBMMU fault, WPR, and
// PGRAPH status before and after any hang.
constexpr u32 kReadLocalAddr = 0x900u;
constexpr u32 kReadScratchPrefill = 0xA5A5A5A5u;
constexpr u32 kInstBlkReadOffset = 0x200u;
// fecs_fuc6.asm 0x4968 loads 256 B at instblk+0x200 into D[0x900..0x9ff] and
// extracts the live GR context pointer from D[0x910]/D[0x914] (+0x210/+0x214).
constexpr u32 kInstBlkGrCtxLoOffset = 0x210u;

bool buildInstBlkCase(const char* name, u32 ctx_reg, u32 offset, ExtReadCase* out) {
    const u32 ptr28 = ctx_reg & 0x0fffffffu;
    const u32 target_sel = (ctx_reg >> 28) & 0x3u;
    if (ptr28 == 0u || target_sel == 1u)
        return false;
    const u64 pa = (static_cast<u64>(ptr28) << 12) + offset;
    const u32 pa_hi8 = static_cast<u32>((pa >> 32) & 0xffu);
    out->name = name;
    out->method_arg = (target_sel << 30) | pa_hi8;
    out->addr_low32 = static_cast<u32>(pa & 0xffffffffu);
    out->expected = 0u;
    out->has_expected = false;
    return true;
}

ExtReadCase makePhysCase(const char* name, u32 target_sel, u64 pa,
                         u32 expected, bool has_expected) {
    ExtReadCase c = {};
    c.name = name;
    c.method_arg = (target_sel << 30) | static_cast<u32>((pa >> 32) & 0xffu);
    c.addr_low32 = static_cast<u32>(pa & 0xffffffffu);
    c.expected = expected;
    c.has_expected = has_expected;
    return c;
}

} // namespace

void probeFecsExternalReadMethod(u64 va_bar0, u32 mode, u64 custom_pa,
                                 u32 custom_expected, AppendFn append) {
    char line[1024];
    std::snprintf(line, sizeof(line),
                  "\n[FECS External Read via Method 0x67 (mode %u, helper 0x509 xdld, BAR0 0x409000)]\n",
                  mode);
    append(line);
    if (va_bar0 == 0) {
        append("  skipped: BAR0 unmapped\n  FECS RESULT: NOT OK (BAR0 unmapped)\n");
        return;
    }
    if (mode == 11 && (custom_pa == 0 || (custom_pa >> 40) != 0)) {
        append("  mode=11 requires a nonzero 40-bit custom PA; aborting before method queue\n"
               "  FECS RESULT: NOT OK (missing pinned PA)\n");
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
    // Early publish: proves the donor is alive and carries the run tag, so a
    // death anywhere later still leaves this breadcrumb in erpt (and the
    // launcher's poll/fetch can attribute the run).
    nvgpuAuditPublishSnapshotChunked(0u);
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
    const u32 mem_arb_ptr = port.read(kFecsMemArbPtr, "FECS MEMIF ARB_CTX_PTR (MEM_CHAN)");
    const u32 mem_arb_cmd = port.read(kFecsMemArbCmd, "FECS MEMIF ARB_CTX_CMD (MEM_CMD)");
    const u32 current_ctx = port.read(kFecsCurrentCtx, "FECS CURRENT_CTX");
    const u32 new_ctx = port.read(kFecsNewCtx, "FECS NEW_CTX");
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
    logGpuMmuPgraphSnapshot(port, "initial", append);
    u32 pgraph_st = port.readRaw(kPgraphStatus1);
    u32 pgraph_idle_to = port.readRaw(kPgraphFeGoIdleTimeout);
    bool pgraph_awake =
        ((pgraph_st & 0xffff0000u) != 0xbadf0000u) &&
        ((pgraph_idle_to & 0xffff0000u) != 0xbadf0000u);
    if (!pgraph_awake) {
        for (u32 i = 0; i < 200u; i++) {
            svcSleepThread(1000000ULL);
            pgraph_st = port.readRaw(kPgraphStatus1);
            pgraph_idle_to = port.readRaw(kPgraphFeGoIdleTimeout);
            pgraph_awake =
                ((pgraph_st & 0xffff0000u) != 0xbadf0000u) &&
                ((pgraph_idle_to & 0xffff0000u) != 0xbadf0000u);
            if (pgraph_awake)
                break;
        }
        std::snprintf(line, sizeof(line),
                      "  waited for PGRAPH awake (400704/404154): 400704=0x%08x 404154=0x%08x awake=%u\n",
                      pgraph_st, pgraph_idle_to, pgraph_awake ? 1u : 0u);
        append(line);
    }

    ExtReadCase cases[20] = {};
    size_t case_count = 0;
    if (mode == 11) {
        // Strictly read-only target_sel=3 (sysncoh, MEM_TARGET=0x80000003)
        // physical boundary map; target_sel=0 (VRAM) is omitted after tags
        // 711d/78a8 proved GA10F iGPU has no discrete VRAM aperture.
        cases[case_count++] = makePhysCase("sysncoh-nvrm-083090000", 3u,
                                           0x0083090000ULL, 0x4e56524du, true);
        ExtReadCase arb0 = {};
        if (buildInstBlkCase("arb-ctx-instblk+0x000", mem_arb_ptr, 0x000u, &arb0))
            cases[case_count++] = arb0;
        ExtReadCase arb200 = {};
        if (buildInstBlkCase("arb-ctx-instblk+0x200", mem_arb_ptr, kInstBlkReadOffset, &arb200))
            cases[case_count++] = arb200;
        ExtReadCase arb210 = {};
        if (buildInstBlkCase("arb-ctx-instblk+0x210", mem_arb_ptr, kInstBlkGrCtxLoOffset, &arb210))
            cases[case_count++] = arb210;
        cases[case_count++] = makePhysCase("donor-pinned-sysncoh", 3u,
                                           custom_pa, custom_expected, true);
        // Coarse DRAM boundary sweep strictly above WPR2 (>= 0x00_8340_0000).
        cases[case_count++] = makePhysCase("sweep-0083400000", 3u, 0x0083400000ULL, 0u, false);
        cases[case_count++] = makePhysCase("sweep-0090000000", 3u, 0x0090000000ULL, 0u, false);
        cases[case_count++] = makePhysCase("sweep-00b0000000", 3u, 0x00b0000000ULL, 0u, false);
        cases[case_count++] = makePhysCase("sweep-00d0000000", 3u, 0x00d0000000ULL, 0u, false);
        cases[case_count++] = makePhysCase("sweep-00d6000000", 3u, 0x00d6000000ULL, 0u, false);
        cases[case_count++] = makePhysCase("sweep-00d7000000", 3u, 0x00d7000000ULL, 0u, false);
        cases[case_count++] = makePhysCase("sweep-00d8000000", 3u, 0x00d8000000ULL, 0u, false);
        cases[case_count++] = makePhysCase("sweep-00e0000000", 3u, 0x00e0000000ULL, 0u, false);
        cases[case_count++] = makePhysCase("sweep-00f0000000", 3u, 0x00f0000000ULL, 0u, false);
        cases[case_count++] = makePhysCase("sweep-0100000000", 3u, 0x0100000000ULL, 0u, false);
        cases[case_count++] = makePhysCase("sweep-0180000000", 3u, 0x0180000000ULL, 0u, false);
        cases[case_count++] = makePhysCase("sweep-0200000000", 3u, 0x0200000000ULL, 0u, false);
        cases[case_count++] = makePhysCase("sweep-0300000000", 3u, 0x0300000000ULL, 0u, false);
    } else {
        ExtReadCase cur_case = {};
        if (buildInstBlkCase("ctx-current-instblk+0x200", current_ctx,
                             kInstBlkReadOffset, &cur_case)) {
            cases[case_count++] = cur_case;
        }
        ExtReadCase arb_case = {};
        if (buildInstBlkCase("ctx-arb-instblk+0x200", mem_arb_ptr,
                             kInstBlkReadOffset, &arb_case) &&
            (case_count == 0 || arb_case.method_arg != cases[0].method_arg ||
             arb_case.addr_low32 != cases[0].addr_low32)) {
            cases[case_count++] = arb_case;
        }
        cases[case_count++] = { "sysncoh-nvrm-083090000", 0xC0000000u, 0x083090000u, 0x4e56524du, true };
        cases[case_count++] = { "sysncoh-desc-082042000", 0xC0000000u, 0x082042000u, 0x00000004u, true };
        cases[case_count++] = { "sysncoh-pool-082050000", 0xC0000000u, 0x082050000u, 0x00000000u, true };
    }

    const u32 dmem_bytes = ((hwcfg >> 9) & 0x1ffu) << 8;
    const u32 num_gpcs = fs & 0x1fu;
    const bool halted = (cpuctl & (1u << 4)) != 0;
    const bool fs_ok = (num_gpcs >= 1u && num_gpcs <= 3u);
    const bool fatal = (hwcfg == 0xffffffffu || hwcfg == 0);
    const bool geometry_ok = !fatal && dmem_bytes >= 0x904u;
    const bool basic_ok = !fatal && geometry_ok && fs_ok && !halted && writable;

    // CPUCTL bit5 is SLEEPING (falcon.xml uc_cpuctl: bit4=STOPPED,
    // bit5=SLEEPING). On an idle FECS the main loop is in sleep $p2 and the
    // host method queue is serviced immediately; an actively running FECS can
    // ignore METHOD_PUSH for >100 ms. Wait briefly for the idle/sleeping state
    // and refuse to poke the method queue while FECS is busy.
    bool fecs_sleeping = (cpuctl & (1u << 5)) != 0;
    u32 cpuctl_wait = cpuctl;
    if (basic_ok && !fecs_sleeping) {
        for (u32 i = 0; i < 500u; i++) {
            cpuctl_wait = port.readRaw(kFecsCpuctl);
            if ((cpuctl_wait & (1u << 5)) != 0u) {
                fecs_sleeping = true;
                break;
            }
            svcSleepThread(1000000ULL);
        }
        std::snprintf(line, sizeof(line),
                      "  waited for FECS SLEEPING (CPUCTL bit5): cpuctl=0x%08x sleeping=%u\n",
                      cpuctl_wait, fecs_sleeping ? 1u : 0u);
        append(line);
    }
    const bool memif_idle = ((ctx_signal & (1u << 12)) == 0u) && (mem_target == 0u);
    std::snprintf(line, sizeof(line),
                  "  idle check: sleeping=%u memif_signal_bit12=%u mem_target=0x%08x pgraph_awake=%u (400704=0x%08x 404154=0x%08x) -> idle=%u\n",
                  fecs_sleeping ? 1u : 0u, ((ctx_signal & (1u << 12)) != 0u) ? 1u : 0u,
                  mem_target, pgraph_awake ? 1u : 0u, pgraph_st, pgraph_idle_to,
                  (fecs_sleeping && memif_idle && pgraph_awake) ? 1u : 0u);
    append(line);
    if (!memif_idle) {
        append("  FECS MEMIF idle check failed (CTXCTL SIGNAL bit12 set or MEM_TARGET nonzero); aborting before method queue\n");
    }
    if (!pgraph_awake) {
        append("  PGRAPH power-gated / PRI error (400704/404154=0xbadfxxxx, likely GR-ELPG); aborting before method queue\n");
    }
    const bool preflight_ok = basic_ok && fecs_sleeping && memif_idle && pgraph_awake;

    std::snprintf(line, sizeof(line),
                  "  cpuctl=0x%08x halted=%u hwcfg=0x%08x hwcfg2=0x%08x dmem_bytes=0x%x fs=0x%08x gpcs=%u fs_ok=%u\n"
                  "  sctl=0x%08x imem_plm=0x%08x dmem_plm=0x%08x dmactl=0x%08x\n"
                  "  memif initial: mem_base=0x%08x mem_target=0x%08x a38=0x%08x a3c=0x%08x\n"
                  "  ctx initial: current=0x%08x new=0x%08x arb_ctx_ptr=0x%08x arb_ctx_cmd=0x%08x\n"
                  "  intr=0x%08x intr_en=0x%08x ctx_signal=0x%08x host_int_enable=0x%08x host_int_status=0x%08x\n"
                  "  mailboxes initial: mb0=0x%08x mb1=0x%08x mb2=0x%08x mb4=0x%08x mb6=0x%08x\n"
                  "  case[0] target: %s arg=0x%08x pa=0x%02x%08x into D[0x900] -> MAILBOX1 (cases=%u)\n",
                  cpuctl, halted ? 1u : 0u, hwcfg, hwcfg2, dmem_bytes, fs, num_gpcs, fs_ok ? 1u : 0u,
                  sctl, imem_plm, dmem_plm, dmactl,
                  mem_base, mem_target, mem_a38, mem_a3c,
                  current_ctx, new_ctx, mem_arb_ptr, mem_arb_cmd,
                  intr, intr_en, ctx_signal, hostint_enable, hostint_before,
                  mailbox0_old, mailbox1_old, mailbox2_old, mailbox4_old, mailbox6_old,
                  cases[0].name, cases[0].method_arg, cases[0].method_arg & 0xffu,
                  cases[0].addr_low32, static_cast<unsigned>(case_count));
    append(line);
    if (mode == 11) {
        std::snprintf(line, sizeof(line),
                      "  mode=11 custom pinned target: pa=0x%010llx expected=0x%08x\n",
                      static_cast<unsigned long long>(custom_pa), custom_expected);
        append(line);
    }

    bool enable_written = false;
    bool int_masked = false;
    bool mailbox_touched = false;
    bool mailbox_selftest_ok = false;
    bool liveness_ping_ok = false;
    bool host_int_set_clear_ok = false;
    bool gate_flag_cleared = false;
    bool gate_flag_restored = false;
    bool gate_flag_restore_verified = false;
    bool gate_attempted = false;
    bool gate_opened = false;
    bool gate_closed = false;
    bool gate_closed_verified = false;
    bool external_read_ok = false;
    bool method_hung = false;
    bool mem_target_restored = false;
    bool mailbox_restored = false;
    bool enable_restored = false;
    bool status_clean = false;
    size_t expected_checked = 0;
    size_t expected_matched = 0;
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
            port.write(kFecsMailbox4, cases[0].addr_low32, "MAILBOX4 write self-test");
            const u32 mb4_rb = port.read(kFecsMailbox4, "MAILBOX4 readback self-test");
            port.write(kFecsMailbox1, kMailboxSentinel, "MAILBOX1 write self-test");
            const u32 mb1_rb = port.read(kFecsMailbox1, "MAILBOX1 readback self-test");
            mailbox_selftest_ok = (mb4_rb == cases[0].addr_low32 && mb1_rb == kMailboxSentinel);
            std::snprintf(line, sizeof(line),
                          "  mailbox write self-test: mb4=0x%08x(want 0x%08x) mb1=0x%08x(want 0x%08x) %s\n",
                          mb4_rb, cases[0].addr_low32, mb1_rb, kMailboxSentinel,
                          mailbox_selftest_ok ? "OK" : "FAIL");
            append(line);

            if (mailbox_selftest_ok) {
                // Liveness ping (method 0x15) before using the 0x2e error path:
                // confirms the FECS main loop is servicing METHOD_PUSH right now.
                port.write(kFecsMailbox0, 0u, "MAILBOX0 clear for liveness ping");
                port.write(kFecsMethodData, 0u, "METHOD_DATA arg=0 for method 0x15 ping");
                port.write(kFecsMethodPush, kMethodIdPing, "METHOD_PUSH method 0x15 ping");
                u32 ping_val = 0, ping_tries = 0;
                liveness_ping_ok = pollRegChanged(port, kFecsMailbox0, 0u, &ping_val, &ping_tries);
                std::snprintf(line, sizeof(line),
                              "  liveness ping method 0x15: tries=%u/%u MAILBOX0=0x%08x %s\n",
                              ping_tries, kPollTries, ping_val,
                              liveness_ping_ok ? "OK" : "FAIL");
                append(line);
                if (!liveness_ping_ok) {
                    append("  method queue not responding; aborting before 0x2e/D[0x200] writes\n");
                }
            } else {
                append("  mailbox self-test or liveness ping failed; method 0x68/0x67 skipped\n");
            }

            if (mailbox_selftest_ok && liveness_ping_ok) {
                port.write(kFecsHostIntSet, 1u, "HOST_INT_SET bit0 (pre-test)");
                const u32 st_set = port.read(kFecsHostIntStatus, "HOST_INT_STATUS after SET pre-test");
                port.write(kFecsHostIntClear, st_set, "HOST_INT_CLEAR pre-test status");
                const u32 st_clr = port.read(kFecsHostIntStatus, "HOST_INT_STATUS after CLEAR pre-test");
                host_int_set_clear_ok = ((st_set & 1u) != 0u && st_clr == 0u);
                std::snprintf(line, sizeof(line),
                              "  host_int pre-test: set_status=0x%08x clear_readback=0x%08x %s\n",
                              st_set, st_clr, host_int_set_clear_ok ? "OK" : "FAIL");
                append(line);

                if (host_int_set_clear_ok) {
                    // Boot init sets byte D[0x200] = (PRI reg 0x820434 & 1),
                    // which gates methods 0x67/0x68. Temporarily clear it with
                    // the proven 0x2e/0x2f DMEM writer, then restore 1 at end.
                    gate_flag_cleared = writeDmemVia2f(port, kGateFlagAddr, 0u, append,
                                                       "clear D[0x200] gate flag");
                }
                if (!host_int_set_clear_ok) {
                    append("  host_int SET/CLEAR pre-test failed; method 0x68/0x67 skipped\n");
                } else if (!gate_flag_cleared) {
                    append("  D[0x200] clear failed; method 0x68/0x67 skipped\n");
                } else {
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
                            append("    method 0x68 rejected key (D[0x200] still nonzero?); D[0xdec] left 0\n");
                        } else if (!gate_seen) {
                            append("    method 0x68 status timeout (MAILBOX0 stayed 0)\n");
                        }
                    }

                    if (gate_opened && mode == 16) {
                        // Window #2 readable-extent sweep (v15): method 0x67 reads at
                        // 64 KiB steps from 0xd6f00000 through 0xd8000000 (covers the
                        // assumed 0xd7000000..0xd7ffffff window plus both edges), then
                        // probes at 0xd9000000 / 0xe0000000.  Per D1-D13, reads outside
                        // a window return blind 0xffffffff with status 1 — runs of f
                        // mark the edges (genuine 0xffffffff data can alias, so the
                        // extent is approximate until a targeted read confirms it).
                        append("  Window #2 sweep (mode 16): 275 method-0x67 reads, 64 KiB steps 0xd6f00000..0xd8000000 + alias probes\n");
                        // The shared gate-disable check below reads cases[0]; give mode 16
                        // a safe sel=3 case so the check can never push target_sel=0
                        // (VRAM) on GA10F, even if the gate were unexpectedly open.
                        cases[0] = makePhysCase("gatecheck-sysncoh-nvrm", 3u,
                                                0x083090000ULL, 0x4e56524du, true);
                        port.setVerbose(false);
                        u32 data_count = 0;
                        u32 first_data = 0;
                        u32 last_data = 0;
                        u32 longest_f = 0;
                        u32 cur_f = 0;
                        u32 done_count = 0;
                        auto sweepRead = [&](u32 pa_low) -> bool {
                            const bool prefill_ok =
                                writeDmemVia2f(port, kReadLocalAddr, kReadScratchPrefill,
                                               append, "sweep prefill", true);
                            if (!prefill_ok) {
                                method_hung = true;
                                port.setVerbose(true);
                                append("    sweep prefill failed; FECS not responding — aborting (REBOOT REQUIRED)\n");
                                return false;
                            }
                            port.write(kFecsMailbox4, pa_low, "MAILBOX4 = sweep addr low32");
                            port.write(kFecsMailbox1, kMailboxSentinel, "MAILBOX1 = result sentinel");
                            port.write(kFecsMailbox0, 0u, "MAILBOX0 = 0 before method 0x67");
                            port.write(kFecsMethodData, 0xC0000000u, "METHOD_DATA 0x67 arg (sel=3)");
                            port.write(kFecsMethodPush, kMethodIdExtRead, "METHOD_PUSH method 0x67");
                            u32 status = 0, status_tries = 0;
                            const bool status_seen =
                                pollRegChanged(port, kFecsMailbox0, 0u, &status, &status_tries);
                            const u32 result = port.read(kFecsMailbox1, "MAILBOX1 sweep result");
                            if (!status_seen) {
                                method_hung = true;
                                port.setVerbose(true);
                                port.read(kFecsCpuctl, "FECS CPUCTL post-sweep-hang");
                                port.read(kFecsTracePc, "FECS TRACEPC post-sweep-hang");
                                char hline[160];
                                std::snprintf(hline, sizeof(hline),
                                              "    w2[0x%08x] method 0x67 status timeout (tries=%u/%u) — REBOOT REQUIRED\n",
                                              pa_low, status_tries, kPollTries);
                                append(hline);
                                return false;
                            }
                            const bool data = (result != 0xffffffffu);
                            char rline[128];
                            std::snprintf(rline, sizeof(rline),
                                          "    w2[0x%08x] = 0x%08x %s\n",
                                          pa_low, result, data ? "DATA" : "blind-f");
                            append(rline);
                            if (data) {
                                if (data_count == 0u) {
                                    first_data = pa_low;
                                }
                                last_data = pa_low;
                                cur_f = 0u;
                                data_count++;
                            } else {
                                cur_f++;
                                if (cur_f > longest_f) {
                                    longest_f = cur_f;
                                }
                            }
                            done_count++;
                            return true;
                        };
                        for (u32 idx = 0; idx <= 272u; idx++) {
                            if (!sweepRead(0xd6f00000u + idx * 0x10000u)) {
                                break;
                            }
                        }
                        // Alias-verification probes: if the aperture masks the address
                        // into a 16 MiB window, both of these map to window offset
                        // 0x300000 and must return the same value as 0xd7030000
                        // (0x288f000a in run 16a7).  Different values would mean the
                        // aperture reads wide DRAM instead of wrapping.
                        if (sweepRead(0xd9300000u)) {
                            sweepRead(0xe1300000u);
                        }
                        port.setVerbose(true);
                        std::snprintf(line, sizeof(line),
                                      "  Window #2 sweep result: %u/%u reads returned data; "
                                      "data extent 0x%08x..0x%08x; longest blind-f run=%u\n",
                                      data_count, done_count, first_data, last_data, longest_f);
                        append(line);
                        if (!method_hung) {
                            if (data_count == 0u) {
                                append("  NOTE: the whole sweep range returned blind 0xffffffff — the readable "
                                       "Window #2 extent is smaller or elsewhere than assumed, or the window is "
                                       "empty at 64 KiB granularity.\n");
                            } else {
                                append("  NOTE: blind-f can also be genuine 0xffffffff data — treat the extent as "
                                       "approximate until a targeted multi-word read confirms it.\n");
                            }
                            external_read_ok = true; // sweep ran cleanly; the summary above is the finding
                        }
                    } else if (gate_opened && mode == 17) {
                        // v17b: CPU cross-check in two crash-proof phases.
                        //  Part A (safe): FECS 0x67 reads of fixed targets vs the
                        //    CPU view (svc 0x55 nvservices mappings).
                        //  Snapshot publish, then Part B (risky): SVC 0x80/0x81 pin
                        //    of a CPU-owned page + sentinel, FECS read, compare.
                        //    If SVC 0x81 is unpermitted under the nvservices KAC the
                        //    donor dies there — the published snapshot still carries
                        //    part A and the marker line proves where it died.
                        append("  DRAM cross-check (mode 17): FECS 0x67 vs CPU (svc 0x55; pinned page in part B)\n");
                        struct CcTarget {
                            u64 pa;
                            const char* name;
                        };
                        const CcTarget fixed_targets[] = {
                            { 0x002c10000ULL, "ctrl-nvservices-io" },
                            { 0x00d7000000ULL, "w2-base (sweep: 0x00000000)" },
                            { 0x00d7030000ULL, "w2-float (sweep: 0x288f000a)" },
                            { 0x00d7510000ULL, "w2-pattern (sweep: 0x41624162)" },
                            { 0x00e1300000ULL, "pixel (sweep: 0xff1c1c1c)" },
                            { 0x00e1310000ULL, "pixel-next" },
                            { 0x00a6bf8000ULL, "d11-app-dram" },
                        };
                        const u32 fixed_count =
                            static_cast<u32>(sizeof(fixed_targets) / sizeof(fixed_targets[0]));
                        u32 fecs_vals[8] = {};
                        u32 cpu_vals[8] = {};
                        bool cpu_known[8] = {};

                        // ---- Part A: fixed targets ----
                        for (u32 ti = 0; ti < fixed_count && !method_hung; ti++) {
                            const u64 pa = fixed_targets[ti].pa;
                            const char* name = fixed_targets[ti].name;
                            const bool prefill_ok =
                                writeDmemVia2f(port, kReadLocalAddr, kReadScratchPrefill,
                                               append, "prefill D[0x900] sentinel");
                            if (!prefill_ok) {
                                method_hung = true;
                                append("    prefill failed; FECS not responding — aborting (REBOOT REQUIRED)\n");
                                break;
                            }
                            port.write(kFecsMailbox4, static_cast<u32>(pa & 0xffffffffu),
                                       "MAILBOX4 = crosscheck addr low32");
                            port.write(kFecsMailbox1, kMailboxSentinel, "MAILBOX1 = result sentinel");
                            port.write(kFecsMailbox0, 0u, "MAILBOX0 = 0 before method 0x67");
                            port.write(kFecsMethodData, 0xC0000000u, "METHOD_DATA 0x67 arg (sel=3)");
                            port.write(kFecsMethodPush, kMethodIdExtRead, "METHOD_PUSH method 0x67");
                            u32 status = 0, status_tries = 0;
                            const bool seen =
                                pollRegChanged(port, kFecsMailbox0, 0u, &status, &status_tries);
                            const u32 result =
                                port.read(kFecsMailbox1, "MAILBOX1 crosscheck result");
                            if (!seen) {
                                method_hung = true;
                                std::snprintf(line, sizeof(line),
                                              "    cc[%s] PA=0x%010llx method 0x67 status timeout — REBOOT REQUIRED\n",
                                              name, static_cast<unsigned long long>(pa));
                                append(line);
                                break;
                            }
                            fecs_vals[ti] = result;
                            std::snprintf(line, sizeof(line),
                                          "    cc[%s] PA=0x%010llx fecs67: status=0x%08x(tries=%u) = 0x%08x\n",
                                          name, static_cast<unsigned long long>(pa),
                                          status, status_tries, result);
                            append(line);
                        }

                        if (!method_hung) {
                            for (u32 ti = 0; ti < fixed_count; ti++) {
                                u64 cva = 0, csz = 0;
                                const Result rc55 = svcQueryMemoryMapping(
                                    &cva, &csz, fixed_targets[ti].pa, 0x1000ULL);
                                if (R_SUCCEEDED(rc55) && cva != 0) {
                                    MemoryInfo mi = {};
                                    u32 pi = 0;
                                    svcQueryMemory(&mi, &pi, cva);
                                    if ((mi.perm & Perm_R) != 0u) {
                                        const u64 off = fixed_targets[ti].pa & 0xfffull;
                                        cpu_vals[ti] = *reinterpret_cast<const volatile u32*>(
                                            cva + off);
                                        cpu_known[ti] = true;
                                    }
                                    std::snprintf(line, sizeof(line),
                                                  "    cc[%s] PA=0x%010llx svc55 rc=0x%08x VA=0x%016llx "
                                                  "sz=0x%08llx perm=0x%x\n",
                                                  fixed_targets[ti].name,
                                                  static_cast<unsigned long long>(fixed_targets[ti].pa),
                                                  rc55, static_cast<unsigned long long>(cva),
                                                  static_cast<unsigned long long>(csz), mi.perm);
                                    append(line);
                                    continue;
                                }
                                std::snprintf(line, sizeof(line),
                                              "    cc[%s] PA=0x%010llx svc55 rc=0x%08x (not nvservices-mapped; no CPU view)\n",
                                              fixed_targets[ti].name,
                                              static_cast<unsigned long long>(fixed_targets[ti].pa),
                                              rc55);
                                append(line);
                            }
                            u32 matches = 0;
                            u32 known = 0;
                            for (u32 ti = 0; ti < fixed_count; ti++) {
                                if (!cpu_known[ti])
                                    continue;
                                known++;
                                const bool m = (cpu_vals[ti] == fecs_vals[ti]);
                                if (m)
                                    matches++;
                                std::snprintf(line, sizeof(line),
                                              "    verdict[%u] fecs=0x%08x cpu=0x%08x %s\n",
                                              ti, fecs_vals[ti], cpu_vals[ti],
                                              m ? "MATCH" : "MISMATCH");
                                append(line);
                            }
                            std::snprintf(line, sizeof(line),
                                          "  cross-check part A: %u/%u CPU-known targets match the FECS view\n",
                                          matches, known);
                            append(line);
                        }

                        // ---- Snapshot, then Part B (risky pin) ----
                        append("  [pin] part A done; publishing snapshot before the SVC 0x80/0x81 pin\n");
                        nvgpuAuditPublishSnapshot();
                        append("  [pin] NEXT: SVC 0x80(set)+0x81(query) on a CPU-owned page — if the published "
                               "snapshot above ends here, this call killed the donor (unpermitted under "
                               "nvservices KAC)\n");
                        nvgpuAuditPublishSnapshot();
                        // Canary with invalid args first: any error rc proves the SVC
                        // is callable; an abort here loses only part B (snapshots out).
                        NvPhysExtent canary_ex = {};
                        const Result canary81 = svcNvQueryPhysicalExtent81(
                            &canary_ex, static_cast<Handle>(0), 0x0ULL, 0x0ULL);
                        std::snprintf(line, sizeof(line),
                                      "  [pin] canary svc81(proc=0,va=0,size=0) rc=0x%08x\n",
                                      canary81);
                        append(line);

                        Result r80set = svcNvSetMemoryAttr80(
                            reinterpret_cast<u64>(g_ccPinPage), 0x1000ULL, 0x20u, 0x20u);
                        NvPhysExtent ex = {};
                        Result r81 = svcNvQueryPhysicalExtent81(
                            &ex, CUR_PROCESS_HANDLE,
                            reinterpret_cast<u64>(g_ccPinPage), 0x1000ULL);
                        u64 pin_pa = 0;
                        if (R_SUCCEEDED(r80set) && R_SUCCEEDED(r81) && ex.size >= 0x1000ULL) {
                            pin_pa = ex.phys_base;
                            *reinterpret_cast<volatile u32*>(g_ccPinPage) = 0xc0ffee01u;
                            ccDcCivac(g_ccPinPage);
                            ccDsbSy();
                        }
                        std::snprintf(line, sizeof(line),
                                      "  [pin] page: svc80(set)=0x%08x svc81=0x%08x PA=0x%010llx sentinel=0xc0ffee01\n",
                                      r80set, r81, static_cast<unsigned long long>(pin_pa));
                        append(line);

                        if (pin_pa != 0u && !method_hung) {
                            const bool prefill_ok =
                                writeDmemVia2f(port, kReadLocalAddr, kReadScratchPrefill,
                                               append, "prefill D[0x900] sentinel");
                            if (!prefill_ok) {
                                method_hung = true;
                                append("    [pin] prefill failed; FECS not responding — aborting (REBOOT REQUIRED)\n");
                            } else {
                                port.write(kFecsMailbox4, static_cast<u32>(pin_pa & 0xffffffffu),
                                           "MAILBOX4 = pinned PA low32");
                                port.write(kFecsMailbox1, kMailboxSentinel, "MAILBOX1 = result sentinel");
                                port.write(kFecsMailbox0, 0u, "MAILBOX0 = 0 before method 0x67");
                                port.write(kFecsMethodData, 0xC0000000u, "METHOD_DATA 0x67 arg (sel=3)");
                                port.write(kFecsMethodPush, kMethodIdExtRead, "METHOD_PUSH method 0x67");
                                u32 status = 0, status_tries = 0;
                                const bool seen =
                                    pollRegChanged(port, kFecsMailbox0, 0u, &status, &status_tries);
                                const u32 result =
                                    port.read(kFecsMailbox1, "MAILBOX1 pinned-sentinel result");
                                if (!seen) {
                                    method_hung = true;
                                    append("    [pin] method 0x67 status timeout — REBOOT REQUIRED\n");
                                } else {
                                    const u32 cpu_val =
                                        *reinterpret_cast<const volatile u32*>(g_ccPinPage);
                                    const bool m = (result == cpu_val);
                                    std::snprintf(line, sizeof(line),
                                                  "    verdict[pinned] PA=0x%010llx fecs=0x%08x cpu=0x%08x %s — %s\n",
                                                  static_cast<unsigned long long>(pin_pa), result,
                                                  cpu_val, m ? "MATCH" : "MISMATCH",
                                                  (result == 0xc0ffee01u)
                                                      ? "D11 BLIND CLAIM REFUTED (FECS reads CPU-written Application DRAM)"
                                                      : ((result == 0xffffffffu)
                                                             ? "D11 blind behavior CONFIRMED at this PA"
                                                             : "unexpected value"));
                                    append(line);
                                }
                            }
                        }

                        // Always release the pin and zero the sentinel.
                        const Result r82rel = (ex.size != 0u)
                            ? svcNvReleasePhysicalExtent82(
                                  CUR_PROCESS_HANDLE,
                                  reinterpret_cast<u64>(g_ccPinPage), ex.size)
                            : 0xffffffffu;
                        const Result r80clr = R_SUCCEEDED(r80set)
                            ? svcNvSetMemoryAttr80(reinterpret_cast<u64>(g_ccPinPage),
                                                   0x1000ULL, 0x20u, 0x0u)
                            : 0xffffffffu;
                        *reinterpret_cast<volatile u32*>(g_ccPinPage) = 0u;
                        ccDcCivac(g_ccPinPage);
                        ccDsbSy();
                        std::snprintf(line, sizeof(line),
                                      "  [pin] release: svc82=0x%08x svc80(clr)=0x%08x page zeroed\n",
                                      r82rel, r80clr);
                        append(line);
                        if (!method_hung) {
                            external_read_ok = true;
                        }
                    } else if (gate_opened && mode == 18) {
                        // v19 GPU-pool mini-dump (read-only, works in any state):
                        // contiguous word-runs at the structurally interesting
                        // blocks from the D16 sweep.  Fits the 64 KB erpt report
                        // (~450 compact lines); the GMMU bulk dump replaces this
                        // once the DMA path works.
                        append("  GPU-pool mini-dump (mode 18): 7 ranges x 64 words\n");
                        struct DumpRange {
                            u64 pa;
                            const char* name;
                        };
                        const DumpRange ranges[] = {
                            { 0x00d7000000ULL, "A base" },
                            { 0x00d7030000ULL, "B float-blk" },
                            { 0x00d7140000ULL, "C mid-blk" },
                            { 0x00d71c0000ULL, "D floats" },
                            { 0x00d7510000ULL, "E patterns" },
                            { 0x00e1300000ULL, "F pixel" },
                            { 0x00e1310000ULL, "G pixel-next" },
                        };
                        const u32 range_count =
                            static_cast<u32>(sizeof(ranges) / sizeof(ranges[0]));
                        port.setVerbose(false);
                        for (u32 r = 0; r < range_count && !method_hung; r++) {
                            std::snprintf(line, sizeof(line), "    -- %s @0x%010llx --\n",
                                          ranges[r].name,
                                          static_cast<unsigned long long>(ranges[r].pa));
                            append(line);                            for (u32 w = 0; w < 64u && !method_hung; w++) {
                                const u64 pa = ranges[r].pa + w * 4ULL;
                                const bool prefill_ok =
                                    writeDmemVia2f(port, kReadLocalAddr, kReadScratchPrefill,
                                                   append, "dump prefill", true);
                                if (!prefill_ok) {
                                    method_hung = true;
                                    port.setVerbose(true);
                                    append("    dump prefill failed; FECS not responding — REBOOT REQUIRED\n");
                                    break;
                                }
                                port.write(kFecsMailbox4, static_cast<u32>(pa & 0xffffffffu),
                                           "MAILBOX4 = dump addr low32");
                                port.write(kFecsMailbox1, kMailboxSentinel,
                                           "MAILBOX1 = result sentinel");
                                port.write(kFecsMailbox0, 0u, "MAILBOX0 = 0 before method 0x67");
                                port.write(kFecsMethodData, 0xC0000000u,
                                           "METHOD_DATA 0x67 arg (sel=3)");
                                port.write(kFecsMethodPush, kMethodIdExtRead,
                                           "METHOD_PUSH method 0x67");
                                u32 status = 0, status_tries = 0;
                                const bool seen =
                                    pollRegChanged(port, kFecsMailbox0, 0u, &status, &status_tries);
                                const u32 result =
                                    port.read(kFecsMailbox1, "MAILBOX1 dump result");
                                if (!seen) {
                                    method_hung = true;
                                    port.setVerbose(true);
                                    std::snprintf(line, sizeof(line),
                                                  "    pd[0x%010llx] 0x67 status timeout — REBOOT REQUIRED\n",
                                                  static_cast<unsigned long long>(pa));
                                    append(line);
                                    break;
                                }
                                std::snprintf(line, sizeof(line),
                                              "    pd[0x%010llx] = 0x%08x\n",
                                              static_cast<unsigned long long>(pa), result);
                                append(line);
                            }
                            // Chunked snapshot per range: distinct ErrorCode per
                            // chunk bypasses the erpt dedup, so partial data
                            // survives a mid-run death or a failed end publish.
                            std::snprintf(line, sizeof(line),
                                          "  [snapshot] ranges done: %u/%u\n", r + 1u,
                                          range_count);
                            append(line);
                            nvgpuAuditPublishSnapshotChunked(r + 1u);
                        }
                        port.setVerbose(true);
                        if (!method_hung) {
                            append("  GPU-pool mini-dump complete (7x64 words)\n");
                            external_read_ok = true;
                        }
                    } else if (gate_opened && mode == 19) {
                        // v19b GPU-pool DEEP dump (read-only, any state): 3 ranges
                        // x 256 words over the live record-queue blocks from the
                        // D18 dump — pins the queue stride, counter direction and
                        // terminator spacing.  ~770 compact lines; chunked
                        // snapshots after every range keep partial data safe.
                        append("  GPU-pool deep dump (mode 19): 3 ranges x 256 words\n");
                        struct DumpRange {
                            u64 pa;
                            const char* name;
                        };
                        const DumpRange ranges[] = {
                            { 0x00d71c0000ULL, "D queue" },
                            { 0x00d7140000ULL, "C cmds" },
                            { 0x00d7030000ULL, "B stream" },
                        };
                        const u32 range_count =
                            static_cast<u32>(sizeof(ranges) / sizeof(ranges[0]));
                        port.setVerbose(false);
                        for (u32 r = 0; r < range_count && !method_hung; r++) {
                            std::snprintf(line, sizeof(line), "    -- %s @0x%010llx --\n",
                                          ranges[r].name,
                                          static_cast<unsigned long long>(ranges[r].pa));
                            append(line);
                            for (u32 w = 0; w < 256u && !method_hung; w++) {
                                const u64 pa = ranges[r].pa + w * 4ULL;
                                const bool prefill_ok =
                                    writeDmemVia2f(port, kReadLocalAddr, kReadScratchPrefill,
                                                   append, "deep prefill", true);
                                if (!prefill_ok) {
                                    method_hung = true;
                                    port.setVerbose(true);
                                    append("    deep prefill failed; FECS not responding — REBOOT REQUIRED\n");
                                    break;
                                }
                                port.write(kFecsMailbox4, static_cast<u32>(pa & 0xffffffffu),
                                           "MAILBOX4 = deep addr low32");
                                port.write(kFecsMailbox1, kMailboxSentinel,
                                           "MAILBOX1 = result sentinel");
                                port.write(kFecsMailbox0, 0u, "MAILBOX0 = 0 before method 0x67");
                                port.write(kFecsMethodData, 0xC0000000u,
                                           "METHOD_DATA 0x67 arg (sel=3)");
                                port.write(kFecsMethodPush, kMethodIdExtRead,
                                           "METHOD_PUSH method 0x67");
                                u32 status = 0, status_tries = 0;
                                const bool seen =
                                    pollRegChanged(port, kFecsMailbox0, 0u, &status, &status_tries);
                                const u32 result =
                                    port.read(kFecsMailbox1, "MAILBOX1 deep result");
                                if (!seen) {
                                    method_hung = true;
                                    port.setVerbose(true);
                                    std::snprintf(line, sizeof(line),
                                                  "    dp[0x%010llx] 0x67 status timeout — REBOOT REQUIRED\n",
                                                  static_cast<unsigned long long>(pa));
                                    append(line);
                                    break;
                                }
                                std::snprintf(line, sizeof(line),
                                              "    dp[0x%010llx] = 0x%08x\n",
                                              static_cast<unsigned long long>(pa), result);
                                append(line);
                            }
                            std::snprintf(line, sizeof(line),
                                          "  [snapshot] deep ranges done: %u/%u\n", r + 1u,
                                          range_count);
                            append(line);
                            nvgpuAuditPublishSnapshotChunked(r + 1u);
                        }
                        port.setVerbose(true);
                        if (!method_hung) {
                            append("  GPU-pool deep dump complete (3x256 words)\n");
                            external_read_ok = true;
                        }
                    } else if (gate_opened && mode == 20) {
                        // v48 FAST FULL-REACH SMMU MAP + DYNAMIC >4 GiB HIGH-WINDOW DUMP (~15 s).
                        // Uses the verified 70k reads/s fast spin-poll path with
                        // proper 40-bit METHOD_DATA ((pa >> 32) & 0xff):
                        //   Phase A (~3.2 s): 1 word / 64 KiB across 0..0x0380000000
                        //     (skipping WPR1 [0x0080000000..0x0082000000) which stalls xdld).
                        //     Logs ALL >4 GiB windows unconditionally (no 64-line truncation!)
                        //     plus summary of <4 GiB windows.
                        //   Phase B (~10 s, exact 64 KiB segments, absolute 24-bit PFN magics
                        //     0x5a000000|(PA>>16), cap 44):
                        //     Pass 1: up to 2 blocks from EVERY discovered >4 GiB window (breadth)
                        //     Pass 2: top up to 44 segments descending across >4 GiB windows (depth)
                        std::snprintf(line, sizeof(line),
                                      "  GPU-pool FAST HIGH-SMMU dump (mode 20, v50%s): 0..14 GiB map + %s\n",
                                      g_dense_cursor != 0u ? " dense-cursor" : "",
                                      g_dense_cursor != 0u ? "cursor sweep (3x packed, bounded)"
                                                           : "dynamic >4 GiB dump (3x packed)");
                        append(line);
                        // Safe sel=3 case for the shared post-disable gate check.
                        cases[0] = makePhysCase("gatecheck-sysncoh-nvrm", 3u,
                                                0x083090000ULL, 0x4e56524du, true);
                        static u8 hit[229376];
                        constexpr u32 kSegWords = 0x4000u;     // exact 64 KiB + 4 B magic = 65,540 B
                        constexpr u32 kSegStride = kSegWords + 1u;
                        constexpr u32 kBatchSegs = 3u;         // 3 * 65,540 = 196,620 B (< 256 KiB ERPT cap)
                        static u32 seg_batch[kBatchSegs * kSegStride];
                        const u32 kTotalBlks = 229376u;        // 0..0x0380000000 (14 GiB / 64 KiB, proven ceiling)
                        const u32 kWprSkipLo = 0x008000u;      // 0x0080000000 (WPR1 start — stalls FECS xdld!)
                        const u32 kWprSkipHi = 0x008200u;      // 0x0082000000 (Window #1 NVRM start)
                        const u32 kHiStartBlk = 0x010000u;     // 0x0100000000 (4 GiB boundary)
                        const u32 kMaxSegs = 44u;              // <= 2.75 MiB, <= 15 packed ERPT reports
                        const u32 kMaxCursorVisit = 160u;      // cap per cursor run (~37 s worst-case in all-zero pools)
                        // v49a (freeze fix): the nvkernel carveout [0x82000000..
                        // 0x83400000) holds WPR2 (ACR/GPCCS/FECS secure region at
                        // +0x40c00). Coarse 1-word reads are fine but word-by-word
                        // dense reads HARD-FREEZE the console (same stall class as
                        // WPR1; proven live at cursor 0x008200). Phase C must skip
                        // it; the proper read path is KDriverSession 407/408.
                        const u32 kCarveoutLo = 0x008200u;     // 0x0082000000 (carveout start)
                        const u32 kCarveoutHi = 0x008340u;     // 0x0083400000 (carveout end)
                        u32 hit_count = 0, hi_hit_count = 0;
                        u32 first_hit = 0xffffffffu, last_hit = 0;
                        u32 word_total = 0, blind_total = 0, st1_total = 0, st_other = 0;
                        u32 total_reads = 0;
                        const u64 tick0 = armGetSystemTick();
                        port.setVerbose(false);
                        for (u32 b = 0; b < kTotalBlks; b++)
                            hit[b] = 0;

                        bool use_fast = false;
                        const u32 kPrefillIdx = (kReadLocalAddr - kIndexBaseAddr) / 4u;
                        auto readOneImpl = [&](u64 pa, bool fast) -> u32 {
                            const bool prefill_ok = fast
                                ? writeDmemVia2fFast(port, kReadScratchPrefill)
                                : writeDmemVia2f(port, kReadLocalAddr,
                                                 kReadScratchPrefill, append,
                                                 "sweep prefill", true);
                            if (!prefill_ok) {
                                method_hung = true;
                                port.setVerbose(true);
                                append("    prefill failed; FECS not responding — REBOOT REQUIRED\n");
                                return 0;
                            }
                            port.write(kFecsMailbox4,
                                       static_cast<u32>(pa & 0xffffffffu),
                                       "MAILBOX4 = sweep addr low32");
                            port.write(kFecsMailbox1, kMailboxSentinel,
                                       "MAILBOX1 = result sentinel");
                            port.write(kFecsMailbox0, 0u,
                                       "MAILBOX0 = 0 before method 0x67");
                            port.write(kFecsMethodData,
                                       0xC0000000u | static_cast<u32>((pa >> 32) & 0xffu),
                                       "METHOD_DATA 0x67 arg (sel=3, hi8)");
                            port.write(kFecsMethodPush, kMethodIdExtRead,
                                       "METHOD_PUSH method 0x67");
                            u32 status = 0, status_tries = 0;
                            const bool seen = fast
                                ? pollRegChangedFast(port, kFecsMailbox0, 0u,
                                                     &status, &status_tries)
                                : pollRegChanged(port, kFecsMailbox0, 0u,
                                                 &status, &status_tries);
                            if (!seen) {
                                method_hung = true;
                                port.setVerbose(true);
                                std::snprintf(line, sizeof(line),
                                              "    sw[0x%010llx] 0x67 status timeout — REBOOT REQUIRED\n",
                                              static_cast<unsigned long long>(pa));
                                append(line);
                                return 0;
                            }
                            if (status == 1u)
                                st1_total++;
                            else
                                st_other++;
                            total_reads++;
                            if ((total_reads & 0xffu) == 0u)
                                svcSleepThread(0);
                            return port.read(kFecsMailbox1,
                                             "MAILBOX1 sweep result");
                        };

                        if (storeIndexWithErrorPath(port, kPrefillIdx, append,
                                                    "arm D[0xe4c] for fast prefill", true)) {
                            const u32 chk1 = readOneImpl(0x0083090000ULL, true);
                            const u32 chk2 = method_hung ? 0u : readOneImpl(0x0083090000ULL, true);
                            use_fast = !method_hung && (chk1 == 0x4e56524du) && (chk2 == 0x4e56524du);
                            std::snprintf(line, sizeof(line),
                                          "  [fast-path] self-test NVRM 0x083090000: 0x%08x / 0x%08x -> %s\n",
                                          chk1, chk2, use_fast ? "FAST OK" : "FALLBACK SLOW");
                            append(line);
                        } else {
                            append("  [fast-path] arm D[0xe4c] failed -> FALLBACK SLOW\n");
                        }

                        auto readOne = [&](u64 pa) -> u32 {
                            return readOneImpl(pa, use_fast);
                        };

                        // Phase A: SMMU IOVA reachability sweep (64 KiB stride),
                        // skipping WPR1/pre-NVRM [0x0080000000..0x0082000000) which stalls FECS xdld.
                        // In dense-cursor mode, start Phase A at g_dense_cursor to avoid re-scanning
                        // already-dumped blocks on every run.
                        // Values: 0=blind, 1=readable-zero, 2=readable-nonzero.
                        const u32 phase_a_start = (g_dense_cursor != 0u && g_dense_cursor < kTotalBlks)
                                                      ? g_dense_cursor
                                                      : 0u;
                        for (u32 b = phase_a_start; b < kTotalBlks && !method_hung; b++) {
                            if (b >= kWprSkipLo && b < kWprSkipHi)
                                continue;
                            const u64 pa = static_cast<u64>(b) << 16;
                            const u32 v = readOne(pa);
                            if (method_hung)
                                break;
                            if (v != 0xffffffffu) {
                                hit[b] = (v != 0u) ? 2u : 1u;
                                hit_count++;
                                if (b >= kHiStartBlk)
                                    hi_hit_count++;
                                if (first_hit == 0xffffffffu)
                                    first_hit = b;
                                last_hit = b;
                            }
                        }
                        {
                            const u64 ns = armTicksToNs(armGetSystemTick() - tick0);
                            std::snprintf(line, sizeof(line),
                                          "  [smmu-map] 0..14 GiB done: readable=%u/%u blks (%u KiB, >4G=%u blks/%u KiB) first=0x%06x last=0x%06x (%.2fs, %.0f reads/s)\n",
                                          hit_count, kTotalBlks, hit_count * 64u,
                                          hi_hit_count, hi_hit_count * 64u,
                                          first_hit == 0xffffffffu ? 0u : first_hit,
                                          last_hit, static_cast<double>(ns) / 1e9,
                                          static_cast<double>(total_reads) * 1e9 /
                                              static_cast<double>(ns ? ns : 1ULL));
                            append(line);
                        }
                        // Record coalesced >4 GiB windows (up to 64) and log ALL >4 GiB windows
                        // unconditionally plus the first 16 <4 GiB windows.
                        struct HiWin { u32 start; u32 end; u32 nz; };
                        static HiWin hi_wins[64];
                        u32 hi_win_count = 0;
                        {
                            u32 run_start = 0xffffffffu;
                            u32 run_nz = 0;
                            u32 win_num = 0, lo_logged = 0, lo_total = 0;
                            for (u32 g = 0; g <= kTotalBlks; g++) {
                                const u8 h = (g < kTotalBlks) ? hit[g] : 0u;
                                if (h != 0u) {
                                    if (run_start == 0xffffffffu) {
                                        run_start = g;
                                        run_nz = 0;
                                    }
                                    if (h == 2u)
                                        run_nz++;
                                } else if (run_start != 0xffffffffu) {
                                    win_num++;
                                    const u64 pa0 = static_cast<u64>(run_start) << 16;
                                    const u64 pa1 = static_cast<u64>(g) << 16;
                                    if (run_start >= kHiStartBlk) {
                                        if (hi_win_count < 64u) {
                                            hi_wins[hi_win_count++] = { run_start, g, run_nz };
                                        }
                                        std::snprintf(line, sizeof(line),
                                                      "  [smmu-hi %02u] 0x%010llx..0x%010llx (%u KiB, nz_head=%u)\n",
                                                      hi_win_count,
                                                      static_cast<unsigned long long>(pa0),
                                                      static_cast<unsigned long long>(pa1),
                                                      (g - run_start) * 64u, run_nz);
                                        append(line);
                                    } else {
                                        lo_total++;
                                        if (lo_logged < 16u) {
                                            lo_logged++;
                                            std::snprintf(line, sizeof(line),
                                                          "  [smmu-lo %02u] 0x%010llx..0x%010llx (%u KiB, nz_head=%u)\n",
                                                          lo_total,
                                                          static_cast<unsigned long long>(pa0),
                                                          static_cast<unsigned long long>(pa1),
                                                          (g - run_start) * 64u, run_nz);
                                            append(line);
                                        }
                                    }
                                    run_start = 0xffffffffu;
                                }
                            }
                            std::snprintf(line, sizeof(line),
                                          "  [smmu-wins] total=%u (lo<4G=%u [logged %u], hi>=4G=%u [all logged])\n",
                                          win_num, lo_total, lo_logged, hi_win_count);
                            append(line);
                        }
                        if (g_dense_cursor == 0u)
                            nvgpuAuditPublishSnapshotChunked(0x64u);

                        // Phase B (v48/v50, when no cursor): dynamic dense
                        // 64 KiB dump of discovered >4 GiB SMMU windows.
                        // Phase C (v50 dense-cursor): ascending sweep from cursor,
                        // packing 3 x 64 KiB segments per ERPT attachment (3x fewer
                        // synchronous cmd40 flushes, 100% decode_gpupool.py compatible)
                        // and bounding visited blocks per run so large all-zero pools
                        // advance steadily instead of stalling silently for minutes.
                        u32 seg_count = 0;
                        u32 batch_count = 0;
                        u32 batch_id = 0;
                        auto flushSegBatch = [&]() {
                            if (batch_count == 0u)
                                return;
                            nvgpuAuditPublishRaw(
                                seg_batch,
                                static_cast<size_t>(batch_count) * kSegStride * 4u,
                                ++batch_id);
                            batch_count = 0u;
                        };
                        auto dumpBlock = [&](u32 b, const char* tag, bool allow_zero) -> bool {
                            if (b >= kTotalBlks || (hit[b] & 3u) == 0u || (hit[b] & 4u) != 0u)
                                return false;
                            hit[b] |= 4u; // mark visited
                            const u64 base = static_cast<u64>(b) << 16;
                            u32* dst = seg_batch + batch_count * kSegStride;
                            u32 n = 0, seg_blind = 0, seg_nz = 0;
                            for (; n < kSegWords; n++) {
                                const u32 v = readOne(base + (u64)n * 4ULL);
                                if (method_hung)
                                    return false;
                                if (v == 0xffffffffu)
                                    blind_total++, seg_blind++;
                                else if (v != 0u)
                                    seg_nz++;
                                dst[n + 1u] = v;
                            }
                            word_total += n;
                            if (seg_nz == 0u && !allow_zero)
                                return false;
                            dst[0] = 0x5a000000u | (b & 0x00ffffffu);
                            std::snprintf(line, sizeof(line),
                                          "  seg[%s] pfn=0x%06x base=0x%010llx words=%u nz=%u blind=%u\n",
                                          tag, b,
                                          static_cast<unsigned long long>(base),
                                          n, seg_nz, seg_blind);
                            append(line);
                            batch_count++;
                            seg_count++;
                            if (batch_count >= kBatchSegs)
                                flushSegBatch();
                            return true;
                        };

                        // Pass 1 (Breadth): dump up to 2 blocks from EVERY discovered >4 GiB window
                        // (prefer nz_head blocks; fall back to first block so zero-headed tables show).
                        if (g_dense_cursor == 0u) {
                        for (u32 wi = 0; wi < hi_win_count && seg_count < 28u && !method_hung; wi++) {
                            const HiWin& w = hi_wins[wi];
                            u32 got = 0;
                            for (u32 b = w.start; b < w.end && got < 2u && seg_count < 28u && !method_hung; b++) {
                                if ((hit[b] & 3u) == 2u) {
                                    if (dumpBlock(b, "hi-nz", false))
                                        got++;
                                }
                            }
                            if (got == 0u && seg_count < 28u && !method_hung) {
                                dumpBlock(w.start, "hi-hd", true);
                            }
                        }

                        // Pass 2 (Depth): fill remaining quota (up to 44) descending from the
                        // highest >4 GiB windows (preferring nz_head blocks first).
                        for (u32 pass = 0; pass < 2u && seg_count < kMaxSegs && !method_hung; pass++) {
                            const u8 want = (pass == 0u) ? 2u : 1u;
                            for (u32 b = kTotalBlks; b > kHiStartBlk && seg_count < kMaxSegs && !method_hung; b--) {
                                const u32 idx = b - 1u;
                                if ((hit[idx] & 4u) != 0u)
                                    continue;
                                if ((hit[idx] & 3u) != want)
                                    continue;
                                dumpBlock(idx, pass == 0u ? "hi-top" : "hi-fill", false);
                            }
                        }
                        } else {
                            // Phase C: cursor sweep. Blocks the coarse map marked
                            // blind (hit==0) are skipped with no reads; WPR1 is
                            // never a hit (Phase A skips it). dumpBlock marks
                            // visited even for all-zero blocks, and kMaxCursorVisit
                            // bounds total blocks scanned per run (~37 s worst-case
                            // in all-zero pools) while preserving 100% word coverage.
                            const u32 start = (g_dense_cursor < kTotalBlks) ? g_dense_cursor
                                                                            : kTotalBlks;
                            u32 dense_dumped = 0;
                            u32 dense_visited = 0;
                            u32 dense_zero = 0;
                            for (u32 b = start;
                                 b < kTotalBlks && seg_count < kMaxSegs &&
                                 dense_visited < kMaxCursorVisit && !method_hung &&
                                 !nvgpuAuditErptFailed();
                                 b++) {
                                if ((hit[b] & 3u) == 0u || (hit[b] & 4u) != 0u)
                                    continue;
                                if (b >= kCarveoutLo && b < kCarveoutHi)
                                    continue; // dense reads here hard-freeze (WPR2)
                                dense_visited++;
                                if (dumpBlock(b, "cur", false))
                                    dense_dumped++;
                                else if (!method_hung)
                                    dense_zero++;
                            }
                            flushSegBatch();
                            u32 dense_next = kTotalBlks;
                            u32 dense_remaining = 0;
                            for (u32 b = start; b < kTotalBlks; b++) {
                                if (b >= kCarveoutLo && b < kCarveoutHi)
                                    continue; // excluded from cursor state (freeze hazard)
                                if ((hit[b] & 3u) != 0u && (hit[b] & 4u) == 0u) {
                                    if (dense_next == kTotalBlks)
                                        dense_next = b;
                                    dense_remaining++;
                                }
                            }
                            std::snprintf(line, sizeof(line),
                                          "  [dense-cursor] start=0x%06x dumped=%u next=0x%06x remaining=%u visited=%u zero=%u batches=%u\n",
                                          start, dense_dumped,
                                          dense_next & 0x00ffffffu, dense_remaining,
                                          dense_visited, dense_zero, batch_id);
                            append(line);
                        }
                        flushSegBatch();

                        // Cleanly reset D[0xe4c] = 0 via method 0x2e arg=0 (non-error path).
                        if (!method_hung && use_fast) {
                            port.write(kFecsMailbox0, 0u, "MAILBOX0 clear for 0x2e reset");
                            port.write(kFecsMethodData, 0u, "METHOD_DATA index=0 reset");
                            port.write(kFecsMethodPush, kMethodIdStoreIndex,
                                       "METHOD_PUSH method 0x2e arg=0 reset");
                            u32 rst_v = 0, rst_t = 0;
                            pollRegFast(port, kFecsMailbox0, 1u, &rst_v, &rst_t);
                        }
                        port.setVerbose(true);
                        const u64 dump_ns =
                            armTicksToNs(armGetSystemTick() - tick0);
                        std::snprintf(line, sizeof(line),
                                      "  GPU-pool HIGH-SMMU dump (v50): hits=%u hi_hits=%u hi_wins=%u segs=%u batches=%u words=%u "
                                      "st1=%u stX=%u blind-f=%u secs=%.1f (%.0f reads/s, fast=%u, cursor=0x%06x)\n",
                                      hit_count, hi_hit_count, hi_win_count, seg_count, batch_id, word_total,
                                      st1_total, st_other, blind_total,
                                      static_cast<double>(dump_ns) / 1e9,
                                      static_cast<double>(total_reads) * 1e9 /
                                          static_cast<double>(dump_ns ? dump_ns : 1ULL),
                                      use_fast ? 1u : 0u, g_dense_cursor);
                        append(line);
                        if (!method_hung) {
                            append("  GPU-pool full-reach dump complete\n");
                            external_read_ok = true;
                        }
                    } else if (gate_opened && mode == 22) {
                        // v51 FECS-D22: carveout coarse map. Single-word method
                        // 0x67 reads at 4 KiB stride across the whole carveout
                        // [0x0082000000..0x0083400000). Coarse spacing is proven
                        // safe in carveout (v48 Phase A swept it coarsely); dense
                        // word-by-word reads freeze in WPR2 blocks, so never read
                        // two words of the same page. Text is flushed every 512
                        // pages so a stall still leaves the partial map behind.
                        std::snprintf(line, sizeof(line),
                                      "  [fecs-d22] carveout coarse map 0x0082000000..0x0083400000 @4 KiB (single-word)\n");
                        append(line);
                        port.setVerbose(false);
                        bool fast = false;
                        const u32 kPrefillIdx22 = (kReadLocalAddr - kIndexBaseAddr) / 4u;
                        if (storeIndexWithErrorPath(port, kPrefillIdx22, append,
                                                    "arm D[0xe4c] for fast prefill", true)) {
                            const u32 c1 = 0x4e56524du; // 'NVRM' marker word
                            u32 chk1 = 0, chk2 = 0;
                            // read via local lambda (slow or fast path)
                            auto readOne22 = [&](u64 pa) -> u32 {
                                const bool prefill_ok = fast
                                    ? writeDmemVia2fFast(port, kReadScratchPrefill)
                                    : writeDmemVia2f(port, kReadLocalAddr,
                                                     kReadScratchPrefill, append,
                                                     "d22 prefill", true);
                                if (!prefill_ok) {
                                    method_hung = true;
                                    port.setVerbose(true);
                                    append("    d22 prefill failed; FECS not responding — REBOOT REQUIRED\n");
                                    return 0;
                                }
                                port.write(kFecsMailbox4,
                                           static_cast<u32>(pa & 0xffffffffu),
                                           "MAILBOX4 = d22 addr low32");
                                port.write(kFecsMailbox1, kMailboxSentinel,
                                           "MAILBOX1 = d22 sentinel");
                                port.write(kFecsMailbox0, 0u,
                                           "MAILBOX0 = 0 before method 0x67");
                                port.write(kFecsMethodData,
                                           0xC0000000u |
                                               static_cast<u32>((pa >> 32) & 0xffu),
                                           "METHOD_DATA 0x67 arg (sel=3, hi8)");
                                port.write(kFecsMethodPush, kMethodIdExtRead,
                                           "METHOD_PUSH method 0x67");
                                u32 st = 0, tr = 0;
                                const bool seen = fast
                                    ? pollRegChangedFast(port, kFecsMailbox0, 0u, &st, &tr)
                                    : pollRegChanged(port, kFecsMailbox0, 0u, &st, &tr);
                                if (!seen) {
                                    method_hung = true;
                                    port.setVerbose(true);
                                    std::snprintf(line, sizeof(line),
                                                  "    d22[0x%010llx] 0x67 status timeout — REBOOT REQUIRED\n",
                                                  static_cast<unsigned long long>(pa));
                                    append(line);
                                    return 0;
                                }
                                return port.read(kFecsMailbox1, "MAILBOX1 d22 result");
                            };
                            // self-test on the proven 'NVRM' word at 0x0083090000
                            chk1 = readOne22(0x0083090000ULL);
                            if (!method_hung)
                                chk2 = readOne22(0x0083090000ULL);
                            fast = !method_hung && chk1 == c1 && chk2 == c1;
                            std::snprintf(line, sizeof(line),
                                          "  [fecs-d22] self-test 0x0083090000: 0x%08x / 0x%08x -> %s\n",
                                          chk1, chk2, fast ? "FAST OK" : "FALLBACK SLOW");
                            append(line);
                            if (!method_hung) {
                                constexpr u64 kCarveoutBase = 0x0082000000ULL;
                                constexpr u64 kCarveoutEnd = 0x0083400000ULL;
                                constexpr u32 kPages = (kCarveoutEnd - kCarveoutBase) / 0x1000u; // 5120
                                static char bmp[kPages + 1];
                                u32 n_blind = 0, n_zero = 0, n_data = 0;
                                u64 tick22 = armGetSystemTick();
                                u32 idx = 0;
                                static char nzlist[96 * 48]; // compact nonzero page log
                                size_t nz_pos = 0;
                                nzlist[0] = '\0';
                                u32 nz_count = 0;
                                for (idx = 0; idx < kPages && !method_hung; idx++) {
                                    const u64 pa = kCarveoutBase +
                                                   static_cast<u64>(idx) * 0x1000u;
                                    const u32 v = readOne22(pa);
                                    if (method_hung)
                                        break;
                                    char c;
                                    if (v == 0xffffffffu) { c = 'f'; n_blind++; }
                                    else if (v == 0u) { c = '0'; n_zero++; }
                                    else {
                                        c = 'D'; n_data++;
                                        if (nz_count < 96 && nz_pos + 48 < sizeof(nzlist)) {
                                            nz_pos += static_cast<size_t>(std::snprintf(
                                                nzlist + nz_pos, sizeof(nzlist) - nz_pos,
                                                "    D[0x%010llx] = 0x%08x\n",
                                                static_cast<unsigned long long>(pa), v));
                                            nz_count++;
                                        }
                                    }
                                    bmp[idx] = c;
                                    if ((idx & 0x3ffu) == 0x3ffu) {
                                        std::snprintf(line, sizeof(line),
                                                      "  [fecs-d22] progress %u/%u pages (f=%u 0=%u D=%u) last=0x%010llx\n",
                                                      idx + 1u, kPages, n_blind, n_zero, n_data,
                                                      static_cast<unsigned long long>(pa));
                                        append(line);
                                        if (nzlist[0] != '\0')
                                            append(nzlist);
                                        nvgpuAuditPublishSnapshotChunked(idx + 1u);
                                        nzlist[0] = '\0';
                                        nz_pos = 0;
                                    }
                                }
                                if (!method_hung) {
                                    bmp[kPages] = '\0';
                                    const u64 ns22 = armTicksToNs(armGetSystemTick() - tick22);
                                    std::snprintf(line, sizeof(line),
                                                  "  [fecs-d22] carveout map done: pages=%u blind(f)=%u zero=%u data=%u (%.2fs)\n",
                                                  kPages, n_blind, n_zero, n_data,
                                                  static_cast<double>(ns22) / 1e9);
                                    append(line);
                                    append(bmp);
                                    append("\n");
                                    append("  [fecs-d22] bitmap legend: f=blind(0xffffffff) 0=readable-zero D=readable-nonzero, "
                                           "1 char per 4 KiB page ascending PA\n");
                                    if (nzlist[0] != '\0')
                                        append(nzlist);
                                    append("  [fecs-d22] carveout coarse map complete\n");
                                    external_read_ok = true;
                                }
                            }
                        }
                        port.setVerbose(true);
                    } else if (gate_opened && mode == 23) {
                        // v52 FECS-D23: carveout DENSE block dump, one 64 KiB
                        // block per run. cursor = 64 KiB PFN via argv (0 ->
                        // 0x00830a). Dense consecutive reads are ONLY allowed
                        // outside the WPR head [0x008200..0x008206) — the
                        // launcher loop must never point the cursor there.
                        // Output is a standard 0x5a000000|PFN segment frame,
                        // 100% decode_gpupool.py compatible.
                        port.setVerbose(false);
                        bool fast23 = false;
                        const u32 kPrefillIdx23 = (kReadLocalAddr - kIndexBaseAddr) / 4u;
                        auto readOne23 = [&](u64 pa) -> u32 {
                            const bool prefill_ok = fast23
                                ? writeDmemVia2fFast(port, kReadScratchPrefill)
                                : writeDmemVia2f(port, kReadLocalAddr,
                                                 kReadScratchPrefill, append,
                                                 "d23 prefill", false);
                            if (!prefill_ok) {
                                method_hung = true;
                                port.setVerbose(true);
                                append("    d23 prefill failed; FECS not responding — REBOOT REQUIRED\n");
                                return 0;
                            }
                            port.write(kFecsMailbox4,
                                       static_cast<u32>(pa & 0xffffffffu),
                                       "MAILBOX4 = d23 addr low32");
                            port.write(kFecsMailbox1, kMailboxSentinel,
                                       "MAILBOX1 = d23 sentinel");
                            port.write(kFecsMailbox0, 0u,
                                       "MAILBOX0 = 0 before method 0x67");
                            port.write(kFecsMethodData,
                                       0xC0000000u |
                                           static_cast<u32>((pa >> 32) & 0xffu),
                                       "METHOD_DATA 0x67 arg (sel=3, hi8)");
                            port.write(kFecsMethodPush, kMethodIdExtRead,
                                       "METHOD_PUSH method 0x67");
                            u32 st = 0, tr = 0;
                            const bool seen = fast23
                                ? pollRegChangedFast(port, kFecsMailbox0, 0u, &st, &tr)
                                : pollRegChanged(port, kFecsMailbox0, 0u, &st, &tr);
                            if (!seen) {
                                method_hung = true;
                                port.setVerbose(true);
                                std::snprintf(line, sizeof(line),
                                              "    d23[0x%010llx] 0x67 status timeout — REBOOT REQUIRED\n",
                                              static_cast<unsigned long long>(pa));
                                append(line);
                                return 0;
                            }
                            return port.read(kFecsMailbox1, "MAILBOX1 d23 result");
                        };
                        u32 pfn23 = g_dense_cursor ? g_dense_cursor : 0x00830au;
                        std::snprintf(line, sizeof(line),
                                      "  [fecs-d23] dense block dump pfn=0x%06x (0x%010llx)\n",
                                      pfn23, static_cast<unsigned long long>((u64)pfn23 << 16));
                        append(line);
                        if (pfn23 >= 0x008200u && pfn23 < 0x008206u) {
                            append("  [fecs-d23] REFUSED: dense reads of the WPR head [0x008200..0x008206) freeze the console\n");
                        } else if (storeIndexWithErrorPath(port, kPrefillIdx23, append,
                                                           "arm D[0xe4c] for fast prefill", false)) {
                            const u32 c1 = 0x4e56524du;
                            u32 chk1 = readOne23(0x0083090000ULL);
                            if (!method_hung) {
                                const u32 chk2 = readOne23(0x0083090000ULL);
                                fast23 = chk1 == c1 && chk2 == c1;
                            }
                            std::snprintf(line, sizeof(line),
                                          "  [fecs-d23] self-test: 0x%08x -> %s\n",
                                          chk1, fast23 ? "FAST OK" : "FALLBACK SLOW");
                            append(line);
                            if (!method_hung) {
                                static u32 seg23[0x4001];
                                u32 n = 0, nz23 = 0, blind23 = 0;
                                const u64 base23 = static_cast<u64>(pfn23) << 16;
                                for (; n < 0x4000u && !method_hung; n++) {
                                    const u32 v = readOne23(base23 + static_cast<u64>(n) * 4ULL);
                                    if (method_hung)
                                        break;
                                    if (v == 0xffffffffu)
                                        blind23++;
                                    else if (v != 0u)
                                        nz23++;
                                    seg23[n + 1u] = v;
                                }
                                if (!method_hung) {
                                    seg23[0] = 0x5a000000u | (pfn23 & 0x00ffffffu);
                                    nvgpuAuditPublishRaw(seg23, sizeof(seg23), 1u);
                                    std::snprintf(line, sizeof(line),
                                                  "  [carveout-dense] pfn=0x%06x next=0x%06x nz=%u blind=%u\n",
                                                  pfn23, pfn23 + 1u, nz23, blind23);
                                    append(line);
                                    external_read_ok = true;
                                }
                            }
                        }
                        port.setVerbose(true);
                    } else if (gate_opened && mode == 24) {
                        // v52 FECS-D24: WPR2-head content sampler. For every
                        // 4 KiB page in [0x0082000000..0x0082060000), read 32
                        // words at 128 B stride (sparse — no consecutive reads,
                        // the proven-safe pattern). Text: one line per page.
                        port.setVerbose(false);
                        bool fast24 = false;
                        const u32 kPrefillIdx24 = (kReadLocalAddr - kIndexBaseAddr) / 4u;
                        auto readOne24 = [&](u64 pa) -> u32 {
                            const bool prefill_ok = fast24
                                ? writeDmemVia2fFast(port, kReadScratchPrefill)
                                : writeDmemVia2f(port, kReadLocalAddr,
                                                 kReadScratchPrefill, append,
                                                 "d24 prefill", false);
                            if (!prefill_ok) {
                                method_hung = true;
                                port.setVerbose(true);
                                append("    d24 prefill failed; FECS not responding — REBOOT REQUIRED\n");
                                return 0;
                            }
                            port.write(kFecsMailbox4,
                                       static_cast<u32>(pa & 0xffffffffu),
                                       "MAILBOX4 = d24 addr low32");
                            port.write(kFecsMailbox1, kMailboxSentinel,
                                       "MAILBOX1 = d24 sentinel");
                            port.write(kFecsMailbox0, 0u,
                                       "MAILBOX0 = 0 before method 0x67");
                            port.write(kFecsMethodData,
                                       0xC0000000u |
                                           static_cast<u32>((pa >> 32) & 0xffu),
                                       "METHOD_DATA 0x67 arg (sel=3, hi8)");
                            port.write(kFecsMethodPush, kMethodIdExtRead,
                                       "METHOD_PUSH method 0x67");
                            u32 st = 0, tr = 0;
                            const bool seen = fast24
                                ? pollRegChangedFast(port, kFecsMailbox0, 0u, &st, &tr)
                                : pollRegChanged(port, kFecsMailbox0, 0u, &st, &tr);
                            if (!seen) {
                                method_hung = true;
                                port.setVerbose(true);
                                std::snprintf(line, sizeof(line),
                                              "    d24[0x%010llx] 0x67 status timeout — REBOOT REQUIRED\n",
                                              static_cast<unsigned long long>(pa));
                                append(line);
                                return 0;
                            }
                            return port.read(kFecsMailbox1, "MAILBOX1 d24 result");
                        };
                        if (storeIndexWithErrorPath(port, kPrefillIdx24, append,
                                                    "arm D[0xe4c] for fast prefill", false)) {
                            u32 chk1 = readOne24(0x0083090000ULL);
                            if (!method_hung) {
                                const u32 chk2 = readOne24(0x0083090000ULL);
                                fast24 = chk1 == 0x4e56524du && chk2 == 0x4e56524du;
                            }
                            std::snprintf(line, sizeof(line),
                                          "  [fecs-d24] self-test: 0x%08x -> %s\n",
                                          chk1, fast24 ? "FAST OK" : "FALLBACK SLOW");
                            append(line);
                            if (!method_hung) {
                                constexpr u64 kHeadBase = 0x0082000000ULL;
                                constexpr u64 kHeadEnd = 0x0082060000ULL;
                                u32 pages24 = 0, words24 = 0;
                                for (u64 pa = kHeadBase; pa < kHeadEnd && !method_hung;
                                     pa += 0x1000u) {
                                    std::snprintf(line, sizeof(line), "  d24 0x%010llx:",
                                                  static_cast<unsigned long long>(pa));
                                    for (u32 k = 0; k < 32u && !method_hung; k++) {
                                        const u32 v = readOne24(pa +
                                            static_cast<u64>(k) * 0x80u);
                                        if (method_hung)
                                            break;
                                        std::snprintf(line + std::strlen(line),
                                                      sizeof(line) - std::strlen(line),
                                                      " %08x", v);
                                        words24++;
                                    }
                                    if (!method_hung) {
                                        std::snprintf(line + std::strlen(line),
                                                      sizeof(line) - std::strlen(line),
                                                      "\n");
                                        append(line);
                                        pages24++;
                                    }
                                }
                                if (!method_hung) {
                                    std::snprintf(line, sizeof(line),
                                                  "  [fecs-d24] head sample done: pages=%u words=%u (128 B stride)\n",
                                                  pages24, words24);
                                    append(line);
                                    external_read_ok = true;
                                }
                            }
                        }
                        port.setVerbose(true);
                    } else if (gate_opened) {
                        for (size_t i = 0; i < case_count; i++) {
                            const ExtReadCase& tc = cases[i];
                            // Prefill D[0x900] with a sentinel so a completed load
                            // is distinguishable from a silent no-op return.
                            const bool prefill_ok =
                                writeDmemVia2f(port, kReadLocalAddr, kReadScratchPrefill,
                                               append, "prefill D[0x900] sentinel");
                            if (!prefill_ok) {
                                method_hung = true;
                                append("    prefill D[0x900] failed; FECS not responding — aborting\n");
                                break;
                            }
                            port.write(kFecsMailbox4, tc.addr_low32, "MAILBOX4 = external addr low32");
                            port.write(kFecsMailbox1, kMailboxSentinel, "MAILBOX1 = result sentinel");
                            port.write(kFecsMailbox0, 0u, "MAILBOX0 = 0 before method 0x67");
                            port.write(kFecsMethodData, tc.method_arg, "METHOD_DATA method 0x67 arg");
                            port.write(kFecsMethodPush, kMethodIdExtRead, "METHOD_PUSH method 0x67");

                            u32 status = 0, status_tries = 0;
                            const bool status_seen =
                                pollRegChanged(port, kFecsMailbox0, 0u, &status, &status_tries);
                            const u32 result = port.read(kFecsMailbox1, "MAILBOX1 result");
                            const bool changed = status_seen && (status == 1u) &&
                                                 (result != kReadScratchPrefill);
                            const bool expected_match = tc.has_expected && changed &&
                                                        (result == tc.expected);
                            char exp_str[24];
                            if (tc.has_expected) {
                                std::snprintf(exp_str, sizeof(exp_str), "0x%08x", tc.expected);
                            } else {
                                std::snprintf(exp_str, sizeof(exp_str), "any(!sentinel)");
                            }
                            std::snprintf(line, sizeof(line),
                                          "  case[%u] %s: arg=0x%08x pa=0x%02x%08x status=0x%08x(tries=%u/%u) result=0x%08x expected=%s %s\n",
                                          static_cast<unsigned>(i), tc.name, tc.method_arg,
                                          tc.method_arg & 0xffu, tc.addr_low32, status,
                                          status_tries, kPollTries, result, exp_str,
                                          expected_match ? "MATCH" :
                                          (changed ? "VALUE-CHANGED" : "MISMATCH/SENTINEL"));
                            append(line);
                            if (status_seen && status == 2u) {
                                append("    method 0x67 gate returned status 2 (D[0xdec]==0 or D[0x200]!=0); no external load attempted\n");
                            } else if (!status_seen) {
                                append("    method 0x67 status timeout (MAILBOX0 stayed 0)\n");
                            } else if (!changed) {
                                append("    status 1 but D[0x900] still equals prefill sentinel; load was a no-op\n");
                            }
                            last_status = status;
                            last_result = result;
                            if (!status_seen) {
                                method_hung = true;
                                append("    FECS did not complete method 0x67 (stalled in xdld/xdwait?); post-hang diagnostics follow — REBOOT REQUIRED\n");
                                port.read(kFecsCpuctl, "FECS CPUCTL post-hang");
                                port.read(kFecsTracePc, "FECS TRACEPC post-hang");
                                port.read(kFecsXferStatus, "FECS XFER_STATUS post-hang");
                                port.read(kFecsCtxSignal, "FECS CTXCTL SIGNAL post-hang");
                                port.read(kFecsMemBase, "FECS MEMIF MEM_BASE post-hang");
                                port.read(kFecsMemTarget, "FECS MEMIF MEM_TARGET post-hang");
                                port.read(kFecsMemA38, "FECS MEMIF +0xa38 post-hang");
                                port.read(kFecsMemA3c, "FECS MEMIF +0xa3c post-hang");
                                port.read(kFecsMemArbPtr, "FECS MEMIF ARB_CTX_PTR post-hang");
                                port.read(kFecsMemArbCmd, "FECS MEMIF ARB_CTX_CMD post-hang");
                                port.read(kFecsCurrentCtx, "FECS CURRENT_CTX post-hang");
                                port.read(kFecsNewCtx, "FECS NEW_CTX post-hang");
                                logGpuMmuPgraphSnapshot(port, "post-hang", append);
                                break;
                            }
                            if (tc.has_expected) {
                                expected_checked++;
                                if (expected_match) {
                                    expected_matched++;
                                    matched_case = i;
                                    matched_value = result;
                                }
                            } else if (changed && expected_matched == 0) {
                                matched_case = i;
                                matched_value = result;
                            }
                        }

                        external_read_ok = !method_hung &&
                            ((expected_checked > 0 && expected_matched == expected_checked) ||
                             (expected_checked == 0 && last_status == 1u &&
                              last_result != kReadScratchPrefill));

                        if (method_hung) {
                            append("  external read result: HUNG (method 0x67 never returned; FECS likely stalled in xdld/xdwait; reboot)\n");
                        } else if (external_read_ok) {
                            std::snprintf(line, sizeof(line),
                                          "  external read result: ALL EXPECTED MATCHED (%u/%u, last match case[%u] value=0x%08x)\n",
                                          static_cast<unsigned>(expected_matched),
                                          static_cast<unsigned>(expected_checked),
                                          static_cast<unsigned>(matched_case), matched_value);
                            append(line);
                        } else {
                            std::snprintf(line, sizeof(line),
                                          "  external read result: INCOMPLETE/MISMATCH (expected matched=%u/%u, last status=0x%08x result=0x%08x)\n",
                                          static_cast<unsigned>(expected_matched),
                                          static_cast<unsigned>(expected_checked),
                                          last_status, last_result);
                            append(line);
                        }
                    }

                    if (gate_opened && !method_hung) {
                            const u32 mmu_fault_post = port.read(kPfbMmuFaultStatus, "PFB MMU_FAULT_STATUS post-read");
                            const u32 mb_post = port.read(kFecsMemBase, "FECS MEMIF MEM_BASE post-read");
                            const u32 mt_post = port.read(kFecsMemTarget, "FECS MEMIF MEM_TARGET post-read");
                            const u32 a38_post = port.read(kFecsMemA38, "FECS MEMIF +0xa38 post-read");
                            const u32 a3c_post = port.read(kFecsMemA3c, "FECS MEMIF +0xa3c post-read");
                            u32 mt_final = mt_post;
                            if (mt_post != mem_target) {
                                port.write(kFecsMemTarget, mem_target, "FECS MEMIF MEM_TARGET restore initial");
                                mt_final = port.read(kFecsMemTarget, "FECS MEMIF MEM_TARGET restore readback");
                            }
                            mem_target_restored = (mt_final == mem_target);
                            std::snprintf(line, sizeof(line),
                                          "  post-read state: mmu_fault=0x%08x mem_base=0x%08x a38=0x%08x a3c=0x%08x mem_target=0x%08x->0x%08x(want 0x%08x) %s\n",
                                          mmu_fault_post, mb_post, a38_post, a3c_post,
                                          mt_post, mt_final, mem_target,
                                          mem_target_restored ? "OK" : "MISMATCH");
                            append(line);
                        }

                    if (!method_hung) {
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
                            port.write(kFecsMailbox4, cases[0].addr_low32, "MAILBOX4 = addr for gate check");
                            port.write(kFecsMailbox1, kMailboxSentinel, "MAILBOX1 = sentinel for gate check");
                            port.write(kFecsMailbox0, 0u, "MAILBOX0 = 0 before method 0x67 gate check");
                            port.write(kFecsMethodData, cases[0].method_arg, "METHOD_DATA method 0x67 arg for gate check");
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

                        // Restore D[0x200] = 1 and verify the key is rejected again.
                        gate_flag_restored = writeDmemVia2f(port, kGateFlagAddr, kGateFlagRestore,
                                                            append, "restore D[0x200]=1");
                        if (gate_flag_restored) {
                            port.write(kFecsMailbox0, 0u, "MAILBOX0 = 0 before restored-flag check");
                            port.write(kFecsMethodData, kGateEnableArg, "METHOD_DATA gate key restored check");
                            port.write(kFecsMethodPush, kMethodIdGate, "METHOD_PUSH method 0x68 restored check");
                            u32 rf_status = 0, rf_tries = 0;
                            const bool rf_seen = pollRegChanged(port, kFecsMailbox0, 0u, &rf_status,
                                                                &rf_tries);
                            gate_flag_restore_verified = rf_seen && (rf_status == 2u);
                            std::snprintf(line, sizeof(line),
                                          "  post-restore method 0x68 key check: status=0x%08x(tries=%u/%u) %s\n",
                                          rf_status, rf_tries, kPollTries,
                                          gate_flag_restore_verified ? "OK (status 2, D[0x200]=1)" : "FAIL");
                            append(line);
                        }
                    } else {
                        append("  method 0x67 stalled FECS; skipping gate close and D[0x200] restore (FECS reset via reboot required)\n");
                    }
                }
            } else {
                append("  mailbox self-test or liveness ping failed; method 0x68/0x67 skipped\n");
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
        std::snprintf(line, sizeof(line), "  mode %u skipped: prerequisite failed\n", mode);
        append(line);
    } else {
        std::snprintf(line, sizeof(line),
                      "  mode %u skipped: HOST_INT_STATUS initially nonzero\n", mode);
        append(line);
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
    const bool gate_flag_ok =
        gate_flag_cleared && gate_flag_restored && gate_flag_restore_verified;
    const bool overall_ok =
        preflight_ok && int_masked && mailbox_selftest_ok && host_int_set_clear_ok &&
        gate_flag_ok && gate_opened && external_read_ok && mem_target_restored &&
        gate_restore_ok && mailbox_restored && enable_restored && status_clean;
    std::snprintf(line, sizeof(line),
                  "  [FECS SUMMARY mode=%u]\n"
                  "    preflight=%s\n"
                  "    host_int_mask=%s\n"
                  "    mailbox_write_selftest=%s\n"
                  "    host_int_set_clear=%s\n"
                  "    gate_flag_D200_clear=%s\n"
                  "    method_0x68_gate_enable=%s\n"
                  "    method_0x67_external_read=%s\n"
                  "    mem_target_restore=%s\n"
                  "    gate_disable_restore=%s\n"
                  "    gate_flag_D200_restore=%s\n"
                  "    mailbox_restore=%s\n"
                  "    host_int_enable_restore=%s\n"
                  "    host_int_status_clean=%s\n"
                  "  FECS RESULT: %s\n",
                  mode,
                  preflight_ok ? "OK" : "FAIL",
                  checkWord(enable_written, int_masked),
                  checkWord(int_masked, mailbox_selftest_ok),
                  checkWord(int_masked, host_int_set_clear_ok),
                  checkWord(host_int_set_clear_ok, gate_flag_cleared),
                  checkWord(gate_attempted, gate_opened),
                  checkWord(gate_opened, external_read_ok),
                  checkWord(gate_opened && !method_hung, mem_target_restored),
                  checkWord(gate_attempted, gate_restore_ok),
                  checkWord(gate_flag_cleared, gate_flag_restored && gate_flag_restore_verified),
                  mailbox_restored ? "OK" : "FAIL",
                  checkWord(enable_written, enable_restored),
                  status_clean ? "OK" : "FAIL",
                  overall_ok ? "OK" : "NOT OK");
    append(line);
}

} // namespace nvgpu_audit
