// SPDX-License-Identifier: GPL-2.0-only
// Shared FECS BAR0 register addresses and MMIO helpers for the gated probes.
#pragma once

#include "fecs_audit.hpp"

#include <cstdint>
#include <cstdio>

namespace nvgpu_audit {
namespace fecs {

constexpr u32 kPfbMmuInvalidPdb = 0x00100cb8u;
constexpr u32 kPfbMmuFaultAddrLo = 0x00100e4cu;
constexpr u32 kPfbMmuFaultAddrHi = 0x00100e54u;
constexpr u32 kPfbMmuFaultStatus = 0x00100e60u;
constexpr u32 kPfbWpr1fa800 = 0x001fa800u;
constexpr u32 kPfbWpr1fa804 = 0x001fa804u;
constexpr u32 kPfbWpr1fa814 = 0x001fa814u;
constexpr u32 kPfbWpr1fa818 = 0x001fa818u;
constexpr u32 kPfbWpr1fa81c = 0x001fa81cu;
constexpr u32 kPfbWpr1fa820 = 0x001fa820u;
constexpr u32 kPfbWpr1fa824 = 0x001fa824u;
constexpr u32 kPfbWpr1fa828 = 0x001fa828u;
constexpr u32 kPfbWpr1fa82c = 0x001fa82cu;
constexpr u32 kPfbWpr1fa830 = 0x001fa830u;
constexpr u32 kPfbWpr1fa840 = 0x001fa840u;
constexpr u32 kPfbWpr1fa844 = 0x001fa844u;
constexpr u32 kPfbWpr1fa848 = 0x001fa848u;
constexpr u32 kPfbWpr1fa854 = 0x001fa854u;
constexpr u32 kPfbWpr1fa864 = 0x001fa864u;
constexpr u32 kPgraphStatus1 = 0x00400704u;
constexpr u32 kPgraphFeGoIdleTimeout = 0x00404154u;

constexpr u32 kFecsHwcfg2 = 0x0004090f4u;
constexpr u32 kFecsCpuctl = 0x000409100u;
constexpr u32 kFecsHwcfg = 0x000409108u;
constexpr u32 kFecsTracePc = 0x00040914cu;
constexpr u32 kFecsDmemc0 = 0x0004091c0u;
constexpr u32 kFecsDmemd0 = 0x0004091c4u;
constexpr u32 kFecsDmactl = 0x00040910cu;
constexpr u32 kFecsDmatrfBase = 0x000409110u;
constexpr u32 kFecsDmatrfMoffs = 0x000409114u;
constexpr u32 kFecsDmatrfCmd = 0x000409118u;
constexpr u32 kFecsDmatrfFboffs = 0x00040911cu;
constexpr u32 kFecsXferStatus = 0x000409120u;
constexpr u32 kFecsDmatrfBase1 = 0x000409128u;
constexpr u32 kFecsSctl = 0x000409240u;
constexpr u32 kFecsImemPlm = 0x000409280u;
constexpr u32 kFecsDmemPlm = 0x000409284u;
constexpr u32 kFecsMethodData = 0x000409500u;
constexpr u32 kFecsMethodPush = 0x000409504u;
constexpr u32 kFecsMemBase = 0x000409a04u;
constexpr u32 kFecsMemArbPtr = 0x000409a0cu;
constexpr u32 kFecsMemArbCmd = 0x000409a10u;
constexpr u32 kFecsMemTarget = 0x000409a20u;
constexpr u32 kFecsMemArbAdr = 0x000409a24u;
constexpr u32 kFecsMemA2c = 0x000409a2cu;
constexpr u32 kFecsMemA38 = 0x000409a38u;
constexpr u32 kFecsMemA3c = 0x000409a3cu;
constexpr u32 kFecsIntr = 0x000409008u;
constexpr u32 kFecsIntrEn = 0x000409018u;
constexpr u32 kFecsCtxSignal = 0x000409400u;
constexpr u32 kFecsFs = 0x000409604u;
constexpr u32 kFecsStatus614 = 0x000409614u;
constexpr u32 kFecsStatus67c = 0x00040967cu;
constexpr u32 kFecsStatus68c = 0x00040968cu;
constexpr u32 kFecsCurrentCtx = 0x000409b00u;
constexpr u32 kFecsNewCtx = 0x000409b04u;
constexpr u32 kFecsMailbox0 = 0x000409800u;
constexpr u32 kFecsMailbox1 = 0x000409804u;
constexpr u32 kFecsMailbox2 = 0x000409808u;
constexpr u32 kFecsMailbox4 = 0x000409810u;
constexpr u32 kFecsMailbox6 = 0x000409818u;
constexpr u32 kFecsTrace860 = 0x000409860u;
constexpr u32 kFecsHostIntStatus = 0x000409c18u;
constexpr u32 kFecsHostIntSet = 0x000409c1cu;
constexpr u32 kFecsHostIntClear = 0x000409c20u;
constexpr u32 kFecsHostIntEnable = 0x000409c24u;

constexpr u32 kDmemAddrMask = 0x00fffffcu;
constexpr u32 kDmemcAincw = 1u << 24;
constexpr u32 kDmemcAincr = 1u << 25;

constexpr u32 kBuildStampWord0 = 0x20626546u; // "Feb "
constexpr u32 kBuildStampWord1 = 0x32203331u; // "13 2"
constexpr u32 kScratchAddr = 0x15f8u;
constexpr u32 kIndexRegAddr = 0xe4cu;
constexpr u32 kIndexBaseAddr = 0xe48u;
constexpr u32 kScratchIndex = (kScratchAddr - kIndexBaseAddr) / 4u; // 0x1ec
constexpr u32 kDirectPattern = 0x5a5aa5a5u;
constexpr u32 kMethodPattern = 0xa5a55a5au;
constexpr u32 kMethodIdPing = 0x15u;
constexpr u32 kMethodIdWrite = 0x2fu;
constexpr u32 kMethodIdStoreIndex = 0x2eu;
constexpr u32 kMethodIdFlagWrite = 0x8au; // D[0xd84] = 0 or 1
constexpr u32 kMethodIdFlagRead = 0x8bu;  // mailbox2 = D[0xd84]
constexpr u32 kMethodIdCtxCommit = 0x10000u; // ctxsw commit: CURRENT_CTX <- NEW_CTX (dispatch 0x328e->0x354b->0x4075)
constexpr u32 kOracleAddr = 0xd84u;
// (u32)(0xd84 - 0xe48) = 0xffffff3c, /4 = 0x3fffffcf; *4 + 0xe48 wraps mod 2^32 to 0xd84.
constexpr u32 kOracleWrapIndex = (kOracleAddr - kIndexBaseAddr) / 4u;
constexpr u32 kOraclePattern = 0x12345678u;
constexpr u32 kMailboxSentinel = 0xdeadbeefu;
constexpr u32 kExternalTestAddr = 0x082000184u;
constexpr u32 kExternalTestExpected = 0xe17cb072u;
// Writing HOST_INT_ENABLE=0 clears the writable low bits but bits 21/22 stay
// hardwired (observed readback 0x00600000); bit0 is therefore cleared.
constexpr u32 kFecsHostEnableWritableMask = 0x001fffffu;
constexpr u32 kPollTries = 100u;

// GPU BAR0 writes are posted; nvservices itself follows every GPU register
// write with "dsb st". Use dsb sy for ordering and completion.
inline void mmioBarrier() {
    __asm__ volatile("dsb sy" ::: "memory");
}

struct Port {
    volatile u32* bar0;
    AppendFn append;
    mutable bool verbose = true;

    void setVerbose(bool enabled) const { verbose = enabled; }

    void logOp(char dir, u32 off, u32 value, const char* note) const {
        if (!verbose)
            return;
        char line[192];
        std::snprintf(line, sizeof(line),
                      "    reg %c +0x%06x = 0x%08x  %s\n",
                      dir, off, value, note);
        append(line);
    }

    u32 read(u32 off, const char* note) const {
        const u32 value = bar0[off / 4];
        mmioBarrier();
        logOp('R', off, value, note);
        return value;
    }

    u32 readRaw(u32 off) const {
        const u32 value = bar0[off / 4];
        mmioBarrier();
        return value;
    }

    void write(u32 off, u32 value, const char* note) const {
        bar0[off / 4] = value;
        mmioBarrier();
        logOp('W', off, value, note);
    }

    u32 dmemReadRaw(u32 addr, u32 flags) const {
        bar0[kFecsDmemc0 / 4] = (addr & kDmemAddrMask) | flags;
        mmioBarrier();
        const u32 value = bar0[kFecsDmemd0 / 4];
        mmioBarrier();
        return value;
    }

    void dmemWriteRaw(u32 addr, u32 value) const {
        bar0[kFecsDmemc0 / 4] = (addr & kDmemAddrMask) | kDmemcAincw;
        mmioBarrier();
        bar0[kFecsDmemd0 / 4] = value;
        mmioBarrier();
    }

    u32 dmemRead(u32 addr, u32 flags, const char* note) const {
        const u32 sel = (addr & kDmemAddrMask) | flags;
        bar0[kFecsDmemc0 / 4] = sel;
        mmioBarrier();
        char label[96];
        std::snprintf(label, sizeof(label), "DMEMC sel D[0x%04x] flags=0x%08x", addr, flags);
        logOp('W', kFecsDmemc0, sel, label);
        const u32 value = bar0[kFecsDmemd0 / 4];
        mmioBarrier();
        logOp('R', kFecsDmemd0, value, note);
        return value;
    }

    void dmemWrite(u32 addr, u32 value, const char* note) const {
        const u32 sel = (addr & kDmemAddrMask) | kDmemcAincw;
        bar0[kFecsDmemc0 / 4] = sel;
        mmioBarrier();
        char label[96];
        std::snprintf(label, sizeof(label), "DMEMC sel D[0x%04x] AINCW", addr);
        logOp('W', kFecsDmemc0, sel, label);
        bar0[kFecsDmemd0 / 4] = value;
        mmioBarrier();
        logOp('W', kFecsDmemd0, value, note);
    }
};

inline const char* checkWord(bool attempted, bool ok) {
    if (!attempted)
        return "NOT RUN";
    return ok ? "OK" : "FAIL";
}

inline bool pollReg(const Port& port, u32 off, u32 expected, u32* out_value, u32* out_tries) {
    for (u32 i = 1; i <= kPollTries; i++) {
        const u32 value = port.readRaw(off);
        if (value == expected) {
            *out_value = value;
            *out_tries = i;
            return true;
        }
        svcSleepThread(1000000ULL);
    }
    *out_value = port.readRaw(off);
    *out_tries = kPollTries;
    return false;
}

inline bool pollRegFast(const Port& port, u32 off, u32 expected, u32* out_value, u32* out_tries) {
    constexpr u32 kFastSpins = 4000u;
    for (u32 s = 1; s <= kFastSpins; s++) {
        const u32 value = port.readRaw(off);
        if (value == expected) {
            *out_value = value;
            *out_tries = 1u;
            return true;
        }
    }
    return pollReg(port, off, expected, out_value, out_tries);
}

inline bool pollRegChanged(const Port& port, u32 off, u32 sentinel, u32* out_value,
                           u32* out_tries) {
    for (u32 i = 1; i <= kPollTries; i++) {
        const u32 value = port.readRaw(off);
        if (value != sentinel) {
            *out_value = value;
            *out_tries = i;
            return true;
        }
        svcSleepThread(1000000ULL);
    }
    *out_value = port.readRaw(off);
    *out_tries = kPollTries;
    return false;
}

inline bool pollRegChangedFast(const Port& port, u32 off, u32 sentinel, u32* out_value,
                               u32* out_tries) {
    constexpr u32 kFastSpins = 4000u;
    for (u32 s = 1; s <= kFastSpins; s++) {
        const u32 value = port.readRaw(off);
        if (value != sentinel) {
            *out_value = value;
            *out_tries = 1u;
            return true;
        }
    }
    return pollRegChanged(port, off, sentinel, out_value, out_tries);
}

inline bool pollMailbox(const Port& port, u32 expected, u32* out_value, u32* out_tries) {
    return pollReg(port, kFecsMailbox0, expected, out_value, out_tries);
}

// Read-only snapshot of GA10F HUBMMU fault, WPR security, PGRAPH status, and
// FECS status registers proven referenced by stock nvservices / FECS ucode.
inline void logGpuMmuPgraphSnapshot(const Port& port, const char* phase, AppendFn append) {
    char hdr[128];
    std::snprintf(hdr, sizeof(hdr), "  [GA10F HUBMMU/WPR/PGRAPH snapshot (%s)]\n", phase);
    append(hdr);
    port.read(kPfbMmuFaultStatus, "PFB MMU_FAULT_STATUS");
    port.read(kPfbMmuFaultAddrLo, "PFB MMU_FAULT_100e4c");
    port.read(kPfbMmuFaultAddrHi, "PFB MMU_FAULT_100e54");
    port.read(kPfbWpr1fa800, "PFB WPR_1fa800");
    port.read(kPfbWpr1fa804, "PFB WPR_1fa804");
    port.read(kPfbWpr1fa814, "PFB WPR_ALLOW_READ (1fa814)");
    port.read(kPfbWpr1fa818, "PFB WPR_ALLOW_WRITE (1fa818)");
    port.read(kPfbWpr1fa81c, "PFB WPR1_ADDR_LO (1fa81c)");
    port.read(kPfbWpr1fa820, "PFB WPR1_ADDR_HI (1fa820)");
    port.read(kPfbWpr1fa824, "PFB WPR2_ADDR_LO (1fa824)");
    port.read(kPfbWpr1fa828, "PFB WPR2_ADDR_HI (1fa828)");
    port.read(kPfbWpr1fa82c, "PFB LOCK_ADDR_LO (1fa82c)");
    port.read(kPfbWpr1fa830, "PFB LOCK_ADDR_HI (1fa830)");
    port.read(kPfbWpr1fa840, "PFB WPR_1fa840");
    port.read(kPfbWpr1fa844, "PFB WPR_1fa844");
    port.read(kPfbWpr1fa848, "PFB WPR_1fa848");
    port.read(kPfbWpr1fa854, "PFB WPR_1fa854");
    port.read(kPfbWpr1fa864, "PFB WPR_1fa864");
    port.read(kPgraphStatus1, "PGRAPH STATUS_400704");
    port.read(kPgraphFeGoIdleTimeout, "PGRAPH FE_GO_IDLE_TIMEOUT");
    port.read(kFecsStatus614, "FECS STATUS_409614");
    port.read(kFecsStatus67c, "FECS STATUS_40967c");
    port.read(kFecsStatus68c, "FECS STATUS_40968c");
    port.read(kFecsMemArbAdr, "FECS MEMIF ARB_CTX_ADR");
}

// Reads D[0xd84] through method 0x8b (stores it into MAILBOX2). Used by modes
// 6-9 as the DMEM read oracle.
inline bool readD84(const Port& port, AppendFn append, const char* what, u32* out_value,
                    u32* out_tries) {
    port.write(kFecsMailbox2, kMailboxSentinel, "MAILBOX2 sentinel for 0x8b read D[0xd84]");
    port.write(kFecsMethodData, 0u, "METHOD_DATA arg=0 for 0x8b read");
    port.write(kFecsMethodPush, kMethodIdFlagRead, "METHOD_PUSH method 0x8b read D[0xd84]");
    const bool ok = pollRegChanged(port, kFecsMailbox2, kMailboxSentinel, out_value, out_tries);
    char line[320];
    std::snprintf(line, sizeof(line),
                  "  read D[0xd84] (%s): tries=%u/%u MAILBOX2=0x%08x %s\n",
                  what, *out_tries, kPollTries, *out_value, ok ? "OK" : "TIMEOUT");
    append(line);
    return ok;
}

// Restores D[0xd84] through method 0x8a (accepts only 0 or 1).
inline bool writeD84Flag(const Port& port, AppendFn append, u32 value, const char* what) {
    char label[128];
    std::snprintf(label, sizeof(label), "METHOD_DATA arg=0x%08x for 0x8a (%s)", value, what);
    port.write(kFecsMethodData, value, label);
    port.write(kFecsMethodPush, kMethodIdFlagWrite, "METHOD_PUSH method 0x8a set D[0xd84]");
    svcSleepThread(1000000ULL);
    u32 rb = 0, tries = 0;
    const bool read_ok = readD84(port, append, what, &rb, &tries);
    return read_ok && (rb == value);
}


// Writes D[address] through method 0x2e (index register D[0xe4c]) + method 0x2f.
// The 0x2e nonzero index enters the known error path (HOST_INT_STATUS bit0 +
// MAILBOX6=0x5f); the caller must have masked HOST_INT_ENABLE first. The probe
// polls and clears HOST_INT_STATUS, then pushes 0x2f and waits for MAILBOX0=1.
inline bool storeIndexWithErrorPath(const Port& port, u32 index, AppendFn append,
                                    const char* what, bool quiet = false) {
    char line[320];
    port.write(kFecsMailbox0, 0u, "MAILBOX0 clear for 0x2e index");
    if (port.readRaw(kFecsMailbox0) != 0u) {
        if (!quiet)
            append("  0x2e index skipped: MAILBOX0 did not clear\n");
        return false;
    }
    port.write(kFecsMethodData, index, "METHOD_DATA index");
    port.write(kFecsMethodPush, kMethodIdStoreIndex, "METHOD_PUSH method 0x2e index");
    u32 st = 0, tries = 0;
    bool seen = false;
    for (tries = 1; tries <= kPollTries; tries++) {
        st = port.readRaw(kFecsHostIntStatus);
        if ((st & 1u) != 0u) {
            seen = true;
            break;
        }
        svcSleepThread(1000000ULL);
    }
    if (!quiet) {
        std::snprintf(line, sizeof(line),
                      "  0x2e index (%s) error poll: tries=%u/%u status=0x%08x %s\n",
                      what, tries, kPollTries, st, seen ? "OK" : "TIMEOUT");
        append(line);
    }
    if (!seen)
        return false;
    port.write(kFecsHostIntClear, st, "HOST_INT_CLEAR 0x2e index status");
    bool cleared = false;
    for (u32 i = 1; i <= kPollTries; i++) {
        st = port.readRaw(kFecsHostIntStatus);
        if ((st & 1u) == 0u) {
            cleared = true;
            break;
        }
        svcSleepThread(1000000ULL);
    }
    if (!quiet) {
        std::snprintf(line, sizeof(line),
                      "  0x2e index (%s) clear: status=0x%08x %s\n",
                      what, st, cleared ? "OK" : "FAIL");
        append(line);
    }
    if (cleared)
        svcSleepThread(1000000ULL);
    return cleared;
}

inline bool writeDmemVia2f(const Port& port, u32 address, u32 value, AppendFn append,
                           const char* what, bool quiet = false) {
    char line[320];
    const u32 index = (address - kIndexBaseAddr) / 4u;
    if (!storeIndexWithErrorPath(port, index, append, what, quiet))
        return false;
    port.write(kFecsMailbox0, 0u, "MAILBOX0 clear for 0x2f write");
    if (port.readRaw(kFecsMailbox0) != 0u) {
        if (!quiet)
            append("  0x2f write skipped: MAILBOX0 did not clear\n");
        return false;
    }
    port.write(kFecsMethodData, value, "METHOD_DATA write value");
    port.write(kFecsMethodPush, kMethodIdWrite, "METHOD_PUSH method 0x2f write");
    u32 got = 0, tries = 0;
    const bool ok = pollMailbox(port, 1u, &got, &tries);
    if (!quiet) {
        std::snprintf(line, sizeof(line),
                      "  method 0x2f write (%s) D[0x%04x]=0x%08x idx=0x%08x: tries=%u/%u MAILBOX0=0x%08x %s\n",
                      what, address, value, index, tries, kPollTries, got, ok ? "OK" : "TIMEOUT");
        append(line);
    }
    return ok;
}

// Fast 0x2f write assuming D[0xe4c] was already set once by storeIndexWithErrorPath.
// Neither method 0x2f (0x33d9->0x340a) nor method 0x67 (0x36a1) modifies D[0xe4c].
inline bool writeDmemVia2fFast(const Port& port, u32 value) {
    port.write(kFecsMailbox0, 0u, "MAILBOX0 clear for fast 0x2f");
    if (port.readRaw(kFecsMailbox0) != 0u)
        return false;
    port.write(kFecsMethodData, value, "METHOD_DATA fast 0x2f value");
    port.write(kFecsMethodPush, kMethodIdWrite, "METHOD_PUSH fast 0x2f");
    u32 got = 0, tries = 0;
    return pollRegFast(port, kFecsMailbox0, 1u, &got, &tries);
}

} // namespace fecs
} // namespace nvgpu_audit
