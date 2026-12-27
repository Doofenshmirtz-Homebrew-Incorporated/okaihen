// SPDX-License-Identifier: GPL-2.0-only
// Mode 31: does the running GSP scheduler match the decrypted debug image, and
// can the CPU read GSP IMEM/DMEM through the falcon ports?
// The mailbox check only reads. Then one word of IMEM and DMEM; the only writes are the two port address registers, saved
// first and restored after. A report is published before each write, so a crash
// still shows how far it got. Port layout: nvgpu hw_falcon_ga10b.h.
//
// Mode 32: is the GSP scheduler running, and do its queue registers look the way
// the decrypted debug image uses them? Reads only.
//
// Mode 33: dump the 4 KiB of EMEM that holds both scheduler queues, to compare
// old messages with the debug image. Sends nothing. The only writes are the
// address register of EMEM port 3, and only if that port looks unused.
#include "fecs_common.hpp"

void nvgpuAuditPublishSnapshot();

namespace nvgpu_audit {
namespace {

using namespace fecs;

constexpr u32 kGspMailbox0 = 0x110040u;
constexpr u32 kGspMailbox1 = 0x110044u;
constexpr u32 kGspHwcfg2 = 0x1100f4u;
constexpr u32 kGspHwcfg = 0x110108u;
constexpr u32 kGspImemc0 = 0x110180u;
constexpr u32 kGspImemd0 = 0x110184u;
constexpr u32 kGspDmemc0 = 0x1101c0u;
constexpr u32 kGspDmemd0 = 0x1101c4u;
constexpr u32 kGspRiscvCpuctl = 0x111388u;
// Scheduler queue registers (literal pool of the debug image at 0x105650..0x105708).
constexpr u32 kGspCmdPending = 0x110a00u;
constexpr u32 kGspCmdHead = 0x110c00u;
constexpr u32 kGspCmdTail = 0x110c04u;
constexpr u32 kGspMsgHead = 0x110c80u;
constexpr u32 kGspMsgTail = 0x110c84u;
// Command 0x10 stores the first value it read here (0x103dec).
constexpr u32 kGspCounterSnapshot = 0x110808u;
// EMEM ports (nvgpu hw_pgsp_ga10b.h): address/data pairs, 8 bytes apart.
constexpr u32 kGspEmemHwcfg = 0x110abcu;
constexpr u32 kGspEmemc0 = 0x110ac0u;
constexpr u32 kGspEmemd0 = 0x110ac4u;
constexpr u32 kEmemPortStride = 8u;
constexpr u32 kEmemPortCount = 4u;
constexpr u32 kEmemAutoIncRead = 1u << 25;

// PRI errors (0xbadfxxxx, 0xbad0xxxx), falcon secure-memory reads
// (0xdeadxxxx) and an unmapped bus all mean "no data".
bool isErrorCode(u32 value) {
    const u32 top = value >> 16;
    return top == 0xbadfu || top == 0xbad0u || top == 0xdeadu;
}

bool isBlocked(u32 value) {
    return isErrorCode(value) || value == 0xffffffffu;
}

bool gspRegistersReadable(const Port& port) {
    const u32 hwcfg2 = port.read(kGspHwcfg2, "GSP HWCFG2");
    const u32 hwcfg = port.read(kGspHwcfg, "GSP HWCFG (sizes)");
    const u32 cpuctl = port.read(kGspRiscvCpuctl, "GSP RISC-V CPUCTL");
    return !isBlocked(hwcfg2) && !isBlocked(hwcfg) && !isBlocked(cpuctl);
}

// The debug scheduler writes both words once at startup (0x100178..0x100192),
// then its main loop overwrites MAILBOX0 with a counter (0x103846). So only
// MAILBOX1 is expected to match on a running GSP; mode 32 checks the counter.
void checkSchedulerMailboxes(const Port& port) {
    constexpr u32 kStartedMagic = 0xa1b2c3d4u;
    constexpr u32 kDmemMagic = 0xf1f2f3f4u;
    const u32 mailbox0 = port.read(kGspMailbox0, "GSP MAILBOX0");
    const u32 mailbox1 = port.read(kGspMailbox1, "GSP MAILBOX1");
    const bool match0 = mailbox0 == kStartedMagic;
    const bool match1 = mailbox1 == kDmemMagic;

    char line[192];
    std::snprintf(line, sizeof(line), "  MAILBOX: 0x%08x 0x%08x (debug image: 0x%08x 0x%08x) -> %s\n",
                  mailbox0, mailbox1, kStartedMagic, kDmemMagic,
                  match0 && match1                               ? "MATCH"
                  : match0 || match1                             ? "PARTIAL MATCH"
                  : isBlocked(mailbox0) || isBlocked(mailbox1) ? "BLOCKED"
                                                                 : "NO MATCH (inconclusive)");
    port.append(line);
    nvgpuAuditPublishSnapshot();
}

// Returns false only if the port address could not be put back.
bool readOneWord(const Port& port, const char* mem, u32 ctl, u32 data, u32 addr) {
    char line[192];
    const u32 saved = port.read(ctl, "port address before");
    if (isBlocked(saved)) {
        std::snprintf(line, sizeof(line), "  %s: BLOCKED (port address unreadable, nothing written)\n", mem);
        port.append(line);
        return true;
    }

    std::snprintf(line, sizeof(line), "  %s: next step writes the port address\n", mem);
    port.append(line);
    nvgpuAuditPublishSnapshot();

    port.write(ctl, addr, "port address");
    const u32 latched = port.read(ctl, "port address readback");
    if (latched == addr) {
        const u32 value = port.read(data, "port data");
        std::snprintf(line, sizeof(line), "  %s[0x%04x] = 0x%08x -> %s\n", mem, addr, value,
                      isBlocked(value) ? "BLOCKED" : value == 0u ? "ZERO (inconclusive)" : "READABLE");
    } else {
        std::snprintf(line, sizeof(line), "  %s: BLOCKED (port address did not stick)\n", mem);
    }
    port.append(line);

    port.write(ctl, saved, "port address restore");
    return port.read(ctl, "port address after restore") == saved;
}

// The debug scheduler copies its pass counter to MAILBOX0 on every main-loop
// pass (0x103846). An idle scheduler may not count, so no change proves nothing.
void sampleSchedulerCounter(const Port& port) {
    constexpr u32 kSamples = 6;
    constexpr u64 kIntervalNs = 200'000'000ull;
    u32 first = 0;
    u32 previous = 0;
    u32 increases = 0;
    bool blocked = false;
    bool decreased = false;
    for (u32 i = 0; i < kSamples; i++) {
        if (i != 0)
            svcSleepThread(kIntervalNs);
        const u32 value = port.read(kGspMailbox0, "GSP MAILBOX0 sample");
        blocked = blocked || isBlocked(value);
        if (i == 0) {
            first = value;
        } else {
            const s32 step = static_cast<s32>(value - previous);
            increases += step > 0;
            decreased = decreased || step < 0;
        }
        previous = value;
    }

    char line[192];
    if (blocked)
        std::snprintf(line, sizeof(line), "  COUNTER: BLOCKED\n");
    else
        std::snprintf(line, sizeof(line), "  COUNTER: change=%d over 1s, rose in %u/%u steps -> %s\n",
                      static_cast<s32>(previous - first), increases, kSamples - 1,
                      decreased        ? "NOT A COUNTER (value went down)"
                      : increases != 0 ? "COUNTING"
                                       : "UNCHANGED (inconclusive)");
    port.append(line);
    nvgpuAuditPublishSnapshot();
}

// The debug scheduler accepts queue pointers 0x01000000..0x01000fff (0x1001a0).
bool isQueuePointer(u32 value) {
    return value - 0x01000000u < 0x1000u;
}

void checkQueue(const Port& port, const char* name, u32 head_reg, u32 tail_reg) {
    const u32 head = port.read(head_reg, "queue head");
    const u32 tail = port.read(tail_reg, "queue tail");
    char line[192];
    std::snprintf(line, sizeof(line), "  %s QUEUE: head=0x%08x tail=0x%08x -> %s\n", name, head, tail,
                  isBlocked(head) || isBlocked(tail)              ? "BLOCKED"
                  : !isQueuePointer(head) || !isQueuePointer(tail) ? "DOES NOT FIT debug image"
                  : head == tail                                  ? "FITS debug image, empty"
                                                                  : "FITS debug image, not empty");
    port.append(line);
}

// nvservices sends command 0x10 once at startup. The debug scheduler then reads
// a counter through the first address in it and stores the value in this
// register, or 0 if that address is switched off.
void checkCounterSnapshot(const Port& port) {
    const u32 value = port.read(kGspCounterSnapshot, "value stored by command 0x10");
    char line[160];
    std::snprintf(line, sizeof(line), "  COMMAND 0x10 VALUE: 0x%08x -> %s\n", value,
                  isBlocked(value) ? "BLOCKED"
                  : value == 0u    ? "ZERO (inconclusive: address off, or counter was 0)"
                                   : "NON-ZERO (fits a stored counter value)");
    port.append(line);
}

// The debug scheduler puts replies at EMEM 0x000..0x7ff and commands at
// 0x800..0xfff (0x100452, 0x1004ca).
constexpr u32 kQueueBytes = 0x1000u;

// Reads through an address register that is already set to auto-increment.
// Returns false on an error code; 0xffffffff is legal queue data.
bool dumpQueueMemory(const Port& port, u32 data) {
    constexpr u32 kWordsPerLine = 8;
    u32 nonzero = 0;
    port.append("  EMEM DUMP (replies 000-7ff, commands 800-fff, all-zero lines left out)\n");
    for (u32 offset = 0; offset < kQueueBytes; offset += kWordsPerLine * 4u) {
        u32 words[kWordsPerLine];
        u32 line_nonzero = 0;
        for (u32& word : words) {
            word = port.readRaw(data);
            if (isErrorCode(word)) {
                char line[96];
                std::snprintf(line, sizeof(line), "  EMEM: BLOCKED (0x%08x near 0x%03x)\n", word, offset);
                port.append(line);
                return false;
            }
            line_nonzero += word != 0u;
        }
        nonzero += line_nonzero;
        if (line_nonzero == 0u)
            continue;
        char line[128];
        std::snprintf(line, sizeof(line), "    %03x: %08x %08x %08x %08x %08x %08x %08x %08x\n", offset,
                      words[0], words[1], words[2], words[3], words[4], words[5], words[6], words[7]);
        port.append(line);
    }
    char line[96];
    std::snprintf(line, sizeof(line), "  EMEM: %u of %u words non-zero -> %s\n", nonzero, kQueueBytes / 4u,
                  nonzero != 0u ? "READABLE" : "ALL ZERO (inconclusive)");
    port.append(line);
    return true;
}

} // namespace

void probeGspQueueMemory(u64 va_bar0, AppendFn append) {
    append("\n[GSP QUEUE MEMORY DUMP (mode 33)]\n");
    const Port port = { reinterpret_cast<volatile u32*>(va_bar0), append };

    if (!gspRegistersReadable(port)) {
        append("  FECS RESULT: NOT OK (GSP registers unreadable, nothing written)\n");
        return;
    }
    const u32 emem_cfg = port.read(kGspEmemHwcfg, "EMEM size (256-byte blocks)");
    if (isBlocked(emem_cfg) || (emem_cfg & 0x1ffu) * 256u < kQueueBytes) {
        append("  FECS RESULT: NOT OK (EMEM smaller than the queues, nothing written)\n");
        return;
    }
    checkQueue(port, "COMMAND", kGspCmdHead, kGspCmdTail);
    checkQueue(port, "MESSAGE", kGspMsgHead, kGspMsgTail);

    // nvservices picks its port at run time. Port 0 is the public driver's
    // choice; a port that was ever used keeps a non-zero address or flag.
    u32 saved = 0;
    for (u32 i = 0; i < kEmemPortCount; i++)
        saved = port.read(kGspEmemc0 + i * kEmemPortStride, "EMEM port address (ports 0..3)");
    if (saved != 0u) {
        append("  FECS RESULT: NOT OK (EMEM port 3 looks used or blocked, nothing written)\n");
        return;
    }

    constexpr u32 kCtl = kGspEmemc0 + (kEmemPortCount - 1u) * kEmemPortStride;
    constexpr u32 kData = kGspEmemd0 + (kEmemPortCount - 1u) * kEmemPortStride;
    append("  EMEM: next step writes the port 3 address\n");
    nvgpuAuditPublishSnapshot();

    port.write(kCtl, kEmemAutoIncRead, "port 3 address");
    bool dumped = false;
    if (port.read(kCtl, "port 3 address readback") == kEmemAutoIncRead) {
        dumped = dumpQueueMemory(port, kData);
        const u32 end = port.read(kCtl, "port 3 address after dump");
        if (dumped && end != (kEmemAutoIncRead | kQueueBytes)) {
            append("  EMEM: port did not advance as expected, do not trust the dump\n");
            dumped = false;
        }
    } else {
        append("  EMEM: BLOCKED (port address did not stick)\n");
    }
    port.write(kCtl, saved, "port 3 address restore");
    const bool restored = port.read(kCtl, "port 3 address after restore") == saved;

    // Unchanged pointers mean no message was added while the dump ran.
    checkQueue(port, "COMMAND", kGspCmdHead, kGspCmdTail);
    checkQueue(port, "MESSAGE", kGspMsgHead, kGspMsgTail);
    append(!restored ? "  FECS RESULT: NOT OK (port address not restored, reboot)\n"
           : dumped  ? "  FECS RESULT: OK (test finished, see EMEM lines)\n"
                     : "  FECS RESULT: NOT OK (no usable dump, see EMEM lines)\n");
}

void probeGspScheduler(u64 va_bar0, AppendFn append) {
    append("\n[GSP SCHEDULER STATUS (mode 32, read-only MMIO)]\n");
    const Port port = { reinterpret_cast<volatile u32*>(va_bar0), append };

    if (!gspRegistersReadable(port)) {
        append("  FECS RESULT: NOT OK (GSP registers unreadable)\n");
        return;
    }
    sampleSchedulerCounter(port);
    port.read(kGspCmdPending, "command pending (bit 0)");
    checkQueue(port, "COMMAND", kGspCmdHead, kGspCmdTail);
    checkQueue(port, "MESSAGE", kGspMsgHead, kGspMsgTail);
    checkCounterSnapshot(port);
    append("  FECS RESULT: OK (test finished, see COUNTER/QUEUE/COMMAND lines)\n");
}

void probeGspMem(u64 va_bar0, AppendFn append) {
    append("\n[GSP MAILBOX + IMEM/DMEM READ TEST (mode 31)]\n");
    const Port port = { reinterpret_cast<volatile u32*>(va_bar0), append };

    if (!gspRegistersReadable(port)) {
        append("  FECS RESULT: NOT OK (GSP registers unreadable, nothing written)\n");
        return;
    }

    checkSchedulerMailboxes(port);

    // Decrypted plaintext of the debug scheduler image: IMEM[0] = 02930000,
    // DMEM[8] = f1f2f3f4. The production image may differ.
    const bool imem_restored = readOneWord(port, "IMEM", kGspImemc0, kGspImemd0, 0x0u);
    const bool dmem_restored =
        imem_restored && readOneWord(port, "DMEM", kGspDmemc0, kGspDmemd0, 0x8u);
    append(imem_restored && dmem_restored
               ? "  FECS RESULT: OK (test finished, see MAILBOX/IMEM/DMEM lines)\n"
               : "  FECS RESULT: NOT OK (port address not restored, reboot)\n");
}

} // namespace nvgpu_audit
