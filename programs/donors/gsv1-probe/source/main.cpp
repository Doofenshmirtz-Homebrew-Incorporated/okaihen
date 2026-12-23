// SPDX-License-Identifier: GPL-2.0-only
// gsv1-probe: Switch 2 KAC-donor NSO launched under gsv1 (0400000000000081).
// Runs alongside stock gsv1 and reports strictly RAM-only reconnaissance via
// srepo:u cmd 13005 text relay (zero NAND writes):
//   - Reports own PID/program id and srepo:u relay status.
//   - Calls raw private SVC 0x87 / 0x88 with deliberately invalid arguments to
//     record kernel KAC acceptance and error codes without mapping anything.
//   - Optionally calls SVC 0x87 on one dedicated 0x4000-aligned BSS page, logs
//     MemoryInfo before/after, and immediately calls SVC 0x88 if it succeeded.
//   - Never touches NAND, MMIO, or other processes.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <switch.h>

#include "../../../../common/srepo_text_relay.hpp"

namespace {

constexpr size_t MaxReport = 16 * 1024;
char g_report[MaxReport] = {};
size_t g_pos = 0;
SrepoTextRelay g_relay;

alignas(0x4000) u8 g_probe_page[0x4000];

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

uint32_t findRunTag(uint32_t fallback) {
    static const char needle[6] = { 'K', 'H', 'G', '1', ' ', '\0' };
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
            const size_t limit = info.size - 6;
            for (size_t off = 0; off <= limit; off++) {
                if (std::memcmp(p + off, needle, 5) == 0) {
                    unsigned int tag = 0;
                    char buf[24] = {};
                    const size_t copy_n = (info.size - off - 5 < sizeof(buf) - 1)
                                              ? (info.size - off - 5)
                                              : (sizeof(buf) - 1);
                    std::memcpy(buf, p + off + 5, copy_n);
                    if (std::sscanf(buf, "%x", &tag) == 1)
                        return tag;
                }
            }
        }
        const u64 next = info.addr + info.size;
        if (next <= addr)
            break;
        addr = next;
    }
    return fallback;
}

// The kernel may clobber caller-saved registers across an SVC; mark all
// caller-saved x-registers clobbered so the compiler never keeps report
// variables in registers the syscall overwrites.
#define SVC_CLOBBERS "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", \
    "x12", "x13", "x14", "x15", "x16", "x17", "x18", "cc", "memory"

__attribute__((noinline)) Result rawSvc87(u64 va, u64 size) {
    register u64 x0 asm("x0") = va;
    register u64 x1 asm("x1") = size;
    register u64 x2 asm("x2") = size;
    asm volatile("svc #0x87" : "+r"(x0), "+r"(x1), "+r"(x2) : : SVC_CLOBBERS);
    return static_cast<Result>(static_cast<u32>(x0));
}

__attribute__((noinline)) Result rawSvc88(u64 va, u64 size) {
    register u64 x0 asm("x0") = va;
    register u64 x1 asm("x1") = size;
    register u64 x2 asm("x2") = size;
    asm volatile("svc #0x88" : "+r"(x0), "+r"(x1), "+r"(x2) : : SVC_CLOBBERS);
    return static_cast<Result>(static_cast<u32>(x0));
}

__attribute__((noinline)) Result rawSvc80(u64 va, u64 size, u32 mask, u32 value) {
    register u64 x0 asm("x0") = va;
    register u64 x1 asm("x1") = size;
    register u64 x2 asm("x2") = mask;
    register u64 x3 asm("x3") = value;
    asm volatile("svc #0x80" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3)
                 : : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11",
                     "x12", "x13", "x14", "x15", "x16", "x17", "x18", "cc", "memory");
    return static_cast<Result>(static_cast<u32>(x0));
}

void appendMemInfo(const char* label, u64 va) {
    char line[320];
    MemoryInfo mi = {};
    u32 pi = 0;
    const Result rc = svcQueryMemory(&mi, &pi, va);
    std::snprintf(line, sizeof(line),
                  "  %-18s rc=0x%08x addr=0x%016llx size=0x%llx type=0x%x attr=0x%x "
                  "perm=0x%x ipc=%u dev=%u\n",
                  label, rc, static_cast<unsigned long long>(mi.addr),
                  static_cast<unsigned long long>(mi.size), mi.type, mi.attr, mi.perm,
                  mi.ipc_refcount, mi.device_refcount);
    appendText(line);
}

void testInvalidCall(const char* name, bool svc88, u64 va, u64 size) {
    char line[256];
    const Result rc = svc88 ? rawSvc88(va, size) : rawSvc87(va, size);
    std::snprintf(line, sizeof(line), "  %-22s va=0x%016llx size=0x%llx rc=0x%08x\n",
                  name, static_cast<unsigned long long>(va),
                  static_cast<unsigned long long>(size), rc);
    appendText(line);
}

void testUnmappedAslrPage() {
    char line[256];
    u64 aslr_base = 0, aslr_size = 0;
    const Result r1 = svcGetInfo(&aslr_base, InfoType_AslrRegionAddress, CUR_PROCESS_HANDLE, 0);
    const Result r2 = svcGetInfo(&aslr_size, InfoType_AslrRegionSize, CUR_PROCESS_HANDLE, 0);
    std::snprintf(line, sizeof(line),
                  "  ASLR query rc=0x%08x/0x%08x base=0x%016llx size=0x%llx\n",
                  r1, r2, static_cast<unsigned long long>(aslr_base),
                  static_cast<unsigned long long>(aslr_size));
    appendText(line);
    if (R_FAILED(r1) || R_FAILED(r2) || aslr_size < 0x8000)
        return;

    const u64 align = 0x4000ULL;
    const u64 need = 0x4000ULL;
    const u64 end = aslr_base + aslr_size;
    u64 cur = (aslr_base + align - 1) & ~(align - 1);
    u64 chosen = 0;
    u32 segs = 0;
    u32 unmapped_seen = 0;
    u64 max_unmapped = 0;
    for (u32 iter = 0; iter < 16384 && cur + need <= end; iter++) {
        MemoryInfo mi = {};
        u32 pi = 0;
        const Result qrc = svcQueryMemory(&mi, &pi, cur);
        if (segs < 16) {
            std::snprintf(line, sizeof(line),
                          "    seg[%u] cur=0x%016llx qrc=0x%08x addr=0x%016llx size=0x%llx type=0x%x perm=0x%x\n",
                          segs, static_cast<unsigned long long>(cur), qrc,
                          static_cast<unsigned long long>(mi.addr),
                          static_cast<unsigned long long>(mi.size),
                          mi.type, mi.perm);
            appendText(line);
        }
        segs++;
        if (R_FAILED(qrc))
            break;
        const u64 rs = mi.addr > cur ? mi.addr : cur;
        u64 re = mi.addr + mi.size;
        if (re < mi.addr || re > end)
            re = end;
        if ((mi.type & 0xffu) == MemType_Unmapped && re > rs) {
            unmapped_seen++;
            const u64 usz = re - rs;
            if (usz > max_unmapped)
                max_unmapped = usz;
            const u64 cand = (rs + align - 1) & ~(align - 1);
            if (cand + need <= re) {
                chosen = cand;
                break;
            }
        }
        const u64 next = mi.addr + mi.size;
        if (next <= cur)
            break;
        cur = (next + align - 1) & ~(align - 1);
    }
    std::snprintf(line, sizeof(line),
                  "  ASLR scan segs=%u unmapped_seen=%u max_unmapped=0x%llx\n",
                  segs, unmapped_seen, static_cast<unsigned long long>(max_unmapped));
    appendText(line);
    if (!chosen) {
        appendText("  no >=0x4000 unmapped aligned gap found in ASLR region\n");
        return;
    }
    std::snprintf(line, sizeof(line),
                  "  chosen unmapped ASLR VA=0x%016llx size=0x4000\n",
                  static_cast<unsigned long long>(chosen));
    appendText(line);
    appendMemInfo("unmapped before", chosen);
    const Result r87 = rawSvc87(chosen, 0x4000);
    std::snprintf(line, sizeof(line), "  rawSvc87(unmapped ASLR, 0x4000) rc=0x%08x\n", r87);
    appendText(line);
    appendMemInfo("unmapped after 87", chosen);
    if (R_SUCCEEDED(r87)) {
        const Result r88 = rawSvc88(chosen, 0x4000);
        std::snprintf(line, sizeof(line), "  rawSvc88(unmapped ASLR, 0x4000) rc=0x%08x\n", r88);
        appendText(line);
        appendMemInfo("unmapped after 88", chosen);
    } else {
        appendText("  ASLR svc88 cleanup skipped: svc87 returned error\n");
    }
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

    if (R_FAILED(smInitialize()))
        return 1;

    const uint32_t tag = findRunTag(0x4000u);
    g_relay.open(tag);

    u64 own_pid = 0;
    u64 own_progid = 0;
    svcGetProcessId(&own_pid, CUR_PROCESS_HANDLE);
    svcGetInfo(&own_progid, InfoType_ProgramId, CUR_PROCESS_HANDLE, 0);

    char line[256];
    std::snprintf(line, sizeof(line),
                  "=== kaiHEN gsv1-probe (gsv1 0400000000000081 KAC donor) ===\n"
                  "pid=%llu progid=0x%016llx tag=%04x slots=%zu relay=%u\n\n"
                  "[Raw SVC 0x87/0x88 invalid-argument probes]\n",
                  static_cast<unsigned long long>(own_pid),
                  static_cast<unsigned long long>(own_progid),
                  tag & 0xffffu, g_relay.numSlots(), g_relay.active() ? 1u : 0u);
    appendText(line);
    flushRelay();

    testInvalidCall("svc87(0,0)", false, 0, 0);
    testInvalidCall("svc87(0,0x1000)", false, 0, 0x1000);
    testInvalidCall("svc87(0x1000,0x1000)", false, 0x1000, 0x1000);
    testInvalidCall("svc87(0x1001,0x1000)", false, 0x1001, 0x1000);
    testInvalidCall("svc88(0,0)", true, 0, 0);
    testInvalidCall("svc88(0,0x1000)", true, 0, 0x1000);
    testInvalidCall("svc88(0x1000,0x1000)", true, 0x1000, 0x1000);
    flushRelay();

    appendText("\n[Controlled SVC 0x87 -> QueryMemory -> SVC 0x88 cleanup]\n");
    g_probe_page[0] = 0x5a;
    g_probe_page[sizeof(g_probe_page) - 1] = 0xa5;
    const u64 page_va = reinterpret_cast<u64>(g_probe_page);
    std::snprintf(line, sizeof(line), "  page VA=0x%016llx size=0x%llx\n",
                  static_cast<unsigned long long>(page_va),
                  static_cast<unsigned long long>(sizeof(g_probe_page)));
    appendText(line);
    appendMemInfo("before 0x87", page_va);

    const Result r87 = rawSvc87(page_va, sizeof(g_probe_page));
    std::snprintf(line, sizeof(line), "  rawSvc87(page, 0x%llx) rc=0x%08x\n",
                  static_cast<unsigned long long>(sizeof(g_probe_page)), r87);
    appendText(line);
    appendMemInfo("after 0x87", page_va);
    flushRelay();

    if (R_SUCCEEDED(r87)) {
        const Result r88 = rawSvc88(page_va, sizeof(g_probe_page));
        std::snprintf(line, sizeof(line), "  rawSvc88(page, 0x%llx) rc=0x%08x\n",
                      static_cast<unsigned long long>(sizeof(g_probe_page)), r88);
        appendText(line);
    } else {
        appendText("  svc88 cleanup skipped: svc87 returned error\n");
    }
    appendMemInfo("after cleanup", page_va);
    flushRelay();

    appendText("\n[Controlled SVC 0x80 attr0x20 -> SVC 0x87 -> SVC 0x88 on BSS page]\n");
    const Result a80_set = rawSvc80(page_va, sizeof(g_probe_page), 0x20, 0x20);
    std::snprintf(line, sizeof(line), "  svc80(set attr 0x20) rc=0x%08x\n", a80_set);
    appendText(line);
    appendMemInfo("after svc80 set", page_va);
    if (R_SUCCEEDED(a80_set)) {
        const Result ar87 = rawSvc87(page_va, sizeof(g_probe_page));
        std::snprintf(line, sizeof(line), "  rawSvc87(page, 0x4000) with attr0x20 rc=0x%08x\n",
                      ar87);
        appendText(line);
        appendMemInfo("after attr 0x87", page_va);
        if (R_SUCCEEDED(ar87)) {
            const Result ar88 = rawSvc88(page_va, sizeof(g_probe_page));
            std::snprintf(line, sizeof(line), "  rawSvc88(page, 0x4000) rc=0x%08x\n", ar88);
            appendText(line);
        } else {
            appendText("  attr svc88 skipped: svc87 returned error\n");
        }
        const Result a80_clr = rawSvc80(page_va, sizeof(g_probe_page), 0x20, 0);
        std::snprintf(line, sizeof(line), "  svc80(clear attr 0x20) rc=0x%08x\n", a80_clr);
        appendText(line);
        appendMemInfo("after svc80 clear", page_va);
    } else {
        appendText("  attr0x20 svc87 test skipped: svc80 set failed\n");
    }
    flushRelay();

    appendText("\n[Controlled SVC 0x87 on unmapped ASLR-region VA]\n");
    testUnmappedAslrPage();
    flushRelay();

    appendText("\n[Controlled SVC 0x87 on a fresh Heap page (if svcSetHeapSize allowed)]\n");
    void* heap_addr = nullptr;
    const Result hrc = svcSetHeapSize(&heap_addr, 0x20000);
    std::snprintf(line, sizeof(line), "  svcSetHeapSize(0x20000) rc=0x%08x addr=0x%016llx\n",
                  hrc, static_cast<unsigned long long>(reinterpret_cast<u64>(heap_addr)));
    appendText(line);
    if (R_SUCCEEDED(hrc) && heap_addr != nullptr) {
        volatile u8* hp = static_cast<volatile u8*>(heap_addr);
        hp[0] = 0x11;
        hp[0x3fff] = 0x22;
        const u64 heap_va = reinterpret_cast<u64>(heap_addr);
        appendMemInfo("heap before 0x87", heap_va);
        const Result hr87 = rawSvc87(heap_va, 0x4000);
        std::snprintf(line, sizeof(line), "  rawSvc87(heap, 0x4000) rc=0x%08x\n", hr87);
        appendText(line);
        appendMemInfo("heap after 0x87", heap_va);
        if (R_SUCCEEDED(hr87)) {
            const Result hr88 = rawSvc88(heap_va, 0x4000);
            std::snprintf(line, sizeof(line), "  rawSvc88(heap, 0x4000) rc=0x%08x\n", hr88);
            appendText(line);
        } else {
            appendText("  heap svc88 cleanup skipped: svc87 returned error\n");
        }
        appendMemInfo("heap after cleanup", heap_va);
    } else {
        appendText("  svcSetHeapSize unavailable; heap test skipped\n");
    }

    appendText("\n=== DONE ===\n");
    flushRelay();

    if (g_relay.active()) {
        if (g_relay.signalTextReady())
            g_relay.finishDone();
    }
    g_relay.close();

    smExit();
    return 0;
}
