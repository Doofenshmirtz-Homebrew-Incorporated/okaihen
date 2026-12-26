// SPDX-License-Identifier: GPL-2.0-only
// svc-lifetime: mismatched releases for the Switch 2-only kernel calls.
//   under nvkernel (040000000000004f): SVC 0x80/0x81/0x82, 0x84/0x85
//   under gsv1     (0400000000000081): SVC 0x87/0x88
//   under vi2      (0400000000000063): no release tests; a read-only dump of
//                                      the fuse page that this policy may map
// Only this process's pages are used: SM has no lookup by service space, so a
// second process cannot hand over its handle. Every risky call is saved to SD before it runs, so after a console crash the last
// log line names the call. The first unexpected acceptance ends the run.
//
// Each identity may use only the calls in its kernel policy: nvkernel has no
// 0x91, gsv1 has no 0x90/0x91. A forbidden call would just end this process.
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <switch.h>

#include "../../../../common/srepo_text_relay.hpp"
#include "../../../../common/svc_lifetime_protocol.h"

namespace {

constexpr u64 Page = 0x1000;
constexpr u64 NvkernelId = 0x040000000000004fULL;
constexpr u64 Gsv1Id = 0x0400000000000081ULL;
constexpr u64 Vi2Id = 0x0400000000000063ULL;

char g_report[12 * 1024];
size_t g_pos;
SrepoTextRelay g_relay;
u32 g_seq;
bool g_anomaly;
bool g_stop;

__attribute__((format(printf, 1, 2))) void say(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    const int n = std::vsnprintf(g_report + g_pos, sizeof(g_report) - g_pos, fmt, ap);
    va_end(ap);
    if (n > 0)
        g_pos = g_pos + n < sizeof(g_report) ? g_pos + n : sizeof(g_report) - 1;
}

bool save() {
    if (!g_relay.checkpoint(g_report, g_pos, ++g_seq)) {
        g_stop = true;
        return false;
    }
    return true;
}

struct Ret { u64 x0, x1, x2, x3; };

template <u32 Id>
__attribute__((noinline)) Ret svc(u64 a0, u64 a1, u64 a2 = 0, u64 a3 = 0) {
    register u64 x0 asm("x0") = a0;
    register u64 x1 asm("x1") = a1;
    register u64 x2 asm("x2") = a2;
    register u64 x3 asm("x3") = a3;
    asm volatile("svc %4" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3) : "i"(Id)
                 : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
                   "x14", "x15", "x16", "x17", "x18", "cc", "memory");
    return {x0, x1, x2, x3};
}

Result attr(u64 va, u64 size, bool on) {
    return static_cast<u32>(svc<0x80>(va, size, 0x20, on ? 0x20 : 0).x0);
}
struct Extent { Result rc; u64 pa, va, size; };
// 0x81 takes the process in w1 and returns the extent in x1..x3.
Extent pin(Handle proc, u64 va, u64 size) {
    const Ret r = svc<0x81>(0, proc, va, size);
    return {static_cast<u32>(r.x0), r.x1, r.x2, r.x3};
}
Result unpin(Handle proc, u64 va, u64 size) { return static_cast<u32>(svc<0x82>(proc, va, size).x0); }
Result mapRemote(Handle proc, u64 va, u64 size) { return static_cast<u32>(svc<0x84>(proc, va, size).x0); }
Result unmapRemote(Handle proc, u64 va, u64 size) { return static_cast<u32>(svc<0x85>(proc, va, size).x0); }
Result mapSecure(u64 va, u64 size) { return static_cast<u32>(svc<0x87>(va, size, size).x0); }
Result unmapSecure(u64 va, u64 size) { return static_cast<u32>(svc<0x88>(va, size, size).x0); }

/// Saves the name, runs the call, and logs its result.
template <class F> Result step(const char* name, F&& call) {
    if (g_stop)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    say("  %-46s ", name);
    if (!save())
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    const Result rc = call();
    say("0x%08x", rc);
    return rc;
}

/// A call the kernel must refuse. Acceptance is the finding: stop there,
/// because later results would come from an already damaged state.
template <class F> void refuse(const char* name, F&& call) {
    const Result rc = step(name, call);
    if (g_stop)
        return;
    if (R_FAILED(rc)) {
        say(" refused, OK\n");
    } else {
        say(" ACCEPTED *** ANOMALY ***\n");
        g_anomaly = g_stop = true;
    }
}

/// A call that must work for the test to mean anything.
template <class F> bool need(const char* name, F&& call) {
    const Result rc = step(name, call);
    if (g_stop)
        return false;
    say(R_SUCCEEDED(rc) ? " OK\n" : " FAILED, test skipped\n");
    return R_SUCCEEDED(rc);
}

/// A call whose result is only recorded.
template <class F> Result note(const char* name, F&& call) {
    const Result rc = step(name, call);
    if (!g_stop)
        say("\n");
    return rc;
}

u64 info(u32 id) {
    u64 value = 0;
    svcGetInfo(&value, id, CUR_PROCESS_HANDLE, 0);
    return value;
}

u64 freeRange(u64 base, u64 size, u64 align, u64 want) {
    const u64 end = base + size;
    for (u64 cur = (base + align - 1) & ~(align - 1); cur + want <= end;) {
        MemoryInfo mi = {};
        u32 page = 0;
        if (R_FAILED(svcQueryMemory(&mi, &page, cur)))
            return 0;
        const u64 next = mi.addr + mi.size;
        if ((mi.type & 0xff) == MemType_Unmapped && (next < mi.addr || cur + want <= next))
            return cur;
        if (next <= cur)
            return 0;
        cur = (next + align - 1) & ~(align - 1);
    }
    return 0;
}

//-----------------------------------------------------------------------------
// nvkernel: 0x81/0x82 on our own heap
//-----------------------------------------------------------------------------

void pinTests(u64 heap) {
    constexpr Handle self = CUR_PROCESS_HANDLE;
    // Each group has its own 64 KiB, so one result cannot affect the next.
    const auto at = [heap](u32 group) { return heap + group * 0x10000ULL; };
    for (u64 off = 0; off < 0x100000; off += Page)
        *reinterpret_cast<volatile u32*>(heap + off) = 0x4b480000u + static_cast<u32>(off >> 12);

    u64 a = at(0);
    say("[1] bad arguments to 0x82\n");
    if (need("0x80 set", [=] { return attr(a, 0x4000, true); })) {
        refuse("0x82 page that was never pinned", [=] { return unpin(self, a, Page); });
        refuse("0x82 size 0", [=] { return unpin(self, a, 0); });
        refuse("0x82 unaligned address", [=] { return unpin(self, a + 1, Page); });
        refuse("0x82 wrapping size", [=] { return unpin(self, a, 0 - Page); });
        refuse("0x82 bad handle", [=] { return unpin(INVALID_HANDLE, a, Page); });
        refuse("0x81 wrapping size", [=] { return pin(self, a, 0 - Page).rc; });
        note("0x80 clear", [=] { return attr(a, 0x4000, false); });
    }

    a = at(1);
    say("[2] double release\n");
    if (need("0x80 set", [=] { return attr(a, 0x4000, true); }) &&
        need("0x81 pin 1 page", [=] { return pin(self, a, Page).rc; })) {
        refuse("0x80 clear while pinned", [=] { return attr(a, Page, false); });
        note("0x82 first release", [=] { return unpin(self, a, Page); });
        refuse("0x82 second release", [=] { return unpin(self, a, Page); });
        note("0x80 clear", [=] { return attr(a, 0x4000, false); });
    }

    a = at(2);
    say("[3] wrong range\n");
    if (need("0x80 set", [=] { return attr(a, 0x4000, true); }) &&
        need("0x81 pin 1 page", [=] { return pin(self, a, Page).rc; })) {
        refuse("0x82 next page, not pinned", [=] { return unpin(self, a + Page, Page); });
        refuse("0x82 2 pages, only 1 pinned", [=] { return unpin(self, a, 2 * Page); });
        note("0x82 correct release", [=] { return unpin(self, a, Page); });
        note("0x80 clear", [=] { return attr(a, 0x4000, false); });
    }

    a = at(3);
    say("[4] pinned twice\n");
    if (need("0x80 set", [=] { return attr(a, 0x4000, true); }) &&
        need("0x81 first pin", [=] { return pin(self, a, Page).rc; }) &&
        need("0x81 second pin", [=] { return pin(self, a, Page).rc; })) {
        note("0x82 one release", [=] { return unpin(self, a, Page); });
        refuse("0x80 clear with one pin left", [=] { return attr(a, Page, false); });
        note("0x82 last release", [=] { return unpin(self, a, Page); });
        refuse("0x82 one release too many", [=] { return unpin(self, a, Page); });
        note("0x80 clear", [=] { return attr(a, 0x4000, false); });
    }

    a = at(4);
    say("[5] release in parts\n");
    if (need("0x80 set", [=] { return attr(a, 0x4000, true); }) &&
        need("0x81 pin 4 pages", [=] {
            // A shorter extent would make the partial releases meaningless.
            const Extent e = pin(self, a, 0x4000);
            if (R_SUCCEEDED(e.rc) && e.va + e.size < a + 0x4000) {
                unpin(self, a, e.va + e.size - a);
                return static_cast<Result>(MAKERESULT(Module_Libnx, LibnxError_BadInput));
            }
            return e.rc;
        })) {
        // Per-page counts would allow this, so acceptance is not a fault.
        const Result part = note("0x82 middle page only", [=] { return unpin(self, a + Page, Page); });
        refuse("0x80 clear page 0, still pinned", [=] { return attr(a, Page, false); });
        if (R_SUCCEEDED(part)) {
            refuse("0x82 whole range with a hole", [=] { return unpin(self, a, 0x4000); });
            note("0x82 page 0", [=] { return unpin(self, a, Page); });
            note("0x82 pages 2-3", [=] { return unpin(self, a + 2 * Page, 2 * Page); });
        } else {
            note("0x82 whole range", [=] { return unpin(self, a, 0x4000); });
        }
        note("0x80 clear", [=] { return attr(a, 0x4000, false); });
    }
}

//-----------------------------------------------------------------------------
// nvkernel: 0x84/0x85
//-----------------------------------------------------------------------------

void remoteTests(u64 heap) {
    const u64 base = info(29), size = info(30);
    const u64 va = size ? freeRange(base, size, 0x40000, 0x40000) : 0;
    say("[6] 0x85 with nothing mapped (remote region 0x%lx+0x%lx)\n", base, size);
    if (!va) {
        say("  no free remote range, skipped\n");
        return;
    }
    refuse("0x85 own process, free range", [=] { return unmapRemote(CUR_PROCESS_HANDLE, va, 0x10000); });
    refuse("0x85 bad handle", [=] { return unmapRemote(INVALID_HANDLE, va, 0x10000); });
    refuse("0x85 size 0", [=] { return unmapRemote(CUR_PROCESS_HANDLE, va, 0); });
    refuse("0x85 wrapping size", [=] { return unmapRemote(CUR_PROCESS_HANDLE, va, 0 - 0x10000ULL); });
    refuse("0x85 on a heap page", [=] { return unmapRemote(CUR_PROCESS_HANDLE, heap + 0x80000, 0x10000); });
    refuse("0x84 over a heap page", [=] { return mapRemote(CUR_PROCESS_HANDLE, heap + 0x80000, 0x10000); });
}

/// Last: these leave a pin behind on purpose.
void leftoverPinTests(u64 heap) {
    const u64 a = heap + 0xa0000;
    say("[7] freeing pinned memory\n");
    if (need("0x80 set", [=] { return attr(a, Page, true); }) &&
        need("0x81 pin", [=] {
            const Extent e = pin(CUR_PROCESS_HANDLE, a, Page);
            say("(PA 0x%lx) ", e.pa);
            return e.rc;
        })) {
        refuse("shrink heap to 0 with a page pinned", [] {
            void* unused = nullptr;
            return svcSetHeapSize(&unused, 0);
        });
        if (!g_stop)
            say("  the process now exits with that page still pinned\n");
    }
}

//-----------------------------------------------------------------------------
// gsv1: 0x87/0x88
//-----------------------------------------------------------------------------

alignas(0x4000) u8 g_page[0x4000];

void secureTests() {
    const u64 page = reinterpret_cast<u64>(g_page);
    const u64 base = info(InfoType_AslrRegionAddress), size = info(InfoType_AslrRegionSize);
    g_page[0] = 1;
    say("[1] 0x88 on memory that 0x87 did not make\n");
    refuse("0x88 normal page", [=] { return unmapSecure(page, 0x4000); });
    refuse("0x88 wrapping size", [=] { return unmapSecure(page, 0 - 0x4000ULL); });
    refuse("0x87 over a normal page", [=] { return mapSecure(page, 0x4000); });
    const u64 empty = freeRange(base, size, 0x200000, 0x400000);
    if (empty)
        refuse("0x88 unmapped range", [=] { return unmapSecure(empty, 0x4000); });

    say("[2] mismatched release of a real 0x87 mapping\n");
    if (!empty) {
        say("  no free address range, skipped\n");
        return;
    }
    // tag 55f0: 0x87 on free space gave 0x10801 (LimitReached) for every size.
    // gsv1's own wrapper (gsv1 0xc9570) retries only on 0xd401 and aborts on
    // anything else, so stock gsv1 never expects a limit here. gsv1's policy
    // has no 0x30/0x31 (resource limit reads), so the quota is read with
    // svcGetInfo: 6/7 = physical memory total/used, 20/21 = system resource.
    const auto quota = [](const char* when) {
        say("  quota %s: memory used 0x%lx of 0x%lx (free 0x%lx), system resource used 0x%lx of 0x%lx\n",
            when, info(InfoType_UsedMemorySize), info(InfoType_TotalMemorySize),
            info(InfoType_TotalMemorySize) - info(InfoType_UsedMemorySize),
            info(InfoType_SystemResourceSizeUsed), info(InfoType_SystemResourceSizeTotal));
    };
    quota("before 0x87");
    bool quota_after = false;
    // 0x1000 is the smallest size gsv1 maps (gsv1 0xc9300).
    for (const u64 want : {0x1000ULL, 0x4000ULL, 0x10000ULL, 0x200000ULL}) {
        char name[48];
        std::snprintf(name, sizeof(name), "0x87 map 0x%lx", want);
        const Result mrc = note(name, [=] { return mapSecure(empty, want); });
        if (R_FAILED(mrc) && !quota_after && !g_stop) {
            quota("after the refused 0x87");
            quota_after = true;
        }
        if (R_FAILED(mrc) || g_stop)
            continue;
        quota("while mapped");
        refuse("0x88 larger than mapped", [=] { return unmapSecure(empty, want * 2); });
        refuse("0x85 (wrong release call)", [=] { return unmapRemote(CUR_PROCESS_HANDLE, empty, want); });
        // A partial release may be allowed, so it is only recorded.
        const Result part = note("0x88 first page only", [=] { return unmapSecure(empty, Page); });
        if (R_SUCCEEDED(part)) {
            refuse("0x88 first page again", [=] { return unmapSecure(empty, Page); });
            note("0x88 the rest", [=] { return unmapSecure(empty + Page, want - Page); });
        } else {
            note("0x88 correct release", [=] { return unmapSecure(empty, want); });
        }
        refuse("0x88 once more", [=] { return unmapSecure(empty, want); });
        return;
    }
    if (!g_stop)
        say("  0x87 never succeeded, so its release could not be tested\n");
}

//-----------------------------------------------------------------------------
// vi2: fuse page
//-----------------------------------------------------------------------------

/// Offsets that stock modules read: vi2 0x068 and 0x6b0, usb.gen2 0x1f0 and
/// 0x350. They need no clock change.
constexpr u16 FuseKnown[] = {0x068, 0x1f0, 0x350, 0x6b0};

/// T23x speedo and IDDQ words (switchbrew.org/wiki/Switch_2:_Fuses, from the
/// Tegra234 fskp). That page gives no address for CpuSpeedo1/2 and SocSpeedo1/2.
/// Only 0x114 was read before; Linux blocks the others on Tegra234, so they may
/// crash.
constexpr struct { u16 offset; const char* name; } FuseSpeedo[] = {
    {0x114, "CpuSpeedo0"}, {0x134, "SocSpeedo0"}, {0x140, "SocIddq"}, {0x478, "CpuIddq"},
};

/// Without 0x288 (OptGpcDisable on Tegra234; the console crashed there twice)
/// and 0x28c. The rest of the page outside Linux's tegra234_fuse_keepouts (drivers/soc/
/// tegra/fuse/fuse-tegra30.c, whose offsets start at 0x100). Reading 0x020
/// crashed the console. Tegra239 may differ from Tegra234, so a word can still
/// crash: each is saved before it is read, and the launcher passes the ones
/// that crashed earlier.
/// First PkcPubkeyHash1/2 with RevokePkH0/1 and PscBlFieldRatchet (0xbd4, which
/// Linux blocks), then the words that were read before, then the untested ones.
/// The groups that crashed at 0x4d8 and 0x5a4 are left out.
constexpr struct { u16 begin, end; } FuseRanges[] = {
    {0x920, 0x9a8}, {0xbd4, 0xbd8}, {0x64c, 0x67c}, {0x520, 0x544}, {0x100, 0x11c},
    {0x164, 0x184}, {0x1a0, 0x1a4}, {0x1c8, 0x22c}, {0x264, 0x26c}, {0x284, 0x288},
    {0x298, 0x2a0}, {0x304, 0x31c}, {0x3f0, 0x410}, {0x590, 0x5a4}, {0x9a8, 0x9d0},
    {0x8e8, 0x920}, {0x9d8, 0xbcc}, {0x5b0, 0x5bc}, {0x5f0, 0x5f8}, {0x4e0, 0x500},
};

char g_args[128];

/// The launcher's list: hex offsets after the tag. A crash also rules out the
/// other words of its 16-byte group.
bool skipped(u32 off) {
    const char* p = std::strchr(g_args, ' ');
    while (p) {
        char* end = nullptr;
        const unsigned long bad = std::strtoul(p, &end, 16);
        if (end == p)
            break;
        if ((bad & ~0xful) == (off & ~0xfu))
            return true;
        p = end;
    }
    return false;
}

bool readFuse(const volatile u32* fuse, u32 off) {
    if (skipped(off)) {
        say("%03x: skipped\n", off);
        return true;
    }
    say("%03x: ", off);
    if (!save())
        return false;
    say("%08x\n", fuse[off / 4]);
    return true;
}

void dumpFuses() {
    constexpr u64 FusePa = 0x03810000;
    u64 va = 0, size = 0;
    const Result rc = svcQueryMemoryMapping(&va, &size, FusePa, Page);
    say("fuse page 0x%lx: 0x%08x va=0x%lx size=0x%lx\n", FusePa, rc, va, size);
    if (R_FAILED(rc) || va == 0 || size < Page) {
        g_stop = true;
        return;
    }
    const char* list = std::strchr(g_args, ' ');
    say("skip list:%s\n", list ? list : " none");
    const auto* fuse = reinterpret_cast<const volatile u32*>(va);
    for (const u32 off : FuseKnown)
        if (!readFuse(fuse, off))
            return;
    for (const auto& word : FuseSpeedo) {
        say("-- %s\n", word.name);
        if (!readFuse(fuse, word.offset))
            return;
    }
    for (const auto& range : FuseRanges)
        for (u32 off = range.begin; off < range.end; off += 4)
            if (!readFuse(fuse, off))
                return;
}

u32 findTag() {
    // Built at run time, so that this code does not match itself.
    char needle[] = {'K', 'H', 'L', '0', ' ', 0};
    needle[3]++;
    const size_t length = sizeof(needle) - 1;
    for (u64 addr = 0;;) {
        MemoryInfo mi = {};
        u32 page = 0;
        if (R_FAILED(svcQueryMemory(&mi, &page, addr)))
            return 0;
        const u32 type = mi.type & 0xff;
        if ((type == MemType_CodeStatic || type == MemType_CodeMutable || type == MemType_Heap ||
             type == MemType_MappedMemory || type == MemType_TransferMem) &&
            (mi.perm & Perm_R) && !(mi.perm & Perm_X) && mi.size <= 0x40000) {
            const char* p = reinterpret_cast<const char*>(mi.addr);
            for (u64 off = 0; off + 24 <= mi.size; off++) {
                unsigned int tag = 0;
                char text[12] = {};
                if (std::memcmp(p + off, needle, length) != 0)
                    continue;
                std::memcpy(text, p + off + length, sizeof(text) - 1);
                if (std::sscanf(text, "%x", &tag) == 1 && tag) {
                    const u64 left = mi.size - off - length;
                    std::memcpy(g_args, p + off + length,
                                left < sizeof(g_args) - 1 ? left : sizeof(g_args) - 1);
                    return tag;
                }
            }
        }
        const u64 next = mi.addr + mi.size;
        if (next <= addr)
            return 0;
        addr = next;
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

int main() {
    if (R_FAILED(smInitialize()))
        return 1;
    const u32 tag = findTag();
    // Without the relay nothing would be saved before a crash: do not start.
    if (!tag || !g_relay.open(tag) || !g_relay.control()) {
        g_relay.close();
        smExit();
        return 1;
    }

    u64 pid = 0;
    svcGetProcessId(&pid, CUR_PROCESS_HANDLE);
    const u64 program = info(InfoType_ProgramId);
    say("=== svc-lifetime pid=%lu program=%016lx tag=%04x ===\n", pid, program, tag & 0xffff);

    if (program == NvkernelId) {
        void* heap = nullptr;
        const Result rc = svcSetHeapSize(&heap, 0x200000);
        say("heap 2 MiB: 0x%08x\n", rc);
        if (R_SUCCEEDED(rc)) {
            const u64 base = reinterpret_cast<u64>(heap);
            pinTests(base);
            if (!g_stop) remoteTests(base);
            if (!g_stop) leftoverPinTests(base);
        } else {
            g_stop = true;
        }
    } else if (program == Gsv1Id) {
        secureTests();
    } else if (program == Vi2Id) {
        dumpFuses();
    } else {
        say("unknown program ID, nothing run\n");
        g_stop = true;
    }

    say("RESULT: %s\n", g_anomaly ? "ANOMALY - see the last step; reboot before anything else"
                        : g_stop  ? "STOPPED EARLY"
                        : program == Vi2Id ? "all allowed fuse words read"
                                  : "every bad call that ran was refused");
    g_relay.control()->post_fecs_state = g_anomaly ? SvcLifetimeVerdict_Anomaly
        : g_stop ? SvcLifetimeVerdict_Unknown : SvcLifetimeVerdict_Clean;
    save();
    g_relay.finishDone();
    g_relay.close();
    smExit();
    return 0;
}
