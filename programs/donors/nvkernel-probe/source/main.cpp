// SPDX-License-Identifier: GPL-2.0-only
// nvkernel-probe: Switch 2 KAC-donor NSO launched under nvkernel (040000000000004f).
// Runs alongside stock nvkernel without registering any space-1 SM service.
// Strictly read-only on NAND and hardware:
//   - Static 64 KiB BSS heap (no startup svcSetHeapSize required).
//   - Live in-memory srepo:u cmd 13005 shared-memory telemetry (zero NAND writes).
//   - Queries SVC 0x55 on all 5 nvkernel KAC mappings.
//   - Read-only decodes live NVRM header (PA 0x083090000), target (0x083091000),
//     state/rings (0x082000000/0x082042000), 256K/64K regions, and 16 MiB pool occupancy.
//   - Tests Switch 2 SVC 0x80 (attr 0x20) + SVC 0x81 (QueryPhysicalExtent -> VA->PA)
//     + SVC 0x82 (release) + SVC 0x80 (clear) on own BSS and optional Heap page.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <switch.h>
#include <switch/arm/counter.h>

#include "../../../../common/nvkernel_dump_protocol.h"
#include "nvkernel_svcs.hpp"
#include "nvrm_inspect.hpp"
#include "svc8x_audit.hpp"
#include "el1_dma_audit.hpp"

namespace {

constexpr size_t MaxReport = 14 * 1024;
static char g_report[MaxReport] = {};
static size_t g_pos = 0;

void appendText(const char* s) {
    const size_t n = std::strlen(s);
    if (g_pos + n < MaxReport - 1) {
        std::memcpy(g_report + g_pos, s, n);
        g_pos += n;
        g_report[g_pos] = '\0';
    }
}

struct SrepoRelay {
    static constexpr size_t MaxSlots = 15;
    static constexpr size_t HeaderReserve = NVKERNEL_RELAY_HEADER_RESERVE;
    static constexpr size_t ChunkMetaMax = NVKERNEL_RELAY_CHUNK_META_MAX;

    Service srepo = {};
    Service logger = {};
    Handle sh_h = INVALID_HANDLE;
    SharedMemory sh = {};
    u8* base = nullptr;
    u32 pool_size = 0;
    u32 slot_off[MaxSlots] = {};
    u32 slot_sz[MaxSlots] = {};
    size_t num_slots = 0;
    u32 tag = 0;
    bool active = false;

    size_t dataSlots() const {
        return (active && num_slots > 1) ? num_slots - 1 : (active ? num_slots : 0);
    }

    NvKernelRelayControl* control() {
        if (!active || num_slots < 2)
            return nullptr;
        const size_t last = num_slots - 1;
        if (slot_sz[last] < HeaderReserve + sizeof(NvKernelRelayControl))
            return nullptr;
        return reinterpret_cast<NvKernelRelayControl*>(
            base + slot_off[last] + HeaderReserve);
    }

    void initControl() {
        NvKernelRelayControl* c = control();
        if (!c)
            return;
        std::memset(c, 0, sizeof(*c));
        std::memcpy(c->magic, NVKERNEL_RELAY_CTL_MAGIC, NVKERNEL_RELAY_CTL_MAGIC_LEN);
        c->tag = tag;
        c->phase = NvKernelRelayPhase_Init;
        __sync_synchronize();
    }

    bool open(u32 run_tag) {
        tag = run_tag & 0xffffu;
        if (R_FAILED(smGetService(&srepo, "srepo:u")))
            return false;

        const u32 selector = 1;
        struct {
            u32 pool_size;
            u32 block_offset;
            u32 block_size;
        } info = {};

        Result rc = serviceDispatchInOut(&srepo, 13005, selector, info,
            .out_num_objects = 1,
            .out_objects = &logger,
            .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
            .out_handles = &sh_h);

        if (R_FAILED(rc) || sh_h == INVALID_HANDLE || info.pool_size < 0x400 ||
            info.block_size < 0x100) {
            close();
            return false;
        }

        pool_size = info.pool_size;
        shmemLoadRemote(&sh, sh_h, pool_size, Perm_Rw);
        if (R_FAILED(shmemMap(&sh))) {
            close();
            return false;
        }
        base = static_cast<u8*>(shmemGetAddr(&sh));

        slot_off[0] = info.block_offset;
        slot_sz[0] = info.block_size;
        num_slots = 1;

        for (size_t i = 1; i < MaxSlots; i++) {
            struct { u32 off; u32 sz; } next_blk = {};
            if (R_FAILED(serviceDispatchOut(&logger, 0, next_blk)))
                break;
            if (next_blk.off + next_blk.sz > pool_size || next_blk.sz < 0x100)
                break;
            slot_off[num_slots] = next_blk.off;
            slot_sz[num_slots] = next_blk.sz;
            num_slots++;
        }

        active = (base != nullptr && num_slots > 0);
        initControl();
        return active;
    }

    void flush() {
        if (!active || g_pos == 0)
            return;
        const size_t slots = dataSlots();
        if (!slots)
            return;

        const size_t max_payload = (slot_sz[0] > HeaderReserve + ChunkMetaMax + 1)
                                       ? (slot_sz[0] - HeaderReserve - ChunkMetaMax - 1)
                                       : 0;
        if (max_payload == 0)
            return;

        size_t total_chunks = (g_pos + max_payload - 1) / max_payload;
        if (total_chunks == 0)
            total_chunks = 1;
        if (total_chunks > slots)
            total_chunks = slots;

        for (size_t idx = 0; idx < total_chunks; idx++) {
            const u32 cur_off = slot_off[idx];
            const u32 cur_sz = slot_sz[idx];
            if (cur_off + cur_sz > pool_size || cur_sz <= HeaderReserve + ChunkMetaMax + 1)
                break;

            const size_t src_off = idx * max_payload;
            const size_t rem = (src_off < g_pos) ? (g_pos - src_off) : 0;
            const size_t take = rem > max_payload ? max_payload : rem;

            char* dst = reinterpret_cast<char*>(base + cur_off + HeaderReserve);
            const int hlen = std::snprintf(
                dst, ChunkMetaMax, "KHNK1:%04x:%zu/%zu:%zu\n",
                tag, idx, total_chunks, take);
            if (hlen > 0 && static_cast<size_t>(hlen) + take < cur_sz - HeaderReserve) {
                std::memcpy(dst + hlen, g_report + src_off, take);
                dst[hlen + take] = '\0';
            }
        }
        __sync_synchronize();
    }

    bool waitForAck(u32 expected, u32 timeout_error) {
        NvKernelRelayControl* c = control();
        if (!c)
            return false;
        const u64 deadline = armGetSystemTick() + armNsToTicks(15000000000ULL);
        while (c->ack < expected) {
            if (armGetSystemTick() >= deadline) {
                c->error = timeout_error;
                __sync_synchronize();
                c->phase = NvKernelRelayPhase_Error;
                __sync_synchronize();
                return false;
            }
            svcSleepThread(1000000ULL);
        }
        return true;
    }

    bool signalTextReady() {
        NvKernelRelayControl* c = control();
        if (!c)
            return false;
        c->seq = 0;
        c->chunk_offset = 0;
        c->chunk_length = 0;
        c->total_size = 0;
        c->sent = 0;
        c->error = 0;
        __sync_synchronize();
        c->phase = NvKernelRelayPhase_TextReady;
        __sync_synchronize();
        return waitForAck(1, 0xE001u);
    }

    bool streamBinary(const volatile u8* source, u32 size) {
        NvKernelRelayControl* c = control();
        const size_t slots = dataSlots();
        if (!c || !slots || (size && !source))
            return false;
        size_t payload_per_slot = 0;
        for (size_t i = 0; i < slots; i++) {
            if (slot_sz[i] <= HeaderReserve + ChunkMetaMax + 1)
                return false;
            const size_t cap = slot_sz[i] - HeaderReserve - ChunkMetaMax - 1;
            if (i == 0 || cap < payload_per_slot)
                payload_per_slot = cap;
        }
        if (!payload_per_slot)
            return false;

        c->total_size = size;
        c->sent = 0;
        c->error = 0;
        u32 sent = 0;
        u32 seq = 1;
        while (sent < size) {
            const u32 remaining = size - sent;
            const size_t chunk_cap = payload_per_slot * slots;
            const u32 chunk_len = remaining > chunk_cap ? static_cast<u32>(chunk_cap) : remaining;
            const u32 slots_used = static_cast<u32>((chunk_len + payload_per_slot - 1) / payload_per_slot);

            c->phase = NvKernelRelayPhase_Init;
            __sync_synchronize();
            for (u32 slot = 0; slot < slots_used; slot++) {
                const u32 within = slot * static_cast<u32>(payload_per_slot);
                u32 take = chunk_len - within;
                if (take > payload_per_slot)
                    take = static_cast<u32>(payload_per_slot);
                char* dst = reinterpret_cast<char*>(base + slot_off[slot] + HeaderReserve);
                const int hlen = std::snprintf(
                    dst, ChunkMetaMax, "KHNB2:%04x:%08x:%02x/%02x:%08x:%04x\n",
                    tag, seq, slot, slots_used, sent + within, take);
                if (hlen > 0 && static_cast<size_t>(hlen) + take <
                                    slot_sz[slot] - HeaderReserve) {
                    const volatile u8* src = source + sent + within;
                    for (u32 i = 0; i < take; i++)
                        dst[hlen + i] = static_cast<char>(src[i]);
                    dst[hlen + take] = '\0';
                }
            }
            c->seq = seq;
            c->chunk_offset = sent;
            c->chunk_length = chunk_len;
            c->sent = sent + chunk_len;
            __sync_synchronize();
            c->phase = NvKernelRelayPhase_BinaryReady;
            __sync_synchronize();
            if (!waitForAck(seq + 1, 0xE002u))
                return false;
            sent += chunk_len;
            seq++;
        }
        c->phase = NvKernelRelayPhase_Done;
        __sync_synchronize();
        return true;
    }

    void finishError(u32 error) {
        NvKernelRelayControl* c = control();
        if (c) {
            c->error = error;
            __sync_synchronize();
            c->phase = NvKernelRelayPhase_Error;
            __sync_synchronize();
        }
    }

    void close() {
        if (base) {
            shmemUnmap(&sh);
            base = nullptr;
        }
        if (sh_h != INVALID_HANDLE) {
            svcCloseHandle(sh_h);
            sh_h = INVALID_HANDLE;
        }
        serviceClose(&logger);
        serviceClose(&srepo);
        active = false;
    }
};

static SrepoRelay g_relay;

void flushRelay() {
    g_relay.flush();
}

struct NvKernelArgs {
    u32 tag;
    u32 sample_ram;
    u32 dump_offset; ///< Byte offset within PA 0x082000000 reserved RAM.
    u32 dump_size;   ///< Binary dump byte count; 0 = text report only.
};

void buildArgPrefix(char out[6]) {
    out[0] = 'K'; out[1] = 'H'; out[2] = 'N'; out[3] = 'K';
    out[4] = '1'; out[5] = ' ';
}

bool findArgsInAddressSpace(NvKernelArgs* out) {
    char needle[6];
    buildArgPrefix(needle);

    u64 addr = 0;
    for (u32 iter = 0; iter < 512; iter++) {
        MemoryInfo info = {};
        u32 page_info = 0;
        if (R_FAILED(svcQueryMemory(&info, &page_info, addr)))
            break;
        const u32 mtype = info.type & 0xffu;
        const bool safe_type = (mtype == MemType_CodeStatic ||
                                mtype == MemType_CodeMutable ||
                                mtype == MemType_Heap ||
                                mtype == MemType_MappedMemory ||
                                mtype == MemType_TransferMem);
        if (safe_type && (info.perm & Perm_R) && !(info.perm & Perm_X) &&
            info.size >= 0x1000 && info.size <= 0x40000) {
            const char* p = reinterpret_cast<const char*>(info.addr);
            const size_t limit = info.size - 32;
            for (size_t off = 0; off <= limit; off++) {
                if (std::memcmp(p + off, needle, 6) == 0) {
                    char buf[64] = {};
                    const size_t copy_n = (info.size - off - 6 < sizeof(buf) - 1)
                                              ? (info.size - off - 6)
                                              : (sizeof(buf) - 1);
                    std::memcpy(buf, p + off + 6, copy_n);
                    unsigned int tag = 0, sample = 1, dump_offset = 0, dump_size = 0;
                    if (std::sscanf(buf, "%x %u %x %x", &tag, &sample,
                                    &dump_offset, &dump_size) >= 1) {
                        out->tag = tag;
                        out->sample_ram = sample;
                        out->dump_offset = dump_offset;
                        out->dump_size = dump_size;
                        return true;
                    }
                }
            }
        }
        const u64 next = info.addr + info.size;
        if (next <= addr)
            break;
        addr = next;
    }
    return false;
}

struct IoRegion {
    u64 pa;
    u64 size;
    const char* tag;
};

constexpr IoRegion kNvKernelIo[] = {
    { 0x082000000ULL, 0x01400000ULL, "gpu_rsvd_20m_norm" },
    { 0x017070000ULL, 0x00001000ULL, "mmio_17070000" },
    { 0x017100000ULL, 0x00001000ULL, "mmio_17100000" },
    { 0x017140000ULL, 0x00001000ULL, "mmio_17140000" },
    { 0x01717e000ULL, 0x00001000ULL, "mmio_1717e000" },
};

// Tests the full nvkernel physical-pinning sequence (nvkernel-backing.md):
//   SVC 0x80(va, sz, 0x20, 0x20) -> SVC 0x81(self, va, sz) -> SVC 0x82(self, va, len)
//   -> SVC 0x80(va, sz, 0x20, 0x0).
void testPinSequence(const char* label, u64 va, u64 size) {
    char line[256];
    MemoryInfo mi0 = {}, mi1 = {}, mi2 = {};
    u32 pi = 0;
    svcQueryMemory(&mi0, &pi, va);

    Result r80_set = svcNvSetMemoryAttr80(va, size, 0x20, 0x20);
    svcQueryMemory(&mi1, &pi, va);

    PhysExtent ex = {};
    Result r81 = svcNvQueryPhysicalExtent81(&ex, CUR_PROCESS_HANDLE, va, size);

    Result r82 = 0xffffffffu;
    if (R_SUCCEEDED(r81) && ex.size > 0)
        r82 = svcNvReleasePhysicalExtent82(CUR_PROCESS_HANDLE, va, ex.size);

    Result r80_clr = 0xffffffffu;
    if (R_SUCCEEDED(r80_set))
        r80_clr = svcNvSetMemoryAttr80(va, size, 0x20, 0x0);

    svcQueryMemory(&mi2, &pi, va);

    std::snprintf(line, sizeof(line),
                  "  %-12s VA=0x%016llx sz=0x%llx type=%u attr(0x%x->0x%x->0x%x)\n"
                  "    svc80(set)=0x%08x svc81=0x%08x -> PA=0x%010llx V=0x%016llx len=0x%llx\n"
                  "    svc82(rel)=0x%08x svc80(clr)=0x%08x\n",
                  label,
                  static_cast<unsigned long long>(va),
                  static_cast<unsigned long long>(size),
                  mi0.type & 0xffu, mi0.attr, mi1.attr, mi2.attr,
                  r80_set, r81,
                  static_cast<unsigned long long>(ex.phys_base),
                  static_cast<unsigned long long>(ex.virt_base),
                  static_cast<unsigned long long>(ex.size),
                  r82, r80_clr);
    appendText(line);
    g_relay.flush();
}

alignas(0x1000) static char g_static_heap[0x10000];
alignas(0x1000) static u8 g_bss_pin_page[0x2000];

} // namespace

extern "C" {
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

    NvKernelArgs args = { 0x1000u, 1u, 0u, 0u };
    const bool found_args = findArgsInAddressSpace(&args);
    g_relay.open(args.tag);

    u64 own_pid = 0;
    svcGetProcessId(&own_pid, CUR_PROCESS_HANDLE);

    char line[256];
    std::snprintf(line, sizeof(line),
                  "=== kaiHEN nvkernel-probe v2 (NVRM RAM + SVC 0x80/0x81/0x82 VA->PA) ===\n"
                  "pid=%llu args_found=%u tag=%04x slots=%zu\n\n[SVC 0x55 QueryMemoryMapping]\n",
                  static_cast<unsigned long long>(own_pid),
                  found_args ? 1u : 0u, args.tag & 0xffffu, g_relay.num_slots);
    appendText(line);
    g_relay.flush();

    u64 va_rsvd = 0;
    u64 sz_rsvd = 0;
    nvkernel_el1_dma::Bar0VAs bar0_vas = {};
    for (const auto& reg : kNvKernelIo) {
        u64 va = 0, out_sz = 0;
        Result qrc = svcQueryMemoryMapping(&va, &out_sz, reg.pa, reg.size);
        std::snprintf(line, sizeof(line),
                      "  %-18s PA=0x%09llx rc=0x%08x VA=0x%016llx sz=0x%08llx\n",
                      reg.tag,
                      static_cast<unsigned long long>(reg.pa), qrc,
                      static_cast<unsigned long long>(va),
                      static_cast<unsigned long long>(out_sz));
        appendText(line);
        if (R_SUCCEEDED(qrc)) {
            if (reg.pa == 0x082000000ULL) {
                va_rsvd = va;
                sz_rsvd = out_sz;
            } else if (reg.pa == 0x017070000ULL) {
                bar0_vas.uflush_17070000 = va;
            } else if (reg.pa == 0x017100000ULL) {
                bar0_vas.pfb_17100000 = va;
            } else if (reg.pa == 0x017140000ULL) {
                bar0_vas.pltcg_17140000 = va;
            } else if (reg.pa == 0x01717e000ULL) {
                bar0_vas.ltcs_cbc_1717e000 = va;
            }
        }
    }
    g_relay.flush();

    // Test SVC 0x80 -> SVC 0x81 -> SVC 0x82 -> SVC 0x80(clr) VA->PA translation!
    appendText("\n[SVC 0x80/0x81/0x82 Physical Pinning & VA->PA Test]\n");
    g_relay.flush();

    // Touch our dedicated 8 KiB BSS page to ensure backing pages are committed.
    g_bss_pin_page[0] = 0x5a;
    g_bss_pin_page[0x1000] = 0xa5;
    testPinSequence("bss_8k", reinterpret_cast<u64>(g_bss_pin_page), sizeof(g_bss_pin_page));

    // Also test a fresh 2 MiB Heap allocation (svcSetHeapSize) -> pin first 16 KiB -> release -> shrink to 0.
    void* heap_addr = nullptr;
    Result hrc = svcSetHeapSize(&heap_addr, 0x200000);
    std::snprintf(line, sizeof(line), "  svcSetHeapSize(2M) rc=0x%08x addr=0x%016llx\n",
                  hrc, static_cast<unsigned long long>(reinterpret_cast<u64>(heap_addr)));
    appendText(line);
    g_relay.flush();
    if (R_SUCCEEDED(hrc) && heap_addr != nullptr) {
        static_cast<volatile u8*>(heap_addr)[0] = 0x42;
        testPinSequence("heap_16k", reinterpret_cast<u64>(heap_addr), 0x4000);
        void* dummy = nullptr;
        svcSetHeapSize(&dummy, 0);
    }

    nvkernel_audit::probeRemoteMemoryAudit(appendText, flushRelay);
    nvkernel_el1_dma::probeEl1DmaAndBar0(va_rsvd, bar0_vas, appendText, flushRelay);

    // Read-only deep inspection of PA 0x082000000..0x083400000 ("NVRM" + state + rings + strings).
    if (args.sample_ram && va_rsvd != 0)
        nvrm_inspect::inspectReservedRam(va_rsvd, sz_rsvd, appendText, flushRelay);

    if (args.dump_size == 0) {
        appendText("\n=== DONE ===\n");
        g_relay.flush();
        g_relay.close();
    } else {
        u32 dump_offset = args.dump_offset;
        u32 dump_size = args.dump_size;
        u32 clamp_error = 0;
        if (va_rsvd == 0 || sz_rsvd == 0 || dump_offset >= sz_rsvd) {
            dump_offset = 0;
            dump_size = 0;
            clamp_error = 0xE003u;
        } else if (static_cast<u64>(dump_offset) + dump_size > sz_rsvd) {
            dump_size = static_cast<u32>(sz_rsvd - dump_offset);
        }
        std::snprintf(line, sizeof(line),
                      "\n=== BINARY DUMP: offset=0x%x size=0x%x VA=0x%016llx ===\n",
                      dump_offset, dump_size,
                      static_cast<unsigned long long>(va_rsvd + dump_offset));
        appendText(line);
        appendText("=== DONE ===\n");
        g_relay.flush();
        if (!g_relay.signalTextReady()) {
            g_relay.close();
        } else if (clamp_error) {
            g_relay.finishError(clamp_error);
            g_relay.close();
        } else {
            const volatile u8* source = reinterpret_cast<const volatile u8*>(
                va_rsvd + dump_offset);
            if (!g_relay.streamBinary(source, dump_size))
                g_relay.finishError(0xE004u);
            g_relay.close();
        }
    }

    smExit();
    return 0;
}
