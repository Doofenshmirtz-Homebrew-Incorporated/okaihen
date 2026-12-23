// SPDX-License-Identifier: GPL-2.0-only
// creport-dump: Switch 2 KAC-donor NSO launched under creport (0400000000000036).
// Uses creport's DebugFlags=2 (ForceDebugProd) and SVCs 0x60/0x63/0x67/0x69/0x6a
// to inspect crashed processes (memory map including Normal/heap, thread contexts,
// or arbitrary virtual memory ranges) without terminating the target.
//
// Receives args via ldr:shel SetProgramArguments:
//   "KHCR1 <target_pid> <op> <submit_erpt> <addr_hex> <size_hex> [<tag_hex>]"
//   op=0: OpInfo (memory map + threads + regs)
//   op=1: OpRead (raw bytes [addr, addr + size))
//   op=2: OpProbe (SAC reachability + csrng read + attach test on target_pid)
// When tag_hex != 0, publishes as "khcr-<tag>.bin" with unique ErrorCode
// "2998-<tag>" (bypassing erpt:c dedup); tag_hex == 0 preserves legacy
// "kaihen-creport.bin" / "2999-0001" for donor-ctl compatibility.
#include <cstdio>
#include <cstring>
#include <switch.h>

namespace {

constexpr u32 OpInfo  = 0;
constexpr u32 OpRead  = 1;
constexpr u32 OpProbe = 2;
constexpr size_t MaxPayload = 128 * 1024;

struct CreportDumpArgs {
    u64 target_pid;
    u32 op;
    u32 submit_erpt;
    u64 addr;
    u64 size;
    u32 tag;
};

static u8 g_payload[MaxPayload] = {};

void buildArgPrefix(char out[6]) {
    out[0] = 'K'; out[1] = 'H'; out[2] = 'C'; out[3] = 'R';
    out[4] = '1'; out[5] = ' ';
}

bool findArgsInAddressSpace(CreportDumpArgs* out) {
    char needle[6];
    buildArgPrefix(needle);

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
                if (std::memcmp(p + off, needle, 6) == 0) {
                    char buf[128] = {};
                    const size_t rem = info.size - off - 6;
                    const size_t copy_n = rem < (sizeof(buf) - 1) ? rem : (sizeof(buf) - 1);
                    std::memcpy(buf, p + off + 6, copy_n);
                    unsigned long long pid = 0, raddr = 0, rsize = 0;
                    unsigned int op = 0, submit = 0, tag = 0;
                    const int n = std::sscanf(buf, "%llu %u %u %llx %llx %x",
                                              &pid, &op, &submit, &raddr, &rsize, &tag);
                    if (n >= 3) {
                        out->target_pid = pid;
                        out->op = op;
                        out->submit_erpt = submit;
                        out->addr = raddr;
                        out->size = rsize;
                        out->tag = (n >= 6) ? (tag & 0xffffu) : 0u;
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

size_t dumpProcessInfo(Handle dbg, u8* dst, size_t max_dst, Result* out_rc) {
    size_t pos = 0;
    auto append = [&](const char* s) {
        const size_t n = std::strlen(s);
        if (pos + n < max_dst) {
            std::memcpy(dst + pos, s, n);
            pos += n;
        }
    };

    char line[256];
    u64 threads[64] = {};
    u32 thread_count = 0;
    u64 prog_id = 0;
    char proc_name[13] = {};

    for (u32 i = 0; i < 256; i++) {
        DebugEventInfo ev = {};
        if (R_FAILED(svcGetDebugEvent(&ev, dbg)))
            break;
        if (ev.type == DebugEventType_CreateProcess) {
            prog_id = ev.info.create_process.program_id;
            std::memcpy(proc_name, ev.info.create_process.name, 12);
            proc_name[12] = '\0';
        } else if (ev.type == DebugEventType_CreateThread) {
            if (thread_count < 64)
                threads[thread_count++] = ev.info.create_thread.thread_id;
        }
    }

    std::snprintf(line, sizeof(line),
                  "=== creport-dump INFO ===\nProgramId: %016llx  Name: %s  Threads: %u\n\n[Memory Map]\n",
                  static_cast<unsigned long long>(prog_id), proc_name, thread_count);
    append(line);

    u64 addr = 0;
    for (u32 i = 0; i < 256; i++) {
        MemoryInfo mi = {};
        u32 pi = 0;
        Result qrc = svcQueryDebugProcessMemory(&mi, &pi, dbg, addr);
        if (R_FAILED(qrc))
            break;
        const u32 mtype = mi.type & 0xffu;
        if (mtype != MemType_Unmapped) {
            std::snprintf(line, sizeof(line),
                          "  %016llx - %016llx  size=%010llx  type=%02u  perm=%u  attr=%u\n",
                          static_cast<unsigned long long>(mi.addr),
                          static_cast<unsigned long long>(mi.addr + mi.size),
                          static_cast<unsigned long long>(mi.size),
                          mtype, mi.perm, mi.attr);
            append(line);
        }
        const u64 next = mi.addr + mi.size;
        if (next <= addr)
            break;
        addr = next;
    }

    append("\n[Threads]\n");
    const u32 show_threads = thread_count < 8 ? thread_count : 8;
    for (u32 i = 0; i < show_threads; i++) {
        ThreadContext tc = {};
        Result trc = svcGetDebugThreadContext(&tc, dbg, threads[i], RegisterGroup_CpuAll);
        if (R_SUCCEEDED(trc)) {
            std::snprintf(line, sizeof(line),
                          "  tid=%llu  PC=%016llx  LR=%016llx  SP=%016llx  X0=%016llx\n",
                          static_cast<unsigned long long>(threads[i]),
                          static_cast<unsigned long long>(tc.pc.x),
                          static_cast<unsigned long long>(tc.lr),
                          static_cast<unsigned long long>(tc.sp),
                          static_cast<unsigned long long>(tc.cpu_gprs[0].x));
            append(line);
        }
    }

    *out_rc = 0;
    return pos;
}

size_t dumpProcessMemory(Handle dbg, u64 addr, u64 size, u8* dst, size_t max_dst, Result* out_rc) {
    if (size > max_dst)
        size = max_dst;
    size_t done = 0;
    Result rc = 0;
    while (done < size) {
        const size_t chunk = (size - done > 0x1000) ? 0x1000 : (size - done);
        rc = svcReadDebugProcessMemory(dst + done, dbg, addr + done, chunk);
        if (R_FAILED(rc))
            break;
        done += chunk;
    }
    *out_rc = rc;
    return done;
}

size_t runCreportProbe(u64 target_pid, u32 tag, u8* dst, size_t max_dst) {
    size_t pos = 0;
    auto append = [&](const char* s) {
        const size_t n = std::strlen(s);
        if (pos + n < max_dst - 1) {
            std::memcpy(dst + pos, s, n);
            pos += n;
            dst[pos] = '\0';
        }
    };

    u64 own_pid = 0;
    svcGetProcessId(&own_pid, CUR_PROCESS_HANDLE);

    char line[256];
    std::snprintf(line, sizeof(line),
                  "=== kaiHEN creport-dump PROBE (creport 0400000000000036 KAC donor) ===\n"
                  "own_pid=%llu target_pid=%llu tag=%04x\n\n[SAC reachability]\n",
                  static_cast<unsigned long long>(own_pid),
                  static_cast<unsigned long long>(target_pid), tag);
    append(line);

    static constexpr const char* kSac[] = { "caps2:s", "csrng", "erpt:c", "fatal:u", "pgl" };
    for (const char* name : kSac) {
        Handle h = INVALID_HANDLE;
        const Result orc = smGetServiceOriginal(&h, smEncodeName(name));
        std::snprintf(line, sizeof(line), "  %-10s open=0x%08x\n", name, orc);
        append(line);
        if (R_SUCCEEDED(orc) && h != INVALID_HANDLE)
            svcCloseHandle(h);
    }

    append("\n[csrng cmd 0 (GetRandomBytes, 16B)]\n");
    Service csrng = {};
    const Result corc = smGetService(&csrng, "csrng");
    if (R_SUCCEEDED(corc)) {
        u8 rnd[16] = {};
        const Result rrc = serviceDispatch(&csrng, 0,
            .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
            .buffers = {{ rnd, sizeof(rnd) }});
        std::snprintf(line, sizeof(line), "  csrng cmd0 rc=0x%08x hex=", rrc);
        append(line);
        for (size_t i = 0; i < sizeof(rnd); i++) {
            std::snprintf(line, sizeof(line), "%02x", rnd[i]);
            append(line);
        }
        append("\n");
        serviceClose(&csrng);
    } else {
        std::snprintf(line, sizeof(line), "  csrng open=0x%08x\n", corc);
        append(line);
    }

    append("\n[SVC 0x60 DebugActiveProcess check (ForceDebugProd)]\n");
    Handle dbg = INVALID_HANDLE;
    const Result arc = svcDebugActiveProcess(&dbg, target_pid);
    std::snprintf(line, sizeof(line),
                  "  svcDebugActiveProcess(pid=%llu)=0x%08x (0xfa01=InvalidState on running PID; 0x0 on crashed PID)\n",
                  static_cast<unsigned long long>(target_pid), arc);
    append(line);
    if (R_SUCCEEDED(arc) && dbg != INVALID_HANDLE) {
        Result irc = 0;
        pos += dumpProcessInfo(dbg, dst + pos, max_dst - pos, &irc);
        svcCloseHandle(dbg);
    }

    append("\n=== DONE ===\n");
    return pos;
}

void publishViaErpt(const u8* payload, size_t payload_size, u32 tag) {
    Service erpt_c = {};
    if (R_FAILED(smGetService(&erpt_c, "erpt:c")))
        return;

    char attach_name[32] = {};
    char err_code[16] = {};
    if (tag != 0) {
        std::snprintf(attach_name, sizeof(attach_name), "khcr-%04x.bin", tag & 0xffffu);
        std::snprintf(err_code, sizeof(err_code), "2998-%04u", tag % 10000u);
    } else {
        std::snprintf(attach_name, sizeof(attach_name), "kaihen-creport.bin");
        std::snprintf(err_code, sizeof(err_code), "2999-0001");
    }

    const u32 attach_flags = 0x10000u;
    u8 attach_id[20] = {};

    Result rc = serviceDispatchInOut(&erpt_c, 15, attach_flags, attach_id,
        .buffer_attrs = {
            SfBufferAttr_HipcMapAlias | SfBufferAttr_In,
            SfBufferAttr_HipcMapAlias | SfBufferAttr_In,
        },
        .buffers = {
            { attach_name, sizeof(attach_name) },
            { payload, payload_size ? payload_size : 1 },
        });

    if (R_SUCCEEDED(rc)) {
        u8 ctx[0x160] = {};
        const u32 field_count = 1;
        const u32 category_id = 1;
        const u32 entry[4] = { 10 /* ErrorCode */, 4 /* String */, 0, 9 };
        std::memcpy(ctx + 0x04, &field_count, 4);
        std::memcpy(ctx + 0x08, &category_id, 4);
        std::memcpy(ctx + 0x10, entry, sizeof(entry));

        const u32 submit_in[3] = { 0, 0, 0 };
        serviceDispatchIn(&erpt_c, 10, submit_in,
            .buffer_attrs = {
                SfBufferAttr_HipcMapAlias | SfBufferAttr_In,
                SfBufferAttr_HipcMapAlias | SfBufferAttr_In,
                SfBufferAttr_HipcMapAlias | SfBufferAttr_In,
            },
            .buffers = {
                { ctx, sizeof(ctx) },
                { err_code, sizeof(err_code) },
                { attach_id, sizeof(attach_id) },
            });
        serviceDispatch(&erpt_c, 40);
    }
    serviceClose(&erpt_c);
}

} // namespace

extern "C" {
u32 __nx_applet_type = AppletType_None;
size_t __nx_heap_size = 0x200000;
void __appInit(void) {}
void __appExit(void) {}
}

int main(int argc, char** argv) {
    NX_IGNORE_ARG(argc);
    NX_IGNORE_ARG(argv);

    if (R_FAILED(smInitialize()))
        return 1;

    CreportDumpArgs args = {};
    if (!findArgsInAddressSpace(&args) || args.target_pid == 0) {
        smExit();
        return 2;
    }

    size_t produced = 0;
    if (args.op == OpProbe) {
        produced = runCreportProbe(args.target_pid, args.tag, g_payload, sizeof(g_payload));
    } else {
        Handle dbg = INVALID_HANDLE;
        const Result attach_rc = svcDebugActiveProcess(&dbg, args.target_pid);
        Result op_rc = attach_rc;
        if (R_SUCCEEDED(attach_rc) && dbg != INVALID_HANDLE) {
            if (args.op == OpRead) {
                produced = dumpProcessMemory(dbg, args.addr, args.size,
                                             g_payload, sizeof(g_payload), &op_rc);
            } else {
                produced = dumpProcessInfo(dbg, g_payload, sizeof(g_payload), &op_rc);
            }
            svcCloseHandle(dbg);
        } else {
            produced = static_cast<size_t>(std::snprintf(
                reinterpret_cast<char*>(g_payload), sizeof(g_payload),
                "creport-dump attach failed: pid=%llu attach_rc=0x%08x\n",
                static_cast<unsigned long long>(args.target_pid), attach_rc));
        }
    }

    if (args.submit_erpt && produced > 0) {
        publishViaErpt(g_payload, produced, args.tag);
    }

    smExit();
    return 0;
}
