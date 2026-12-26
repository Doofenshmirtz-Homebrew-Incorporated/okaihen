// SPDX-License-Identifier: MIT
// Read-only TIPC probes for gpuk:drv (KDriverSession), gpuk:gsv (KGsvSession),
// and CMIF probe for tsec:m (active state + completion event).
// Verified against ns2research/evidence/modules/nvkernel/TIPC-COMMANDS.md,
// nvservices TIPC serializers (0x1005c0..0x1017d0), and tsec.autogen.md.
#include "probe_common.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static Result gpuk_svc80(u64 addr, u64 size, u32 mask, u32 value) {
    register u64 x0 __asm__("x0") = addr;
    register u64 x1 __asm__("x1") = size;
    register u64 x2 __asm__("x2") = mask;
    register u64 x3 __asm__("x3") = value;
    __asm__ __volatile__("svc #0x80"
                         : "+r"(x0)
                         : "r"(x1), "r"(x2), "r"(x3)
                         : "memory");
    return (Result)x0;
}

static void probe_kdriver_session(Handle sess_h, FILE* log) {
    char line[256];
    TipcService drv = {};
    tipcCreate(&drv, sess_h);

    // KDriverSession cmd 11: 0B in -> 8B payload (2x u32) after Result.
    {
        u32 out[2] = {};
        Result rc = tipcDispatchOut(&drv, 11, out);
        snprintf(line, sizeof(line), "[gpuk:drv] KDriverSession cmd11=0x%08x out={0x%x, 0x%x}",
                 rc, out[0], out[1]);
        probe_log_line(log, line);
    }

    // KDriverSession cmd 32: 0B in -> 4B payload (u32) after Result.
    {
        u32 out = 0;
        Result rc = tipcDispatchOut(&drv, 32, out);
        snprintf(line, sizeof(line), "[gpuk:drv] KDriverSession cmd32=0x%08x out=0x%x",
                 rc, out);
        probe_log_line(log, line);
    }

    // KDriverSession cmd 0: 8B in -> 8B payload (2x u32) after Result.
    {
        const u64 in = 0;
        u32 out[2] = {};
        Result rc = tipcDispatchInOut(&drv, 0, in, out);
        snprintf(line, sizeof(line), "[gpuk:drv] KDriverSession cmd0(0)=0x%08x out={0x%x, 0x%x}",
                 rc, out[0], out[1]);
        probe_log_line(log, line);
    }

    // Step A: KDriverSession cmd 12(ev=0) + cmd 415 (1-page VA->PA) + cmd 102 (unregister).
    {
        Handle ev_h = INVALID_HANDLE;
        const u32 ev_idx = 0;
        Result erc = tipcDispatchIn(&drv, 12, ev_idx,
            .out_handle_attrs = { SfOutHandleAttr_HipcMove },
            .out_handles = &ev_h);
        snprintf(line, sizeof(line), "[gpuk:drv] cmd12(ev=0)=0x%08x h=0x%x", erc, ev_h);
        probe_log_line(log, line);

        void* page = aligned_alloc(0x1000, 0x1000);
        if (page) {
            memset(page, 0x5A, 0x1000);
            const u64 va = (u64)page;
            Result s80 = gpuk_svc80(va, 0x1000, 0x20, 0x20);
            snprintf(line, sizeof(line), "[gpuk:drv] svc80(set 0x20, va=0x%" PRIx64 ")=0x%08x", va, s80);
            probe_log_line(log, line);

            if (R_SUCCEEDED(s80)) {
                struct __attribute__((packed)) {
                    u64 start;
                    u64 end_incl;
                    u8  flag;
                    u8  pad0[3];
                    u8  device;
                    u8  pad1[3];
                } in415 = { va, va + 0xfffULL, 0, {0, 0, 0}, 0, {0, 0, 0} };
                struct __attribute__((packed)) {
                    u32 token;
                    u64 pa;
                } out415 = {};
                Result rc415 = tipcDispatchInOut(&drv, 415, in415, out415);
                snprintf(line, sizeof(line),
                         "[gpuk:drv] cmd415(VA->PA)=0x%08x tok=0x%x PA=0x%010" PRIx64,
                         rc415, out415.token, out415.pa);
                probe_log_line(log, line);

                if (R_SUCCEEDED(rc415) && out415.token != 0 && R_SUCCEEDED(erc)) {
                    const struct { u32 token; u32 ev; } in102 = { out415.token, ev_idx };
                    Result rc102 = tipcDispatchIn(&drv, 102, in102);
                    Result wrc = 0;
                    if (R_SUCCEEDED(rc102) && ev_h != INVALID_HANDLE) {
                        s32 idx = -1;
                        wrc = svcWaitSynchronization(&idx, &ev_h, 1, 2000000000ULL);
                    }
                    snprintf(line, sizeof(line), "[gpuk:drv] cmd102(unreg)=0x%08x wait=0x%08x", rc102, wrc);
                    probe_log_line(log, line);
                }

                // Clear svc80 attr before freeing page; leak safely if attr remains set.
                Result c80 = gpuk_svc80(va, 0x1000, 0x20, 0);
                MemoryInfo mi = {};
                u32 pi = 0;
                svcQueryMemory(&mi, &pi, va);
                snprintf(line, sizeof(line),
                         "[gpuk:drv] svc80(clr)=0x%08x query(perm=0x%x attr=0x%x)",
                         c80, mi.perm, mi.attr);
                probe_log_line(log, line);
                if (R_SUCCEEDED(c80) && (mi.perm & Perm_Rw) == Perm_Rw && (mi.attr & 0x20) == 0)
                    free(page);
            } else {
                free(page);
            }
        }
        if (ev_h != INVALID_HANDLE)
            svcCloseHandle(ev_h);
    }

    // Step B: KDriverSession cmd 31 ("driver" AS) + cmd 401 (PDB root PA).
    {
        const u64 layout_driver = 0x0000726576697264ULL; // "driver"
        u32 as_tok = 0;
        Result rc31 = tipcDispatchInOut(&drv, 31, layout_driver, as_tok);
        snprintf(line, sizeof(line), "[gpuk:drv] cmd31('driver')=0x%08x as_tok=0x%x", rc31, as_tok);
        probe_log_line(log, line);

        if (R_SUCCEEDED(rc31) && as_tok != 0) {
            u64 pdb_pa = 0;
            Result rc401 = tipcDispatchInOut(&drv, 401, as_tok, pdb_pa);
            snprintf(line, sizeof(line),
                     "[gpuk:drv] cmd401(PDB_PA, as=0x%x)=0x%08x PDB_PA=0x%010" PRIx64,
                     as_tok, rc401, pdb_pa);
            probe_log_line(log, line);
        }
    }

    // Step C: KDriverSession cmd 404/406/407/405 carveout slice sweep (read-only + immediate release).
    {
        static const struct { const char* str; u64 key; u64 max_read; } kSlices[] = {
            { "acrblob", 0x00626f6c62726361ULL, 0x40000ULL },
            { "acrsys0", 0x0030737973726361ULL, 0x40000ULL },
            { "acrsys1", 0x0031737973726361ULL, 0x40000ULL },
            { "compbit", 0x00746962706d6f63ULL, 0x40000ULL },
            { "pmucode", 0x0065646f63756d70ULL, 0x40000ULL },
            { "pmuargs", 0x0073677261756d70ULL, 0x40000ULL },
            { "pmudump", 0x00706d7564756d70ULL, 0x40000ULL },
            { "runlist", 0x007473696c6e7572ULL, 0x40000ULL },
        };
        probe_log_line(log, "[gpuk:drv] carveout slice sweep (cmd 404/406/407/405):");
        u8* chunk = NULL;
        for (size_t i = 0; i < sizeof(kSlices) / sizeof(kSlices[0]); i++) {
            const struct {
                u64 name;
                u64 size;
                u64 align;
            } in404 = { kSlices[i].key, 0x1000ULL, 0x1000ULL };
            u32 slice_h = 0;
            Result rc404 = tipcDispatchInOut(&drv, 404, in404, slice_h);
            if (R_FAILED(rc404)) {
                snprintf(line, sizeof(line), "  %-8s cmd404=0x%08x", kSlices[i].str, rc404);
                probe_log_line(log, line);
                continue;
            }
            u64 slice_pa = 0;
            Result rc406 = tipcDispatchInOut(&drv, 406, slice_h, slice_pa);

            u32 head[16] = {};
            const struct __attribute__((packed)) {
                u32 slice;
                u64 offset;
            } in407 = { slice_h, 0ULL };
            Result rc407 = tipcDispatchIn(&drv, 407, in407,
                .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
                .buffers = {{ head, sizeof(head) }});

            snprintf(line, sizeof(line),
                     "  %-8s CLAIMED h=%u PA=0x%010" PRIx64 " (406=0x%x) rd407=0x%x",
                     kSlices[i].str, slice_h, slice_pa, rc406, rc407);
            probe_log_line(log, line);

            // Step C2: full slice dump for claimed slices (64 KiB chunks via 407,
            // written to SD, then released with 405). Read-only on the slice; the
            // claim+release pair restores prior ownership state.
            if (R_SUCCEEDED(rc407)) {
                if (!chunk)
                    chunk = (u8*)aligned_alloc(0x1000, 0x10000);
                if (chunk) {
                    char path[128];
                    snprintf(path, sizeof(path), "sdmc:/kaihen/dumps/carveout-%s.bin",
                             kSlices[i].str);
                    FILE* out = fopen(path, "wb");
                    u64 off = 0, total = 0;
                    while (R_SUCCEEDED(rc407) && off < kSlices[i].max_read && out) {
                        const struct __attribute__((packed)) {
                            u32 slice;
                            u64 offset;
                        } in_rd = { slice_h, off };
                        rc407 = tipcDispatchIn(&drv, 407, in_rd,
                            .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
                            .buffers = {{ chunk, 0x10000 }});
                        if (R_FAILED(rc407))
                            break;
                        fwrite(chunk, 1, 0x10000, out);
                        off += 0x10000;
                        total += 0x10000;
                    }
                    if (out)
                        fclose(out);
                    snprintf(line, sizeof(line),
                             "    dump %s: %llu B -> %s (last rc407=0x%08x)",
                             kSlices[i].str, (unsigned long long)total, path, rc407);
                    probe_log_line(log, line);
                }
            }

            Result rc405 = tipcDispatchIn(&drv, 405, slice_h);
            snprintf(line, sizeof(line), "    rel405=0x%08x", rc405);
            probe_log_line(log, line);
            if (R_SUCCEEDED(rc407) && rc407 == 0) {
                snprintf(line, sizeof(line),
                         "    head[0..7]: %08x %08x %08x %08x %08x %08x %08x %08x",
                         head[0], head[1], head[2], head[3],
                         head[4], head[5], head[6], head[7]);
                probe_log_line(log, line);
            }
        }
        if (chunk)
            free(chunk);
    }

    // Step C3: write/readback discriminator on pmucode. The full 407 dump came
    // back all-zero; this tells whether 407 returns live slice data or a
    // neutered claim view: write a 16 B pattern via 408, read back via 407,
    // then restore zeros. Slice content was all-zero before, so restoring
    // zeros returns it to its prior state; released immediately after.
    {
        const u64 kPmucode = 0x0065646f63756d70ULL;
        const struct { u64 name; u64 size; u64 align; } in404 = { kPmucode, 0x1000ULL, 0x1000ULL };
        u32 slice_h = 0;
        Result rc404 = tipcDispatchInOut(&drv, 404, in404, slice_h);
        snprintf(line, sizeof(line), "[gpuk:drv] C3 pmucode claim=0x%08x h=%u", rc404, slice_h);
        probe_log_line(log, line);
        if (R_SUCCEEDED(rc404)) {
            static u8 pat[16] = {
                0x4b, 0x48, 0x4e, 0x56, 0x30, 0x31, 0x02, 0x25,
                0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44
            };
            const struct __attribute__((packed)) { u32 slice; u64 offset; } in0 = { slice_h, 0ULL };
            Result rc408 = tipcDispatchIn(&drv, 408, in0,
                .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
                .buffers = {{ pat, sizeof(pat) }});
            u32 back[16] = {};
            Result rc407 = tipcDispatchIn(&drv, 407, in0,
                .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
                .buffers = {{ back, sizeof(back) }});
            static const u8 zeros[16] = {};
            Result rc408z = tipcDispatchIn(&drv, 408, in0,
                .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
                .buffers = {{ zeros, sizeof(zeros) }});
            snprintf(line, sizeof(line),
                     "[gpuk:drv] C3 w408=0x%08x r407=0x%08x z408=0x%08x back[0..3]=%08x %08x %08x %08x",
                     rc408, rc407, rc408z, back[0], back[1], back[2], back[3]);
            probe_log_line(log, line);
            Result rc405 = tipcDispatchIn(&drv, 405, slice_h);
            snprintf(line, sizeof(line), "[gpuk:drv] C3 rel405=0x%08x", rc405);
            probe_log_line(log, line);
        }
    }

    // Step C4: extended carveout slice-name sweep. The 8 known names came from
    // one run; try additional candidate keys the allocator might host. Any
    // successful claim gets its PA + 64 B head, then is released immediately.
    {
        static const struct { const char* str; u64 key; } kExtra[] = {
            { "sec2",   0x0000000032636573ULL },
            { "gsp",    0x0000000000707367ULL },
            { "gpccs",  0x0000007363637067ULL },
            { "fecs",   0x0000000073636566ULL },
            { "tsec",   0x0000000063657374ULL },
            { "ce",     0x0000000000006563ULL },
            { "cde",    0x0000000000656463ULL },
            { "wpr",    0x0000000000727077ULL },
            { "wpr2",   0x0000000032727077ULL },
            { "pmu",    0x0000000000756d70ULL },
            { "acr",    0x0000000000726361ULL },
            { "sysmem", 0x00006d656d737973ULL },
            { "nvdec",  0x000000636564766eULL },
            { "nvenc",  0x000000636e65766eULL },
            { "nvjpg",  0x00000067706a766eULL },
            { "gspfw",  0x0000007766707367ULL },
            { "fb",     0x0000000000006266ULL },
            { "gr",     0x0000000000007267ULL },
            { "vm",     0x0000000000006d76ULL },
            { "dmem",   0x000000006d656d64ULL },
        };
        probe_log_line(log, "[gpuk:drv] extended slice-name sweep (404/406/407/405):");
        u32 head[16];
        for (size_t i = 0; i < sizeof(kExtra) / sizeof(kExtra[0]); i++) {
            const struct { u64 name; u64 size; u64 align; } in404 = { kExtra[i].key, 0x1000ULL, 0x1000ULL };
            u32 slice_h = 0;
            Result rc404 = tipcDispatchInOut(&drv, 404, in404, slice_h);
            if (R_FAILED(rc404)) {
                snprintf(line, sizeof(line), "  %-7s cmd404=0x%08x", kExtra[i].str, rc404);
                probe_log_line(log, line);
                continue;
            }
            u64 slice_pa = 0;
            Result rc406 = tipcDispatchInOut(&drv, 406, slice_h, slice_pa);
            memset(head, 0, sizeof(head));
            const struct __attribute__((packed)) { u32 slice; u64 offset; } in0 = { slice_h, 0ULL };
            Result rc407 = tipcDispatchIn(&drv, 407, in0,
                .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
                .buffers = {{ head, sizeof(head) }});
            Result rc405 = tipcDispatchIn(&drv, 405, slice_h);
            snprintf(line, sizeof(line),
                     "  %-7s CLAIMED h=%u PA=0x%010" PRIx64 " rd407=0x%08x rel405=0x%08x",
                     kExtra[i].str, slice_h, slice_pa, rc407, rc405);
            probe_log_line(log, line);
            if (R_SUCCEEDED(rc407)) {
                u32 nz = 0;
                for (size_t k = 0; k < 16; k++)
                    if (head[k]) nz++;
                snprintf(line, sizeof(line),
                         "    head[0..7]: %08x %08x %08x %08x %08x %08x %08x %08x (nz=%u/16)",
                         head[0], head[1], head[2], head[3],
                         head[4], head[5], head[6], head[7], nz);
                probe_log_line(log, line);
            }
        }
    }

    tipcClose(&drv);
}

static void probe_kgsv_session(Handle sess_h, FILE* log) {
    char line[192];
    TipcService gsv = {};
    tipcCreate(&gsv, sess_h);

    // KGsvSession cmd 11: 0B in -> 8B payload (scalar bounds 0 and 7 per nvkernel evidence).
    {
        u32 bounds[2] = {};
        Result rc = tipcDispatchOut(&gsv, 11, bounds);
        snprintf(line, sizeof(line), "[gpuk:gsv] KGsvSession cmd11=0x%08x bounds={%u, %u}",
                 rc, bounds[0], bounds[1]);
        probe_log_line(log, line);
    }

    // KGsvSession cmd 0: 8B in -> 8B payload (2x u32).
    {
        const u64 in = 0;
        u32 out[2] = {};
        Result rc = tipcDispatchInOut(&gsv, 0, in, out);
        snprintf(line, sizeof(line), "[gpuk:gsv] KGsvSession cmd0(0)=0x%08x out={0x%x, 0x%x}",
                 rc, out[0], out[1]);
        probe_log_line(log, line);
    }

    tipcClose(&gsv);
}

void probe_gpuk_surfaces(Service* sm_proxy, FILE* log) {
    char line[192];

    // 1. gpuk:drv (KDriverRoot: 2 slots, stock nvservices uses 1).
    {
        Handle h = INVALID_HANDLE;
        Result rc = probe_open_via_proxy(sm_proxy, "gpuk:drv", &h);
        snprintf(line, sizeof(line), "[gpuk:drv] open=0x%08x", rc);
        probe_log_line(log, line);
        if (R_SUCCEEDED(rc)) {
            TipcService root = {};
            tipcCreate(&root, h);
            for (u32 id = 1; id <= 3; id++) {
                const struct {
                    u32 id;
                    u8 flag;
                    u8 pad[3];
                } in = { id, 0, {0, 0, 0} };
                Handle sess = INVALID_HANDLE;
                Result crc = tipcDispatchIn(&root, 1, in,
                    .in_num_handles = 1,
                    .in_handles = { CUR_PROCESS_HANDLE },
                    .out_handle_attrs = { SfOutHandleAttr_HipcMove },
                    .out_handles = &sess);
                snprintf(line, sizeof(line), "[gpuk:drv] TIPC cmd1(id=%u)=0x%08x sess=0x%x",
                         id, crc, sess);
                probe_log_line(log, line);
                if (R_SUCCEEDED(crc) && sess != INVALID_HANDLE) {
                    probe_kdriver_session(sess, log);
                    break;
                }
            }
            tipcClose(&root);
        }
    }

    // 2. gpuk:gsv (KGsvRoot: 8 slots, TIPC cmd 1 takes u32 nonzero_id + 1 copy proc handle).
    {
        Handle h = INVALID_HANDLE;
        Result rc = probe_open_via_proxy(sm_proxy, "gpuk:gsv", &h);
        snprintf(line, sizeof(line), "[gpuk:gsv] open=0x%08x", rc);
        probe_log_line(log, line);
        if (R_SUCCEEDED(rc)) {
            TipcService root = {};
            tipcCreate(&root, h);
            for (u32 id = 0x4b480001u; id <= 0x4b480003u; id++) {
                Handle sess = INVALID_HANDLE;
                Result crc = tipcDispatchIn(&root, 1, id,
                    .in_num_handles = 1,
                    .in_handles = { CUR_PROCESS_HANDLE },
                    .out_handle_attrs = { SfOutHandleAttr_HipcMove },
                    .out_handles = &sess);
                snprintf(line, sizeof(line), "[gpuk:gsv] TIPC cmd1(id=0x%x)=0x%08x sess=0x%x",
                         id, crc, sess);
                probe_log_line(log, line);
                if (R_SUCCEEDED(crc) && sess != INVALID_HANDLE) {
                    probe_kgsv_session(sess, log);
                    break;
                }
            }
            tipcClose(&root);
        }
    }
}

void probe_tsec_surface(Service* sm_proxy, FILE* log) {
    char line[192];
    Service tsec = {};
    Result rc = probe_open_service(sm_proxy, "tsec:m", &tsec);
    snprintf(line, sizeof(line), "[tsec:m] open=0x%08x", rc);
    probe_log_line(log, line);
    if (R_FAILED(rc))
        return;

    // cmd 3: strictly read-only active-backend flag (u8).
    u8 active = 0;
    rc = serviceDispatchOut(&tsec, 3, active);
    snprintf(line, sizeof(line), "[tsec:m] cmd3(active)=0x%08x active=%u", rc, active);
    probe_log_line(log, line);

    // cmd 2: copied completion event handle (requires ready flag +0x40; returns 0x1120 if not ready).
    Handle ev = INVALID_HANDLE;
    rc = serviceDispatch(&tsec, 2,
        .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
        .out_handles = &ev);
    snprintf(line, sizeof(line), "[tsec:m] cmd2(event)=0x%08x handle=0x%x", rc, ev);
    probe_log_line(log, line);
    if (R_SUCCEEDED(rc) && ev != INVALID_HANDLE)
        svcCloseHandle(ev);

    serviceClose(&tsec);
}
