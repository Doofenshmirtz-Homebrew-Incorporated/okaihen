// SPDX-License-Identifier: MIT
// KDriverSession kernel GMMU fuzzer (GSP/keys Thread 6).
//
// Goal: find a memory-safety bug in nvkernel's KDriverSession command handlers
// reachable from a gpuk:drv client. A kernel OOB would give kernel R/W, which
// could reprogram PFB WPR_ALLOW_READ (+0x1fa814) to admit level 0 and open WPR1.
//
// SAFETY POSTURE (v3): the 16 READ-ONLY cases (cmd 407 / cmd 415) are EXHAUSTED
// with no crasher. The v2 write at off=0x10000 was benign because GPUK-SLICEMAP
// then proved the pmucode backing is a FIXED 0x40000 region — 0x10000 was deep
// INSIDE it. This pass aims the write at the TRUE edge:
//   - cmd 408 (slice write): kFuzzEnableWrite=1 arms case 16 = off=0x40000, one
//     page past the real allocation end — a CONTROLLED +1-page OOB into the
//     adjacent GPU page. The far case 17 (off=0x80000, 0x40000 past the edge)
//     stays gated behind kFuzzEnableWriteWild=0 until case 16 is understood.
//   - ONE write attempt per launch: a live write case always runs alone in its
//     batch (deferred to a fresh launch if any case already ran), so the pre-send
//     state flush is the launch's only in-flight marker and a brick pins exactly
//     one case.
//   WRITE RISK: a write into GPU/kernel RAM is reboot-recoverable (RAM clears on
//     reboot) — the ONLY true brick is a write that reaches NAND-backed memory.
//     off=0x40000 is one page past a GPU slice (VRAM/sysmem) = adjacent GPU RAM,
//     reboot-safe. Expected: either 0x000100f3 (408 range-checks like 407 -> 408
//     is guarded, done) or a write/fault that erpt/creport localizes.
//
// Crash attribution + resume (mirrors the proven D20C/D23 resumable pattern):
//   sdmc:/kaihen/logs/fuzz-state.txt holds "<cursor> <last_attempted>".
//   Each case: persist last_attempted, flush; log ATTEMPT, flush; send; log rc;
//   advance cursor, persist, flush. After a reboot, if cursor==last_attempted on
//   entry, that case crashed the kernel last run -> record it as a CONFIRMED
//   crasher and skip it. erpt/creport (ERPT-DRAIN / CREPORT menu) carry the fault
//   PC; map it to a handler offset via the nvkernel evidence bundle.
#include "probe_common.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define kFuzzEnableWrite     1  // cmd 408 OOB-write: smallest OOB (case 16) only.
#define kFuzzEnableWriteWild 0  // case 17 (0xffff...f000): KEEP 0 until 16 is understood.
#define kFuzzBatch       6  // read cases per launch; write cases always run alone.
#define kSliceSize       0x10000ULL  // size we claim (ignored; see kSliceRealEnd).
// GPUK-SLICEMAP measured the pmucode slice's REAL backing allocation: a FIXED
// 0x40000 (256 KiB) region regardless of requested size (claims >0x40000 are
// rejected 0x300f3; every claim <=0x40000 backs the same 0x40000, reads fail at
// 0x40000). So the true out-of-bounds edge is 0x40000, NOT our claimed size.
#define kSliceRealEnd    0x40000ULL
#define kFuzzStatePath   "sdmc:/kaihen/logs/fuzz-state.txt"

static Result fuzz_svc80(u64 addr, u64 size, u32 mask, u32 value) {
    register u64 x0 __asm__("x0") = addr;
    register u64 x1 __asm__("x1") = size;
    register u64 x2 __asm__("x2") = mask;
    register u64 x3 __asm__("x3") = value;
    __asm__ __volatile__("svc #0x80" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3) : "memory");
    return (Result)x0;
}

// A fuzz case: which command, and the mutated numeric parameters.
// kind: 0 = cmd407 slice read (p0=offset, p1=out buffer length)
//       1 = cmd415 VA->PA     (p0=start delta, p1=end delta from a mapped page)
//       2 = cmd408 slice write (gated; p0=offset, p1=in buffer length)
typedef struct { u8 kind; const char* desc; u64 p0; u64 p1; } FuzzCase;

// Boundary + overflow values exercised against the claimed slice of kSliceSize.
static const FuzzCase kCases[] = {
    // ---- cmd 407 slice read: offset / out-length around the slice bound ----
    { 0, "407 off=0 len=0",                 0x0,                 0x0 },
    { 0, "407 off=0 len=size",              0x0,                 kSliceSize },
    { 0, "407 off=size-1 len=2",            kSliceSize - 1,      0x2 },
    { 0, "407 off=size len=1",              kSliceSize,          0x1 },
    { 0, "407 off=size len=0",              kSliceSize,          0x0 },
    { 0, "407 off=0 len=size+0x1000",       0x0,                 kSliceSize + 0x1000 },
    { 0, "407 off=size/2 len=size",         kSliceSize / 2,      kSliceSize },
    { 0, "407 off=0xffff...f000 len=0x2000",0xfffffffffffff000ULL,0x2000 },      // offset+len overflow
    { 0, "407 off=0x1000 len=0xffff...ffff",0x1000,              0xffffffffffffffffULL },
    { 0, "407 off=-1 len=-1",               0xffffffffffffffffULL,0xffffffffffffffffULL },
    { 0, "407 off=0x8000...0 len=0x8000...1",0x8000000000000000ULL,0x8000000000000001ULL },
    // ---- cmd 415 VA->PA: perturb the single-page [start,end] contract --------
    { 1, "415 start=+0 end=+0xfff (valid)",  0x0,                0xfff },
    { 1, "415 end<start",                    0x1000,             0x0 },
    { 1, "415 multi-page end=+0x1fff",       0x0,                0x1fff },
    { 1, "415 unaligned start +1",           0x1,                0x1000 },
    { 1, "415 end=+0xffffffffffff",          0x0,                0xffffffffffffULL },
    // ---- cmd 408 slice WRITE (GATED by kFuzzEnableWrite) ---------------------
    { 2, "408 off=realend len=0x1000 (TRUE OOB +1 page past 0x40000)", kSliceRealEnd,       0x1000 },
    { 2, "408 off=realend+0x40000 len=0x1000 (OOB far)",               kSliceRealEnd * 2,   0x1000 },
};
#define kNumCases (int)(sizeof(kCases) / sizeof(kCases[0]))

// Read "<cursor> <last>" from the state file; 0/−1 if absent.
static void fuzz_load_state(int* cursor, int* last) {
    *cursor = 0;
    *last = -1;
    FILE* f = fopen(kFuzzStatePath, "r");
    if (f) {
        if (fscanf(f, "%d %d", cursor, last) != 2) { *cursor = 0; *last = -1; }
        fclose(f);
    }
}

static void fuzz_save_state(int cursor, int last) {
    FILE* f = fopen(kFuzzStatePath, "w");
    if (f) {
        fprintf(f, "%d %d\n", cursor, last);
        fflush(f);
        fclose(f);  // close == flush to SD FS
    }
}

// Send one case against the live session. Returns the command rc. If the kernel
// faults, this never returns (the console reboots); the pre-flushed log + state
// name the suspect.
static Result fuzz_dispatch(TipcService* drv, u32 slice_h, u64 mapped_va,
                            const FuzzCase* c, u8* iobuf, size_t iobuf_cap) {
    if (c->kind == 0) {
        // cmd 407: in {u32 slice; u64 offset}; out B-buffer of length p1.
        const struct __attribute__((packed)) { u32 slice; u64 offset; } in407 =
            { slice_h, c->p0 };
        size_t blen = (c->p1 > iobuf_cap) ? iobuf_cap : (size_t)c->p1;
        // We still pass the *requested* length to the descriptor when it fits;
        // when it exceeds our buffer we cap to avoid a client-side overflow, so
        // oversized-length cases test the handler's own bound, not our buffer.
        return tipcDispatchIn(drv, 407, in407,
            .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
            .buffers = {{ iobuf, blen }});
    }
    if (c->kind == 1) {
        // cmd 415: in {u64 start; u64 end_incl; u8 flag; u8[3]; u8 device; u8[3]}.
        struct __attribute__((packed)) {
            u64 start; u64 end_incl; u8 flag; u8 pad0[3]; u8 device; u8 pad1[3];
        } in415 = { mapped_va + c->p0, mapped_va + c->p1, 0, {0,0,0}, 0, {0,0,0} };
        struct __attribute__((packed)) { u32 token; u64 pa; } out415 = {};
        return tipcDispatchInOut(drv, 415, in415, out415);
    }
    if (c->kind == 2) {
        // cmd 408: in {u32 slice; u64 offset}; in A-buffer of length p1.
        const struct __attribute__((packed)) { u32 slice; u64 offset; } in408 =
            { slice_h, c->p0 };
        size_t blen = (c->p1 > iobuf_cap) ? iobuf_cap : (size_t)c->p1;
        return tipcDispatchIn(drv, 408, in408,
            .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
            .buffers = {{ iobuf, blen }});
    }
    return 0xffffffff;
}

static void fuzz_kdriver_session(Handle sess_h, FILE* log) {
    char line[256];
    TipcService drv = {};
    tipcCreate(&drv, sess_h);

    // --- Set up valid state: an AS ('driver') and a claimed slice. ---
    const u64 layout_driver = 0x0000726576697264ULL; // "driver"
    u32 as_tok = 0;
    tipcDispatchInOut(&drv, 31, layout_driver, as_tok);

    // Claim the pmucode slice at a known size so slice-bound math is defined.
    const struct { u64 name; u64 size; u64 align; } in404 =
        { 0x0065646f63756d70ULL /* "pmucode" */, kSliceSize, 0x1000ULL };
    u32 slice_h = 0;
    Result rc404 = tipcDispatchInOut(&drv, 404, in404, slice_h);
    snprintf(line, sizeof(line),
             "[fuzz] setup: as_tok=0x%x slice(pmucode,size=0x%llx) cmd404=0x%08x h=%u",
             as_tok, (unsigned long long)kSliceSize, rc404, slice_h);
    probe_log_line(log, line);
    if (R_FAILED(rc404) || slice_h == 0) {
        probe_log_line(log, "[fuzz] ABORT: could not claim a fuzz slice (need gpuk:drv KAC)");
        return;
    }

    // One mapped page for the cmd415 VA cases.
    void* page = aligned_alloc(0x1000, 0x1000);
    u64 mapped_va = page ? (u64)page : 0;
    if (page) { memset(page, 0x5A, 0x1000); fuzz_svc80(mapped_va, 0x1000, 0x20, 0x20); }

    u8* iobuf = (u8*)aligned_alloc(0x1000, 0x10000);  // 64 KiB client scratch
    size_t iobuf_cap = iobuf ? 0x10000 : 0;

    int cursor = 0, last = -1;
    fuzz_load_state(&cursor, &last);

    // If we re-entered on the same case we last attempted, it crashed the kernel.
    if (last >= 0 && last == cursor && cursor < kNumCases) {
        snprintf(line, sizeof(line),
                 "[fuzz] *** CONFIRMED KERNEL CRASHER *** case %d (%s) faulted last run; "
                 "check erpt/creport fault PC. Skipping.", cursor, kCases[cursor].desc);
        probe_log_line(log, line);
        cursor++;
        fuzz_save_state(cursor, -1);
    }

    if (cursor >= kNumCases) {
        probe_log_line(log, "[fuzz] corpus EXHAUSTED - all cases survived (no crasher found). "
                            "Delete " kFuzzStatePath " to restart.");
        goto done;
    }

    snprintf(line, sizeof(line), "[fuzz] resume at case %d/%d, batch=%d (write-cases %s)",
             cursor, kNumCases, kFuzzBatch, kFuzzEnableWrite ? "ON" : "OFF");
    probe_log_line(log, line);

    for (int n = 0; n < kFuzzBatch && cursor < kNumCases; cursor++) {
        const FuzzCase* c = &kCases[cursor];
        if (c->kind == 2) {
            // Case 16 (off=realend=0x40000) is the controlled +1-page OOB, one page
            // past the true pmucode edge — adjacent GPU RAM, reboot-safe. The far
            // case 17 (off=0x80000, 0x40000 past the edge) needs the second gate.
            int write_on = kFuzzEnableWrite &&
                           (c->p0 <= kSliceRealEnd || kFuzzEnableWriteWild);
            if (!write_on) {
                snprintf(line, sizeof(line), "[fuzz] case %d SKIP (write gated): %s",
                         cursor, c->desc);
                probe_log_line(log, line);
                continue;
            }
            // Give every live write case its OWN launch: if any case already ran
            // this batch, defer the write to a fresh launch so its pre-send flush
            // is the only in-flight marker and a brick pins exactly this case.
            if (n > 0) break;
        }
        n++;

        // Record this case as in-flight BEFORE sending, and flush to SD, so a
        // kernel fault here leaves an unmistakable breadcrumb.
        fuzz_save_state(cursor, cursor);
        snprintf(line, sizeof(line), "[fuzz] ATTEMPT case %d: cmd-kind=%u %s",
                 cursor, c->kind, c->desc);
        probe_log_line(log, line);
        fflush(log);

        Result rc = fuzz_dispatch(&drv, slice_h, mapped_va, c, iobuf, iobuf_cap);

        snprintf(line, sizeof(line), "[fuzz]   SURVIVED case %d rc=0x%08x", cursor, rc);
        probe_log_line(log, line);
        fflush(log);

        // A write case that survived ends the launch, alone. Advance here since
        // the next statement is a break (the loop's own cursor++ won't run).
        if (c->kind == 2) { cursor++; break; }
    }

    // Advance past the surviving batch; clear the in-flight marker.
    fuzz_save_state(cursor, -1);
    if (cursor < kNumCases)
        snprintf(line, sizeof(line),
                 "[fuzz] batch done, %d/%d survived. Re-run GPUK-FUZZ for the next batch.",
                 cursor, kNumCases);
    else
        snprintf(line, sizeof(line),
                 "[fuzz] corpus EXHAUSTED - no crasher in %d cases.", kNumCases);
    probe_log_line(log, line);

done:
    // Release the slice and free client buffers.
    tipcDispatchIn(&drv, 405, slice_h);
    if (page) { fuzz_svc80(mapped_va, 0x1000, 0x20, 0); free(page); }
    if (iobuf) free(iobuf);
    // Close the KDriverSession so its KDriverRoot slot is freed. The launcher
    // process persists across menu selections; leaking it exhausts the 2 slots
    // (stock nvservices holds 1) and every later run fails to open with 0x200f3.
    tipcClose(&drv);
}

void probe_gpuk_fuzz(Service* sm_proxy, FILE* log) {
    char line[160];
    probe_log_line(log, "=== [GPUK-FUZZ] KDriverSession GMMU fuzzer (v3 write at TRUE edge 0x40000) ===");
    probe_log_line(log, "  WRITE ARMED case 16 = cmd408 off=0x40000 (+1 page past real end); far case 17 gated.");
    probe_log_line(log, "  one write per launch; resumable; reboot after a crash, then re-run (records crasher).");

    Handle h = INVALID_HANDLE;
    Result rc = probe_open_via_proxy(sm_proxy, "gpuk:drv", &h);
    snprintf(line, sizeof(line), "[fuzz] open gpuk:drv=0x%08x", rc);
    probe_log_line(log, line);
    if (R_FAILED(rc)) { probe_log_line(log, "  FECS RESULT: NOT OK (no gpuk:drv)"); return; }

    TipcService root = {};
    tipcCreate(&root, h);
    // KDriverRoot cmd 1 opens a KDriverSession: 8-byte {id, flag, pad} input plus a
    // copy-in process handle. Stock nvservices uses slot 1; try 1..3 like GPUK.
    Handle sess = INVALID_HANDLE;
    for (u32 id = 1; id <= 3; id++) {
        const struct { u32 id; u8 flag; u8 pad[3]; } in = { id, 0, {0, 0, 0} };
        Result crc = tipcDispatchIn(&root, 1, in,
            .in_num_handles = 1,
            .in_handles = { CUR_PROCESS_HANDLE },
            .out_handle_attrs = { SfOutHandleAttr_HipcMove },
            .out_handles = &sess);
        snprintf(line, sizeof(line), "[fuzz] KDriverRoot cmd1(id=%u)=0x%08x sess=0x%x",
                 id, crc, sess);
        probe_log_line(log, line);
        if (R_SUCCEEDED(crc) && sess != INVALID_HANDLE) {
            fuzz_kdriver_session(sess, log);  // closes the session handle
            break;
        }
    }
    tipcClose(&root);  // free the KDriverRoot handle so the slot is reusable

    probe_log_line(log, "  FECS RESULT: OK");
}

// ========================================================================
// GPUK-SLICEMAP: read-only allocation-edge probe.
//
// cmd 404 claims a named slice at a requested size, but the write-side fuzz
// showed the handler validates reads/writes against the kernel's *real*
// backing allocation, not the size we ask for. This maps that true edge: for
// a sweep of requested sizes it binary-searches (with page granularity) the
// largest offset at which a 1-byte cmd 407 read still succeeds. The first
// offset that fails is the real allocation end. Comparing real_end across
// requested sizes reveals the rounding rule — or whether the size arg is
// ignored entirely for a fixed named region. Reads only: reboot-safe, and the
// read handler returns 0x000100f3 past the edge (seen in the fuzz corpus)
// rather than faulting, so the search runs fault-free in one launch.
// ========================================================================

static Result slicemap_read1(TipcService* drv, u32 slice_h, u64 off, u8* buf) {
    const struct __attribute__((packed)) { u32 slice; u64 offset; } in = { slice_h, off };
    return tipcDispatchIn(drv, 407, in,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
        .buffers = {{ buf, 1 }});
}

// Find the real backing-allocation end (page-granular) for an open slice.
// Returns the first offset whose 1-byte read FAILS; 0 if even offset 0 fails;
// sets *capped=1 if no failure up to the sanity cap.
static u64 slicemap_find_end(TipcService* drv, u32 slice_h, u8* b,
                             u64 cap, int* capped) {
    *capped = 0;
    if (R_FAILED(slicemap_read1(drv, slice_h, 0, b))) return 0;  // nothing readable
    u64 good = 0, bad = 0, probe = 0x1000;
    while (probe <= cap) {                      // exponential: first failing offset
        if (R_FAILED(slicemap_read1(drv, slice_h, probe, b))) { bad = probe; break; }
        good = probe;
        probe <<= 1;
    }
    if (bad == 0) { *capped = 1; return cap; }  // readable all the way to the cap
    while (bad - good > 0x1000) {               // binary search to page granularity
        u64 mid = (good + (bad - good) / 2) & ~0xfffULL;
        if (mid <= good) break;
        if (R_FAILED(slicemap_read1(drv, slice_h, mid, b))) bad = mid; else good = mid;
    }
    return bad;
}

void probe_gpuk_slicemap(Service* sm_proxy, FILE* log) {
    char line[200];
    probe_log_line(log, "=== [GPUK-SLICEMAP] slice backing-allocation edge probe (read-only) ===");
    probe_log_line(log, "  maps the REAL allocation end vs requested size -> rounding rule.");

    Handle h = INVALID_HANDLE;
    Result rc = probe_open_via_proxy(sm_proxy, "gpuk:drv", &h);
    snprintf(line, sizeof(line), "[slicemap] open gpuk:drv=0x%08x", rc);
    probe_log_line(log, line);
    if (R_FAILED(rc)) { probe_log_line(log, "  FECS RESULT: NOT OK (no gpuk:drv)"); return; }

    TipcService root = {};
    tipcCreate(&root, h);
    Handle sess = INVALID_HANDLE;
    for (u32 id = 1; id <= 3; id++) {
        const struct { u32 id; u8 flag; u8 pad[3]; } in = { id, 0, {0, 0, 0} };
        Result crc = tipcDispatchIn(&root, 1, in,
            .in_num_handles = 1,
            .in_handles = { CUR_PROCESS_HANDLE },
            .out_handle_attrs = { SfOutHandleAttr_HipcMove },
            .out_handles = &sess);
        snprintf(line, sizeof(line), "[slicemap] KDriverRoot cmd1(id=%u)=0x%08x sess=0x%x",
                 id, crc, sess);
        probe_log_line(log, line);
        if (R_SUCCEEDED(crc) && sess != INVALID_HANDLE) break;
        sess = INVALID_HANDLE;
    }
    if (sess == INVALID_HANDLE) { tipcClose(&root); probe_log_line(log, "  FECS RESULT: NOT OK"); return; }

    TipcService drv = {};
    tipcCreate(&drv, sess);
    const u64 layout_driver = 0x0000726576697264ULL; // "driver"
    u32 as_tok = 0;
    tipcDispatchInOut(&drv, 31, layout_driver, as_tok);

    u8* b = (u8*)aligned_alloc(0x1000, 0x1000);
    const u64 cap = 0x4000000ULL;  // 64 MiB sanity ceiling for the search

    // Requested sizes: powers of two + a few off-boundary values, to expose
    // page round-up vs power-of-two bucketing vs a fixed (size-ignored) region.
    static const u64 kSizes[] = {
        0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x8000, 0x10000, 0x11000,
        0x1f000, 0x20000, 0x40000, 0x80000, 0x100000,
    };
    const int nsizes = (int)(sizeof(kSizes) / sizeof(kSizes[0]));

    for (int i = 0; i < nsizes; i++) {
        const u64 S = kSizes[i];
        // Claim the pmucode slice at requested size S.
        const struct { u64 name; u64 size; u64 align; } in404 =
            { 0x0065646f63756d70ULL /* "pmucode" */, S, 0x1000ULL };
        u32 slice_h = 0;
        Result rc404 = tipcDispatchInOut(&drv, 404, in404, slice_h);
        if (R_FAILED(rc404) || slice_h == 0) {
            snprintf(line, sizeof(line),
                     "[slicemap] claim=0x%08llx cmd404=0x%08x h=%u -> SKIP (claim failed)",
                     (unsigned long long)S, rc404, slice_h);
            probe_log_line(log, line);
            continue;
        }
        int capped = 0;
        u64 end = b ? slicemap_find_end(&drv, slice_h, b, cap, &capped) : 0;
        tipcDispatchIn(&drv, 405, slice_h);  // release before next claim

        if (!b) { probe_log_line(log, "[slicemap] ABORT: no scratch buffer"); break; }
        if (capped)
            snprintf(line, sizeof(line),
                     "[slicemap] claim=0x%08llx h=%u real_end>=0x%llx (readable to cap)",
                     (unsigned long long)S, slice_h, (unsigned long long)cap);
        else
            snprintf(line, sizeof(line),
                     "[slicemap] claim=0x%08llx h=%u real_end=0x%llx round=+0x%llx",
                     (unsigned long long)S, slice_h, (unsigned long long)end,
                     (unsigned long long)(end >= S ? end - S : 0));
        probe_log_line(log, line);
        fflush(log);
    }

    if (b) free(b);
    tipcClose(&drv);
    tipcClose(&root);
    probe_log_line(log, "  FECS RESULT: OK");
}
