// SPDX-License-Identifier: MIT
// Launches nvkernel-probe.nso under nvkernel (040000000000004f) via
// HenHomebrewCommand_LaunchDonorProgram and reads its report and binary
// carveout dump strictly from RAM via srepo:u cmd 13005 shared-memory frames
// (zero NAND writes). The binary dump is streamed to SD by this NRO.
#include "probe_common.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <kaihen.h>
#include <switch/arm/counter.h>
#include "../../../common/nvkernel_dump_protocol.h"

void srepo_close_pool(SrepoPool* pool) {
    if (pool->mapped) {
        shmemUnmap(&pool->sh);
        pool->mapped = false;
    }
    if (pool->sh_h != INVALID_HANDLE) {
        svcCloseHandle(pool->sh_h);
        pool->sh_h = INVALID_HANDLE;
    }
    if (pool->logger.session != INVALID_HANDLE)
        serviceClose(&pool->logger);
    if (pool->srepo.session != INVALID_HANDLE)
        serviceClose(&pool->srepo);
    pool->base = NULL;
}

Result srepo_open_pool(Service* sm_proxy, SrepoPool* pool, FILE* log) {
    char line[256];
    memset(pool, 0, sizeof(*pool));
    pool->sh_h = INVALID_HANDLE;
    Result rc = probe_open_service(sm_proxy, "srepo:u", &pool->srepo);
    if (R_FAILED(rc))
        return rc;

    const u32 selector = 1;
    struct {
        u32 pool_size;
        u32 block_offset;
        u32 block_size;
    } info = {};
    rc = serviceDispatchInOut(&pool->srepo, 13005, selector, info,
        .out_num_objects = 1,
        .out_objects = &pool->logger,
        .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
        .out_handles = &pool->sh_h);
    snprintf(line, sizeof(line),
             "[nvkernel-donor] srepo13005(sel=1)=0x%08x pool=0x%x blk_off=0x%x blk_sz=0x%x sh=0x%x",
             rc, info.pool_size, info.block_offset, info.block_size, pool->sh_h);
    probe_log_line(log, line);
    if (R_FAILED(rc) || pool->sh_h == INVALID_HANDLE || info.pool_size < 0x400) {
        srepo_close_pool(pool);
        return R_FAILED(rc) ? rc : MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    pool->pool_size = info.pool_size;
    pool->stride = info.block_size >= 0x100 ? info.block_size : 0x400u;
    shmemLoadRemote(&pool->sh, pool->sh_h, pool->pool_size, Perm_Rw);
    rc = shmemMap(&pool->sh);
    if (R_SUCCEEDED(rc)) {
        pool->writable = true;
    } else {
        shmemLoadRemote(&pool->sh, pool->sh_h, pool->pool_size, Perm_R);
        rc = shmemMap(&pool->sh);
    }
    snprintf(line, sizeof(line), "[nvkernel-donor] shmemMap=0x%08x stride=0x%x rw=%u",
             rc, pool->stride, pool->writable ? 1u : 0u);
    probe_log_line(log, line);
    if (R_FAILED(rc)) {
        srepo_close_pool(pool);
        return rc;
    }
    pool->base = (u8*)shmemGetAddr(&pool->sh);
    pool->mapped = true;
    return 0;
}

Result write_text_report_from_pool(SrepoPool* pool, u32 tag,
                                          const char* out_path, size_t* out_bytes,
                                          FILE* log) {
    *out_bytes = 0;
    if (!pool->base || !pool->stride)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);

    static char chunks[16][0x400];
    size_t chunk_lens[16] = {};
    bool have_chunk[16] = {};
    size_t expected_total = 0;
    size_t found_count = 0;

    char prefix[24];
    snprintf(prefix, sizeof(prefix), "KHNK1:%04x:", tag & 0xffffu);
    const size_t plen = strlen(prefix);

    for (u32 off = 0; off + pool->stride <= pool->pool_size; off += pool->stride) {
        const char* p = (const char*)(pool->base + off + NVKERNEL_RELAY_HEADER_RESERVE);
        if (memcmp(p, prefix, plen) != 0)
            continue;
        size_t idx = 0, total = 0, clen = 0;
        if (sscanf(p + plen, "%zu/%zu:%zu", &idx, &total, &clen) != 3 ||
            idx >= 16 || total > 16 || clen >= sizeof(chunks[0]))
            continue;
        const char* nl = memchr(p, '\n', NVKERNEL_RELAY_CHUNK_META_MAX);
        if (!nl)
            continue;
        const size_t hlen = (size_t)(nl - p) + 1;
        if (off + NVKERNEL_RELAY_HEADER_RESERVE + hlen + clen > pool->pool_size ||
            hlen + clen > pool->stride - NVKERNEL_RELAY_HEADER_RESERVE)
            continue;
        memcpy(chunks[idx], nl + 1, clen);
        chunk_lens[idx] = clen;
        if (!have_chunk[idx]) {
            have_chunk[idx] = true;
            found_count++;
        }
        if (total > 0 && total <= 16)
            expected_total = total;
    }

    if (found_count == 0)
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);

    const size_t count = expected_total ? expected_total : found_count;
    mkdir("sdmc:/kaihen", 0777);
    mkdir("sdmc:/kaihen/logs", 0777);
    FILE* f = fopen(out_path, "wb");
    size_t total_written = 0;
    for (size_t i = 0; i < count && i < 16; i++) {
        if (!have_chunk[i])
            continue;
        if (f)
            fwrite(chunks[i], 1, chunk_lens[i], f);
        total_written += chunk_lens[i];
    }
    if (f)
        fclose(f);
    *out_bytes = total_written;
    (void)log;
    return 0;
}

static Result fetch_via_srepo_shmem(Service* sm_proxy, u32 tag,
                                    const char* out_path, size_t* out_bytes,
                                    FILE* log) {
    *out_bytes = 0;
    SrepoPool pool;
    Result rc = srepo_open_pool(sm_proxy, &pool, log);
    if (R_FAILED(rc))
        return rc;
    rc = write_text_report_from_pool(&pool, tag, out_path, out_bytes, log);
    srepo_close_pool(&pool);
    return rc;
}

static Result set_nvkernel_args(Service* sm_proxy, u32 tag,
                                u32 dump_offset, u32 dump_size) {
    Service ldr = {};
    Result rc = probe_open_service(sm_proxy, "ldr:shel", &ldr);
    if (R_FAILED(rc))
        return rc;

    char arg_str[80];
    const int len = snprintf(arg_str, sizeof(arg_str), "KHNK1 %x 1 %x %x",
                             tag & 0xffffu, dump_offset, dump_size);
    const u64 program_id = PID_NVKERNEL;
    rc = serviceDispatchIn(&ldr, 0 /* SetProgramArgument */, program_id,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = {{ arg_str, (size_t)len + 1 }});
    serviceClose(&ldr);
    return rc;
}

u32 find_relay_control(SrepoPool* pool, u32 tag, NvKernelRelayControl** out_ctrl) {
    *out_ctrl = NULL;
    if (!pool->base || !pool->stride)
        return UINT32_MAX;
    for (u32 off = 0; off + pool->stride <= pool->pool_size; off += pool->stride) {
        if (pool->stride < NVKERNEL_RELAY_HEADER_RESERVE + sizeof(NvKernelRelayControl))
            continue;
        u8* p = pool->base + off + NVKERNEL_RELAY_HEADER_RESERVE;
        if (memcmp(p, NVKERNEL_RELAY_CTL_MAGIC, NVKERNEL_RELAY_CTL_MAGIC_LEN) != 0)
            continue;
        NvKernelRelayControl* c = (NvKernelRelayControl*)(void*)p;
        if (c->tag == (tag & 0xffffu)) {
            *out_ctrl = c;
            return off;
        }
    }
    return UINT32_MAX;
}

static void stream_nvkernel_dump(SrepoPool* pool, u32 tag,
                                 NvKernelRelayControl* ctrl, u32 ctrl_off,
                                 const char* report_path, const char* dump_path,
                                 FILE* log) {
    char line[256];
    const u64 startup_deadline = armGetSystemTick() + armNsToTicks(15000000000ULL);
    u32 phase = ctrl->phase;
    while (phase == NvKernelRelayPhase_Init) {
        if (armGetSystemTick() >= startup_deadline) {
            probe_log_line(log, "[nvkernel-dump] timeout waiting for donor text report");
            return;
        }
        svcSleepThread(1000000ULL);
        phase = ctrl->phase;
    }
    if (phase == NvKernelRelayPhase_Error) {
        snprintf(line, sizeof(line), "[nvkernel-dump] donor error=0x%08x before text",
                 ctrl->error);
        probe_log_line(log, line);
        return;
    }

    if (phase == NvKernelRelayPhase_TextReady) {
        size_t got = 0;
        Result trc = write_text_report_from_pool(pool, tag, report_path, &got, log);
        snprintf(line, sizeof(line),
                 "[nvkernel-dump] text report=0x%08x bytes=%zu -> %s",
                 trc, got, report_path);
        probe_log_line(log, line);
        __sync_synchronize();
        ctrl->ack = 1;
        __sync_synchronize();
    }

    mkdir("sdmc:/kaihen", 0777);
    mkdir("sdmc:/kaihen/dumps", 0777);
    FILE* bin = fopen(dump_path, "wb");
    if (!bin) {
        probe_log_line(log, "[nvkernel-dump] cannot open dump file");
    }
    bool failed = (bin == NULL);

    static u8 chunk_buf[0x4000];
    static bool seen[16];
    u32 expected_seq = 1;
    u32 file_pos = 0;
    u64 total_written = 0;
    u64 deadline = armGetSystemTick() + armNsToTicks(120000000000ULL);

    for (;;) {
        phase = ctrl->phase;
        if (phase == NvKernelRelayPhase_Done)
            break;
        if (phase == NvKernelRelayPhase_Error) {
            snprintf(line, sizeof(line),
                     "[nvkernel-dump] donor error=0x%08x sent=0x%x/0x%x",
                     ctrl->error, ctrl->sent, ctrl->total_size);
            probe_log_line(log, line);
            failed = true;
            break;
        }
        if (phase == NvKernelRelayPhase_BinaryReady &&
            ctrl->seq == expected_seq) {
            const u32 seq = ctrl->seq;
            const u32 chunk_offset = ctrl->chunk_offset;
            const u32 chunk_length = ctrl->chunk_length;
            if (chunk_length > sizeof(chunk_buf)) {
                probe_log_line(log, "[nvkernel-dump] chunk too large");
                failed = true;
                break;
            }
            u32 total_slots = 0;
            u32 found = 0;
            bool bad = false;
            for (int tries = 0; tries < 100 && !bad; tries++) {
                memset(seen, 0, sizeof(seen));
                found = 0;
                total_slots = 0;
                for (u32 off = 0; off + pool->stride <= pool->pool_size; off += pool->stride) {
                    if (off == ctrl_off)
                        continue;
                    const u8* p = pool->base + off + NVKERNEL_RELAY_HEADER_RESERVE;
                    if (memcmp(p, NVKERNEL_RELAY_BIN_MAGIC, 6) != 0)
                        continue;
                    const char* q = (const char*)p;
                    unsigned tag2 = 0, seq2 = 0, idx = 0, total = 0, foff = 0, len = 0;
                    if (sscanf(q + 6, "%x:%x:%x/%x:%x:%x",
                               &tag2, &seq2, &idx, &total, &foff, &len) != 6)
                        continue;
                    if (tag2 != (tag & 0xffffu) || seq2 != seq)
                        continue;
                    if (total == 0 || total > 16 || idx >= total || len > sizeof(chunk_buf)) {
                        bad = true;
                        break;
                    }
                    const char* nl = memchr(q, '\n', NVKERNEL_RELAY_CHUNK_META_MAX);
                    if (!nl) {
                        bad = true;
                        break;
                    }
                    const size_t hlen = (size_t)(nl - q) + 1;
                    if (hlen + len > pool->stride - NVKERNEL_RELAY_HEADER_RESERVE) {
                        bad = true;
                        break;
                    }
                    if (foff < chunk_offset) {
                        bad = true;
                        break;
                    }
                    const u32 local = foff - chunk_offset;
                    if (local > chunk_length || len > chunk_length - local ||
                        local + len > sizeof(chunk_buf)) {
                        bad = true;
                        break;
                    }
                    memcpy(chunk_buf + local, p + hlen, len);
                    if (!seen[idx]) {
                        seen[idx] = true;
                        found++;
                    }
                    total_slots = total;
                }
                if (!bad && total_slots && found == total_slots)
                    break;
                svcSleepThread(1000000ULL);
            }
            if (bad || !total_slots || found != total_slots) {
                snprintf(line, sizeof(line),
                         "[nvkernel-dump] chunk seq=%u slot scan failed found=%u/%u",
                         seq, found, total_slots);
                probe_log_line(log, line);
                failed = true;
                break;
            }
            if (bin) {
                if (file_pos != chunk_offset)
                    fseek(bin, (long)chunk_offset, SEEK_SET);
                const size_t wrote = fwrite(chunk_buf, 1, chunk_length, bin);
                if (wrote != chunk_length) {
                    snprintf(line, sizeof(line),
                             "[nvkernel-dump] SD write failed off=0x%x len=0x%x wrote=%zu",
                             chunk_offset, chunk_length, wrote);
                    probe_log_line(log, line);
                    failed = true;
                    break;
                }
            }
            total_written += chunk_length;
            file_pos = chunk_offset + chunk_length;
            __sync_synchronize();
            ctrl->ack = seq + 1;
            __sync_synchronize();
            expected_seq++;
            deadline = armGetSystemTick() + armNsToTicks(120000000000ULL);
            continue;
        }
        if (armGetSystemTick() >= deadline) {
            probe_log_line(log, "[nvkernel-dump] timeout waiting for binary chunk");
            failed = true;
            break;
        }
        svcSleepThread(1000000ULL);
    }

    if (bin) {
        fflush(bin);
        fclose(bin);
    }
    snprintf(line, sizeof(line),
             "[nvkernel-dump] done=%u bytes=%" PRIu64 " ctrl_sent=0x%x ctrl_total=0x%x -> %s",
             failed ? 0u : 1u, total_written, ctrl->sent, ctrl->total_size, dump_path);
    probe_log_line(log, line);
}

void probe_run_nvkernel_donor(Service* hen, Service* sm_proxy, FILE* log) {
    char line[256];
    struct stat st = {};
    if (stat("sdmc:" PROBE_NVKERNEL_NSO_PATH, &st) != 0) {
        snprintf(line, sizeof(line), "[nvkernel-donor] missing sdmc:%s (stage NSO first)",
                 PROBE_NVKERNEL_NSO_PATH);
        probe_log_line(log, line);
        return;
    }

    const u32 tag = (u32)(armGetSystemTick() & 0xffffu) | 0x2000u;
    Result arc = set_nvkernel_args(sm_proxy, tag, 0, PROBE_CARVEOUT_SIZE);
    snprintf(line, sizeof(line), "[nvkernel-donor] set_args(tag=%04x,dump=0x%x)=0x%08x",
             tag, PROBE_CARVEOUT_SIZE, arc);
    probe_log_line(log, line);
    if (R_FAILED(arc))
        return;

    HenDonorLaunchRequest req = {};
    req.program_id = PID_NVKERNEL;
    snprintf(req.executable_path, sizeof(req.executable_path), "%s", PROBE_NVKERNEL_NSO_PATH);

    Result lrc = henLaunchDonorProgram(hen, &req);
    HenDonorLaunchStatus dst = {};
    if (R_SUCCEEDED(lrc)) {
        for (u32 i = 0; i < 150; i++) {
            svcSleepThread(100000000ULL);
            lrc = henGetDonorLaunchStatus(hen, &dst);
            if (R_FAILED(lrc) || !dst.busy)
                break;
        }
    }

    snprintf(line, sizeof(line), "[nvkernel-donor] launch=0x%08x res=0x%08x pid=%" PRIu64,
             lrc, dst.result, dst.process_id);
    probe_log_line(log, line);
    if (R_FAILED(lrc) || R_FAILED(dst.result))
        return;

    SrepoPool pool;
    Result prc = srepo_open_pool(sm_proxy, &pool, log);
    NvKernelRelayControl* ctrl = NULL;
    u32 ctrl_off = UINT32_MAX;
    if (R_SUCCEEDED(prc) && pool.writable) {
        const u64 deadline = armGetSystemTick() + armNsToTicks(10000000000ULL);
        while (armGetSystemTick() < deadline) {
            ctrl_off = find_relay_control(&pool, tag, &ctrl);
            if (ctrl)
                break;
            svcSleepThread(1000000ULL);
        }
    }

    if (ctrl) {
        stream_nvkernel_dump(&pool, tag, ctrl, ctrl_off,
                             PROBE_NVKERNEL_LOG_PATH, PROBE_CARVEOUT_DUMP_PATH, log);
        srepo_close_pool(&pool);
    } else {
        if (R_SUCCEEDED(prc))
            srepo_close_pool(&pool);
        probe_log_line(log, "[nvkernel-dump] no KHNC2 control (old donor?); text-only fallback");
        svcSleepThread(500000000ULL);
        size_t got = 0;
        Result frc = fetch_via_srepo_shmem(sm_proxy, tag, PROBE_NVKERNEL_LOG_PATH, &got, log);
        snprintf(line, sizeof(line),
                 "[nvkernel-donor] srepo_fetch(tag=%04x)=0x%08x bytes=%zu -> %s",
                 tag, frc, got, PROBE_NVKERNEL_LOG_PATH);
        probe_log_line(log, line);
    }

    // Check process state after the transfer (best effort).
    Service pm = {};
    if (R_SUCCEEDED(probe_open_service(sm_proxy, "pm:dmnt", &pm))) {
        u64 prog = 0;
        Result stat_rc = serviceDispatchInOut(&pm, 7, dst.process_id, prog);
        snprintf(line, sizeof(line),
                 "[nvkernel-donor] pm_check(pid=%" PRIu64 ")=0x%08x prog=%016" PRIx64,
                 dst.process_id, stat_rc, prog);
        probe_log_line(log, line);
        serviceClose(&pm);
    }
}
