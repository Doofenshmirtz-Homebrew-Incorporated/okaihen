// SPDX-License-Identifier: MIT
// Read-only probes for nvservices surfaces: SM sweep, nvdrvdbg full node dump,
// nvgem:c / nvgem:cd snapshots, and nvdrv:t (0xffffffff mask) vs nvdrv:s
// device opens + verified read-only IOCTLs (cmd 1 & cmd 12 ioctl3).
#include "probe_common.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static Result nv_init_session(Service* drv, TransferMemory* tmem, u32* out_init_st) {
    Result rc = tmemCreate(tmem, 0x10000, Perm_None);
    if (R_FAILED(rc))
        return rc;

    const u32 tmem_sz = 0x10000;
    *out_init_st = 0xffffffffu;
    rc = serviceDispatchInOut(drv, 3 /* Initialize */, tmem_sz, *out_init_st,
        .in_num_handles = 2,
        .in_handles = { CUR_PROCESS_HANDLE, tmem->handle });
    // Matches libnx nvInitialize: close our TransferMemory handle right after cmd 3
    // so only nvservices holds the mapping until session teardown completes.
    tmemCloseHandle(tmem);
    return rc;
}

// nvservices releases TransferMemory asynchronously on its deferred cleanup
// thread (ns2research nv-ownership.md). Calling tmemClose()/free() before
// kernel restores Perm_Rw causes an immediate Data Abort in __libnx_free().
static void nv_cleanup_session(Service* drv, TransferMemory* tmem,
                               const char* tag, FILE* log) {
    serviceClose(drv);

    bool restored = false;
    u32 last_perm = 0;
    u32 waited_ms = 0;
    if (tmem->src_addr) {
        for (u32 i = 0; i < 200; i++) {
            MemoryInfo mi = {};
            u32 pi = 0;
            if (R_SUCCEEDED(svcQueryMemory(&mi, &pi, (u64)tmem->src_addr))) {
                last_perm = mi.perm;
                if ((mi.perm & Perm_Rw) == Perm_Rw) {
                    restored = true;
                    break;
                }
            }
            svcSleepThread(10000000ULL); // 10 ms
            waited_ms += 10;
        }
    }

    char line[192];
    snprintf(line, sizeof(line), "[%s] cleanup: tmem_rw=%u perm=%u waited=%ums",
             tag, restored ? 1u : 0u, last_perm, waited_ms);
    probe_log_line(log, line);

    if (restored) {
        tmemClose(tmem);
    } else {
        // Never free Perm_None pages; leak safely to avoid Data Abort.
        memset(tmem, 0, sizeof(*tmem));
    }
}

static Result nv_open_dev(Service* drv, const char* path, s32* out_fd, u32* out_status) {
    struct {
        s32 fd;
        u32 status;
    } out = { -1, 0xffffffffu };
    // Verified from libnx nvOpen: 0x5 MapAlias|In buffer of exact strlen(path).
    Result rc = serviceDispatchOut(drv, 0 /* Open */, out,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = {{ path, strlen(path) }});
    *out_fd = out.fd;
    *out_status = out.status;
    return rc;
}

static Result nv_close_dev(Service* drv, s32 fd, u32* out_status) {
    const u32 ufd = (u32)fd;
    return serviceDispatchInOut(drv, 2 /* Close */, ufd, *out_status);
}

static Result nv_ioctl1(Service* drv, s32 fd, u32 req, void* buf, size_t sz, u32* out_status) {
    const struct {
        u32 fd;
        u32 request;
    } in = { (u32)fd, req };
    *out_status = 0xffffffffu;
    return serviceDispatchInOut(drv, 1 /* Ioctl */, in, *out_status,
        .buffer_attrs = {
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_In,
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out,
        },
        .buffers = {
            { buf, sz },
            { buf, sz },
        });
}

static Result nv_ioctl3(Service* drv, s32 fd, u32 req,
                        void* hdr, size_t hdr_sz,
                        void* extra_out, size_t extra_sz,
                        u32* out_status) {
    const struct {
        u32 fd;
        u32 request;
    } in = { (u32)fd, req };
    *out_status = 0xffffffffu;
    return serviceDispatchInOut(drv, 12 /* Ioctl3 */, in, *out_status,
        .buffer_attrs = {
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_In,
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out,
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out,
        },
        .buffers = {
            { hdr, hdr_sz },
            { hdr, hdr_sz },
            { extra_out, extra_sz },
        });
}

static const char* classify_sm_rc(Result rc, char* buf, size_t buf_sz) {
    if (R_SUCCEEDED(rc))
        return "OK";
    const u32 mod = R_MODULE(rc);
    const u32 desc = R_DESCRIPTION(rc);
    if (mod == 21 && desc == 2)
        return "DENIED (sm:NotAllowed)";
    if (mod == 21 && desc == 3)
        return "MAX_SESSIONS (sm:OutOfSessions)";
    if (mod == 21 && desc == 7)
        return "INVALID_NAME";
    snprintf(buf, buf_sz, "ERR (m=%u d=%u)", mod, desc);
    return buf;
}

void probe_sm_sweep(Service* sm_proxy, FILE* log) {
    static const char* kServices[] = {
        "nvdrvdbg", "nvdrv:t", "nvdrv:s", "nvdrv:v",
        "nvgem:c", "nvgem:cd", "gpuk:drv", "gpuk:gsv",
        "tsec:m", "host1x",
    };
    char line[192];
    char status_buf[48];
    probe_log_line(log, "--- SM GPU/TSEC surface sweep ---");
    for (size_t i = 0; i < sizeof(kServices) / sizeof(kServices[0]); i++) {
        Handle h = INVALID_HANDLE;
        Result rc = probe_open_via_proxy(sm_proxy, kServices[i], &h);
        snprintf(line, sizeof(line), "  %-10s rc=0x%08x (%s)",
                 kServices[i], rc, classify_sm_rc(rc, status_buf, sizeof(status_buf)));
        probe_log_line(log, line);
        if (R_SUCCEEDED(rc) && h != INVALID_HANDLE)
            svcCloseHandle(h);
    }
}

void probe_nvdrvdbg_all(Service* sm_proxy, FILE* log) {
    char line[256];
    Service dbg = {};
    Result rc = probe_open_service(sm_proxy, "nvdrvdbg", &dbg);
    snprintf(line, sizeof(line), "[nvdrvdbg] open=0x%08x", rc);
    probe_log_line(log, line);
    if (R_FAILED(rc))
        return;

    u32 token = 0;
    rc = serviceDispatchOut(&dbg, 0, token,
        .in_num_handles = 1,
        .in_handles = { CUR_PROCESS_HANDLE });
    snprintf(line, sizeof(line), "[nvdrvdbg] cmd0(init)=0x%08x token=0x%x", rc, token);
    probe_log_line(log, line);

    if (R_SUCCEEDED(rc)) {
        static char list_buf[16384];
        memset(list_buf, 0, sizeof(list_buf));
        u32 status = 0;
        Result lrc = serviceDispatchInOut(&dbg, 2, token, status,
            .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
            .buffers = {{ list_buf, sizeof(list_buf) - 1 }});
        snprintf(line, sizeof(line), "[nvdrvdbg] cmd2(list)=0x%08x status=%u nodes='%s'",
                 lrc, status, list_buf);
        probe_log_line(log, line);

        // Parse comma-separated node list dynamically and read every node via cmd 3.
        // Note: in prod nvservices, read('ELPG Enable') is hardcoded to return 4
        // (0x106160) and read('ELPG Stats') is hardcoded to return 2 (0x106170).
        if (R_SUCCEEDED(lrc) && list_buf[0]) {
            char copy[2048];
            snprintf(copy, sizeof(copy), "%s", list_buf);
            char* p = copy;
            while (p && *p) {
                char* comma = strchr(p, ',');
                if (comma)
                    *comma = '\0';
                while (*p == ' ' || *p == '\t' || *p == '\n')
                    p++;
                if (*p) {
                    static char out_buf[8192];
                    memset(out_buf, 0, sizeof(out_buf));
                    u32 rstat = 0;
                    Result rrc = serviceDispatchInOut(&dbg, 3, token, rstat,
                        .buffer_attrs = {
                            SfBufferAttr_HipcMapAlias | SfBufferAttr_In,
                            SfBufferAttr_HipcMapAlias | SfBufferAttr_Out,
                        },
                        .buffers = {
                            { p, strlen(p) + 1 },
                            { out_buf, sizeof(out_buf) - 1 },
                        });
                    const char* note = "";
                    if (R_SUCCEEDED(rrc) && rstat == 4 && strcmp(p, "ELPG Enable") == 0)
                        note = " (prod stub)";
                    else if (R_SUCCEEDED(rrc) && rstat == 2 && strcmp(p, "ELPG Stats") == 0)
                        note = " (prod stub)";
                    snprintf(line, sizeof(line), "[nvdrvdbg] read('%s')=0x%08x status=%u len=%zu%s",
                             p, rrc, rstat, strlen(out_buf), note);
                    probe_log_line(log, line);
                    if (R_SUCCEEDED(rrc) && out_buf[0]) {
                        snprintf(line, sizeof(line), "  val='%s'", out_buf);
                        probe_log_line(log, line);
                    }
                }
                p = comma ? (comma + 1) : NULL;
            }
        }
        Result crc = serviceDispatchIn(&dbg, 1, token);
        snprintf(line, sizeof(line), "[nvdrvdbg] cmd1(close)=0x%08x", crc);
        probe_log_line(log, line);
    }
    serviceClose(&dbg);
}

void probe_nvgem_status(Service* sm_proxy, FILE* log) {
    char line[256];
    char status_buf[48];

    // nvgem:c (INvGemControl): cmd 0 init -> s32 status; cmd 7 snapshot -> 16B.
    {
        Service gem = {};
        Result rc = probe_open_service(sm_proxy, "nvgem:c", &gem);
        snprintf(line, sizeof(line), "[nvgem:c] open=0x%08x (%s)",
                 rc, classify_sm_rc(rc, status_buf, sizeof(status_buf)));
        probe_log_line(log, line);
        if (R_SUCCEEDED(rc)) {
            s32 st = -1;
            rc = serviceDispatchOut(&gem, 0, st);
            snprintf(line, sizeof(line), "[nvgem:c] cmd0(init)=0x%08x status=%d", rc, st);
            probe_log_line(log, line);

            struct {
                u8 enabled;
                u8 pad[3];
                s32 status;
                u64 current_record;
            } snap = {};
            Result src = serviceDispatchOut(&gem, 7, snap);
            snprintf(line, sizeof(line),
                     "[nvgem:c] cmd7(snap)=0x%08x enabled=%u status=%d record=0x%016" PRIx64,
                     src, snap.enabled, snap.status, snap.current_record);
            probe_log_line(log, line);
            serviceClose(&gem);
        }
    }

    // nvgem:cd (INvGemCoreDump): cmd 0 init -> s32; cmd 1 -> {s32 status, u32 pad, u64 record_id};
    // cmd 3 -> {s32 status, u32 pad, u64 avail_bytes} (verified from nvservices 0x6240..0x6320).
    {
        Service cd = {};
        Result rc = probe_open_service(sm_proxy, "nvgem:cd", &cd);
        snprintf(line, sizeof(line), "[nvgem:cd] open=0x%08x (%s)",
                 rc, classify_sm_rc(rc, status_buf, sizeof(status_buf)));
        probe_log_line(log, line);
        if (R_SUCCEEDED(rc)) {
            s32 st = -1;
            rc = serviceDispatchOut(&cd, 0, st);
            snprintf(line, sizeof(line), "[nvgem:cd] cmd0(init)=0x%08x status=%d", rc, st);
            probe_log_line(log, line);

            struct {
                s32 status;
                u32 pad;
                u64 value;
            } rec = {}, sz = {};
            Result rc1 = serviceDispatchOut(&cd, 1, rec);
            Result rc3 = serviceDispatchOut(&cd, 3, sz);
            snprintf(line, sizeof(line),
                     "[nvgem:cd] cmd1(record)=0x%08x status=%d%s id=0x%" PRIx64
                     "  cmd3(size)=0x%08x status=%d bytes=%" PRIu64,
                     rc1, rec.status, (rec.status == -22) ? " (no dump)" : "", rec.value,
                     rc3, sz.status, sz.value);
            probe_log_line(log, line);
            serviceClose(&cd);
        }
    }
}

static void probe_ctrl_gpu_ioctls(Service* drv, s32 fd, FILE* log) {
    char line[256];
    u32 st = 0;

    // 1. GetCharacteristics via ioctl3 (CMIF cmd 12, 0xc0104705, Switch 2 struct size 0xd8 = 216B).
    {
        struct {
            u64 buf_size;
            u64 buf_addr;
        } hdr = { 0xd8, 0 };
        u8 raw[0xd8] = {};
        Result rc = nv_ioctl3(drv, fd, 0xc0104705u, &hdr, sizeof(hdr), raw, sizeof(raw), &st);
        snprintf(line, sizeof(line),
                 "[ctrl-gpu] GetCharacteristics(0xc0104705) rc=0x%08x st=0x%x out_sz=0x%" PRIx64,
                 rc, st, hdr.buf_size);
        probe_log_line(log, line);
        if (R_SUCCEEDED(rc) && st == 0) {
            nvioctl_gpu_characteristics ch = {};
            memcpy(&ch, raw, sizeof(ch));
            // On Switch 2 (0xd8 struct), chipname ASCII sits at +0xa4 ("ga10f").
            char chip[9] = {};
            memcpy(chip, raw + 0xa4, 8);
            snprintf(line, sizeof(line),
                     "  arch=0x%x impl=0x%x rev=0x%x chip='%s' gpc=%u tpc/gpc=%u L2=0x%" PRIx64 " va_bits=%u",
                     ch.arch, ch.impl, ch.rev, chip, ch.num_gpc, ch.num_tpc_per_gpc,
                     ch.L2_cache_size, ch.gpu_va_bit_count);
            probe_log_line(log, line);
            snprintf(line, sizeof(line),
                     "  sm=0x%x spa=0x%x warps=%u flags=0x%016" PRIx64 " (bit30=%u)",
                     ch.sm_arch_sm_version, ch.sm_arch_spa_version, ch.sm_arch_warp_count,
                     ch.flags, (unsigned)((ch.flags >> 30) & 1));
            probe_log_line(log, line);
            snprintf(line, sizeof(line),
                     "  classes: 2D=0x%x 3D=0x%x Comp=0x%x GPFIFO=0x%x I2M=0x%x DMA=0x%x",
                     ch.twod_class, ch.threed_class, ch.compute_class,
                     ch.gpfifo_class, ch.inline_to_memory_class, ch.dma_copy_class);
            probe_log_line(log, line);
            // Switch 2 tail bytes 0xa0..0xd8 (includes MMIO 0x02c1064c-derived u64 at +0xc8).
            u64 tail[7] = {};
            memcpy(tail, raw + 0xa0, sizeof(tail));
            snprintf(line, sizeof(line),
                     "  ns2_tail[a0..d8]: %016" PRIx64 " %016" PRIx64 " %016" PRIx64 " %016" PRIx64,
                     tail[0], tail[1], tail[2], tail[3]);
            probe_log_line(log, line);
            snprintf(line, sizeof(line),
                     "  ns2_tail[c0..d8]: c0=%016" PRIx64 " c8(mmio)=%016" PRIx64 " d0=%016" PRIx64,
                     tail[4], tail[5], tail[6]);
            probe_log_line(log, line);
        }
    }

    // 2. GetTpcMasks via ioctl3 (CMIF cmd 12, 0xc0104706).
    {
        struct {
            u32 mask_buf_size;
            u32 reserved;
            u64 mask_buf_addr;
        } hdr = { 4, 0, 0 };
        u32 tpc_mask = 0;
        Result rc = nv_ioctl3(drv, fd, 0xc0104706u, &hdr, sizeof(hdr),
                              &tpc_mask, sizeof(tpc_mask), &st);
        snprintf(line, sizeof(line),
                 "[ctrl-gpu] GetTpcMasks(0xc0104706) rc=0x%08x st=0x%x mask=0x%x",
                 rc, st, tpc_mask);
        probe_log_line(log, line);
    }

    // 3. ZCullGetCtxSize (0x80044701) & ZCullGetInfo (0x80284702).
    {
        u32 zcull_sz = 0;
        Result rc = nv_ioctl1(drv, fd, 0x80044701u, &zcull_sz, sizeof(zcull_sz), &st);
        snprintf(line, sizeof(line),
                 "[ctrl-gpu] ZCullGetCtxSize(0x80044701) rc=0x%08x st=0x%x size=0x%x",
                 rc, st, zcull_sz);
        probe_log_line(log, line);

        nvioctl_zcull_info zi = {};
        rc = nv_ioctl1(drv, fd, 0x80284702u, &zi, sizeof(zi), &st);
        snprintf(line, sizeof(line),
                 "[ctrl-gpu] ZCullGetInfo(0x80284702) rc=0x%08x st=0x%x align=%ux%u aliquots=%u sub=%u",
                 rc, st, zi.width_align_pixels, zi.height_align_pixels,
                 zi.aliquot_total, zi.subregion_count);
        probe_log_line(log, line);
    }

    // 4. ZbcGetActiveSlotMask (0x80084714) & GetGpuTime (0xc010471c).
    {
        nvioctl_zbc_slot_mask zbc = {};
        Result rc = nv_ioctl1(drv, fd, 0x80084714u, &zbc, sizeof(zbc), &st);
        snprintf(line, sizeof(line),
                 "[ctrl-gpu] ZbcSlotMask(0x80084714) rc=0x%08x st=0x%x slot=0x%x mask=0x%x",
                 rc, st, zbc.slot, zbc.mask);
        probe_log_line(log, line);

        nvioctl_gpu_time t1 = {}, t2 = {};
        Result rc1 = nv_ioctl1(drv, fd, 0xc010471cu, &t1, sizeof(t1), &st);
        svcSleepThread(5000000ULL);
        Result rc2 = nv_ioctl1(drv, fd, 0xc010471cu, &t2, sizeof(t2), &st);
        snprintf(line, sizeof(line),
                 "[ctrl-gpu] GetGpuTime(0xc010471c) rc1=0x%08x rc2=0x%08x st=0x%x t1=%" PRIu64 " dt=%" PRIu64,
                 rc1, rc2, st, t1.timestamp, t2.timestamp - t1.timestamp);
        probe_log_line(log, line);
    }

    // 5. Switch 2 ioctl3 selector 0xc010471f (list query in 0x5e160).
    {
        u32 hdr[4] = {};
        u32 entries[16 * 4] = {};
        Result rc = nv_ioctl3(drv, fd, 0xc010471fu, hdr, sizeof(hdr),
                              entries, sizeof(entries), &st);
        snprintf(line, sizeof(line),
                 "[ctrl-gpu] Switch2_0x471f(0xc010471f) rc=0x%08x st=0x%x count=%u e0={%x,%x,%x,%x}",
                 rc, st, hdr[0], entries[0], entries[1], entries[2], entries[3]);
        probe_log_line(log, line);
    }
}

static void probe_nvdrv_service(Service* sm_proxy, const char* svc_name,
                                bool run_ioctls, FILE* log) {
    static const char* kDevices[] = {
        "/dev/nvhost-ctrl-gpu",
        "/dev/nvhost-ctrl",
        "/dev/nvhost-gpu",
        "/dev/nvhost-as-gpu",
        "/dev/nvhost-tsg-gpu",
        "/dev/nvhost-dbg-gpu",
        "/dev/nvhost-prof-gpu",
        "/dev/nvhost-prof-dev-gpu",
        "/dev/nvhost-prof-ctx-gpu",
        "/dev/nvhost-nvs-gpu",
        "/dev/nvsched-ctrl",
        "/dev/tegra-soc-hwpm",
        "/dev/nverpt-ctrl",
        "/dev/nvmap",
        "/dev/nvmap-tsec",
        "/dev/nvmap-disp",
    };

    char line[256];
    Service drv = {};
    Result rc = probe_open_service(sm_proxy, svc_name, &drv);
    snprintf(line, sizeof(line), "[%s] open=0x%08x", svc_name, rc);
    probe_log_line(log, line);
    if (R_FAILED(rc))
        return;

    TransferMemory tmem = {};
    u32 init_st = 0;
    rc = nv_init_session(&drv, &tmem, &init_st);
    snprintf(line, sizeof(line), "[%s] init=0x%08x init_st=0x%x",
             svc_name, rc, init_st);
    probe_log_line(log, line);

    if (R_SUCCEEDED(rc) && init_st == 0) {
        // cmd 6: GetMemoryStatus (32B record + u32 status).
        struct {
            u64 words[4];
            u32 status;
        } mstat = {};
        Result mrc = serviceDispatchOut(&drv, 6, mstat);
        snprintf(line, sizeof(line),
                 "[%s] cmd6(memstat)=0x%08x st=0x%x w={%" PRIx64 ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 "}",
                 svc_name, mrc, mstat.status,
                 mstat.words[0], mstat.words[1], mstat.words[2], mstat.words[3]);
        probe_log_line(log, line);

        for (size_t i = 0; i < sizeof(kDevices) / sizeof(kDevices[0]); i++) {
            s32 fd = -1;
            u32 ost = 0;
            Result orc = nv_open_dev(&drv, kDevices[i], &fd, &ost);
            snprintf(line, sizeof(line), "  [%s] open('%s') rc=0x%08x fd=%d st=0x%x",
                     svc_name, kDevices[i], orc, fd, ost);
            probe_log_line(log, line);

            if (R_SUCCEEDED(orc) && ost == 0 && fd >= 0) {
                if (run_ioctls) {
                    if (strcmp(kDevices[i], "/dev/nvhost-ctrl-gpu") == 0) {
                        probe_ctrl_gpu_ioctls(&drv, fd, log);
                    } else if (strcmp(kDevices[i], "/dev/nvhost-ctrl") == 0) {
                        u32 sp[2] = { 0, 0 };
                        u32 sst = 0;
                        Result src = nv_ioctl1(&drv, fd, 0xc0080014u, sp, sizeof(sp), &sst);
                        snprintf(line, sizeof(line),
                                 "    [nvhost-ctrl] SyncptRead(0) rc=0x%08x st=0x%x val=%u",
                                 src, sst, sp[1]);
                        probe_log_line(log, line);
                    } else if (strcmp(kDevices[i], "/dev/nvmap") == 0) {
                        struct { u32 size; u32 id; } cr = { 0x1000, 0 };
                        u32 cst = 0;
                        Result crc = nv_ioctl1(&drv, fd, 0xc0080101u, &cr, sizeof(cr), &cst);
                        snprintf(line, sizeof(line),
                                 "    [nvmap] Create(4K) rc=0x%08x st=0x%x id=0x%x",
                                 crc, cst, cr.id);
                        probe_log_line(log, line);
                        if (R_SUCCEEDED(crc) && cst == 0 && cr.id != 0) {
                            struct { u32 id; u32 sel; u32 val; } pm = { cr.id, 1, 0 };
                            u32 pst = 0;
                            nv_ioctl1(&drv, fd, 0xc00c0109u, &pm, sizeof(pm), &pst);
                            snprintf(line, sizeof(line),
                                     "    [nvmap] Param(size) st=0x%x val=0x%x", pst, pm.val);
                            probe_log_line(log, line);

                            u32 rel[6] = { cr.id, 0, 0, 0, 0, 0 };
                            u32 rst = 0;
                            nv_ioctl1(&drv, fd, 0xc0180105u, rel, sizeof(rel), &rst);
                        }
                    } else if (strcmp(kDevices[i], "/dev/tegra-soc-hwpm") == 0) {
                        // Verified from nvservices 0x10d2d0 / table 0x16bc70:
                        // nr=0 device_info (16B), nr=2 resource_info (260B, 32x8B + u32 count).
                        u32 dinfo[4] = {};
                        u32 hst = 0;
                        Result hrc = nv_ioctl1(&drv, fd, 0xc0105000u, dinfo, sizeof(dinfo), &hst);
                        snprintf(line, sizeof(line),
                                 "    [hwpm] device_info rc=0x%08x st=0x%x {0x%x, 0x%x, 0x%x, 0x%x}",
                                 hrc, hst, dinfo[0], dinfo[1], dinfo[2], dinfo[3]);
                        probe_log_line(log, line);

                        struct {
                            struct {
                                u16 id;
                                u16 status;
                                u32 reserved;
                            } q[32];
                            u32 num_queries;
                        } rinfo = {};
                        rinfo.num_queries = 19;
                        for (u16 r = 0; r < 19; r++)
                            rinfo.q[r].id = r;
                        hst = 0;
                        hrc = nv_ioctl1(&drv, fd, 0xc1045002u, &rinfo, sizeof(rinfo), &hst);
                        snprintf(line, sizeof(line),
                                 "    [hwpm] resource_info(0..18) rc=0x%08x st=0x%x", hrc, hst);
                        probe_log_line(log, line);
                        if (R_SUCCEEDED(hrc) && hst == 0) {
                            char rbuf[256] = "    [hwpm] res_status:";
                            size_t pos = strlen(rbuf);
                            for (u32 r = 0; r < 19 && pos + 12 < sizeof(rbuf); r++) {
                                pos += (size_t)snprintf(rbuf + pos, sizeof(rbuf) - pos,
                                                        " %u:%u", r, rinfo.q[r].status);
                            }
                            probe_log_line(log, rbuf);
                        }
                    }
                }
                u32 cst = 0;
                nv_close_dev(&drv, fd, &cst);
            }
        }
    }

    nv_cleanup_session(&drv, &tmem, svc_name, log);
}

void probe_nvdrv_privileged(Service* sm_proxy, FILE* log) {
    probe_log_line(log, "=== nvdrv:t (mask 0xffffffff) full device & IOCTL probe ===");
    probe_nvdrv_service(sm_proxy, "nvdrv:t", true, log);

    // Quick A/B comparison on nvdrv:s (mask 0x003c033d) for mask-0x2 debug devices.
    probe_log_line(log, "=== nvdrv:s (mask 0x003c033d) A/B device-open check ===");
    Service drv = {};
    if (R_SUCCEEDED(probe_open_service(sm_proxy, "nvdrv:s", &drv))) {
        TransferMemory tmem = {};
        u32 init_st = 0;
        Result rc = nv_init_session(&drv, &tmem, &init_st);
        if (R_SUCCEEDED(rc) && init_st == 0) {
            static const char* kMask2[] = {
                "/dev/nvhost-dbg-gpu",
                "/dev/nvhost-prof-gpu",
                "/dev/nvhost-prof-dev-gpu",
            };
            char line[192];
            for (size_t i = 0; i < sizeof(kMask2) / sizeof(kMask2[0]); i++) {
                s32 fd = -1;
                u32 ost = 0;
                Result orc = nv_open_dev(&drv, kMask2[i], &fd, &ost);
                snprintf(line, sizeof(line), "  [nvdrv:s] open('%s') rc=0x%08x fd=%d st=0x%x",
                         kMask2[i], orc, fd, ost);
                probe_log_line(log, line);
                if (R_SUCCEEDED(orc) && ost == 0 && fd >= 0) {
                    u32 cst = 0;
                    nv_close_dev(&drv, fd, &cst);
                }
            }
        }
        nv_cleanup_session(&drv, &tmem, "nvdrv:s", log);
    }
}

// GSP-SYNC: asks nvservices for the two IDs behind GSP command 0x10. Ioctl 0x14
// (nvservices 0x667e8) only copies two saved words; ioctl 0x0e, which sets them,
// is never sent. An ID of 0xffffffff means that address is off.
// Closing the last client of this device makes nvservices update every runlist
// (0x65fb4), so this relies on the system's own client staying open.
void probe_gsp_sync_ids(Service* sm_proxy, FILE* log) {
    static const char kDevice[] = "/dev/nvhost-nvs-gpu";
    const u32 kGetIds = 0xc0080614u;
    const u32 kUntouched = 0xa5a5a5a5u;
    char line[224];

    Service drv = {};
    Result rc = probe_open_service(sm_proxy, "nvdrv:t", &drv);
    snprintf(line, sizeof(line), "  open service nvdrv:t rc=0x%08x", rc);
    probe_log_line(log, line);
    if (R_FAILED(rc)) {
        probe_log_line(log, "  GSP-SYNC RESULT: NOT OK (service refused)");
        return;
    }

    TransferMemory tmem = {};
    u32 st = 0xffffffffu;
    rc = nv_init_session(&drv, &tmem, &st);
    snprintf(line, sizeof(line), "  init rc=0x%08x st=0x%x", rc, st);
    probe_log_line(log, line);
    if (R_FAILED(rc) || st != 0) {
        probe_log_line(log, "  GSP-SYNC RESULT: NOT OK (session init failed)");
        nv_cleanup_session(&drv, &tmem, "gsp-sync", log);
        return;
    }

    s32 fd = -1;
    rc = nv_open_dev(&drv, kDevice, &fd, &st);
    snprintf(line, sizeof(line), "  open %s rc=0x%08x fd=%d st=0x%x", kDevice, rc, fd, st);
    probe_log_line(log, line);
    if (R_FAILED(rc) || st != 0 || fd < 0) {
        probe_log_line(log, "  GSP-SYNC RESULT: NOT OK (device refused)");
        nv_cleanup_session(&drv, &tmem, "gsp-sync", log);
        return;
    }

    u32 ids[2] = { kUntouched, kUntouched };
    rc = nv_ioctl1(&drv, fd, kGetIds, ids, sizeof(ids), &st);
    snprintf(line, sizeof(line), "  get IDs (0x%08x) rc=0x%08x st=0x%x first=0x%08x second=0x%08x",
             kGetIds, rc, st, ids[0], ids[1]);
    probe_log_line(log, line);

    if (R_FAILED(rc) || st != 0) {
        probe_log_line(log, "  GSP-SYNC RESULT: NOT OK (command refused)");
    } else if (ids[0] == kUntouched && ids[1] == kUntouched) {
        probe_log_line(log, "  GSP-SYNC RESULT: NOT OK (nothing was written back)");
    } else {
        snprintf(line, sizeof(line), "  GSP-SYNC RESULT: OK (first address %s, second address %s)",
                 ids[0] == 0xffffffffu ? "OFF" : "ON", ids[1] == 0xffffffffu ? "OFF" : "ON");
        probe_log_line(log, line);
    }

    u32 close_st = 0xffffffffu;
    rc = nv_close_dev(&drv, fd, &close_st);
    snprintf(line, sizeof(line), "  close rc=0x%08x st=0x%x", rc, close_st);
    probe_log_line(log, line);
    nv_cleanup_session(&drv, &tmem, "gsp-sync", log);
}
