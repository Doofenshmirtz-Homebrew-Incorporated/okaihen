// SPDX-License-Identifier: GPL-2.0-only
// Read-only Bus SAC reachability and full recursive Switch 2 Device Tree
// (dt TIPC) walker. Wire contracts from ns2research/research/modules/Bus.md
// and usb.gen2.md (TIPC cmds 0, 12, 15, 18, 19, 20, 24). Strictly read-only.
#include "dt_probe.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <switch.h>

namespace {

constexpr u32 DtInvalidNode = 0xffffffffu;
constexpr u32 MaxWalkNodes = 768u;
constexpr u32 MaxWalkDepth = 6u;

Result dtFindByPath(TipcService* dt, const char* path, u32* out_node) {
    u32 node = DtInvalidNode;
    const Result rc = tipcDispatchOut(
        dt, 0, node,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = {{ path, std::strlen(path) + 1 }});
    if (out_node)
        *out_node = R_SUCCEEDED(rc) ? node : DtInvalidNode;
    return rc;
}

Result dtReadProp(TipcService* dt, u32 node, const char* name,
                  void* out_buf, size_t out_cap, u32* out_len) {
    struct {
        u32 node;
        u32 byte_offset;
    } in = { node, 0 };
    u32 bytes = 0;
    const Result rc = tipcDispatchInOut(
        dt, 12, in, bytes,
        .buffer_attrs = {
            SfBufferAttr_HipcMapAlias | SfBufferAttr_In,
            SfBufferAttr_HipcMapAlias | SfBufferAttr_Out,
        },
        .buffers = {
            { name, std::strlen(name) + 1 },
            { out_buf, out_cap },
        });
    if (out_len)
        *out_len = R_SUCCEEDED(rc) ? bytes : 0;
    return rc;
}

bool dtReadStringList(TipcService* dt, u32 node, const char* name,
                      char* out, size_t cap) {
    out[0] = '\0';
    u8 raw[96] = {};
    u32 len = 0;
    if (R_FAILED(dtReadProp(dt, node, name, raw, sizeof(raw), &len)) || len == 0)
        return false;
    if (len > sizeof(raw))
        len = sizeof(raw);
    size_t dst = 0;
    for (u32 i = 0; i < len && dst + 1 < cap; i++) {
        const u8 c = raw[i];
        if (c == 0) {
            if (i + 1 < len && raw[i + 1] != 0 && dst > 0 && out[dst - 1] != '|')
                out[dst++] = '|';
        } else if (c >= 0x20 && c <= 0x7e) {
            out[dst++] = static_cast<char>(c);
        } else {
            out[dst++] = '.';
        }
    }
    out[dst] = '\0';
    return dst > 0;
}

bool dtReadBeU32(TipcService* dt, u32 node, const char* name, u32* out_val) {
    u8 raw[4] = {};
    u32 len = 0;
    if (R_FAILED(dtReadProp(dt, node, name, raw, sizeof(raw), &len)) || len < 4)
        return false;
    *out_val = (static_cast<u32>(raw[0]) << 24) |
               (static_cast<u32>(raw[1]) << 16) |
               (static_cast<u32>(raw[2]) << 8) |
               static_cast<u32>(raw[3]);
    return true;
}

Result dtFirstChild(TipcService* dt, u32 node, u32* out_child) {
    u32 child = DtInvalidNode;
    const Result rc = tipcDispatchInOut(dt, 19, node, child);
    if (out_child)
        *out_child = child;
    return rc;
}

Result dtNextSibling(TipcService* dt, u32 node, u32* out_next) {
    u32 next = DtInvalidNode;
    const Result rc = tipcDispatchInOut(dt, 20, node, next);
    if (out_next)
        *out_next = next;
    return rc;
}

Result dtFindCompatible(TipcService* dt, const char* compat, u32 prev_node,
                        u32* out_node, s32* out_cont) {
    struct {
        u32 node;
        s32 cont;
    } out = { DtInvalidNode, -1 };
    const Result rc = tipcDispatchInOut(
        dt, 24, prev_node, out,
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
        .buffers = {{ compat, std::strlen(compat) + 1 }});
    if (out_node)
        *out_node = R_SUCCEEDED(rc) ? out.node : DtInvalidNode;
    if (out_cont)
        *out_cont = R_SUCCEEDED(rc) ? out.cont : -1;
    return rc;
}

void formatBeU32List(TipcService* dt, u32 node, const char* prop,
                     char* out, size_t cap) {
    out[0] = '\0';
    u8 raw[64] = {};
    u32 len = 0;
    if (R_FAILED(dtReadProp(dt, node, prop, raw, sizeof(raw), &len)) || len < 4)
        return;
    const u32 words = (len > sizeof(raw) ? sizeof(raw) : len) / 4u;
    size_t pos = 0;
    for (u32 i = 0; i < words && pos + 12 < cap; i++) {
        const u32 v = (static_cast<u32>(raw[i * 4 + 0]) << 24) |
                      (static_cast<u32>(raw[i * 4 + 1]) << 16) |
                      (static_cast<u32>(raw[i * 4 + 2]) << 8) |
                      static_cast<u32>(raw[i * 4 + 3]);
        const int n = std::snprintf(out + pos, cap - pos, "%s0x%x", i ? "," : "", v);
        if (n > 0)
            pos = (pos + static_cast<size_t>(n) < cap) ? (pos + static_cast<size_t>(n)) : (cap - 1);
    }
}

void logNodeClockResetProps(BusProbeLogFn log, TipcService* dt, u32 node, const char* tag) {
    char clk_names[96] = {};
    char rst_names[96] = {};
    char clks[96] = {};
    char rsts[96] = {};
    char pds[64] = {};
    char shmem[64] = {};
    const bool has_cn = dtReadStringList(dt, node, "clock-names", clk_names, sizeof(clk_names));
    const bool has_rn = dtReadStringList(dt, node, "reset-names", rst_names, sizeof(rst_names));
    formatBeU32List(dt, node, "clocks", clks, sizeof(clks));
    formatBeU32List(dt, node, "resets", rsts, sizeof(rsts));
    formatBeU32List(dt, node, "power-domains", pds, sizeof(pds));
    formatBeU32List(dt, node, "shmem", shmem, sizeof(shmem));
    u32 cc = 0, rc_cells = 0, pdc = 0;
    const bool has_cc = dtReadBeU32(dt, node, "#clock-cells", &cc);
    const bool has_rc = dtReadBeU32(dt, node, "#reset-cells", &rc_cells);
    const bool has_pdc = dtReadBeU32(dt, node, "#power-domain-cells", &pdc);

    if (!has_cn && !has_rn && !clks[0] && !rsts[0] && !pds[0] && !shmem[0] &&
        !has_cc && !has_rc && !has_pdc)
        return;

    log("  [dt-detail 0x%x %s] #clk=%d(%u) #rst=%d(%u) #pd=%d(%u)",
        node, tag, has_cc ? 1 : 0, cc, has_rc ? 1 : 0, rc_cells, has_pdc ? 1 : 0, pdc);
    if (has_cn || clks[0])
        log("    clock-names=\"%s\" clocks=[%s]", has_cn ? clk_names : "-", clks[0] ? clks : "-");
    if (has_rn || rsts[0])
        log("    reset-names=\"%s\" resets=[%s]", has_rn ? rst_names : "-", rsts[0] ? rsts : "-");
    if (pds[0] || shmem[0])
        log("    power-domains=[%s] shmem=[%s]", pds[0] ? pds : "-", shmem[0] ? shmem : "-");
}

void walkClockResetDetails(BusProbeLogFn log, TipcService* dt, u32 parent, u32 depth, u32* walked) {
    if (depth > MaxWalkDepth || *walked >= MaxWalkNodes)
        return;
    u32 cur = DtInvalidNode;
    Result rc = dtFirstChild(dt, parent, &cur);
    u32 sibs = 0;
    while (R_SUCCEEDED(rc) && cur != DtInvalidNode && sibs < 256 && *walked < MaxWalkNodes) {
        char compat[64] = {};
        dtReadStringList(dt, cur, "compatible", compat, sizeof(compat));
        logNodeClockResetProps(log, dt, cur, compat[0] ? compat : "-");
        (*walked)++;
        sibs++;
        walkClockResetDetails(log, dt, cur, depth + 1, walked);
        u32 next = DtInvalidNode;
        rc = dtNextSibling(dt, cur, &next);
        if (next == cur)
            break;
        cur = next;
    }
}

u32 dtGetIrqCount(TipcService* dt, u32 node) {
    u32 cnt = 0;
    const Result rc = tipcDispatchInOut(dt, 15, node, cnt);
    return R_SUCCEEDED(rc) ? cnt : 0;
}

u32 dtGetReg0(TipcService* dt, u32 node, u64* out_base, u64* out_size) {
    struct {
        u32 count;
        u32 node;
        u32 width_a;
        u32 width_b;
        u32 start_index;
        u8 flag;
        u8 pad[3];
    } in = { 1, node, 8, 8, 0, 0, {0, 0, 0} };
    u64 base = 0;
    u64 size = 0;
    u32 ret_cnt = 0;
    const Result rc = tipcDispatchInOut(
        dt, 18, in, ret_cnt,
        .buffer_attrs = {
            SfBufferAttr_HipcMapAlias | SfBufferAttr_Out,
            SfBufferAttr_HipcMapAlias | SfBufferAttr_Out,
        },
        .buffers = {
            { &base, sizeof(base) },
            { &size, sizeof(size) },
        });
    if (R_FAILED(rc) || ret_cnt == 0)
        return 0;
    if (out_base) *out_base = base;
    if (out_size) *out_size = size;
    return ret_cnt;
}

void appendExtra(char* buf, size_t cap, size_t* pos, const char* key, const char* val) {
    if (!val || !val[0] || *pos + 4 >= cap)
        return;
    const int n = std::snprintf(buf + *pos, cap - *pos, " %s=%s", key, val);
    if (n > 0) {
        const size_t adv = static_cast<size_t>(n);
        *pos = (*pos + adv < cap) ? (*pos + adv) : (cap - 1);
    }
}

void logDtNode(BusProbeLogFn log, TipcService* dt, u32 depth, u32 node) {
    char indent[16] = {};
    const u32 spaces = (depth * 2 < sizeof(indent) - 1) ? (depth * 2) : (sizeof(indent) - 1);
    std::memset(indent, ' ', spaces);

    char compat[64] = {};
    char status[20] = {};
    char drv[24] = {};
    char devtype[24] = {};
    char label[28] = {};
    char bootmode[24] = {};
    dtReadStringList(dt, node, "compatible", compat, sizeof(compat));
    dtReadStringList(dt, node, "status", status, sizeof(status));
    dtReadStringList(dt, node, "nintendo,driver", drv, sizeof(drv));
    dtReadStringList(dt, node, "device_type", devtype, sizeof(devtype));
    dtReadStringList(dt, node, "label", label, sizeof(label));
    dtReadStringList(dt, node, "nintendo,bootmode", bootmode, sizeof(bootmode));

    u64 base = 0, size = 0;
    const u32 nreg = dtGetReg0(dt, node, &base, &size);
    const u32 nirq = dtGetIrqCount(dt, node);
    u32 devcode = 0, phandle = 0, clk_freq = 0;
    const bool has_dc = dtReadBeU32(dt, node, "nintendo,devicecode", &devcode);
    const bool has_ph = dtReadBeU32(dt, node, "phandle", &phandle);
    const bool has_clk = dtReadBeU32(dt, node, "clock-frequency", &clk_freq);

    char extra[112] = {};
    size_t pos = 0;
    appendExtra(extra, sizeof(extra), &pos, "st", status);
    appendExtra(extra, sizeof(extra), &pos, "type", devtype);
    appendExtra(extra, sizeof(extra), &pos, "lbl", label);
    appendExtra(extra, sizeof(extra), &pos, "bm", bootmode);
    if (nreg && pos + 24 < sizeof(extra)) {
        const int n = std::snprintf(extra + pos, sizeof(extra) - pos, " reg=0x%llx+0x%llx",
                                    static_cast<unsigned long long>(base),
                                    static_cast<unsigned long long>(size));
        if (n > 0) pos = (pos + static_cast<size_t>(n) < sizeof(extra)) ? (pos + static_cast<size_t>(n)) : (sizeof(extra) - 1);
    }
    if (nirq && pos + 12 < sizeof(extra)) {
        const int n = std::snprintf(extra + pos, sizeof(extra) - pos, " irqs=%u", nirq);
        if (n > 0) pos = (pos + static_cast<size_t>(n) < sizeof(extra)) ? (pos + static_cast<size_t>(n)) : (sizeof(extra) - 1);
    }
    if (has_dc && pos + 14 < sizeof(extra)) {
        const int n = std::snprintf(extra + pos, sizeof(extra) - pos, " dc=0x%08x", devcode);
        if (n > 0) pos = (pos + static_cast<size_t>(n) < sizeof(extra)) ? (pos + static_cast<size_t>(n)) : (sizeof(extra) - 1);
    }
    if (has_ph && pos + 10 < sizeof(extra)) {
        const int n = std::snprintf(extra + pos, sizeof(extra) - pos, " ph=0x%x", phandle);
        if (n > 0) pos = (pos + static_cast<size_t>(n) < sizeof(extra)) ? (pos + static_cast<size_t>(n)) : (sizeof(extra) - 1);
    }
    if (has_clk && pos + 14 < sizeof(extra)) {
        const int n = std::snprintf(extra + pos, sizeof(extra) - pos, " clk=%u", clk_freq);
        if (n > 0) pos = (pos + static_cast<size_t>(n) < sizeof(extra)) ? (pos + static_cast<size_t>(n)) : (sizeof(extra) - 1);
    }
    appendExtra(extra, sizeof(extra), &pos, "drv", drv);

    log("%s[0x%x] %s%s", indent, node, compat[0] ? compat : "-", extra);
}

void walkDtRecursive(BusProbeLogFn log, TipcService* dt, u32 parent, u32 depth, u32* walked) {
    if (depth > MaxWalkDepth || *walked >= MaxWalkNodes)
        return;

    u32 cur = DtInvalidNode;
    Result rc = dtFirstChild(dt, parent, &cur);
    u32 sibs = 0;
    while (R_SUCCEEDED(rc) && cur != DtInvalidNode && sibs < 256 && *walked < MaxWalkNodes) {
        logDtNode(log, dt, depth, cur);
        (*walked)++;
        sibs++;

        walkDtRecursive(log, dt, cur, depth + 1, walked);

        u32 next = DtInvalidNode;
        rc = dtNextSibling(dt, cur, &next);
        if (next == cur)
            break;
        cur = next;
    }
}

void probeOpenRaw(BusProbeLogFn log, const char* name) {
    Handle h = INVALID_HANDLE;
    const Result rc = smGetServiceOriginal(&h, smEncodeName(name));
    log("  %-10s open=0x%08x", name, static_cast<unsigned>(rc));
    if (R_SUCCEEDED(rc) && h != INVALID_HANDLE)
        svcCloseHandle(h);
}

} // namespace

void probeBusSacAndDt(BusProbeLogFn log) {
    log("%s", "");
    log("[Bus SAC reachability (no commands issued)]");
    probeOpenRaw(log, "bpmpmr:i");
    probeOpenRaw(log, "clkrst");
    probeOpenRaw(log, "psc:m");
    probeOpenRaw(log, "set:sys");
    probeOpenRaw(log, "fatal:u");

    Handle dt_h = INVALID_HANDLE;
    const Result drc = smGetServiceOriginal(&dt_h, smEncodeName("dt"));
    log("  %-10s open=0x%08x", "dt", static_cast<unsigned>(drc));
    if (R_FAILED(drc) || dt_h == INVALID_HANDLE)
        return;

    TipcService dt = {};
    tipcCreate(&dt, dt_h);

    log("%s", "");
    log("[Device Tree (dt TIPC) root & /chosen]");
    char model[80] = {};
    char root_compat[80] = {};
    u32 acells = 0, scells = 0;
    dtReadStringList(&dt, 0, "model", model, sizeof(model));
    dtReadStringList(&dt, 0, "compatible", root_compat, sizeof(root_compat));
    dtReadBeU32(&dt, 0, "#address-cells", &acells);
    dtReadBeU32(&dt, 0, "#size-cells", &scells);
    log("  root(0): model=\"%s\" compat=\"%s\" #ac=%u #sc=%u",
        model[0] ? model : "-", root_compat[0] ? root_compat : "-", acells, scells);

    u32 chosen = DtInvalidNode;
    const Result crc = dtFindByPath(&dt, "/chosen", &chosen);
    char bootmode[48] = {};
    char bootargs[80] = {};
    if (R_SUCCEEDED(crc) && chosen != DtInvalidNode) {
        dtReadStringList(&dt, chosen, "nintendo,bootmode", bootmode, sizeof(bootmode));
        dtReadStringList(&dt, chosen, "bootargs", bootargs, sizeof(bootargs));
    }
    log("  /chosen: rc=0x%08x node=0x%x bootmode=\"%s\" bootargs=\"%s\"",
        static_cast<unsigned>(crc), chosen,
        bootmode[0] ? bootmode : "-", bootargs[0] ? bootargs : "-");

    log("%s", "");
    log("[Device Tree (dt TIPC) full recursive tree (depth<=%u, max=%u)]",
        static_cast<unsigned>(MaxWalkDepth), static_cast<unsigned>(MaxWalkNodes));
    u32 walked = 0;
    walkDtRecursive(log, &dt, 0, 1, &walked);
    log("  total walked nodes=%u", static_cast<unsigned>(walked));

    log("%s", "");
    log("[Device Tree (dt TIPC cmd 24) ACTMON / CAR / BPMP / Clock-Reset compatible scan]");
    static constexpr const char* kCompats[] = {
        "nvidia,tegra239-actmon", "nvidia,tegra234-actmon", "nvidia,tegra194-actmon",
        "nvidia,tegra239-car",    "nvidia,tegra234-car",    "nvidia,tegra186-car",
        "nvidia,tegra239-bpmp",   "nvidia,tegra234-bpmp",   "nvidia,tegra186-bpmp",
        "nvidia,tegra239-hsp",    "nvidia,tegra234-hsp",    "nvidia,tegra239-pmc",
        "nvidia,tegra239-mc",     "nvidia,tegra239-emc",    "nvidia,tegra239-soctherm",
        "nvidia,tegra239-host1x", "nvidia,tegra239-tsec",   "nvidia,tegra239-nvdec",
        "nvidia,tegra239-vic",    "nvidia,tegra239-gpu",    "nvidia,ga10f",
    };
    for (const char* cmp : kCompats) {
        u32 prev = DtInvalidNode;
        u32 hits = 0;
        for (u32 iter = 0; iter < 16; iter++) {
            u32 found = DtInvalidNode;
            s32 cont = -1;
            const Result frc = dtFindCompatible(&dt, cmp, prev, &found, &cont);
            if (R_FAILED(frc) || found == DtInvalidNode)
                break;
            logDtNode(log, &dt, 1, found);
            logNodeClockResetProps(log, &dt, found, cmp);
            hits++;
            if (cont < 0 || found == prev)
                break;
            prev = found;
        }
        if (hits == 0)
            log("  %s: 0 nodes", cmp);
    }

    log("%s", "");
    log("[Device Tree clock / reset / power-domain / shmem properties across tree]");
    u32 detail_walked = 0;
    logNodeClockResetProps(log, &dt, 0, "root");
    walkClockResetDetails(log, &dt, 0, 1, &detail_walked);

    tipcClose(&dt);
}
