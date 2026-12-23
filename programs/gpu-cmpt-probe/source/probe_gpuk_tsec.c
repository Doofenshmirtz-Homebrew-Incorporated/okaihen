// SPDX-License-Identifier: MIT
// Read-only TIPC probes for gpuk:drv (KDriverSession), gpuk:gsv (KGsvSession),
// and CMIF probe for tsec:m (active state + completion event).
// Verified against ns2research/evidence/modules/nvkernel/TIPC-COMMANDS.md
// and ns2research/research/modules/tsec.autogen.md.
#include "probe_common.h"

#include <stdio.h>
#include <string.h>

static void probe_kdriver_session(Handle sess_h, FILE* log) {
    char line[192];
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
