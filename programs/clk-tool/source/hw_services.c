// SPDX-License-Identifier: MIT
#include "hw_services.h"

#include <string.h>
#include <kaihen.h>

static Result open_via_proxy(Service* sm_proxy, const char* name, Service* out) {
    const SmServiceName enc = smEncodeName(name);
    Handle h = INVALID_HANDLE;
    const Result rc = serviceDispatchIn(
        sm_proxy, 1 /* GetServiceHandle */, enc,
        .out_handle_attrs = { SfOutHandleAttr_HipcMove },
        .out_handles = &h);
    if (R_SUCCEEDED(rc))
        serviceCreate(out, h);
    return rc;
}

static u32 read_u32_le(const u8* p) {
    u32 v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

Result hwInit(HwContext* ctx) {
    memset(ctx, 0, sizeof(*ctx));

    Service ro = {};
    Result rc = kaihenGetRoSession(&ro);
    if (R_FAILED(rc))
        return rc;
    rc = kaihenOpenHomebrewSession(&ro, &ctx->hen);
    if (R_FAILED(rc))
        return rc;
    ctx->hen_ok = true;

    Handle sm_h = INVALID_HANDLE;
    rc = henGetServiceManager(&ctx->hen, &sm_h);
    if (R_FAILED(rc))
        return rc;
    serviceCreate(&ctx->sm_proxy, sm_h);
    ctx->sm_ok = true;

    ctx->clkrst_ok = R_SUCCEEDED(open_via_proxy(&ctx->sm_proxy, "clkrst", &ctx->clkrst));
    ctx->fan_ok    = R_SUCCEEDED(open_via_proxy(&ctx->sm_proxy, "fan",    &ctx->fan));
    ctx->ts_ok     = R_SUCCEEDED(open_via_proxy(&ctx->sm_proxy, "ts",     &ctx->ts));
    ctx->psm_ok    = R_SUCCEEDED(open_via_proxy(&ctx->sm_proxy, "psm",    &ctx->psm));
    return 0;
}

void hwExit(HwContext* ctx) {
    if (ctx->psm_ok)    serviceClose(&ctx->psm);
    if (ctx->ts_ok)     serviceClose(&ctx->ts);
    if (ctx->fan_ok)    serviceClose(&ctx->fan);
    if (ctx->clkrst_ok) serviceClose(&ctx->clkrst);
    if (ctx->sm_ok)     serviceClose(&ctx->sm_proxy);
    if (ctx->hen_ok)    serviceClose(&ctx->hen);
    memset(ctx, 0, sizeof(*ctx));
}

// clkrst root cmd 0: {u32 device_code, u32 access=3} -> child session.
static Result clkrst_open_child(Service* clkrst, u32 device_code, Service* child_out) {
    const struct {
        u32 device_code;
        u32 access;
    } in = { device_code, 3 };
    return serviceDispatchIn(clkrst, 0, in,
        .out_num_objects = 1,
        .out_objects = child_out);
}

// clkrst child cmd 8: GetClockRate -> u32 hz.
static Result clkrst_child_get_rate(Service* child, u32* out_hz) {
    return serviceDispatchOut(child, 8, *out_hz);
}

// clkrst child cmd 7: SetClockRate(u32 hz).
static Result clkrst_child_set_rate(Service* child, u32 hz) {
    return serviceDispatchIn(child, 7, hz);
}

// clkrst child cmd 10: GetPossibleClockRates(s32 max_count) -> {u32 type, s32 count} + C-buf u32[].
static Result clkrst_child_get_possible(Service* child, u32* rates, s32 max_count,
                                        u32* out_type, s32* out_count) {
    struct {
        u32 type;
        s32 count;
    } out = {};
    const Result rc = serviceDispatchInOut(child, 10, max_count, out,
        .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out },
        .buffers = {{ rates, (size_t)max_count * sizeof(u32) }});
    if (R_SUCCEEDED(rc)) {
        *out_type = out.type;
        *out_count = out.count;
    }
    return rc;
}

size_t hwDiscoverClocks(HwContext* ctx, HwClockEntry* out, size_t max_out) {
    if (!ctx->clkrst_ok || max_out == 0)
        return 0;
    size_t count = 0;
    // Scan Switch 1/2 PCV clock module device-code space 0x40000001..0x40000080.
    for (u32 code = 0x40000001u; code <= 0x40000080u && count < max_out; code++) {
        Service child = {};
        if (R_FAILED(clkrst_open_child(&ctx->clkrst, code, &child)))
            continue;
        u32 hz = 0;
        const Result rc = clkrst_child_get_rate(&child, &hz);
        if (R_SUCCEEDED(rc)) {
            HwClockEntry e = {};
            e.device_code = code;
            e.current_hz = hz;
            if (R_SUCCEEDED(clkrst_child_get_possible(&child, e.rates, HW_MAX_RATES,
                                                      &e.rates_type, &e.rate_count)) &&
                e.rate_count > 0) {
                if (e.rate_count > HW_MAX_RATES)
                    e.rate_count = HW_MAX_RATES;
                e.has_rates = true;
                e.min_hz = e.rates[0];
                e.max_hz = e.rates[e.rate_count - 1];
            }
            out[count++] = e;
        }
        serviceClose(&child);
    }
    return count;
}

Result hwReadClock(HwContext* ctx, u32 device_code, u32* out_hz) {
    if (!ctx->clkrst_ok)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    Service child = {};
    Result rc = clkrst_open_child(&ctx->clkrst, device_code, &child);
    if (R_FAILED(rc))
        return rc;
    rc = clkrst_child_get_rate(&child, out_hz);
    serviceClose(&child);
    return rc;
}

Result hwSetClock(HwContext* ctx, u32 device_code, u32 hz) {
    if (!ctx->clkrst_ok)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    Service child = {};
    Result rc = clkrst_open_child(&ctx->clkrst, device_code, &child);
    if (R_FAILED(rc))
        return rc;
    rc = clkrst_child_set_rate(&child, hz);
    serviceClose(&child);
    return rc;
}

// ts root cmd 4: OpenSession(u32 device_code) -> child.
// child cmd 0 -> {s32 min, s32 max}, cmd 4 -> f32 temp, cmd 7 -> f32 adj_temp.
Result hwRefreshSensor(HwContext* ctx, HwSensorEntry* entry) {
    if (!ctx->ts_ok)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    Service child = {};
    Result rc = serviceDispatchIn(&ctx->ts, 4, entry->device_code,
        .out_num_objects = 1,
        .out_objects = &child);
    if (R_FAILED(rc))
        return rc;

    struct { s32 min_c; s32 max_c; } range = {};
    if (R_SUCCEEDED(serviceDispatchOut(&child, 0, range))) {
        entry->min_c = range.min_c;
        entry->max_c = range.max_c;
    }
    rc = serviceDispatchOut(&child, 4, entry->temp_c);
    entry->has_adj = R_SUCCEEDED(serviceDispatchOut(&child, 7, entry->adj_temp_c));
    serviceClose(&child);
    return rc;
}

size_t hwDiscoverSensors(HwContext* ctx, HwSensorEntry* out, size_t max_out) {
    if (!ctx->ts_ok || max_out == 0)
        return 0;
    size_t count = 0;
    for (u32 code = 0x41000000u; code <= 0x4100001fu && count < max_out; code++) {
        HwSensorEntry e = { .device_code = code };
        if (R_SUCCEEDED(hwRefreshSensor(ctx, &e)))
            out[count++] = e;
    }
    return count;
}

// fan root cmd 0: OpenController(u32 device_code) -> child.
// child cmd 0: set f32 [0.0, 1.0]; child cmd 1 & 2: read f32.
Result hwRefreshFan(HwContext* ctx, HwFanEntry* entry) {
    if (!ctx->fan_ok)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    Service child = {};
    Result rc = serviceDispatchIn(&ctx->fan, 0, entry->device_code,
        .out_num_objects = 1,
        .out_objects = &child);
    if (R_FAILED(rc))
        return rc;

    entry->has_read1 = R_SUCCEEDED(serviceDispatchOut(&child, 1, entry->duty_read1));
    entry->has_read2 = R_SUCCEEDED(serviceDispatchOut(&child, 2, entry->duty_read2));
    serviceClose(&child);
    return (entry->has_read1 || entry->has_read2) ? 0 : MAKERESULT(Module_Libnx, LibnxError_NotFound);
}

size_t hwDiscoverFans(HwContext* ctx, HwFanEntry* out, size_t max_out) {
    if (!ctx->fan_ok || max_out == 0)
        return 0;
    size_t count = 0;
    for (u32 code = 0x3d000000u; code <= 0x3d00000fu && count < max_out; code++) {
        HwFanEntry e = { .device_code = code };
        if (R_SUCCEEDED(hwRefreshFan(ctx, &e)))
            out[count++] = e;
    }
    return count;
}

Result hwSetFanDuty(HwContext* ctx, u32 device_code, float duty) {
    if (!ctx->fan_ok)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    if (duty < 0.0f) duty = 0.0f;
    if (duty > 1.0f) duty = 1.0f;
    Service child = {};
    Result rc = serviceDispatchIn(&ctx->fan, 0, device_code,
        .out_num_objects = 1,
        .out_objects = &child);
    if (R_FAILED(rc))
        return rc;
    rc = serviceDispatchIn(&child, 0, duty);
    serviceClose(&child);
    return rc;
}

// psm root cmd 17 -> 84 inline bytes; cmd 27 -> u32 calibrated percentage (1..100).
Result hwReadPsm(HwContext* ctx, HwPsmSnapshot* out) {
    memset(out, 0, sizeof(*out));
    if (!ctx->psm_ok)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    Result rc = serviceDispatchOut(&ctx->psm, 17, out->raw);
    if (R_FAILED(rc))
        return rc;

    out->input_current_limit       = read_u32_le(out->raw + 0x00);
    out->fast_charge_current_limit = read_u32_le(out->raw + 0x08);
    out->charge_voltage_limit      = read_u32_le(out->raw + 0x0c);
    out->charge_enabled            = out->raw[0x15];
    out->battery_temp_raw          = (s32)read_u32_le(out->raw + 0x1c);
    out->battery_percent           = read_u32_le(out->raw + 0x20);
    out->battery_voltage           = read_u32_le(out->raw + 0x24);
    out->battery_age               = read_u32_le(out->raw + 0x28);
    out->charge_path               = read_u32_le(out->raw + 0x2c);
    out->power_role                = read_u32_le(out->raw + 0x30);
    out->supply_type               = read_u32_le(out->raw + 0x34);
    out->supply_voltage            = read_u32_le(out->raw + 0x38);
    out->supply_current            = read_u32_le(out->raw + 0x3c);
    out->fast_charging_enabled     = out->raw[0x50];
    serviceDispatchOut(&ctx->psm, 27, out->calibrated_percent);
    out->valid = true;
    return 0;
}
