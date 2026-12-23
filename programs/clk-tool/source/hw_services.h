// SPDX-License-Identifier: MIT
// Verified Switch 2 IPC wrappers for clkrst, fan, ts, and psm over kaiHEN's
// FS-backed SM proxy (contracts from ns2research ptm.prod.md / sdcard.md).
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <switch.h>

#define HW_MAX_CLOCKS   64
#define HW_MAX_SENSORS  16
#define HW_MAX_FANS     8
#define HW_MAX_RATES    32

typedef struct {
    u32 device_code;
    u32 current_hz;
    u32 min_hz;
    u32 max_hz;
    u32 rates[HW_MAX_RATES];
    s32 rate_count;
    u32 rates_type;
    bool has_rates;
} HwClockEntry;

typedef struct {
    u32 device_code;
    s32 min_c;
    s32 max_c;
    float temp_c;
    float adj_temp_c;
    bool has_adj;
} HwSensorEntry;

typedef struct {
    u32 device_code;
    float duty_read1;
    float duty_read2;
    bool has_read1;
    bool has_read2;
} HwFanEntry;

// Exact 84-byte PSM root cmd 17 snapshot (ptm.prod.md / power-state-layout.json).
typedef struct {
    u8 raw[84];
    u32 input_current_limit;
    u32 fast_charge_current_limit;
    u32 charge_voltage_limit;
    u8 charge_enabled;
    s32 battery_temp_raw;
    u32 battery_percent;
    u32 battery_voltage;
    u32 battery_age;
    u32 charge_path;
    u32 power_role;
    u32 supply_type;
    u32 supply_voltage;
    u32 supply_current;
    u8 fast_charging_enabled;
    u32 calibrated_percent;
    bool valid;
} HwPsmSnapshot;

typedef struct {
    Service hen;
    Service sm_proxy;
    Service clkrst;
    Service fan;
    Service ts;
    Service psm;
    bool hen_ok;
    bool sm_ok;
    bool clkrst_ok;
    bool fan_ok;
    bool ts_ok;
    bool psm_ok;
} HwContext;

Result hwInit(HwContext* ctx);
void hwExit(HwContext* ctx);

size_t hwDiscoverClocks(HwContext* ctx, HwClockEntry* out, size_t max_out);
Result hwReadClock(HwContext* ctx, u32 device_code, u32* out_hz);
Result hwSetClock(HwContext* ctx, u32 device_code, u32 hz);

size_t hwDiscoverSensors(HwContext* ctx, HwSensorEntry* out, size_t max_out);
Result hwRefreshSensor(HwContext* ctx, HwSensorEntry* entry);

size_t hwDiscoverFans(HwContext* ctx, HwFanEntry* out, size_t max_out);
Result hwRefreshFan(HwContext* ctx, HwFanEntry* entry);
Result hwSetFanDuty(HwContext* ctx, u32 device_code, float duty);

Result hwReadPsm(HwContext* ctx, HwPsmSnapshot* out);
