// SPDX-License-Identifier: MIT
// clk-tool: Switch 2 clkrst, fan, ts, and psm discovery, live telemetry, and
// safe interactive clock/fan prototype. Read-only on NAND; writes telemetry
// dumps only to sdmc:/kaihen/logs/clk-tool.txt.
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <switch.h>
#include "hw_services.h"

#define LOG_DIR  "sdmc:/kaihen/logs"
#define LOG_PATH "sdmc:/kaihen/logs/clk-tool.txt"

static HwClockEntry  g_clocks[HW_MAX_CLOCKS];
static size_t        g_clock_count = 0;
static HwSensorEntry g_sensors[HW_MAX_SENSORS];
static size_t        g_sensor_count = 0;
static HwFanEntry    g_fans[HW_MAX_FANS];
static size_t        g_fan_count = 0;
static HwPsmSnapshot g_psm = {};

static const char* known_clock_hint(u32 code) {
    switch (code) {
    case 0x40000001u: return "CpuBus?";
    case 0x40000002u: return "GPU?";
    case 0x40000039u: return "EMC?";
    default:          return "";
    }
}

static void dump_to_sd(const HwContext* ctx) {
    mkdir("sdmc:/kaihen", 0777);
    mkdir(LOG_DIR, 0777);
    FILE* f = fopen(LOG_PATH, "w");
    if (!f)
        return;

    fprintf(f, "=== kaiHEN Switch 2 clk-tool dump ===\n");
    fprintf(f, "services: clkrst=%d fan=%d ts=%d psm=%d\n\n",
            ctx->clkrst_ok, ctx->fan_ok, ctx->ts_ok, ctx->psm_ok);

    fprintf(f, "[CLOCKS: %zu]\n", g_clock_count);
    for (size_t i = 0; i < g_clock_count; i++) {
        const HwClockEntry* c = &g_clocks[i];
        fprintf(f, "  0x%08x %-8s cur=%u Hz (%.2f MHz)",
                c->device_code, known_clock_hint(c->device_code),
                c->current_hz, c->current_hz / 1000000.0);
        if (c->has_rates) {
            fprintf(f, " rates[type=%u n=%d]:", c->rates_type, c->rate_count);
            for (s32 j = 0; j < c->rate_count; j++)
                fprintf(f, " %u", c->rates[j]);
        }
        fprintf(f, "\n");
    }

    fprintf(f, "\n[SENSORS: %zu]\n", g_sensor_count);
    for (size_t i = 0; i < g_sensor_count; i++) {
        const HwSensorEntry* s = &g_sensors[i];
        fprintf(f, "  0x%08x temp=%.2fC adj=%.2fC(%d) range=[%d..%d]\n",
                s->device_code, s->temp_c, s->adj_temp_c, s->has_adj,
                s->min_c, s->max_c);
    }

    fprintf(f, "\n[FANS: %zu]\n", g_fan_count);
    for (size_t i = 0; i < g_fan_count; i++) {
        const HwFanEntry* fn = &g_fans[i];
        fprintf(f, "  0x%08x r1=%.3f(%d) r2=%.3f(%d)\n",
                fn->device_code, fn->duty_read1, fn->has_read1,
                fn->duty_read2, fn->has_read2);
    }

    fprintf(f, "\n[PSM valid=%d]\n", g_psm.valid);
    if (g_psm.valid) {
        fprintf(f, "  cal_pct=%u raw_pct=%u volt=%u temp_raw=%d age=%u chg=%u fast=%u\n",
                g_psm.calibrated_percent, g_psm.battery_percent,
                g_psm.battery_voltage, g_psm.battery_temp_raw,
                g_psm.battery_age, g_psm.charge_enabled,
                g_psm.fast_charging_enabled);
        fprintf(f, "  supply: role=%u type=%u volt=%u curr=%u in_lim=%u\n",
                g_psm.power_role, g_psm.supply_type, g_psm.supply_voltage,
                g_psm.supply_current, g_psm.input_current_limit);
    }
    fclose(f);
}

static void refresh_telemetry(HwContext* ctx) {
    for (size_t i = 0; i < g_clock_count; i++)
        hwReadClock(ctx, g_clocks[i].device_code, &g_clocks[i].current_hz);
    for (size_t i = 0; i < g_sensor_count; i++)
        hwRefreshSensor(ctx, &g_sensors[i]);
    for (size_t i = 0; i < g_fan_count; i++)
        hwRefreshFan(ctx, &g_fans[i]);
    hwReadPsm(ctx, &g_psm);
}

static void draw(const HwContext* ctx, size_t sel, s32 rate_idx,
                 float target_fan, const char* status_msg) {
    consoleClear();
    printf("kaiHEN Switch 2 Clock / Thermal / Fan Tool\n");
    printf("==========================================\n");
    printf("Services: clkrst=%d fan=%d ts=%d psm=%d   Log: %s\n",
           ctx->clkrst_ok, ctx->fan_ok, ctx->ts_ok, ctx->psm_ok, LOG_PATH);
    printf("Up/Down: clock  Left/Right: target rate  A: set clock  L/R: fan  Y: set fan  X: refresh  B/+: exit\n\n");

    // Telemetry header
    printf("Sensors (%zu): ", g_sensor_count);
    for (size_t i = 0; i < g_sensor_count && i < 4; i++) {
        printf("[0x%02x: %.1fC] ", g_sensors[i].device_code & 0xffu, g_sensors[i].temp_c);
    }
    printf("\n");

    if (g_fan_count > 0) {
        printf("Fan 0x%08x: r1=%.2f r2=%.2f   target=%.0f%%\n",
               g_fans[0].device_code, g_fans[0].duty_read1, g_fans[0].duty_read2,
               target_fan * 100.0f);
    } else {
        printf("Fan: none discovered\n");
    }

    if (g_psm.valid) {
        printf("PSM: bat=%u%% (raw %u) volt=%umV chg=%u supply=(t=%u %umV %umA)\n",
               g_psm.calibrated_percent, g_psm.battery_percent,
               g_psm.battery_voltage, g_psm.charge_enabled,
               g_psm.supply_type, g_psm.supply_voltage, g_psm.supply_current);
    }
    if (status_msg && status_msg[0])
        printf("Status: %s\n", status_msg);
    printf("\nClocks (%zu discovered):\n", g_clock_count);

    const size_t max_rows = 22;
    size_t start = 0;
    if (sel >= max_rows)
        start = sel - max_rows + 1;
    for (size_t i = start; i < g_clock_count && i < start + max_rows; i++) {
        const HwClockEntry* c = &g_clocks[i];
        printf("%s 0x%08x %-8s %7.2f MHz",
               i == sel ? ">" : " ",
               c->device_code, known_clock_hint(c->device_code),
               c->current_hz / 1000000.0);
        if (c->has_rates) {
            printf("  [%d rates: %.0f..%.0f MHz]",
                   c->rate_count, c->min_hz / 1000000.0, c->max_hz / 1000000.0);
            if (i == sel && rate_idx >= 0 && rate_idx < c->rate_count)
                printf(" -> target %.2f MHz", c->rates[rate_idx] / 1000000.0);
        }
        printf("\n");
    }
    consoleUpdate(NULL);
}

int main(void) {
    consoleInit(NULL);
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);

    HwContext ctx = {};
    const Result init_rc = hwInit(&ctx);
    if (R_FAILED(init_rc)) {
        printf("hwInit failed: 0x%08x\nPress + or B to exit.\n", init_rc);
        consoleUpdate(NULL);
        while (appletMainLoop()) {
            padUpdate(&pad);
            if (padGetButtonsDown(&pad) & (HidNpadButton_Plus | HidNpadButton_B))
                break;
        }
        consoleExit(NULL);
        return 0;
    }

    printf("Discovering Switch 2 clocks, sensors, fans, PSM...\n");
    consoleUpdate(NULL);

    g_clock_count  = hwDiscoverClocks(&ctx, g_clocks, HW_MAX_CLOCKS);
    g_sensor_count = hwDiscoverSensors(&ctx, g_sensors, HW_MAX_SENSORS);
    g_fan_count    = hwDiscoverFans(&ctx, g_fans, HW_MAX_FANS);
    hwReadPsm(&ctx, &g_psm);
    dump_to_sd(&ctx);

    size_t sel = 0;
    s32 rate_idx = 0;
    float target_fan = (g_fan_count > 0 && g_fans[0].has_read1) ? g_fans[0].duty_read1 : 0.35f;
    char status[128] = "Initial scan dumped to SD.";
    bool dirty = true;

    while (appletMainLoop()) {
        padUpdate(&pad);
        const u64 down = padGetButtonsDown(&pad);
        if (down & (HidNpadButton_Plus | HidNpadButton_B))
            break;

        if ((down & HidNpadButton_AnyDown) && sel + 1 < g_clock_count) {
            sel++;
            rate_idx = 0;
            dirty = true;
        } else if ((down & HidNpadButton_AnyUp) && sel > 0) {
            sel--;
            rate_idx = 0;
            dirty = true;
        } else if ((down & HidNpadButton_AnyRight) && g_clock_count > 0) {
            if (g_clocks[sel].has_rates && rate_idx + 1 < g_clocks[sel].rate_count)
                rate_idx++;
            dirty = true;
        } else if ((down & HidNpadButton_AnyLeft) && g_clock_count > 0) {
            if (rate_idx > 0)
                rate_idx--;
            dirty = true;
        } else if ((down & HidNpadButton_A) && g_clock_count > 0 && g_clocks[sel].has_rates) {
            const u32 hz = g_clocks[sel].rates[rate_idx];
            const Result rc = hwSetClock(&ctx, g_clocks[sel].device_code, hz);
            hwReadClock(&ctx, g_clocks[sel].device_code, &g_clocks[sel].current_hz);
            snprintf(status, sizeof(status), "SetClock(0x%08x, %u Hz) -> 0x%x (now %u Hz)",
                     g_clocks[sel].device_code, hz, rc, g_clocks[sel].current_hz);
            dump_to_sd(&ctx);
            dirty = true;
        } else if (down & HidNpadButton_L) {
            target_fan -= 0.10f;
            if (target_fan < 0.0f) target_fan = 0.0f;
            dirty = true;
        } else if (down & HidNpadButton_R) {
            target_fan += 0.10f;
            if (target_fan > 1.0f) target_fan = 1.0f;
            dirty = true;
        } else if ((down & HidNpadButton_Y) && g_fan_count > 0) {
            const Result rc = hwSetFanDuty(&ctx, g_fans[0].device_code, target_fan);
            hwRefreshFan(&ctx, &g_fans[0]);
            snprintf(status, sizeof(status), "SetFan(0x%08x, %.2f) -> 0x%x",
                     g_fans[0].device_code, target_fan, rc);
            dump_to_sd(&ctx);
            dirty = true;
        } else if (down & HidNpadButton_X) {
            refresh_telemetry(&ctx);
            dump_to_sd(&ctx);
            snprintf(status, sizeof(status), "Refreshed and dumped to %s", LOG_PATH);
            dirty = true;
        }

        if (dirty) {
            draw(&ctx, sel, rate_idx, target_fan, status);
            dirty = false;
        }
    }

    hwExit(&ctx);
    consoleExit(NULL);
    return 0;
}
