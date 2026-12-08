// SPDX-License-Identifier: GPL-2.0-only
// Built-in Switch 2 hardware telemetry sampler & compact VI2 HUD renderer.
#pragma once

#include <cstdint>

namespace kaihen::overlay {

constexpr int32_t  kHwTempNA = -1000000;
constexpr uint16_t kHwU16NA  = 0xFFFFu;

constexpr uint32_t kHwValidClocks  = 1u << 0;
constexpr uint32_t kHwValidTemps   = 1u << 1;
constexpr uint32_t kHwValidFan     = 1u << 2;
constexpr uint32_t kHwValidBattery = 1u << 3;
constexpr uint32_t kHwValidLoad    = 1u << 4;

struct HwTelemetry {
    uint32_t valid_mask        = 0;
    uint32_t cpu_mhz           = 0;
    uint32_t gpu_mhz           = 0;
    uint32_t emc_mhz           = 0;
    int32_t  soc_temp_mc       = kHwTempNA;
    int32_t  pcb_temp_mc       = kHwTempNA;
    uint16_t fan_duty_permille = kHwU16NA;
    uint16_t battery_permille  = kHwU16NA;
    int32_t  power_mw          = kHwTempNA;
    uint16_t cpu_load_permille = kHwU16NA;
    uint16_t gpu_load_permille = kHwU16NA;
    uint8_t  charging          = 2; // 0=discharging, 1=charging, 2=unknown
};

class HwMonitor {
public:
    void initialize();
    void shutdown();
    void sample(HwTelemetry& out);

    bool isInitialized() const { return m_inited; }

private:
    bool     m_inited          = false;
    bool     m_has_clkrst      = false;
    bool     m_has_ts          = false;
    bool     m_has_fan         = false;
    bool     m_has_psm         = false;
    bool     m_has_nv          = false;
    bool     m_has_cpu_sess    = false;
    bool     m_has_gpu_sess    = false;
    bool     m_has_emc_sess    = false;
    bool     m_has_fan_ctrl    = false;
    uint32_t m_gpu_fd          = 0;
    uint64_t m_prev_idle_ticks = 0;
    uint64_t m_prev_wall_ticks = 0;
};

/// Draws the compact top-right Hardware Monitor card onto a Pitch-Linear RGBA8888
/// framebuffer. Returns the bottom Y coordinate (pixels) of the card so other
/// right-aligned widgets (e.g., toasts while Ultrahand is open) never overlap it.
int renderHwMonitor(uint32_t* fb, uint32_t width, uint32_t height,
                    uint32_t stride_px, const HwTelemetry& tel);

} // namespace kaihen::overlay
