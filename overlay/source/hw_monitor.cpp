// SPDX-License-Identifier: GPL-2.0-only
#include "hw_monitor.hpp"
#include "overlay_font.hpp"

#include <cstdio>
#include <cstring>

#if defined(__SWITCH2__) || defined(__SWITCH__)
#include <switch.h>
#endif

namespace kaihen::overlay {

namespace {

#if defined(__SWITCH2__) || defined(__SWITCH__)
ClkrstSession  g_cpu_clk{};
ClkrstSession  g_gpu_clk{};
ClkrstSession  g_emc_clk{};
FanController  g_fan_ctrl{};
TsSession      g_ts_pcb{};
TsSession      g_ts_soc{};
bool           g_has_ts_pcb = false;
bool           g_has_ts_soc = false;
Service        g_nvdrv_srv{};
TransferMemory g_nvdrv_tmem{};
bool           g_nvdrv_tmem_ok = false;

Result nvdrvLegacyOpen(const char* path, s32* out_fd) {
    struct { s32 fd; s32 err; } out = { -1, -1 };
    const Result rc = serviceDispatchOut(&g_nvdrv_srv, 0, out,
        .buffer_attrs = { SfBufferAttr_In | SfBufferAttr_HipcMapAlias },
        .buffers      = { { path, std::strlen(path) } },
    );
    if (R_FAILED(rc)) return rc;
    if (out.err != 0 || out.fd < 0)
        return MAKERESULT(Module_Libnx, LibnxError_IoError);
    *out_fd = out.fd;
    return 0;
}

Result nvdrvLegacyIoctlOut(s32 fd, u32 request, void* out_buf, size_t out_sz) {
    const struct { s32 fd; u32 request; } in = { fd, request };
    s32 nv_err = -1;
    const Result rc = serviceDispatchInOut(&g_nvdrv_srv, 1, in, nv_err,
        .buffer_attrs = {
            SfBufferAttr_In  | SfBufferAttr_HipcAutoSelect,
            SfBufferAttr_Out | SfBufferAttr_HipcAutoSelect,
        },
        .buffers = {
            { out_buf, out_sz },
            { out_buf, out_sz },
        },
    );
    if (R_FAILED(rc)) return rc;
    return (nv_err == 0) ? 0 : MAKERESULT(Module_Libnx, LibnxError_IoError);
}

void nvdrvLegacyClose(s32 fd) {
    s32 nv_err = 0;
    serviceDispatchInOut(&g_nvdrv_srv, 2, fd, nv_err);
}
#endif

inline uint32_t packRgba(uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    return static_cast<uint32_t>(r) |
           (static_cast<uint32_t>(g) << 8) |
           (static_cast<uint32_t>(b) << 16) |
           (static_cast<uint32_t>(a) << 24);
}

void blendPixel(uint32_t* fb, uint32_t stride_px, int max_w, int max_h,
                int x, int y, uint8_t sr, uint8_t sg, uint8_t sb, uint8_t sa) {
    if (x < 0 || y < 0 || x >= max_w || y >= max_h || sa == 0)
        return;
    uint32_t& dst = fb[static_cast<size_t>(y) * stride_px + static_cast<size_t>(x)];
    if (sa == 255) {
        dst = packRgba(sr, sg, sb, 255);
        return;
    }
    const uint32_t d   = dst;
    const uint32_t dr  =  d        & 0xFFu;
    const uint32_t dg  = (d >>  8) & 0xFFu;
    const uint32_t db  = (d >> 16) & 0xFFu;
    const uint32_t da  = (d >> 24) & 0xFFu;
    const uint32_t inv = 255u - sa;
    const uint8_t or_  = static_cast<uint8_t>((sr * sa + dr * inv) / 255u);
    const uint8_t og_  = static_cast<uint8_t>((sg * sa + dg * inv) / 255u);
    const uint8_t ob_  = static_cast<uint8_t>((sb * sa + db * inv) / 255u);
    const uint8_t oa_  = static_cast<uint8_t>(sa + (da * inv) / 255u);
    dst = packRgba(or_, og_, ob_, oa_);
}

void fillRoundedRect(uint32_t* fb, uint32_t stride_px, int max_w, int max_h,
                     int x, int y, int w, int h, int radius,
                     uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    if (w <= 0 || h <= 0 || a == 0) return;
    if (radius * 2 > w) radius = w / 2;
    if (radius * 2 > h) radius = h / 2;
    const int r2 = radius * radius;
    for (int py = 0; py < h; ++py) {
        const int dy_top = (py < radius) ? (radius - 1 - py) : 0;
        const int dy_bot = (py >= h - radius) ? (py - (h - radius)) : 0;
        const int dy = dy_top > dy_bot ? dy_top : dy_bot;
        for (int px = 0; px < w; ++px) {
            const int dx_l = (px < radius) ? (radius - 1 - px) : 0;
            const int dx_r = (px >= w - radius) ? (px - (w - radius)) : 0;
            const int dx = dx_l > dx_r ? dx_l : dx_r;
            if (dx > 0 && dy > 0 && (dx * dx + dy * dy) > r2)
                continue;
            blendPixel(fb, stride_px, max_w, max_h, x + px, y + py, r, g, b, a);
        }
    }
}

int measureText18(const char* s) {
    if (!s) return 0;
    int w = 0;
    for (; *s; ++s) {
        unsigned char c = static_cast<unsigned char>(*s);
        if (c < 32 || c > 126) c = ' ';
        w += mangohud::kFont18Glyphs[c - 32].advance;
    }
    return w;
}

void drawText18(uint32_t* fb, uint32_t stride_px, int max_w, int max_h,
                int x, int y, const char* s, uint8_t r, uint8_t g, uint8_t b) {
    if (!s) return;
    int pen_x = x;
    for (; *s; ++s) {
        unsigned char c = static_cast<unsigned char>(*s);
        if (c < 32 || c > 126) c = ' ';
        const mangohud::AaGlyph& gl = mangohud::kFont18Glyphs[c - 32];
        if (gl.w > 0 && gl.h > 0) {
            const uint8_t* src = mangohud::kFont18Alpha + gl.offset;
            for (int gy = 0; gy < gl.h; ++gy) {
                for (int gx = 0; gx < gl.w; ++gx) {
                    const uint8_t ga = src[gy * gl.w + gx];
                    if (ga)
                        blendPixel(fb, stride_px, max_w, max_h,
                                   pen_x + gl.xoff + gx, y + gl.yoff + gy, r, g, b, ga);
                }
            }
        }
        pen_x += gl.advance;
    }
}

void drawText18Right(uint32_t* fb, uint32_t stride_px, int max_w, int max_h,
                     int right_x, int y, const char* s, uint8_t r, uint8_t g, uint8_t b) {
    drawText18(fb, stride_px, max_w, max_h, right_x - measureText18(s), y, s, r, g, b);
}

} // namespace

void HwMonitor::initialize() {
    if (m_inited) return;
#if defined(__SWITCH2__) || defined(__SWITCH__)
    if (R_SUCCEEDED(clkrstInitialize())) {
        m_has_clkrst   = true;
        m_has_cpu_sess = R_SUCCEEDED(clkrstOpenSession(&g_cpu_clk, PcvModuleId_CpuBus, 3));
        m_has_gpu_sess = R_SUCCEEDED(clkrstOpenSession(&g_gpu_clk, PcvModuleId_GPU, 3));
        m_has_emc_sess = R_SUCCEEDED(clkrstOpenSession(&g_emc_clk, PcvModuleId_EMC, 3));
    }
    if (R_SUCCEEDED(tsInitialize())) {
        m_has_ts     = true;
        g_has_ts_pcb = R_SUCCEEDED(tsOpenSession(&g_ts_pcb, TsDeviceCode_LocationInternal));
        g_has_ts_soc = R_SUCCEEDED(tsOpenSession(&g_ts_soc, TsDeviceCode_LocationExternal));
    }
    if (R_SUCCEEDED(fanInitialize())) {
        m_has_fan      = true;
        m_has_fan_ctrl = R_SUCCEEDED(fanOpenController(&g_fan_ctrl, 0x3D000001));
    }
    if (R_SUCCEEDED(psmInitialize()))
        m_has_psm = true;

    Result nv_rc = smGetService(&g_nvdrv_srv, "nvdrv:t");
    if (R_FAILED(nv_rc))
        nv_rc = smGetService(&g_nvdrv_srv, "nvdrv:s");
    if (R_SUCCEEDED(nv_rc)) {
        if (R_SUCCEEDED(tmemCreate(&g_nvdrv_tmem, 0x1000, Perm_None))) {
            g_nvdrv_tmem_ok = true;
            const u32 tmem_sz = 0x1000;
            s32 nv_err = -1;
            nv_rc = serviceDispatchInOut(&g_nvdrv_srv, 3, tmem_sz, nv_err,
                .in_num_handles = 2,
                .in_handles = { CUR_PROCESS_HANDLE, g_nvdrv_tmem.handle },
            );
            if (R_SUCCEEDED(nv_rc) && nv_err == 0) {
                s32 fd = -1;
                if (R_SUCCEEDED(nvdrvLegacyOpen("/dev/nvhost-ctrl-gpu", &fd))) {
                    m_gpu_fd = static_cast<uint32_t>(fd);
                    m_has_nv = true;
                }
            }
        }
        if (!m_has_nv) {
            serviceClose(&g_nvdrv_srv);
            if (g_nvdrv_tmem_ok) {
                tmemClose(&g_nvdrv_tmem);
                g_nvdrv_tmem_ok = false;
            }
        }
    }

    m_prev_wall_ticks = armGetSystemTick();
    u64 idle = 0;
    if (R_SUCCEEDED(svcGetInfo(&idle, InfoType_IdleTickCount, INVALID_HANDLE, -1)))
        m_prev_idle_ticks = idle;
#endif
    m_inited = true;
}

void HwMonitor::shutdown() {
    if (!m_inited) return;
#if defined(__SWITCH2__) || defined(__SWITCH__)
    if (m_has_cpu_sess) clkrstCloseSession(&g_cpu_clk);
    if (m_has_gpu_sess) clkrstCloseSession(&g_gpu_clk);
    if (m_has_emc_sess) clkrstCloseSession(&g_emc_clk);
    if (m_has_clkrst)   clkrstExit();
    if (g_has_ts_pcb) { tsSessionClose(&g_ts_pcb); g_has_ts_pcb = false; }
    if (g_has_ts_soc) { tsSessionClose(&g_ts_soc); g_has_ts_soc = false; }
    if (m_has_ts)       tsExit();
    if (m_has_fan_ctrl) fanControllerClose(&g_fan_ctrl);
    if (m_has_fan)      fanExit();
    if (m_has_psm)      psmExit();
    if (m_has_nv) {
        nvdrvLegacyClose(static_cast<s32>(m_gpu_fd));
        serviceClose(&g_nvdrv_srv);
        if (g_nvdrv_tmem_ok) {
            tmemClose(&g_nvdrv_tmem);
            g_nvdrv_tmem_ok = false;
        }
    }
#endif
    m_has_clkrst = m_has_ts = m_has_fan = m_has_psm = m_has_nv = false;
    m_has_cpu_sess = m_has_gpu_sess = m_has_emc_sess = m_has_fan_ctrl = false;
    m_gpu_fd = 0;
    m_inited = false;
}

void HwMonitor::sample(HwTelemetry& out) {
    out = HwTelemetry{};
#if defined(__SWITCH2__) || defined(__SWITCH__)
    if (!m_inited) return;

    if (m_has_clkrst) {
        u32 hz = 0;
        if (m_has_cpu_sess && R_SUCCEEDED(clkrstGetClockRate(&g_cpu_clk, &hz))) {
            out.cpu_mhz = hz / 1000000u;
            out.valid_mask |= kHwValidClocks;
        }
        if (m_has_gpu_sess && R_SUCCEEDED(clkrstGetClockRate(&g_gpu_clk, &hz))) {
            out.gpu_mhz = hz / 1000000u;
            out.valid_mask |= kHwValidClocks;
        }
        if (m_has_emc_sess && R_SUCCEEDED(clkrstGetClockRate(&g_emc_clk, &hz))) {
            out.emc_mhz = hz / 1000000u;
            out.valid_mask |= kHwValidClocks;
        }
    }

    if (m_has_ts) {
        float temp_f = 0.0f;
        if (g_has_ts_soc && R_SUCCEEDED(tsSessionGetTemperature(&g_ts_soc, &temp_f))) {
            out.soc_temp_mc = static_cast<int32_t>(temp_f * 1000.0f);
            out.valid_mask |= kHwValidTemps;
        }
        if (g_has_ts_pcb && R_SUCCEEDED(tsSessionGetTemperature(&g_ts_pcb, &temp_f))) {
            out.pcb_temp_mc = static_cast<int32_t>(temp_f * 1000.0f);
            out.valid_mask |= kHwValidTemps;
        }
    }

    if (m_has_nv) {
        constexpr u32 kNvgpuIoctlGetGpuLoad = 0x8004471Au;
        u32 gpu_load = 0;
        if (R_SUCCEEDED(nvdrvLegacyIoctlOut(static_cast<s32>(m_gpu_fd),
                                            kNvgpuIoctlGetGpuLoad,
                                            &gpu_load, sizeof(gpu_load)))) {
            if (gpu_load > 1000u) gpu_load = 1000u;
            out.gpu_load_permille = static_cast<uint16_t>(gpu_load);
            out.valid_mask |= kHwValidLoad;
        }
    }

    if (m_has_fan_ctrl) {
        float rot = 0.0f;
        if (R_SUCCEEDED(fanControllerGetRotationSpeedLevel(&g_fan_ctrl, &rot))) {
            if (rot < 0.0f) rot = 0.0f;
            if (rot > 1.0f) rot = 1.0f;
            out.fan_duty_permille = static_cast<uint16_t>(rot * 1000.0f);
            out.valid_mask |= kHwValidFan;
        }
    }

    if (m_has_psm) {
        u32 charge = 0;
        if (R_SUCCEEDED(psmGetBatteryChargePercentage(&charge))) {
            out.battery_permille = static_cast<uint16_t>(charge * 10u);
            out.valid_mask |= kHwValidBattery;
        }
        PsmChargerType charger = PsmChargerType_Unconnected;
        if (R_SUCCEEDED(psmGetChargerType(&charger))) {
            out.charging = (charger != PsmChargerType_Unconnected) ? 1 : 0;
            out.valid_mask |= kHwValidBattery;
        }
        uint8_t psm_snap[84] = {};
        if (R_SUCCEEDED(serviceDispatchOut(psmGetServiceSession(), 17, psm_snap))) {
            uint32_t v_mv = 0, i_ma = 0;
            std::memcpy(&v_mv, psm_snap + 0x38, 4);
            std::memcpy(&i_ma, psm_snap + 0x3c, 4);
            if (v_mv > 0 && i_ma > 0) {
                out.power_mw = static_cast<int32_t>((static_cast<uint64_t>(v_mv) * i_ma) / 1000ULL);
                out.valid_mask |= kHwValidBattery;
            }
        }
    }

    u64 idle = 0;
    const uint64_t now_wall = armGetSystemTick();
    if (R_SUCCEEDED(svcGetInfo(&idle, InfoType_IdleTickCount, INVALID_HANDLE, -1))) {
        const uint64_t d_wall = now_wall - m_prev_wall_ticks;
        const uint64_t d_idle = idle - m_prev_idle_ticks;
        m_prev_wall_ticks = now_wall;
        m_prev_idle_ticks = idle;
        if (d_wall > 0) {
            const uint64_t busy = d_wall > d_idle ? (d_wall - d_idle) : 0;
            uint64_t pm = (busy * 1000ULL) / d_wall;
            if (pm > 1000ULL) pm = 1000ULL;
            out.cpu_load_permille = static_cast<uint16_t>(pm);
            out.valid_mask |= kHwValidLoad;
        }
    }
#endif
}

int renderHwMonitor(uint32_t* fb, uint32_t width, uint32_t height,
                    uint32_t stride_px, const HwTelemetry& tel) {
    if (!fb || width == 0 || height == 0)
        return 0;

    const int mw = static_cast<int>(width);
    const int mh = static_cast<int>(height);

    const bool has_gpu = (tel.valid_mask & (kHwValidClocks | kHwValidTemps | kHwValidLoad)) != 0;
    const bool has_cpu = (tel.valid_mask & (kHwValidClocks | kHwValidTemps | kHwValidLoad)) != 0;
    const bool has_emc = (tel.valid_mask & kHwValidClocks) != 0 && tel.emc_mhz > 0;
    const bool has_bat = (tel.valid_mask & (kHwValidBattery | kHwValidFan)) != 0;

    constexpr int kCardW   = 264;
    constexpr int kMarginR = 18;
    constexpr int kMarginT = 18;
    constexpr int kPadX    = 12;
    constexpr int kRowH    = 22;

    int rows = 0;
    if (has_gpu) ++rows;
    if (has_cpu) ++rows;
    if (has_emc) ++rows;
    if (has_bat) ++rows;
    if (rows == 0) rows = 1; // Always show compact "kaiHEN" pill if sensors unavailable

    const int card_h = 12 + rows * kRowH;
    const int card_x = mw - kCardW - kMarginR;
    const int card_y = kMarginT;
    const int col2_r = card_x + 158;
    const int col3_r = card_x + kCardW - kPadX;

    fillRoundedRect(fb, stride_px, mw, mh, card_x, card_y, kCardW, card_h, 8,
                    14, 18, 24, 196);

    int y = card_y + 6;
    char buf[48];

    if (tel.valid_mask == 0) {
        drawText18(fb, stride_px, mw, mh, card_x + kPadX, y, "kaiHEN", 48, 168, 229);
        drawText18Right(fb, stride_px, mw, mh, col3_r, y, "HUD active", 205, 214, 226);
        return card_y + card_h;
    }

    if (has_gpu) {
        drawText18(fb, stride_px, mw, mh, card_x + kPadX, y, "GPU", 46, 204, 113);
        if ((tel.valid_mask & kHwValidTemps) && tel.soc_temp_mc != kHwTempNA) {
            std::snprintf(buf, sizeof(buf), "%dC", tel.soc_temp_mc / 1000);
            drawText18Right(fb, stride_px, mw, mh, col2_r, y, buf, 242, 246, 252);
        } else if ((tel.valid_mask & kHwValidLoad) && tel.gpu_load_permille != kHwU16NA) {
            std::snprintf(buf, sizeof(buf), "%u%%", static_cast<unsigned>(tel.gpu_load_permille / 10u));
            drawText18Right(fb, stride_px, mw, mh, col2_r, y, buf, 242, 246, 252);
        }
        if ((tel.valid_mask & kHwValidClocks) && tel.gpu_mhz > 0) {
            std::snprintf(buf, sizeof(buf), "%uMHz", tel.gpu_mhz);
            drawText18Right(fb, stride_px, mw, mh, col3_r, y, buf, 242, 246, 252);
        }
        y += kRowH;
    }

    if (has_cpu) {
        drawText18(fb, stride_px, mw, mh, card_x + kPadX, y, "CPU", 52, 152, 219);
        if ((tel.valid_mask & kHwValidTemps) && tel.pcb_temp_mc != kHwTempNA) {
            std::snprintf(buf, sizeof(buf), "%dC", tel.pcb_temp_mc / 1000);
            drawText18Right(fb, stride_px, mw, mh, col2_r, y, buf, 242, 246, 252);
        } else if ((tel.valid_mask & kHwValidLoad) && tel.cpu_load_permille != kHwU16NA) {
            std::snprintf(buf, sizeof(buf), "%u%%", static_cast<unsigned>(tel.cpu_load_permille / 10u));
            drawText18Right(fb, stride_px, mw, mh, col2_r, y, buf, 242, 246, 252);
        }
        if ((tel.valid_mask & kHwValidClocks) && tel.cpu_mhz > 0) {
            std::snprintf(buf, sizeof(buf), "%uMHz", tel.cpu_mhz);
            drawText18Right(fb, stride_px, mw, mh, col3_r, y, buf, 242, 246, 252);
        }
        y += kRowH;
    }

    if (has_emc) {
        drawText18(fb, stride_px, mw, mh, card_x + kPadX, y, "RAM", 194, 102, 214);
        if ((tel.valid_mask & kHwValidLoad) && tel.gpu_load_permille != kHwU16NA) {
            std::snprintf(buf, sizeof(buf), "G%u%%", static_cast<unsigned>(tel.gpu_load_permille / 10u));
            drawText18Right(fb, stride_px, mw, mh, col2_r, y, buf, 185, 195, 208);
        }
        std::snprintf(buf, sizeof(buf), "%uMHz", tel.emc_mhz);
        drawText18Right(fb, stride_px, mw, mh, col3_r, y, buf, 242, 246, 252);
        y += kRowH;
    }

    if (has_bat) {
        drawText18(fb, stride_px, mw, mh, card_x + kPadX, y, "BAT", 243, 156, 18);
        if ((tel.valid_mask & kHwValidBattery) && tel.battery_permille != kHwU16NA) {
            std::snprintf(buf, sizeof(buf), "%u%%%s",
                          static_cast<unsigned>(tel.battery_permille / 10u),
                          tel.charging == 1 ? "+" : "");
            drawText18Right(fb, stride_px, mw, mh, col2_r, y, buf, 242, 246, 252);
        }
        if ((tel.valid_mask & kHwValidFan) && tel.fan_duty_permille != kHwU16NA) {
            std::snprintf(buf, sizeof(buf), "FAN %u%%", static_cast<unsigned>(tel.fan_duty_permille / 10u));
            drawText18Right(fb, stride_px, mw, mh, col3_r, y, buf, 205, 214, 226);
        } else if ((tel.valid_mask & kHwValidBattery) && tel.power_mw != kHwTempNA) {
            std::snprintf(buf, sizeof(buf), "%.1fW", static_cast<float>(tel.power_mw) / 1000.0f);
            drawText18Right(fb, stride_px, mw, mh, col3_r, y, buf, 205, 214, 226);
        }
    }

    return card_y + card_h;
}

} // namespace kaihen::overlay
