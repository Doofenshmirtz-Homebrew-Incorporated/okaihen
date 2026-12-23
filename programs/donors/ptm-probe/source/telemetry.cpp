// SPDX-License-Identifier: GPL-2.0-only
// Strictly read-only hardware telemetry probes for ptm-probe (0400000000000010):
//   - set:cal cmds 1 (ConfigurationId1, 30B), 12 (BatteryLot, 26B), 75 (3B)
//     per ns2research/evidence/modules/*/outgoing-native.json.
//   - soctherm_ro (PA 0x00d280000, RO IO) live readback with ptm.prod 0x21430 decode.
//   - i2c root cmd 4 + child cmd 12 ({0x40, 0x01, reg, 0xc1, count}, verified in
//     ptm.prod 0x22950 & Bus.md) on live DT sensors tmp451, max17050, max77851.
//   - psm cmd 17 (84B snapshot) + cmd 27 (calibrated %) cross-check.
#include "telemetry.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace ptm_telemetry {
namespace {

u32 readU32Le(const u8* p) {
    u32 v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

void appendAsciiAndHex(AppendFn append, const char* label, Result rc,
                       const u8* buf, size_t len) {
    char line[256];
    if (R_FAILED(rc)) {
        std::snprintf(line, sizeof(line), "  %-24s rc=0x%08x\n", label, rc);
        append(line);
        return;
    }
    char ascii[48] = {};
    const size_t n_ascii = len < (sizeof(ascii) - 1) ? len : (sizeof(ascii) - 1);
    for (size_t i = 0; i < n_ascii; i++) {
        const u8 c = buf[i];
        ascii[i] = (c >= 0x20u && c <= 0x7eu) ? static_cast<char>(c) : '.';
    }
    std::snprintf(line, sizeof(line), "  %-24s rc=0x%08x ascii=\"%s\" hex=",
                  label, rc, ascii);
    append(line);
    for (size_t i = 0; i < len; i++) {
        std::snprintf(line, sizeof(line), "%02x", buf[i]);
        append(line);
    }
    append("\n");
}

// Bus.md + ptm.prod 0x22950 / outgoing-native.json:9138:
// I2C session cmd 12 ExecuteCommandList:
//   buf[0] = out (0x22 HipcAutoSelect | Out)
//   buf[1] = cmd list (0x09 HipcPointer | In)
//   cmd = { 0x40 (send, opt=1), 0x01, reg, 0xc1 (recv, opt=3), count }
Result i2cReadReg(Service* sess, u8 reg, u8* out, size_t out_len) {
    const u8 cmd[5] = { 0x40u, 0x01u, reg, 0xc1u, static_cast<u8>(out_len) };
    std::memset(out, 0, out_len);
    return serviceDispatch(sess, 12,
        .buffer_attrs = {
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out,
            SfBufferAttr_HipcPointer | SfBufferAttr_In,
        },
        .buffers = {
            { out, out_len },
            { cmd, sizeof(cmd) },
        });
}

Result i2cOpenDevice(Service* i2c, u32 device_code, Service* out_sess) {
    return serviceDispatchIn(i2c, 4, device_code,
        .out_num_objects = 1,
        .out_objects = out_sess);
}

void probeTmp451(Service* i2c, AppendFn append) {
    char line[256];
    constexpr u32 kDcTmp451 = 0x3e000001u;
    Service sess = {};
    const Result orc = i2cOpenDevice(i2c, kDcTmp451, &sess);
    std::snprintf(line, sizeof(line), "  ti,tmp451 (dc=0x%08x) open=0x%08x\n", kDcTmp451, orc);
    append(line);
    if (R_FAILED(orc))
        return;

    u8 loc_hi = 0, rem_hi = 0, st = 0, cfg = 0, rem_lo = 0, loc_lo = 0, mfr = 0;
    const Result r0 = i2cReadReg(&sess, 0x00u, &loc_hi, 1);
    const Result r1 = i2cReadReg(&sess, 0x01u, &rem_hi, 1);
    const Result r2 = i2cReadReg(&sess, 0x02u, &st, 1);
    const Result r3 = i2cReadReg(&sess, 0x03u, &cfg, 1);
    const Result r4 = i2cReadReg(&sess, 0x10u, &rem_lo, 1);
    const Result r5 = i2cReadReg(&sess, 0x15u, &loc_lo, 1);
    const Result r6 = i2cReadReg(&sess, 0xfeu, &mfr, 1);
    serviceClose(&sess);

    std::snprintf(line, sizeof(line),
                  "    rc: loc=%x rem=%x st=%x cfg=%x rlo=%x llo=%x mfr=%x\n"
                  "    raw: loc_hi=0x%02x loc_lo=0x%02x rem_hi=0x%02x rem_lo=0x%02x st=0x%02x cfg=0x%02x mfr=0x%02x\n",
                  r0, r1, r2, r3, r4, r5, r6,
                  loc_hi, loc_lo, rem_hi, rem_lo, st, cfg, mfr);
    append(line);

    if (R_SUCCEEDED(r0) && R_SUCCEEDED(r1) && R_SUCCEEDED(r3)) {
        const float offset = (cfg & 0x04u) ? -64.0f : 0.0f;
        const float loc_c = static_cast<float>(loc_hi) + offset +
                            (R_SUCCEEDED(r5) ? static_cast<float>(loc_lo >> 4) / 16.0f : 0.0f);
        const float rem_c = static_cast<float>(rem_hi) + offset +
                            (R_SUCCEEDED(r4) ? static_cast<float>(rem_lo >> 4) / 16.0f : 0.0f);
        std::snprintf(line, sizeof(line),
                      "    decoded (%s range): local(PCB)=%.2f C  remote(SoC)=%.2f C\n",
                      (cfg & 0x04u) ? "extended -64..191" : "std 0..127",
                      static_cast<double>(loc_c), static_cast<double>(rem_c));
        append(line);
    }
}

void probeMax17050(Service* i2c, AppendFn append) {
    char line[256];
    constexpr u32 kDcMax17050 = 0x39000033u;
    Service sess = {};
    const Result orc = i2cOpenDevice(i2c, kDcMax17050, &sess);
    std::snprintf(line, sizeof(line), "  maxim,max17050 (dc=0x%08x) open=0x%08x\n", kDcMax17050, orc);
    append(line);
    if (R_FAILED(orc))
        return;

    struct RegSpec { u8 addr; const char* name; };
    static constexpr RegSpec kRegs[] = {
        { 0x00u, "Status" },
        { 0x05u, "RepCap" },
        { 0x06u, "RepSOC" },
        { 0x08u, "Temp" },
        { 0x09u, "Vcell" },
        { 0x0au, "Current" },
        { 0x10u, "FullCap" },
        { 0x17u, "Cycles" },
        { 0x18u, "DesignCap" },
        { 0x21u, "DevName" },
    };

    u16 vals[10] = {};
    Result rcs[10] = {};
    for (size_t i = 0; i < sizeof(kRegs) / sizeof(kRegs[0]); i++) {
        u8 raw[2] = {};
        rcs[i] = i2cReadReg(&sess, kRegs[i].addr, raw, 2);
        vals[i] = static_cast<u16>(raw[0] | (static_cast<u16>(raw[1]) << 8));
        std::snprintf(line, sizeof(line), "    reg 0x%02x %-10s rc=0x%08x val=0x%04x (%u)\n",
                      kRegs[i].addr, kRegs[i].name, rcs[i], vals[i], vals[i]);
        append(line);
    }
    serviceClose(&sess);

    if (R_SUCCEEDED(rcs[2]) && R_SUCCEEDED(rcs[3]) && R_SUCCEEDED(rcs[4])) {
        const double soc_pct = static_cast<double>(vals[2]) / 256.0;
        const double temp_c  = static_cast<double>(static_cast<s16>(vals[3])) / 256.0;
        const double vcell_mv = static_cast<double>(vals[4]) * 0.078125;
        std::snprintf(line, sizeof(line),
                      "    decoded: RepSOC=%.2f%%  Vcell=%.1f mV  Temp=%.2f C\n",
                      soc_pct, vcell_mv, temp_c);
        append(line);
    }
}

void probeMax77851(Service* i2c, AppendFn append) {
    char line[256];
    constexpr u32 kDcPmic = 0x3a000001u;
    Service sess = {};
    const Result orc = i2cOpenDevice(i2c, kDcPmic, &sess);
    std::snprintf(line, sizeof(line), "  maxim,max77851-pmic (dc=0x%08x) open=0x%08x\n", kDcPmic, orc);
    append(line);
    if (R_FAILED(orc))
        return;

    for (u8 reg = 0; reg < 3; reg++) {
        u8 val = 0;
        const Result rc = i2cReadReg(&sess, reg, &val, 1);
        std::snprintf(line, sizeof(line), "    reg 0x%02x rc=0x%08x val=0x%02x\n", reg, rc, val);
        append(line);
    }
    serviceClose(&sess);
}

} // namespace

void probeSetCal(AppendFn append) {
    char line[160];
    append("\n[set:cal read-only factory calibration]\n");
    Service cal = {};
    const Result orc = smGetService(&cal, "set:cal");
    if (R_FAILED(orc)) {
        std::snprintf(line, sizeof(line), "  set:cal open=0x%08x\n", orc);
        append(line);
        return;
    }

    // Verified Switch 2 contracts from ns2research/evidence/modules/*/outgoing-native.json:
    //   cmd  1: 0B in -> 30B out (ConfigurationId1)
    //   cmd 12: 0B in -> 26B out (BatteryLot, called by ptm.prod)
    //   cmd 75: 0B in ->  3B out (verified in hid)
    u8 cfg1[30] = {};
    appendAsciiAndHex(append, "cmd1  ConfigurationId1",
                      serviceDispatchOut(&cal, 1, cfg1), cfg1, sizeof(cfg1));

    u8 bat_lot[26] = {};
    appendAsciiAndHex(append, "cmd12 BatteryLot",
                      serviceDispatchOut(&cal, 12, bat_lot), bat_lot, sizeof(bat_lot));

    u8 cal75[3] = {};
    appendAsciiAndHex(append, "cmd75 Cal3B",
                      serviceDispatchOut(&cal, 75, cal75), cal75, sizeof(cal75));

    serviceClose(&cal);
}

void probeSocthermRo(u64 va, u64 size, u32 perm, AppendFn append) {
    char line[192];
    append("\n[soctherm_ro (PA 0x00d280000 RO IO) — 28 exact ptm.prod 0x87ac4 registers]\n");
    if (va == 0 || size < 0x2000u || (perm & Perm_R) == 0) {
        std::snprintf(line, sizeof(line), "  skipped: va=0x%llx size=0x%llx perm=0x%x\n",
                      static_cast<unsigned long long>(va),
                      static_cast<unsigned long long>(size), perm);
        append(line);
        return;
    }

    // Exact 28-entry {ts_dc, reg_off, name} table extracted from ptm.prod
    // rodata 0x87ac4 + data 0xaaee0. Never read unimplemented holes in 0x00d280000
    // (Tegra239 APB DECERR triggers fatal hardware SError).
    struct SocSensor { u32 dc; u32 off; const char* name; };
    static constexpr SocSensor kSensors[] = {
        { 0x41000401u, 0x0100u, "CPU_Group"  },
        { 0x41000402u, 0x0104u, "GPU_Group"  },
        { 0x41000403u, 0x0114u, "SOC0_Group" },
        { 0x41000404u, 0x0118u, "SOC1_Group" },
        { 0x4100040bu, 0x101cu, "CPU_BJT0"   },
        { 0x4100040cu, 0x1028u, "CPU_BJT1"   },
        { 0x4100040du, 0x1034u, "CPU_BJT2"   },
        { 0x4100040eu, 0x1040u, "CPU_BJT3"   },
        { 0x4100040fu, 0x104cu, "CPU_BJT4"   },
        { 0x41000410u, 0x1088u, "GPU_BJT0"   },
        { 0x41000411u, 0x1094u, "GPU_BJT1"   },
        { 0x41000412u, 0x10a0u, "GPU_BJT2"   },
        { 0x41000413u, 0x10acu, "GPU_BJT3"   },
        { 0x41000414u, 0x10b8u, "GPU_BJT4"   },
        { 0x41000415u, 0x10c4u, "GPU_BJT5"   },
        { 0x41000416u, 0x10d0u, "GPU_BJT6"   },
        { 0x41000417u, 0x11c0u, "SOC0_BJT0"  },
        { 0x41000418u, 0x11ccu, "SOC0_BJT1"  },
        { 0x41000419u, 0x11d8u, "SOC0_BJT2"  },
        { 0x4100041au, 0x11e4u, "SOC0_BJT3"  },
        { 0x4100041bu, 0x11f0u, "SOC0_BJT4"  },
        { 0x4100041cu, 0x11fcu, "SOC0_BJT5"  },
        { 0x4100041du, 0x1208u, "SOC0_BJT6"  },
        { 0x4100041eu, 0x1214u, "SOC0_BJT7"  },
        { 0x4100041fu, 0x1238u, "SOC1_BJT0"  },
        { 0x41000420u, 0x1244u, "SOC1_BJT1"  },
        { 0x41000421u, 0x1250u, "SOC1_BJT2"  },
        { 0x41000422u, 0x125cu, "SOC1_BJT3"  },
    };

    for (const auto& s : kSensors) {
        const u32 w = *reinterpret_cast<const volatile u32*>(va + s.off);
        // Exact ptm.prod 0x21430 decode: ubfx w9, w8, #3, #13; bit 16 sign; / 32.0f.
        const u32 mag = (w >> 3) & 0x1fffu;
        const bool neg = (w & 0x10000u) != 0;
        const double deg = (neg ? -1.0 : 1.0) * (static_cast<double>(mag) / 32.0);
        std::snprintf(line, sizeof(line), "  %-10s (0x%08x) +0x%04x = 0x%08x  %.2f C\n",
                      s.name, s.dc, s.off, w, deg);
        append(line);
    }
}

void probeI2cSensors(AppendFn append) {
    char line[160];
    append("\n[i2c read-only sensor telemetry (cmd 4 + cmd 12)]\n");
    Service i2c = {};
    const Result orc = smGetService(&i2c, "i2c");
    if (R_FAILED(orc)) {
        std::snprintf(line, sizeof(line), "  i2c open=0x%08x\n", orc);
        append(line);
        return;
    }

    probeTmp451(&i2c, append);
    probeMax17050(&i2c, append);
    probeMax77851(&i2c, append);

    serviceClose(&i2c);
}

void probePsmSnapshot(AppendFn append) {
    char line[256];
    append("\n[psm read-only snapshot (cmd 17 84B + cmd 27 cal%)]\n");
    Service psm = {};
    const Result orc = smGetService(&psm, "psm");
    if (R_FAILED(orc)) {
        std::snprintf(line, sizeof(line), "  psm open=0x%08x\n", orc);
        append(line);
        return;
    }

    u8 raw[84] = {};
    const Result r17 = serviceDispatchOut(&psm, 17, raw);
    u32 cal_pct = 0;
    const Result r27 = serviceDispatchOut(&psm, 27, cal_pct);
    serviceClose(&psm);

    if (R_FAILED(r17)) {
        std::snprintf(line, sizeof(line), "  psm cmd17=0x%08x cmd27=0x%08x (%u%%)\n",
                      r17, r27, cal_pct);
        append(line);
        return;
    }

    std::snprintf(line, sizeof(line),
                  "  pct=%u%% cal=%u%%(rc=0x%x) vbat=%u mV temp=%d age=%u chg=%u fast=%u path=%u\n"
                  "  limits: in_cur=%u fast_cur=%u chg_v=%u\n"
                  "  port1: role=%u type=%u v=%u i=%u  port2: role=%u type=%u v=%u i=%u\n",
                  readU32Le(raw + 0x20), cal_pct, r27,
                  readU32Le(raw + 0x24), static_cast<s32>(readU32Le(raw + 0x1c)),
                  readU32Le(raw + 0x28), raw[0x15], raw[0x50], readU32Le(raw + 0x2c),
                  readU32Le(raw + 0x00), readU32Le(raw + 0x08), readU32Le(raw + 0x0c),
                  readU32Le(raw + 0x30), readU32Le(raw + 0x34),
                  readU32Le(raw + 0x38), readU32Le(raw + 0x3c),
                  readU32Le(raw + 0x40), readU32Le(raw + 0x44),
                  readU32Le(raw + 0x48), readU32Le(raw + 0x4c));
    append(line);
}

} // namespace ptm_telemetry
