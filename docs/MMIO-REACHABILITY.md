# Physical ranges a donor can map

Generated 2026-12-26 from the KAC (`ACI`, MapRange and MapPage entries) of all
90 NPDMs in `Documentation/SysDUmp/*/exefs/main.npdm`. A donor started under a
module's program ID gets exactly that module's ranges; nothing else can be
mapped (HEN itself runs as `migration` and has none). 111 distinct ranges.

Names are Tegra234 (Linux `arch/arm64/boot/dts/nvidia/tegra234.dtsi`, master on
2026-12-26). Tegra239 matches it where checked (fuse `0x03810000`, Host1x
`0x13e00000`), but other blocks may differ. `?` = no Tegra234 node there;
`near X` = within 128 KiB after node X, so probably part of it.

RW in a grant does not mean every register answers or accepts writes: reads in
the fuse page crashed the console at `+0x020` row, `0x288`, `0x4d8`, `0x5a4`,
`0x9bc`. Never write to MC, PMC or fuse registers to "test" them.

## Security blocks

Reachable (first page only unless noted):

- **Memory controller**: `nvservices` RW maps the first 4 KiB of MC broadcast
  and channels MC0..MC7. MC-SID (stream IDs) and MC8..MC11 are not granted.
  Which MC registers sit in that page on Tegra239 is not checked.
- **PMC**: `sdcard` RW maps the main PMC page `0x0c360000`, `Bus` RW maps the
  wake page `0x0c370000`. The PMC scratch block `0x0c390000` is not granted.
- **Fuse**: `vi2.autogen` RW, `usb.gen2` RO (see `BOOT-CHAIN.md`).
- **TSEC**: `tsec.autogen` RW `0x15500000` and the 1 MiB at `0x80d00000`.
- **GPU**: `nvkernel` `0x17000000..` pages and `0x82000000` (20 MiB).

Not granted to any module: SE AES `0x15820000`, SE hash `0x15840000`, all three
SMMUs (`0x08000000`, `0x10000000`, `0x12000000`), HSP (`0x03c00000`,
`0x0c150000`), BPMP fabric `0x0d600000`, EMC `0x02c60000`, PMC scratch. PSC has
no node in the Tegra234 tree, so its address is not known; no range falls in
`0x0e000000..0x0effffff`.

## All ranges

| Address | Size | Tegra234 block | Modules | Security |
|---|---|---|---|---|
| `0x00104000` | `0x1000` | misc(tegra234-misc) | `sdcard` RW | |
| `0x01f20000` | `0x1000` | ? | `nvservices` RW | |
| `0x01f40000` | `0x1000` | ? | `nvservices` RW | |
| `0x01f60000` | `0x1000` | ? | `nvservices` RW | |
| `0x01f80000` | `0x1000` | ? | `nvservices` RW | |
| `0x01fa0000` | `0x1000` | ? | `nvservices` RW | |
| `0x02200000` | `0x4000` | gpio(tegra234-gpio) | `Bus` RW | |
| `0x02210000` | `0x4000` | near gpio@2200000 | `Bus` RW | |
| `0x0242c000` | `0x1000` | ? | `vi2.autogen` RW | |
| `0x02436000` | `0x1000` | pinmux(tegra234-pinmux) | `gc` RW | |
| `0x02437000` | `0x1000` | pinmux(tegra234-pinmux) | `Bus` RW | |
| `0x02438000` | `0x1000` | pinmux(tegra234-pinmux) | `Bus` RW | |
| `0x0243d000` | `0x1000` | pinmux(tegra234-pinmux) | `Bus` RW | |
| `0x02448000` | `0x1000` | pinmux(tegra234-pinmux) | `Bus` RW | |
| `0x0244f000` | `0x1000` | near pinmux@2430000 | `Bus` RW | |
| `0x02610000` | `0x1000` | dma-controller(tegra234-gpcdma) | `Bus` RW | |
| `0x02620000` | `0x1000` | dma-controller(tegra234-gpcdma) | `Bus` RW | |
| `0x02630000` | `0x1000` | dma-controller(tegra234-gpcdma) | `Bus` RW | |
| `0x02640000` | `0x1000` | dma-controller(tegra234-gpcdma) | `Bus` RW | |
| `0x02b80000` | `0x1000` | MC4 | `nvservices` RW | **yes** |
| `0x02b90000` | `0x1000` | MC5 | `nvservices` RW | **yes** |
| `0x02ba0000` | `0x1000` | MC6 | `nvservices` RW | **yes** |
| `0x02bb0000` | `0x1000` | MC7 | `nvservices` RW | **yes** |
| `0x02c10000` | `0x1000` | MC broadcast | `nvservices` RW | **yes** |
| `0x02c20000` | `0x1000` | MC0 | `nvservices` RW | **yes** |
| `0x02c30000` | `0x1000` | MC1 | `nvservices` RW | **yes** |
| `0x02c40000` | `0x1000` | MC2 | `nvservices` RW | **yes** |
| `0x02c50000` | `0x1000` | MC3 | `nvservices` RW | **yes** |
| `0x02d02000` | `0x2000` | ? | `usb.gen2` RW | |
| `0x03180000` | `0x1000` | i2c(tegra194-i2c) | `Bus` RW | |
| `0x03190000` | `0x1000` | i2c(tegra194-i2c) | `Bus` RW | |
| `0x031a0000` | `0x1000` | near i2c@3190000 | `Bus` RW | |
| `0x031b0000` | `0x1000` | i2c(tegra194-i2c) | `Bus` RW | |
| `0x031c0000` | `0x1000` | i2c(tegra194-i2c) | `Bus` RW | |
| `0x03210000` | `0x1000` | spi(tegra210-spi) | `Bus` RW | |
| `0x03230000` | `0x1000` | spi(tegra210-spi) | `hid` RW | |
| `0x032c0000` | `0x1000` | pwm(tegra234-pwm) | `Bus` RW | |
| `0x032d0000` | `0x1000` | pwm(tegra234-pwm) | `Bus` RW | |
| `0x03400000` | `0x1000` | mmc(tegra234-sdhci) | `sdcard` RW | |
| `0x03460000` | `0x1000` | mmc(tegra234-sdhci) | `gc` RW | |
| `0x03520000` | `0x1000` | padctl(tegra234-xusb-padctl) | `usb.gen2` RW | |
| `0x03530000` | `0x1000` | padctl(tegra234-xusb-padctl) | `usb.gen2` RW | |
| `0x03540000` | `0x1000` | ? | `usb.gen2` RW | |
| `0x03550000` | `0x1000` | usb(tegra234-xudc) | `usb.gen2` RW | |
| `0x03558000` | `0x1000` | near usb@3550000 | `usb.gen2` RW | |
| `0x03600000` | `0x1000` | ? | `usb.gen2` RW | |
| `0x03610000` | `0x40000` | usb(tegra234-xusb) | `usb.gen2` RW | |
| `0x03650000` | `0x2000` | ? | `usb.gen2` RW | |
| `0x03810000` | `0x1000` | FUSE | `usb.gen2` RO `vi2.autogen` RW | **yes** |
| `0x03828000` | `0x1000` | near fuse@3810000 | `vi2.autogen` RW | |
| `0x03990000` | `0x10000` | ? | `vi2.autogen` RW | |
| `0x039c0000` | `0x1000` | ? | `ptm.prod` RW | |
| `0x03e10000` | `0x1000` | phy(tegra234-p2u) | `pcie` RW | |
| `0x03e20000` | `0x1000` | phy(tegra234-p2u) | `pcie` RW | |
| `0x03e30000` | `0x1000` | phy(tegra234-p2u) | `pcie` RW | |
| `0x03e80000` | `0x1000` | near phy@3e70000 | `pcie` RW | |
| `0x0a000000` | `0xd40000` | ? | `audio` RW | |
| `0x0c240000` | `0x1000` | i2c(tegra194-i2c) | `Bus` RW | |
| `0x0c250000` | `0x1000` | i2c(tegra194-i2c) | `Bus` RW | |
| `0x0c260000` | `0x1000` | spi(tegra210-spi) | `Bus` RW | |
| `0x0c2f0000` | `0x1000` | gpio(tegra234-gpio-aon) | `Bus` RW | |
| `0x0c2f1000` | `0x1000` | near gpio@c2f0000 | `Bus` RW | |
| `0x0c301000` | `0x1000` | pinmux(tegra234-pinmux-aon) | `Bus` RW | |
| `0x0c360000` | `0x1000` | PMC | `sdcard` RW | **yes** |
| `0x0c370000` | `0x1000` | PMC wake | `Bus` RW | **yes** |
| `0x0c3e0000` | `0x1000` | ? | `vi2.autogen` RW | |
| `0x0c6d0000` | `0x2000` | ? | `Bus` RW | |
| `0x0d280000` | `0x2000` | ? | `ptm.prod` RO | |
| `0x0f10a000` | `0x1000` | ? | `nvservices` RW | |
| `0x0f10b000` | `0x1000` | ? | `nvservices` RW | |
| `0x0f110000` | `0x1000` | ? | `nvservices` RW | |
| `0x0f113000` | `0x1000` | ? | `nvservices` RW | |
| `0x0f11f000` | `0x8000` | ? | `nvservices` RW | |
| `0x0f131000` | `0x3000` | ? | `nvservices` RW | |
| `0x0f14a000` | `0x1000` | ? | `nvservices` RW | |
| `0x0f14d000` | `0x1000` | ? | `nvservices` RW | |
| `0x13800000` | `0xf0000` | ? | `vi2.autogen` RW | |
| `0x1381e000` | `0x1000` | ? | `nvservices` RW | |
| `0x13e00000` | `0x5000` | host1x(tegra234-host1x) | `host1x` RW | |
| `0x13e40000` | `0xb000` | ? | `nvservices` RW | |
| `0x13e50000` | `0xb000` | ? | `gsv1` RW | |
| `0x13e70000` | `0xb000` | ? | `gsv3` RW | |
| `0x13e80000` | `0xb000` | ? | `gsv4` RW | |
| `0x13e90000` | `0xb000` | ? | `vi2.autogen` RW | |
| `0x14100000` | `0x11000` | pcie(tegra234-pcie) | `pcie` RW | |
| `0x14120000` | `0x11000` | pcie(tegra234-pcie) | `pcie` RW | |
| `0x14140000` | `0x11000` | pcie(tegra234-pcie) | `pcie` RW | |
| `0x15340000` | `0xf000` | vic(tegra234-vic) | `host1x` RW | |
| `0x15480000` | `0x5000` | nvdec(tegra234-nvdec) | `host1x` RW | |
| `0x154c0000` | `0x3000` | ? | `host1x` RW | |
| `0x15500000` | `0x3000` | ? | `tsec.autogen` RW | |
| `0x155c0000` | `0x10000` | ? | `vi2.autogen` RW | |
| `0x17000000` | `0x9000000` | ? | `nvservices` RW | |
| `0x17070000` | `0x1000` | ? | `nvkernel` RW | |
| `0x17100000` | `0x1000` | ? | `nvkernel` RW | |
| `0x17140000` | `0x1000` | ? | `nvkernel` RW | |
| `0x1717e000` | `0x1000` | ? | `nvkernel` RW | |
| `0x30000000` | `0x1000` | ? | `pcie` RW | |
| `0x30040000` | `0x1000` | ? | `pcie` RW | |
| `0x30080000` | `0x1000` | ? | `pcie` RW | |
| `0x32000000` | `0x1000` | ? | `pcie` RW | |
| `0x32040000` | `0x1000` | ? | `pcie` RW | |
| `0x32080000` | `0x1000` | ? | `pcie` RW | |
| `0x34000000` | `0x1000` | ? | `pcie` RW | |
| `0x34040000` | `0x1000` | ? | `pcie` RW | |
| `0x34080000` | `0x1000` | ? | `pcie` RW | |
| `0x56600000` | `0x800000` | ? | `pcie` RW | |
| `0x60000000` | `0x1c00000` | ? | `vi2.autogen` RW | |
| `0x80c00000` | `0x100000` | ? | `host1x` RW | |
| `0x80d00000` | `0x100000` | ? | `tsec.autogen` RW | |
| `0x82000000` | `0x1400000` | ? | `nvkernel` RW | |
