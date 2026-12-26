# Switch 2 ACTMON & CAR Architecture and Clock/Reset Surface Tracker

> **Date:** 2026-12-26
> **Target:** Nintendo Switch 2 (Tegra239 / Ounce, FW 23.0.1)
> **Status:** Track 1 (Static RE) + Track 2 (`clkrst` 289-code live sweep) + Track 3 (`creport-dump` KIP PID sweep) + Track 4 (`bus-probe` `SVC 0x4e` + FDT readout, ACTMON clock-gate toggle) **LIVE-VERIFIED ON CONSOLE**. SoC ACTMON `clk_enb` can be toggled; the physical gate state is unproven and its registers have not been read.

---

## 1. Architectural Ground Truth (Static RE Across All 68 `SystemDump` Modules)

### 1.1 Where CAR (`0x20000000`) and SoC ACTMON (`0x0d230000`) Live on Switch 2

1. **Removed from userland `pcv` (`040000000000001a`):**
   - Unlike Switch 1 (where `pcv` owned Tegra210 CAR/clock/reset), Switch 2 `040000000000001a` registers **only** `bpc`, `rtc`, and `rgltr` (`Documentation/ns2research/research/modules/pcv.md`).
   - Scanning all `main.npdm` files in `SystemDump` / `SysDUmp` proves **zero userland sysmodules** register `clkrst`, `bpmpmr:{i,m,u}`, or `dt`, and **zero userland sysmodules** map Tegra239 CAR (`PA 0x20000000`) or SoC ACTMON (`PA 0x0d230000`) in their KAC (`docs/NVKERNEL-DMA-AND-MMIO-AUDIT.md`).
   - Those services (`clkrst`, `bpmpmr:i`, `bpmpmr:m`, `bpmpmr:u`, `dt`) are hosted by **Package2 KIP(s)** (`BootImagePackage-0819/fs/package2_1`, encrypted at rest on NAND, running live in low-PID processes `pid < 15`) backed by **BPMP** (`bl_1`).

2. **Two Distinct ACTMON Surfaces on Tegra239:**
   - **SoC / Memory / CPU-Dev ACTMON (`PA 0x0d230000` on T234/T239, legacy S1 `DeviceCode 0x4000001e`):** Not mapped in any userland `SystemDump` KAC. Tested live via `ACTMON-CAR` (`clkrst` `0x4000001e` + `0x40000400..06ff` + `dt` `nvidia,tegra239-actmon` + `Bus` `SVC 0x4e` `0x0d230000` read-only check + low-PID KIP census).
   - **APE / Audio Processing Engine Hardware ACTMONs (`audio` `0400000000000014`):**
     - `audio` maps the **13.25 MiB APE MMIO aperture (`PA 0x0a000000..0x0ad3ffff` RW)** in its KAC.
     - Static disassembly of `audio` `.data` (`0x6e9ea0..0x6ea800`, 24-byte `{u64 ape_irq, const char* name, u64 len}` entries for `nn.audio.AdspIrqController2`) proves Tegra239's multi-core ADSP complex exposes **four dedicated APE Activity Monitors**:
       - `0x6e9ec0`: IRQ `0x60` (`96`) → **`AdspActMon`** (`.rodata 0x1d689a`)
       - `0x6ea778`: IRQ `0xcc` (`204`) → **`Core1-ActMon`** (`.rodata 0x1d30e1`)
       - **`Core2-ActMon`** (`.rodata 0x1d44d7`) and **`Core3-ActMon`** (`.rodata 0x1d4738`)

---

## 2. Complete `clkrst` IPC Contract & Switch 2 CAR Reset / Clock Surface

Disassembly of `gc` (`0x53580..0x53ea0`), `host1x` (`0x1160..0x13c8`, `0xf750..0xfbb0`), and `nvservices` (`0x67380..0x675b0`, `0x10cbb0..0x10cc60`, `0x11fec0..0x1222b0`) establishes the complete 16-command `clkrst` child vtable and three-tier Switch 2 `DeviceCode` encoding.

### 2.1 Root `clkrst` Interface

| Cmd | Wire Input | Wire Output | Semantics |
|---:|---|---|---|
| `0` | `{u32 device_code, u32 access}` (`access = 3` in all stock callers) | 1 child object (`IClkrstSession`) | Opens a CAR/BPMP clock, reset, or power-domain session |

### 2.2 Child `IClkrstSession` Interface (All 16 Commands `0..15`)

Proven from `host1x` power-up (`0x1170..0x1208`) and power-down (`0x1348..0x13c8`) state machines (including the explicit `2000 ns` = `2 µs` CAR reset hold delay `mov w0, #0x7d0; bl svcSleepThread`) and `nvservices` `0x11fec0..0x122220`:

| Cmd | Vtable | Wire Input → Output | Proven Hardware Semantics |
|---:|---|---|---|
| `0` | `+0x20` | none → none | **`SetClockEnabled`** (sets `clk_enb` in cmd 6) |
| `1` | `+0x28` | none → none | **`SetClockDisabled`** (clears `clk_enb` in cmd 6) |
| `2` | `+0x30` | none → none | **`SetResetAsserted` / `HoldReset`** (asserts CAR hardware reset line; `nvservices` `0x1221d0`) |
| `3` | `+0x38` | none → none | **`SetResetDeasserted` / `ReleaseReset`** (deasserts CAR hardware reset line; `nvservices` `0x122220`) |
| `4` | `+0x40` | none → none | **`SetPowerDomainEnabled` / `Unpowergate`** (`nvservices` `0x120758..0x1208f0`, `host1x` `0x1180`) |
| `5` | `+0x48` | none → none | **`SetPowerDomainDisabled` / `Powergate`** (`nvservices` `0x120914`, `host1x` `0x13ac`) |
| `6` | `+0x50` | none → `12B {u64 w0, u32 w2}` | **Live-decoded 12B status:** `w0[31:0] = current_hz`, `w0[39:32] = clk_enb` (enable flag; **not** proof of the physical gate state, see §4.3), `w0[47:40] = rst_deasserted` (`1`=released, `0`=held in reset), `w0[55:48] = powergated` (`1` on idle `NVDEC` `0x453`) |
| `7` | `+0x58` | `u32 hz` → none | **`SetClockRate(u32 hz)`** (`nvservices` `0x11fec0`) |
| `8` | `+0x60` | none → `u32 hz` | **`GetClockRate() -> u32 hz`** (read-only) |
| `9` | `+0x68` | `u32 src_or_mode` → none | Clock source / parent / mode selector (`gc` `0x53a00`) |
| `10` | `+0x70` | `s32 max_count` → `{u32 type, s32 count}` + OutAutoBuf `u32[]` | **`GetPossibleClockRates`** (read-only DVFS/rate table) |
| `11` | `+0x78` | `u32` + InBuf `u32[]` → OutBuf `u32[]` | Table / DVFS batch query (`gc` `0x53a30 -> 0x53df0`) |
| `12` | `+0x80` | `u32 index` → `u32 val` | Read-only indexed parameter query (`gc` `0x53a60`, `sdcard` `0x3f140`) |
| `13` | `+0x88` | `u32 val` → none | Parameter setter (`gc` `0x53a70`, `sdcard` `0x3f150`) |
| `14` | `+0x90` | none → none | Zero-arg session control (`gc` `0x53a80`) |
| `15` | `+0x98` | none → none | Zero-arg session control (`gc` `0x53a90`) |

### 2.3 Switch 2 Three-Tier `clkrst` `DeviceCode` Encoding

Scanning `MOVZ` + `MOVK #0x4000, LSL #16` and `.rodata` across all 68 `SysDUmp` binaries reveals three distinct `0x4000xxxx` ranges:

1. **`0x40000001..0x400000ff` — Legacy / Logical PCV IDs:**
   - `0x40000001` (CPU), `0x40000002` (GPU — accepts `SetClockRate` cmd 7, `SetPowerDomainEnabled/Disabled` cmd 4/5, **and `SetResetAsserted/Deasserted` cmd 2/3** in `nvservices` `0x120b24`!), `0x40000003` (`0020`/`0022`/`0039`), `0x40000008` (`Overlay`/`usb.gen2`), `0x40000018` (`usb.gen2`), `0x40000038` (`CompatibilityPa`), `0x40000039` (EMC), `0x4000003f` (`hid`), `0x40000040` (`vi2`), `0x40000080` (`gc`/`sdcard`), `0x4000008f` (`host1x`/`nvservices`), `0x400000c5` (`usb.gen2`).
2. **`0x40000400..0x400005eb` (`0x40000400 + id`) — Exact 1:1 `TEGRA234_CLK_*` BPMP Clock + Composite Reset/Power IDs:**
   Cross-matching all live Switch 2 `clkrst` frequencies and `NAFLL_*` pairs against Linux `dt-bindings/clock/tegra234-clock.h` proves **1:1 numerical identity (`code = 0x40000400 + TEGRA234_CLK_ID`)** across the entire SoC:
   - **`0x40000401` (`CLK 1 = TEGRA234_CLK_ACTMON`):** **LIVE `acc=3`**, `19.2 MHz` (`150 kHz .. 19.2 MHz`), `st6 = 0x00000100_0124f800` (**SoC ACTMON clock session exists and accepts cmd 0/1; `clk_enb` reads `0` at baseline, which does not prove the hardware clock is off, see §4.3**, while legacy Switch 1 `0x4000001e` returns `0xc1e`).
   - **`0x40000402` / `0x403` / `0x406` (`CLK 2/3/6 = ADSP` / `ADSPNEON` / `APE`):** `750 MHz` / `750 MHz` / `300 MHz` (`clk_enb=1`).
   - **`0x40000428` (`CLK 40 = FUSE`):** `51 MHz` fixed (`clk_enb=0`); **`0x400004bf` (`CLK 191 = FUSE_SERIAL`):** `19.2 MHz`; **`0x4000053e` (`CLK 318 = FUSE_BURN`):** `38.4 MHz` (`clk_enb=0`) — all open `acc=3`.
   - **`0x40000429` (`CLK 41 = GPC0CLK`) & `0x400005aa` (`CLK 426 = NAFLL_GPC0`):** `1007.25 MHz` (`clk_enb=1`), **BPMP DVFS table = `306.00 .. 1389.75 MHz`** (382.5 MHz above stock 1007.25 MHz ceiling; CPU `0x40000001` table = `115.2 .. 1702.4 MHz`; EMC `0x40000039` table = `204 .. 3750 MHz`).
   - **`0x4000042a` (`CLK 42 = GPU_PWR`):** `204 MHz` (`clk_enb=1`) — GPU/GSP/PMU control clock toggled at `nvservices` `0x673b0`/`0x67534` around `0x675e0` (GSP power-on).
   - **`0x4000042e` (`CLK 46 = HOST1X`):** `204 MHz` (`3.1875 .. 408 MHz`).
   - **`0x40000453` (`CLK 83 = NVDEC`) & `0x400004c7` (`CLK 199 = NAFLL_NVDEC`):** `640 MHz` (`115.2 .. 998.4 MHz`; `0x453` `st6 = 0x00010000_2625a000` = powergated & held in reset while idle).
   - **`0x40000459` (`CLK 89 = NVENC`) & `0x400004cd` (`CLK 205 = NAFLL_NVENC`):** `396.8 MHz` (`115.2 .. 755.2 MHz`).
   - **`0x40000478` (`CLK 120 = SDMMC1`, 24.4 MHz, `..195.25 MHz`) & `0x4000047b` (`CLK 123 = SDMMC4`, 195.25 MHz).**
   - **`0x4000047c` (`CLK 124 = SE`), `0x400004cc` (`CLK 204 = NAFLL_SE`), `0x40000532` (`CLK 306 = FR_SE`):** **Security Engine 0** running at `908.8 MHz` (`clk_enb=1`), **adjustable `115.2 .. 1152.0 MHz` with `acc=3`**; **`0x40000550` (`CLK 336 = SEU1`) / `0x54f` (`NAFLL_SEU1`) / `0x54b` (`FR_SEU1`):** **Security Engine U1** at `640 MHz` (`115.2 .. 883.2 MHz`, `acc=3`).
   - **`0x40000499` (`CLK 153 = TSEC`) & `0x400004c9` (`CLK 201 = NAFLL_TSEC`):** **TSEC** at `230.4 MHz` (`115.2 .. 563.2 MHz`, `clk_enb=0`, **`acc=3` — and `nvservices` `0x120adc` explicitly drives TSEC CAR reset `cmd 2/3` and powergate `cmd 4/5` through `0x40000499`!**).
   - **`0x4000049a` (`CLK 154 = TSEC_PKA`):** **TSEC PKA** at `204 MHz` (**`3.1875 .. 204 MHz`, `acc=3`**).
   - **`0x400004a7` (`CLK 167 = VIC`) & `0x400004cf` (`CLK 207 = NAFLL_VIC`):** `652.8 MHz` (`115.2 .. 832 MHz`).
   - **`0x400004a8` (`CLK 168 = CSITE`):** CoreSight clock at `625 MHz` (`4.88 .. 625 MHz`, `acc=3`).
   - **`0x400004c5` (`CLK 197 = NAFLL_BPMP`):** BPMP NAFLL readable at **`230.4 MHz`** (`230.4..230.4 MHz`), whereas BPMP firewalled **`rc = 0x7fd01`** on `0x4aa` (`JTAG_INTFC_PRE_CG`), `0x533` (`BPMP_CPU_NIC`), `0x534` (`BPMP_CPU`), `0x535..537` (`EMCSA/B_MPLL`), `0x53d` (`TSC_REF`), `0x541..542` (`EMCSA/B_EMC`), and `0x5d9..5da` (`EMCSA/B_MC`).
   - **`0x400004d7` (`CLK 215 = LA` / HWPM mux, 19.2 MHz) & `0x40000547` (`CLK 327 = PLLREFE_VCOOUT_GATED`, 625 MHz).**
3. **`0x40001400..0x400014b4` (`0x40001400 + id`) — Exact 1:1 `TEGRA234_RESET_*` BPMP Dedicated Reset IDs (45 Live):**
   - Matches `dt-bindings/reset/tegra234-reset.h` 1:1 (`0x1402` `ADSP_ALL`, `0x1410` `NVDISPLAY`, `0x1412` `GPCDMA`, `0x1414` `HDA`, `0x1415` `HDACODEC`, `0x1426..142a` `MPHY_*`, `0x1441` `HWPM` [id 65], `0x1443` `CEC` [id 67], `0x144c` `QSPI0`, `0x146d..146e` `UFSHC_*`, `0x1472` `XUSB_PADCTL` [id 114], `0x1474..147e` `PEX0_*`, `0x1492..14a2` `PEX_USB_UPHY_*`, plus T239-specific `0x14ae..14b4` [ids 174..180]).
   - Raw `0x1401` (`RESET_ACTMON`), `0x1413` (`RESET_GPU`), `0x142c` (`RESET_NVDEC`), `0x143b` (`RESET_NVENC`), and `0x1462` (`RESET_TSEC`) are blocked in `0x14xx`, **because Horizon instead routes CAR reset `cmd 2/3` on their composite sessions (`0x40000002` GPU, `0x40000499` TSEC, `0x40000453` NVDEC, `0x40000459` NVENC, `0x400004a7` VIC, `0x40000401` ACTMON)!**

### 2.4 `bpmpmr:{i,m,u}` Narrow-Relay Finding

Disassembly of `Bus` (`0x2a040`, `0x1e560`) and `usb.gen2` (`0x869c0..0x86a10`) confirms that `bpmpmr:*` are **purpose-scoped BPMP MRQ wrappers**, not raw arbitrary-MRQ passthroughs:
- `bpmpmr:i` (`Bus` I2C): cmd 0 takes an I2C bus/slave header + 256-byte serialized I2C command list (`0x09` send buffer) and outputs I2C read bytes (`0x22` receive buffer) — fixed to `MRQ_I2C` inside the provider.
- `bpmpmr:u` (`usb.gen2` PD/dock): cmd 0 takes two `u16` values (`and x1, x1, #0xffff; and x2, x2, #0xffff`); cmd 1 takes zero arguments; cmd 2 (`0x869e0`) takes one `u16` — scoped to USB/dock BPMP control.
- `bpmpmr:m` (`ptm.prod` `0400000000000010`, static RE only, never called live): looks like a **memory bandwidth manager**. Proxy vtable `0xa69e0`; acquired at `0x2f080`.
  - cmd 0 (`0x2f4c0 → 0x2f500`): `{u32, u32, u32}` → `{u32, u32}`. Purpose unknown; no caller found in `ptm.prod`.
  - cmd 1 (`0x2f4e0 → 0x2f630`): `{u32 client, u32 bw_a, u32 bw_b}` → none. Called at `0x2e780` (before lowering EMC) and `0x2e7fc` (after raising EMC).
    - `client = 7`, which is `TEGRA_ICC_BPMP_DISPLAY` in the public `tegra-icc.h`.
    - `bw_a = 9986000` at EMC 3.2 GHz, otherwise `5789000` (table `0x87a30`).
    - `bw_b = emc_hz * 32 / 1000`: `102400000` at 3.2 GHz, i.e. 102.4 GB/s peak if the unit is KB/s.
  - Closely resembles `MRQ_BWMGR_INT` / `CMD_BWMGR_INT_CALC_AND_SET` in the public `bpmp-abi.h`; the MRQ match, units and ISO/NISO field roles are inferred.
  - Neither command looks like a register or ACTMON path. The provider may implement commands `ptm.prod` does not use. **Do not test cmd 1 live:** it changes the display's bandwidth request.
- `tsec.autogen` (`040000000000008d`): contains **no `clkrst` client** (`clkrst` absent from SAC and `.rodata`); TSEC clock/reset is managed outside userland `tsec.autogen` (EL3 `spl:nv` cmd `6000(4)` / Package2).

---

## 3. `ACTMON-CAR` Probe

Menu item **`ACTMON-CAR`** (top of `gpu-cmpt-probe.nro`) runs all three live read-only checks in one click:

1. **`sdmc:/kaihen/logs/actmon-car.txt`** (`probe_actmon_car.c`):
   - `sm_proxy` reachability matrix across `clkrst`, `dt`, `bpmpmr:{i,m,u}`, `pm:dmnt`, `pm:info`, `ldr:dmnt`, `psc:m`, `bpc`, `rgltr`, `ts`, `tc`, `fan`.
   - Full read-only `clkrst` enumeration across `0x40000000..00ff` (incl. `0x4000001e` `S1_ACTMON`), `0x40000400..06ff` (T239 CAR clocks), `0x40000800..083f`, `0x40000c00..0c3f`, and `0x40001400..15ff` (T239 CAR reset lines) — recording `access=3/1/0` grant level, `cmd 8` Hz, `cmd 6` 12B status, `cmd 10` DVFS rate range, and `cmd 12` `idx=0` without mutating any clock or reset line.
2. **`sdmc:/kaihen/logs/bus-probe.txt`** (`bus-probe.nso`, auto-launched if staged):
   - Read-only `SVC 0x4e` (`svcReadWriteRegister`, `mask=0`) reads on Tegra239 **CAR** (`0x20000000`, `0x20000010`, `0x20010000`, `0x20100000`), **ACTMON** (`0x0d230000`, `0x0d230080`), and **HSP/BPMP** (`0x03c00000`, `0x0d000000`).
   - `dt` TIPC cmd 24 compatible scan for `nvidia,tegra239-actmon`, `-car`, `-bpmp`, `-hsp`, `-pmc`, `-mc`, `-emc`, `-soctherm`, `-host1x`, `-tsec`, `-nvdec`, `-vic`, `-gpu`, `nvidia,ga10f` + full tree dump of `#clock-cells`, `#reset-cells`, `clock-names`, `clocks`, `reset-names`, `resets`, `power-domains`, and `shmem`.
3. **`sdmc:/kaihen/logs/kip-probe.txt`** (`creport-dump.nso` `OpPidSweep = 3`, auto-launched if staged):
   - Tests `svcDebugActiveProcess` (`ForceDebugProd`) across `pid = 1..80`, dumping `ProgramId`, 12-char KIP `Name`, and full `MemoryInfo` map (including any `MemType_Io` CAR/ACTMON/BPMP apertures) for any attachable process.

---

## 4. Live Console Findings

### 4.1 Run #1 (2026-12-26): `ACTMON-CAR`

1. **Direct `sm_proxy` Reachability (`gpu-cmpt-probe.nro`):**
   - `clkrst`, **`dt`**, **`bpmpmr:i`**, **`bpmpmr:m`**, **`bpmpmr:u`**, `pm:dmnt`, `ldr:dmnt`, `psc:m`, `bpc`, `rgltr`, `ts`, `tc`, `fan` **all opened `0x00000000` directly from `sm_proxy`** (only `pm:info` returned `0x615`, not in FS SAC).
2. **Exact Package2 KIP Layout (`kip-probe.txt`, `creport-dump` `SVC 0x60` across `pid=1..80`):**
   - **`pid = 1, 2, 3, 4, 5, 7, 8, 9`** returned **`0x0000fa01` (`KernelError_InvalidState` = live running Package2 KIP; `ForceDebugProd` refuses attach unless crashed)**.
   - **`pid = 6`** and **`pid = 10..80`** returned **`0x00040a01` (`KernelError_InvalidProcessId` = no process)** — confirming Switch 2's kernel retains `InitialProcessIdMax = 80`, launches **9 Package2 KIPs** at boot (`pid=6` is the one-shot `boot` KIP that exits after boot, leaving **8 resident KIPs**), and starts `boot2` userland sysmodules at `pid = 81`. (`pm:dmnt` cmd 7 is the stock `GetProgramId(pid)`; see §4.3 item 7 for its 0-process result.)
3. **289 Valid `clkrst` CAR Clock & Reset Sessions (`acc=3` opens on all of them; 278 return cmd 6 status, 11 return `0x7fd01`):**
   - **SoC ACTMON is `0x40000401` (`TEGRA234_CLK_ACTMON = 1`):** opens `acc=3`, `19.2 MHz` (`150 kHz .. 19.2 MHz`), `clk_enabled = 0` (`st6 = 0x00000100_0124f800`). Legacy Switch 1 `0x4000001e` is absent (`0xc1e`).
   - **High-value fault-injection / underclock / CAR-reset targets open with `acc=3`:**
     - **TSEC:** `0x40000499` (`TSEC`, `115.2..563.2 MHz`, composite clock + CAR reset `cmd 2/3` + powergate `cmd 4/5`) and `0x4000049a` (`TSEC_PKA`, **`3.1875..204 MHz`**) + `0x400004c9` (`NAFLL_TSEC`).
     - **Security Engines:** `0x4000047c` (`SE`, `908.8 MHz`) + `0x400004cc` (`NAFLL_SE`, **`115.2..1152 MHz`**) + `0x40000532` (`FR_SE`); `0x40000550` (`SEU1`, `640 MHz`) + `0x4000054f` (`NAFLL_SEU1`, **`115.2..883.2 MHz`**).
     - **GPU / GSP:** `0x40000002` (`GPU`, composite clock + CAR reset `cmd 2/3`), `0x40000429` (`GPC0CLK`, **`306..1389.75 MHz`**) + `0x400005aa` (`NAFLL_GPC0`), and **`0x4000042a` (`GPU_PWR`, `204 MHz` GSP/PMU control clock)**.
     - **FUSE / CoreSight:** `0x40000428` (`FUSE`, `51 MHz`), `0x400004bf` (`FUSE_SERIAL`, `19.2 MHz`), `0x4000053e` (`FUSE_BURN`, `38.4 MHz`), `0x400004a8` (`CSITE`, `4.88..625 MHz`).
   - **BPMP-FW internal firewall (`rc = 0x7fd01`):** blocks only BPMP's own CPU/NIC clocks (`0x533`, `0x534`), `JTAG_INTFC_PRE_CG` (`0x4aa`), `TSC_REF` (`0x53d`), and raw per-slice EMC/MC sub-clocks (`0x535..537`, `0x541..542`, `0x5d9..5da`), while `0x400004c5` (`NAFLL_BPMP`) still reads `230.4 MHz`.

### 4.2 Run #2 (2026-12-26): ACTMON clock-gate toggle + `SVC 0x4e` + FDT

One-off menu item `ACTMON-GATE` (`gpu-cmpt-probe.nro` sha `d6b51878…`), since removed from the launcher. Do not rerun: it repeats a hardware write for the same answer.

1. **`clkrst` cmd 0/1 work from userland with `acc=3`:** on `0x40000401`, cmd 0 `SetClockEnabled` changed `st6` `0x00000100_0124f800 → 0x00000101_0124f800` (`clk_enb 0→1`, `rc=0`, still 19.2 MHz); cmd 1 `SetClockDisabled` restored it byte-exact. This confirms the semantics of cmd 0/1 only. Reset (cmd 2/3) and powergate (cmd 4/5) were not touched.
2. **`SVC 0x4e` returned `0x4201` (`KernelError_NotImplemented`, desc 33) for all 17 addresses** (PMC, MC, CAR, ACTMON, HSP, BPMP), read with the ACTMON clock ON. That includes `0x0c370014`, on a page Bus's KAC maps.
   - An address-based denial would be expected to return `InvalidAddress` (`0xcc01`), as in Atmosphère's kernel. The SVC is probably stubbed on Switch 2; this is inferred, not confirmed from kernel code.
   - No address has ever succeeded, so there is no positive control. **This says nothing about an ACTMON firewall, absolute or state-gated.**
3. **FDT:** 313 nodes; no ACTMON, CAR or BPMP compatible matches (`soctherm` was the only hit in that scan), and no clock/reset/power-domain/shmem properties on any walked node.
4. **SoC ACTMON register access remains untested.** No known userland KAC maps `0x0d230000`, so there is no donor process for it, and `clkrst` exposes no register passthrough. `bpmpmr:{i,u}` are purpose-scoped; `bpmpmr:m` looks like a bandwidth manager, not a register path (§2.4).

### 4.3 Run #3 (2026-12-26): full `ACTMON-CAR` rerun, `clk_enb=0` control

1. **`clk_enb` is not proof of the physical gate state.** EMC (`0x40000039`) reads `clk_enb=0` at 3.2 GHz on a running console. `PLLP` and `NAFLL_GPC0` also read `0` while clocks that normally depend on them read `1`. It may only track enable requests made through this interface. Run #2 therefore proves cmd 0/1 change and restore the flag, not that the hardware clock switched.
2. **`SVC 0x4e` control:** with ACTMON `clk_enb=0` (donor pid 233), all 17 addresses returned `0x4201`, identical to Run #2 with `clk_enb=1` (pid 232). Pinmux values, FDT and GPCDMA state also matched. Still consistent with a stubbed SVC; still no evidence about a firewall.
3. **`clkrst` sweep:** 289 codes open with `acc=3`, but 11 return `0x7fd01` on reads. `acc=3` means the session opened, not that writes will succeed.
4. **Rates are `u32` and wrap at 2^32 Hz.** `UPHY_PLL3` (`0x40000479`) reads 1545032704, probably 5.84 GHz (range 4.992..5.84 GHz). Table maximums of 1705032704 are probably 6 GHz.
5. **`OFA` (`0x4000054e`)** is the only readable code with `rst_deasserted=0` and `powergated=0`; `NVDEC` has reset held and `powergated=1`.
6. **KIP sweep complete, pids 1..80 all reported** (the earlier 49..61 gap was a transport artifact): 1-5 and 7-9 return `0xfa01`, 6 and 10-80 return `0x40a01`. That fits 8 resident KIPs. Pid 6 being the exited `boot` KIP, and userland starting at pid 81, are inferences; the sweep stopped at 80.
7. The `pm`/`ldr` process census was removed from `ACTMON-CAR`. **Correction:** `pm:dmnt` cmd 7 is a stock command (`GetProgramId`), not an Atmosphère extension; elsewhere it returned `0x20f` (PM `ProcessNotFound`) for an exited donor. The census finding 0 processes in pids 1..100 therefore probably means PM tracks none in that range, which argues against userland starting at pid 81. The per-pid result codes were not logged, so this is not proven.

### 4.4 Status: closed

No further console runs are planned. No route to the SoC ACTMON registers is known: `SVC 0x4e` is probably stubbed, no known userland KAC maps them, and `clkrst` / `bpmpmr:{i,m,u}` show no register path.

Package2 is not needed for `bpmpmr:m`. Both local copies (`BootImagePackage-0819`, `NCA-040000000000081b`) are high-entropy throughout, apart from the file size in the first 4 bytes, and no key is available. Decrypting them, or dumping the resident KIPs, would be a separate project with no known route.
